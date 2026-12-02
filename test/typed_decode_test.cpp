// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The typed decode: into std::array (exactly N bytes), bytes<N> (up to N), a library's fixed type
// (exactly its size), the heap types, and a value of a value codec.
// The decode bound (the spec's requirement "Contract: the decode bound is enforced on every
// path"): a value codec's max_decode_input_size refuses a longer input with input_too_long before
// the value codec is called, and an input of exactly the bound reaches it, whatever the caller's
// buffer holding the input (a span of a dynamic or a static extent, a vector, an array, a byte
// array, bytes<N>, a secure::secret, a string view and text<N> for a value codec of text), public
// or secret (by the value codec, or by the requested type), secure's timing seam, recorded by
// support/timing_seam.hpp, counting one guard of codecs' for each secret call, refusal included; a
// fault of the format's configuration first; a bound below the largest valid input refuses it. A
// value decode has no buffer form of its own (design D3): the buffer is the caller's input.

#include "support/timing_seam.hpp"

#include "support/be16.hpp"
#include "support/bounded_records.hpp"
#include "support/letters.hpp"
#include "support/saturating.hpp"
#include "support/shrinking.hpp"

#include <webcpp/codecs.hpp>

#include <boost/core/lightweight_test.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <new>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <type_traits>
#include <vector>

namespace {

namespace codecs = webcpp::codecs;
namespace secure = webcpp::secure;
namespace test = webcpp::codecs::test;

/** A value whose value codec allocates: its decode is not `noexcept`. */
struct heap_number {
    /** The bits. */
    std::uint16_t value;
};

/** A library's fixed type of sixteen bytes. */
struct key16 {
    /** The bytes. */
    std::array<std::uint8_t, 16> held_bytes{};
};

/** A short_record the test requests as a secret type: its value codec is public. */
struct vaulted_record {
    /** The record. */
    test::short_record record;
};

/** A run of letters `q`, which the test encodes into a text<21> of the length it needs. */
struct letter_run {
    /** The number of letters, at most 21. */
    std::size_t count = 0;
};

/** The format of a letter run. */
struct spelled_t {
    /** The format's name. */
    static constexpr std::string_view name = "spelled";
};

/** The format of a letter run. */
inline constexpr spelled_t spelled{};

/** A format whose configuration may be at fault, with a value codec of a short_record. */
struct misconfigured_t : test::whole_letters_t {
    /** The format's name. */
    static constexpr std::string_view name = "misconfigured";

    /** Whether the format's configuration is at fault. */
    bool at_fault = true;
};

// The format's name is its own, not whole_letters' it derives from.
static_assert(misconfigured_t::name == "misconfigured");

/** misconfigured, its configuration at fault. */
constexpr misconfigured_t faulty_format{};

}  // namespace

namespace webcpp::codecs {

/** A value codec whose decode may throw, as one that allocates does. */
template <>
struct value_codec<test::be16_t, heap_number> {
    /** Bytes. */
    static constexpr output_kind output = output_kind::bytes;

    /** Reads two bytes, big endian; the byte 0xff stands for an allocation that fails. */
    static result<heap_number> decode(test::be16_t const& /*format*/,
                                      std::span<std::uint8_t const> input_bytes) {
        if (input_bytes.size() != 2) {
            return error::invalid_length;
        }
        if (input_bytes[0] == 0xff) {
#ifndef WEBCPP_CODECS_NO_EXCEPTIONS
            throw std::bad_alloc();
#else
            return error::invalid_length;
#endif
        }
        return heap_number{test::read_be16(input_bytes)};
    }
};

/** key16 is a decode's target of exactly sixteen bytes. */
template <>
struct fixed_byte_storage<key16> {
    /** The size. */
    static constexpr std::size_t size = 16;

    /** The bytes a decode fills. */
    static std::span<std::uint8_t, size> writable(key16& target_key) noexcept {
        return target_key.held_bytes;
    }
};

/** A vaulted record is secret: its decode is secret by the requested type. */
template <>
struct is_secret<vaulted_record> : std::true_type {};

/** A vaulted record: a short record's public value codec, its bound included. */
template <>
struct value_codec<test::bounded_t, vaulted_record> {
    /** Bytes. */
    static constexpr output_kind output = output_kind::bytes;
    /** A short record's. */
    static constexpr std::size_t max_decode_input_size =
        value_codec<test::bounded_t, test::short_record>::max_decode_input_size;

    /** A short record's decode, which counts its calls. */
    static result<vaulted_record> decode(test::bounded_t const& format_value,
                                         std::span<std::uint8_t const> input_bytes) noexcept {
        auto decoded =
            value_codec<test::bounded_t, test::short_record>::decode(format_value, input_bytes);
        if (!decoded.has_value()) {
            return decoded.error();
        }
        return vaulted_record{decoded.unsafe_value()};
    }
};

/** A letter run: up to 21 letters `q`, encode only. */
template <>
struct value_codec<spelled_t, letter_run> {
    /** Text. */
    static constexpr output_kind output = output_kind::text;
    /** The most letters: the result is a text<21>. */
    static constexpr std::size_t max_encoded_size = 21;

    /** The number of letters. */
    static std::size_t encoded_size(spelled_t const& /*format*/,
                                    letter_run const& held_value) noexcept {
        return held_value.count;
    }

    /** Writes the letters into `output_characters`, which must hold them. */
    static result<std::size_t> encode(spelled_t const& /*format*/, letter_run const& held_value,
                                      std::span<char> output_characters) noexcept {
        if (output_characters.size() < held_value.count) {
            return error::output_too_small;
        }
        std::ranges::fill(output_characters.first(held_value.count), 'q');
        return held_value.count;
    }
};

/** misconfigured is whole_letters' codec, whose configuration is at fault when the format says. */
template <>
struct codec<misconfigured_t> : codec<test::whole_letters_t> {
    /** invalid_prefix when the format is at fault, which the core reports before any data. */
    static constexpr std::optional<error> configuration_fault(
        misconfigured_t const& format_value) noexcept {
        if (format_value.at_fault) {
            return error::invalid_prefix;
        }
        return std::nullopt;
    }
};

/** misconfigured's value codec of a short record: bounded's, its bound included. */
template <>
struct value_codec<misconfigured_t, test::short_record> {
    /** Bytes. */
    static constexpr output_kind output = output_kind::bytes;
    /** A short record's. */
    static constexpr std::size_t max_decode_input_size =
        value_codec<test::bounded_t, test::short_record>::max_decode_input_size;

    /** A short record's decode, which counts its calls. */
    static result<test::short_record> decode(misconfigured_t const& /*format*/,
                                             std::span<std::uint8_t const> input_bytes) noexcept {
        return value_codec<test::bounded_t, test::short_record>::decode(test::bounded, input_bytes);
    }
};

}  // namespace webcpp::codecs

namespace {

static_assert(codecs::decodable<std::array<std::uint8_t, 2>, test::letters_t>);
static_assert(codecs::decodable<codecs::bytes<4>, test::letters_t>);
static_assert(codecs::decodable<key16, test::letters_t>);
static_assert(codecs::decodable<std::string, test::letters_t>);
static_assert(codecs::decodable<std::vector<std::uint8_t>, test::letters_t>);
static_assert(codecs::decodable<test::number, test::be16_t>);
static_assert(!codecs::decodable<test::number, test::letters_t>);
static_assert(!codecs::decodable<key16, test::be16_t>);

// A fixed target and a value codec do not throw; the heap types may.
static_assert(noexcept(codecs::decode<std::array<std::uint8_t, 2>>(test::letters, "ab")));
static_assert(noexcept(codecs::decode<codecs::bytes<2>>(test::letters, "ab")));
static_assert(noexcept(codecs::decode<key16>(test::letters, "ab")));
static_assert(noexcept(codecs::decode<test::number>(test::be16, std::array<std::uint8_t, 2>{})));
static_assert(!noexcept(codecs::decode<std::string>(test::letters, "ab")));
// A value codec's decode is as noexcept as the value codec declares it: an allocating one is not.
static_assert(codecs::decodable<heap_number, test::be16_t>);
static_assert(!noexcept(codecs::decode<heap_number>(test::be16, std::array<std::uint8_t, 2>{})));
static_assert(!noexcept(codecs::decode<std::vector<std::uint8_t>>(test::letters, "ab")));
// The decode bound keeps the typed decode as noexcept as its value codec, for every input.
static_assert(noexcept(codecs::decode<test::short_record>(test::bounded,
                                                          std::span<std::uint8_t const>{})));
static_assert(noexcept(codecs::decode<test::short_record>(test::bounded,
                                                          std::array<std::uint8_t, 17>{})));
static_assert(noexcept(codecs::decode<test::short_record>(test::bounded,
                                                          std::array<std::uint8_t, 16>{})));
static_assert(noexcept(codecs::decode<test::short_record>(test::bounded,
                                                          std::vector<std::uint8_t>{})));
static_assert(noexcept(codecs::decode<test::sealed_record>(test::bounded,
                                                           std::span<std::uint8_t const>{})));
static_assert(noexcept(codecs::decode<test::sealed_record>(test::bounded,
                                                           std::declval<secure::secret<17>&>())));
static_assert(noexcept(codecs::decode<vaulted_record>(test::bounded,
                                                      std::span<std::uint8_t const>{})));
static_assert(noexcept(codecs::decode<test::short_text>(test::bounded, std::string_view{})));
static_assert(noexcept(codecs::decode<test::short_text>(test::bounded, codecs::text<21>{})));
static_assert(noexcept(codecs::decode<test::wide_record>(test::bounded,
                                                         std::span<std::uint8_t const>{})));
static_assert(noexcept(codecs::decode<test::short_record>(faulty_format,
                                                          std::span<std::uint8_t const>{})));

void into_an_array() {
    auto const decoded = codecs::decode<std::array<std::uint8_t, 2>>(test::letters, "abpp");
    BOOST_TEST(decoded.has_value());
    BOOST_TEST((decoded.value() == std::array<std::uint8_t, 2>{0x01, 0xff}));
    auto const too_short = codecs::decode<std::array<std::uint8_t, 2>>(test::letters, "ab");
    BOOST_TEST(!too_short.has_value());
    BOOST_TEST(too_short.error() == codecs::error::invalid_length);
    auto const too_long = codecs::decode<std::array<std::uint8_t, 2>>(test::letters, "abppab");
    BOOST_TEST(!too_long.has_value());
    BOOST_TEST(too_long.error() == codecs::error::invalid_length);
    // The data error comes before the length.
    auto const foreign = codecs::decode<std::array<std::uint8_t, 2>>(test::letters, "aq");
    BOOST_TEST(!foreign.has_value());
    BOOST_TEST(foreign.error() == codecs::error::invalid_character);
    // From a string, a view and a fixed text alike.
    using two_bytes = std::array<std::uint8_t, 2>;
    BOOST_TEST(codecs::decode<two_bytes>(test::letters, std::string{"abpp"}).has_value());
    BOOST_TEST(codecs::decode<two_bytes>(test::letters, std::string_view{"abpp"}).has_value());
    auto const fixed_text = codecs::encode(test::letters, two_bytes{0x01, 0xff});
    BOOST_TEST(fixed_text.has_value());
    auto const from_fixed = codecs::decode<two_bytes>(test::letters, fixed_text.value());
    BOOST_TEST(from_fixed.has_value());
}

void into_fixed_bytes() {
    auto const decoded = codecs::decode<codecs::bytes<4>>(test::letters, "abpp");
    BOOST_TEST(decoded.has_value());
    BOOST_TEST_EQ(decoded.value().size(), 2U);
    BOOST_TEST_EQ(decoded.value().capacity(), 4U);
    BOOST_TEST_EQ(decoded.value().data()[0], 0x01);
    BOOST_TEST_EQ(decoded.value().data()[1], 0xff);
    BOOST_TEST_EQ(decoded.value().data()[2], 0x00);
    auto const exact = codecs::decode<codecs::bytes<2>>(test::letters, "abpp");
    BOOST_TEST(exact.has_value());
    auto const too_small = codecs::decode<codecs::bytes<1>>(test::letters, "abpp");
    BOOST_TEST(!too_small.has_value());
    BOOST_TEST(too_small.error() == codecs::error::output_too_small);
    auto const empty = codecs::decode<codecs::bytes<1>>(test::letters, "");
    BOOST_TEST(empty.has_value());
    BOOST_TEST_EQ(empty.value().size(), 0U);
    // The data error comes before the capacity.
    auto const foreign = codecs::decode<codecs::bytes<1>>(test::letters, "abpq");
    BOOST_TEST(!foreign.has_value());
    BOOST_TEST(foreign.error() == codecs::error::invalid_character);
}

void into_a_library_type() {
    std::string const thirty_two(32, 'b');
    auto const decoded = codecs::decode<key16>(test::letters, thirty_two);
    BOOST_TEST(decoded.has_value());
    BOOST_TEST(std::ranges::all_of(decoded.value().held_bytes,
                                   [](std::uint8_t held_byte) { return held_byte == 0x11; }));
    std::string const thirty(30, 'b');
    auto const refused = codecs::decode<key16>(test::letters, thirty);
    BOOST_TEST(!refused.has_value());
    BOOST_TEST(refused.error() == codecs::error::invalid_length);
    std::string const thirty_four(34, 'b');
    BOOST_TEST(codecs::decode<key16>(test::letters, thirty_four).error() ==
               codecs::error::invalid_length);
}

void into_a_value() {
    auto const decoded =
        codecs::decode<test::number>(test::be16, std::array<std::uint8_t, 2>{0x12, 0x34});
    BOOST_TEST(decoded.has_value());
    BOOST_TEST(decoded.value() == test::number{0x1234});
    auto const three = codecs::decode<test::number>(test::be16, std::array<std::uint8_t, 3>{});
    BOOST_TEST(!three.has_value());
    BOOST_TEST(three.error() == codecs::error::invalid_length);
    std::vector<std::uint8_t> const heap_bytes{0xab, 0xcd};
    BOOST_TEST(codecs::decode<test::number>(test::be16, heap_bytes).value() ==
               test::number{0xabcd});
    codecs::bytes<2> const fixed_bytes = codecs::encode(test::be16, test::number{0x0102}).value();
    BOOST_TEST(codecs::decode<test::number>(test::be16, fixed_bytes).value() ==
               test::number{0x0102});
    auto const one = codecs::decode<test::number>(
        test::be16, std::span<std::uint8_t const>{heap_bytes.data(), 1});
    BOOST_TEST(one.error() == codecs::error::invalid_length);
}

void a_value_codecs_exception_propagates() {
    auto const decoded =
        codecs::decode<heap_number>(test::be16, std::array<std::uint8_t, 2>{0x12, 0x34});
    BOOST_TEST(decoded.has_value());
    BOOST_TEST_EQ(decoded.value().value, 0x1234U);
#ifndef WEBCPP_CODECS_NO_EXCEPTIONS
    bool thrown = false;
    try {
        BOOST_TEST(!codecs::decode<heap_number>(test::be16, std::array<std::uint8_t, 2>{0xff, 0})
                        .has_value());
    } catch (std::bad_alloc const&) {
        thrown = true;
    }
    BOOST_TEST(thrown);
#endif
}

void into_the_heap() {
    auto const text_value = codecs::decode<std::string>(test::letters, "abpp");
    BOOST_TEST(text_value.has_value());
    BOOST_TEST_EQ(text_value.value().size(), 2U);
    BOOST_TEST_EQ(static_cast<unsigned char>(text_value.value()[0]), 0x01U);
    BOOST_TEST_EQ(static_cast<unsigned char>(text_value.value()[1]), 0xffU);
    auto const vector_value = codecs::decode<std::vector<std::uint8_t>>(test::letters, "abpp");
    BOOST_TEST(vector_value.has_value());
    BOOST_TEST((vector_value.value() == std::vector<std::uint8_t>{0x01, 0xff}));
    BOOST_TEST(codecs::decode<std::string>(test::letters, "ab!").error() ==
               codecs::error::invalid_character);
    BOOST_TEST(codecs::decode<std::string>(test::letters, "").value().empty());
    BOOST_TEST(codecs::decode<std::vector<std::uint8_t>>(test::letters, "").value().empty());
    // A heap result holds what the format wrote, not the size it was asked for.
    auto const shrunk = codecs::decode<std::vector<std::uint8_t>>(test::shrinking, "abpp");
    BOOST_TEST(shrunk.has_value());
    BOOST_TEST((shrunk.value() == std::vector<std::uint8_t>{0x01, 0xff}));
    auto const shrunk_string = codecs::decode<std::string>(test::shrinking, "abpp");
    BOOST_TEST(shrunk_string.has_value());
    BOOST_TEST_EQ(shrunk_string.value().size(), 2U);
}

void an_input_whose_bound_saturates_is_too_long() {
    // Past 8 characters the format's bound saturates: every typed decode refuses before it reads.
    std::string const long_text(test::saturating_t::most_characters + 1, 'a');
    auto const refused_vector =
        codecs::decode<std::vector<std::uint8_t>>(test::saturating, long_text);
    BOOST_TEST(refused_vector.error() == codecs::error::input_too_long);
    auto const refused_string = codecs::decode<std::string>(test::saturating, long_text);
    BOOST_TEST(refused_string.error() == codecs::error::input_too_long);
    auto const refused_array =
        codecs::decode<std::array<std::uint8_t, 2>>(test::saturating, long_text);
    BOOST_TEST(refused_array.error() == codecs::error::input_too_long);
    auto const refused_bytes = codecs::decode<codecs::bytes<2>>(test::saturating, long_text);
    BOOST_TEST(refused_bytes.error() == codecs::error::input_too_long);
    auto const refused_key = codecs::decode<key16>(test::saturating, long_text);
    BOOST_TEST(refused_key.error() == codecs::error::input_too_long);
}

/** The 8 bytes of the records below. */
constexpr std::array<std::uint8_t, 8> record_content{
    0x10, 0x11, 0x12, 0x13,  // the first half
    0x14, 0x15, 0x16, 0x17,  // the second half
};

/** A record's form of version 2: 16 bytes, its largest valid input. */
constexpr std::array<std::uint8_t, 16> version_2{
    0x30, 0x0e, 0x02, 0x01,                          // the prefix of version 2
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,  // the record
    0xa1, 0x02, 0x10, 0x11,                          // a1 02 and the record's first 2 bytes
};

/** 17 bytes: the form of version 2 and one more, one past the bound. */
constexpr std::array<std::uint8_t, 17> past_bound{
    0x30, 0x0e, 0x02, 0x01,                          // the prefix of version 2
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,  // the record
    0xa1, 0x02, 0x10, 0x11,                          // a1 02 and the record's first 2 bytes
    0x00,                                            // one byte past the bound
};

/** The 8 bytes of a decoded record, public or sealed. */
std::span<std::uint8_t const, 8> content_of(test::short_record const& record) {
    return record.held_bytes;
}

/** The 8 bytes of a decoded record, public or sealed. */
std::span<std::uint8_t const, 8> content_of(test::sealed_record const& record) {
    return record.held_bytes.bytes();
}

/** The 8 bytes of a decoded record, public or sealed. */
std::span<std::uint8_t const, 8> content_of(vaulted_record const& record) {
    return record.record.held_bytes;
}

/**
 Decodes `input_value`, the form of version 2, into a `Value`: the record, one call of the value
 codec of `Counted`, and one timing guard of codecs' when `Secret`.
*/
template <class Value, class Counted, bool Secret, class Input>
void decodes_with_one_call(Input const& input_value) {
    test::decode_calls<Counted> = 0;
    test::reset_guards();
    auto const decoded = codecs::decode<Value>(test::bounded, input_value);
    BOOST_TEST(decoded.has_value());
    if (decoded.has_value()) {
        BOOST_TEST(std::ranges::equal(content_of(decoded.value()), record_content));
    }
    BOOST_TEST_EQ(test::decode_calls<Counted>, 1U);
    BOOST_TEST_EQ(test::timing_entries, Secret ? 1U : 0U);
}

/**
 Decodes `input_value`, 17 bytes, into a `Value`: input_too_long, the value codec of `Counted`
 not called, and one timing guard of codecs' when `Secret`, which holds the refusal too.
*/
template <class Value, class Counted, bool Secret, class Input>
void refused_with_no_call(Input const& input_value) {
    test::decode_calls<Counted> = 0;
    test::reset_guards();
    auto const refused = codecs::decode<Value>(test::bounded, input_value);
    BOOST_TEST(!refused.has_value());
    if (!refused.has_value()) {
        BOOST_TEST(refused.error() == codecs::error::input_too_long);
    }
    BOOST_TEST_EQ(test::decode_calls<Counted>, 0U);
    BOOST_TEST_EQ(test::timing_entries, Secret ? 1U : 0U);
}

/** A bytes<N> holding `held`. */
template <std::size_t N, std::size_t Size>
codecs::bytes<N> fixed_bytes_of(std::array<std::uint8_t, Size> const& held) {
    auto decoded = codecs::decode<codecs::bytes<N>>(test::letters,
                                                    codecs::encode(test::letters, held).value());
    return decoded.value();
}

/** A secure::secret of the bytes of `held`. */
template <std::size_t Size>
secure::secret<Size> secret_of(std::array<std::uint8_t, Size> const& held) {
    secure::secret<Size> held_secret;
    std::ranges::copy(held, held_secret.writable().begin());
    return held_secret;
}

/**
 Every caller's buffer holding the input, 16 bytes decoded and 17 refused, into a `Value` whose
 value codec is the one of `Counted`.
*/
template <class Value, class Counted, bool Secret>
void every_buffer() {
    // A span of a dynamic extent.
    decodes_with_one_call<Value, Counted, Secret>(std::span<std::uint8_t const>{version_2});
    refused_with_no_call<Value, Counted, Secret>(std::span<std::uint8_t const>{past_bound});
    // A vector.
    decodes_with_one_call<Value, Counted, Secret>(
        std::vector<std::uint8_t>(version_2.begin(), version_2.end()));
    refused_with_no_call<Value, Counted, Secret>(
        std::vector<std::uint8_t>(past_bound.begin(), past_bound.end()));
    // An array, of a static size: 16 skips the check at compile time, 17 is refused.
    decodes_with_one_call<Value, Counted, Secret>(version_2);
    refused_with_no_call<Value, Counted, Secret>(past_bound);
    // A span of a static extent.
    decodes_with_one_call<Value, Counted, Secret>(std::span<std::uint8_t const, 16>{version_2});
    refused_with_no_call<Value, Counted, Secret>(std::span<std::uint8_t const, 17>{past_bound});
    // A byte array.
    // NOLINTBEGIN(modernize-avoid-c-arrays): the kind of input under test
    std::uint8_t version_2_array[16]{};
    std::uint8_t past_bound_array[17]{};
    // NOLINTEND(modernize-avoid-c-arrays)
    std::ranges::copy(version_2, std::begin(version_2_array));
    std::ranges::copy(past_bound, std::begin(past_bound_array));
    decodes_with_one_call<Value, Counted, Secret>(version_2_array);
    refused_with_no_call<Value, Counted, Secret>(past_bound_array);
    // bytes<N>: a static bound of 17 above the decode bound, checked at run time on the size.
    decodes_with_one_call<Value, Counted, Secret>(fixed_bytes_of<17>(version_2));
    refused_with_no_call<Value, Counted, Secret>(fixed_bytes_of<17>(past_bound));
    // A secret input.
    decodes_with_one_call<Value, Counted, Secret>(secret_of(version_2));
    refused_with_no_call<Value, Counted, Secret>(secret_of(past_bound));
}

void a_record_past_its_bound_from_every_buffer() {
    every_buffer<test::short_record, test::short_record, false>();
}

void a_sealed_record_past_its_bound_holds_the_guard() {
    every_buffer<test::sealed_record, test::sealed_record, true>();
}

void a_record_requested_secret_past_its_bound_holds_the_guard() {
    every_buffer<vaulted_record, test::short_record, true>();
}

void a_text_past_its_bound() {
    std::string const twenty(20, 'q');
    std::string const twenty_one(21, 'q');
    // A string view, of a dynamic size.
    test::decode_calls<test::short_text> = 0;
    auto const decoded = codecs::decode<test::short_text>(test::bounded, std::string_view{twenty});
    BOOST_TEST(decoded.has_value());
    BOOST_TEST(decoded.has_value() && decoded.value().view() == twenty);
    BOOST_TEST_EQ(test::decode_calls<test::short_text>, 1U);
    auto const refused =
        codecs::decode<test::short_text>(test::bounded, std::string_view{twenty_one});
    BOOST_TEST(!refused.has_value());
    BOOST_TEST(!refused.has_value() && refused.error() == codecs::error::input_too_long);
    BOOST_TEST_EQ(test::decode_calls<test::short_text>, 1U);
    // text<21>, of a static bound above the decode bound: 21 letters refused, 20 decoded.
    codecs::result<codecs::text<21>> const twenty_one_text =
        codecs::encode(spelled, letter_run{21});
    BOOST_TEST_EQ(twenty_one_text.value().size(), 21U);
    test::decode_calls<test::short_text> = 0;
    auto const refused_fixed =
        codecs::decode<test::short_text>(test::bounded, twenty_one_text.value());
    BOOST_TEST(!refused_fixed.has_value());
    BOOST_TEST(!refused_fixed.has_value() &&
               refused_fixed.error() == codecs::error::input_too_long);
    BOOST_TEST_EQ(test::decode_calls<test::short_text>, 0U);
    codecs::result<codecs::text<21>> const twenty_text = codecs::encode(spelled, letter_run{20});
    auto const decoded_fixed = codecs::decode<test::short_text>(test::bounded, twenty_text.value());
    BOOST_TEST(decoded_fixed.has_value());
    BOOST_TEST(decoded_fixed.has_value() && decoded_fixed.value().view() == twenty);
    BOOST_TEST_EQ(test::decode_calls<test::short_text>, 1U);
    // text<20>, of a static bound at the decode bound, which skips the check at compile time.
    codecs::result<codecs::text<20>> const short_fixed =
        codecs::encode(test::bounded, decoded.value());
    BOOST_TEST(codecs::decode<test::short_text>(test::bounded, short_fixed.value()).has_value());
}

void a_wide_record_past_its_bound() {
    // Past in_place_scratch_limit: 4097 bytes reach the value codec, 4098 are refused.
    std::vector<std::uint8_t> const at_bound(4097, 0x5a);
    std::vector<std::uint8_t> const past(4098, 0x5a);
    test::decode_calls<test::wide_record> = 0;
    auto const decoded = codecs::decode<test::wide_record>(test::bounded, at_bound);
    BOOST_TEST(decoded.has_value());
    BOOST_TEST(decoded.has_value() && decoded.value().count == 4097U);
    BOOST_TEST_EQ(test::decode_calls<test::wide_record>, 1U);
    auto const refused = codecs::decode<test::wide_record>(test::bounded, past);
    BOOST_TEST(!refused.has_value() && refused.error() == codecs::error::input_too_long);
    BOOST_TEST_EQ(test::decode_calls<test::wide_record>, 1U);
    // Secret: the guard held on both, the value codec called on the first alone.
    test::decode_calls<test::sealed_wide_record> = 0;
    test::reset_guards();
    auto const sealed = codecs::decode<test::sealed_wide_record>(test::bounded, at_bound);
    BOOST_TEST(sealed.has_value() && sealed.value().count == 4097U);
    auto const sealed_refused = codecs::decode<test::sealed_wide_record>(test::bounded, past);
    BOOST_TEST(!sealed_refused.has_value() &&
               sealed_refused.error() == codecs::error::input_too_long);
    BOOST_TEST_EQ(test::decode_calls<test::sealed_wide_record>, 1U);
    BOOST_TEST_EQ(test::timing_entries, 2U);
}

void the_configuration_fault_comes_first() {
    // 17 bytes in a format at fault: the configuration's error, the value codec not called.
    test::decode_calls<test::short_record> = 0;
    auto const at_fault = codecs::decode<test::short_record>(faulty_format, past_bound);
    BOOST_TEST(!at_fault.has_value() && at_fault.error() == codecs::error::invalid_prefix);
    auto const dynamic_at_fault = codecs::decode<test::short_record>(
        faulty_format, std::span<std::uint8_t const>{past_bound});
    BOOST_TEST(!dynamic_at_fault.has_value() &&
               dynamic_at_fault.error() == codecs::error::invalid_prefix);
    BOOST_TEST_EQ(test::decode_calls<test::short_record>, 0U);
    // With no fault, the bound: 17 bytes refused, 16 decoded.
    misconfigured_t const configured{{}, false};
    auto const refused = codecs::decode<test::short_record>(configured, past_bound);
    BOOST_TEST(!refused.has_value() && refused.error() == codecs::error::input_too_long);
    BOOST_TEST_EQ(test::decode_calls<test::short_record>, 0U);
    auto const decoded = codecs::decode<test::short_record>(configured, version_2);
    BOOST_TEST(decoded.has_value());
    BOOST_TEST_EQ(test::decode_calls<test::short_record>, 1U);
}

void a_bound_below_the_largest_valid_input_refuses_it() {
    // tight_record's bound is 15: its valid form of version 2 is refused on every input, and its
    // form of version 1 decodes.
    test::decode_calls<test::tight_record> = 0;
    auto const from_span =
        codecs::decode<test::tight_record>(test::bounded, std::span<std::uint8_t const>{version_2});
    BOOST_TEST(!from_span.has_value() && from_span.error() == codecs::error::input_too_long);
    auto const from_array = codecs::decode<test::tight_record>(test::bounded, version_2);
    BOOST_TEST(!from_array.has_value() && from_array.error() == codecs::error::input_too_long);
    auto const from_vector = codecs::decode<test::tight_record>(
        test::bounded, std::vector<std::uint8_t>(version_2.begin(), version_2.end()));
    BOOST_TEST(!from_vector.has_value() && from_vector.error() == codecs::error::input_too_long);
    BOOST_TEST_EQ(test::decode_calls<test::tight_record>, 0U);
    // The same bytes reach short_record's value codec, whose bound is 16.
    BOOST_TEST(codecs::decode<test::short_record>(test::bounded, version_2).has_value());
    auto const version_1 = codecs::encode(test::bounded, test::tight_record{record_content});
    auto const tight = codecs::decode<test::tight_record>(test::bounded, version_1.value());
    BOOST_TEST(tight.has_value());
    BOOST_TEST_EQ(test::decode_calls<test::tight_record>, 1U);
}
}  // namespace

int main() {
    into_an_array();
    into_fixed_bytes();
    into_a_library_type();
    into_a_value();
    a_value_codecs_exception_propagates();
    into_the_heap();
    an_input_whose_bound_saturates_is_too_long();
    a_record_past_its_bound_from_every_buffer();
    a_sealed_record_past_its_bound_holds_the_guard();
    a_record_requested_secret_past_its_bound_holds_the_guard();
    a_text_past_its_bound();
    a_wide_record_past_its_bound();
    the_configuration_fault_comes_first();
    a_bound_below_the_largest_valid_input_refuses_it();
    return boost::report_errors();
}
