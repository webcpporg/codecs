// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// Value codecs: the concepts look at each function, the default result follows the stated bound,
// and the buffer forms write into the caller's bytes or characters, noexcept and allocating
// nothing. The refusal of a typed decode with no decode is a message case (refused_encode_only).
// The decode bound: the core reads a value codec's max_decode_input_size, or none, and the order
// of its two bounds; the encoding of a record whose decode bound is above its encoded bound is
// still the fixed result of the encoded bound (its order below it is a message case,
// decode_bound_below_encoded).

#include "support/be16.hpp"
#include "support/bounded_records.hpp"
#include "support/letters.hpp"
#include "support/secret_tokens.hpp"

#include <webcpp/codecs.hpp>

#include <boost/core/lightweight_test.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <span>
#include <string>
#include <string_view>
#include <type_traits>
#include <vector>

namespace {

namespace codecs = webcpp::codecs;
namespace test = webcpp::codecs::test;

/** A value that only encodes, in be16. */
struct encode_only_number {
    /** The bits. */
    std::uint16_t value;
};

// Model a size refusal without constructing a large input.
template <class Element>
struct sized_value {
    std::size_t size{};
    unsigned& writes;
    unsigned* preflighted{};
};

}  // namespace

namespace webcpp::codecs {

template <class Element>
struct value_codec<test::be16_t, sized_value<Element>> {
    static constexpr output_kind output =
        std::is_same_v<Element, char> ? output_kind::text : output_kind::bytes;

    static std::size_t encoded_size(test::be16_t const& /*format*/,
                                    sized_value<Element> const& value) noexcept {
        return value.size;
    }

    static result<std::size_t> encode(test::be16_t const& /*format*/,
                                      sized_value<Element> const& value,
                                      std::span<Element> buffer) noexcept {
        ++value.writes;
        std::ranges::fill(buffer, Element{42});
        return buffer.size();
    }

    static result<std::size_t> encode_preflighted(test::be16_t const& format,
                                                  sized_value<Element> const& value,
                                                  std::span<Element> buffer) noexcept {
        if (value.preflighted) {
            ++*value.preflighted;
        }
        return encode(format, value, buffer);
    }
};

/** A value codec that encodes only. */
template <>
struct value_codec<test::be16_t, encode_only_number> {
    /** Bytes. */
    static constexpr output_kind output = output_kind::bytes;

    /** Two bytes. */
    static std::size_t encoded_size(test::be16_t const& /*format*/,
                                    encode_only_number const& /*held_value*/) noexcept {
        return 2;
    }

    /** Writes the two bytes. */
    static result<std::size_t> encode(test::be16_t const& /*format*/,
                                      encode_only_number const& held_value,
                                      std::span<std::uint8_t> output_bytes) noexcept {
        return test::write_be16(held_value.value, output_bytes);
    }
};

}  // namespace webcpp::codecs

namespace {

static_assert(codecs::encodable<test::number, test::be16_t>);
static_assert(codecs::decodable<test::number, test::be16_t>);
// Only the functions the value codec has: encode alone is not decode.
static_assert(codecs::encodable<encode_only_number, test::be16_t>);
static_assert(!codecs::decodable<encode_only_number, test::be16_t>);
// Another format has no value codec of the value, and no codec either.
static_assert(!codecs::encodable<test::number, test::letters_t>);
static_assert(!codecs::decodable<test::number, test::letters_t>);
// Text: decode only reads text, encode writes text.
static_assert(codecs::encodable<test::hex_number, test::be16_t>);
static_assert(codecs::decodable<test::hex_number, test::be16_t>);

// The default result: a stated bound is a fixed result; none is the heap.
static_assert(std::is_same_v<decltype(codecs::encode(test::be16, test::number{})),
                             codecs::result<codecs::bytes<2>>>);
static_assert(std::is_same_v<decltype(codecs::encode(test::be16, encode_only_number{})),
                             codecs::result<std::vector<std::uint8_t>>>);
static_assert(std::is_same_v<decltype(codecs::encode(test::be16, test::hex_number{})),
                             codecs::result<std::string>>);
static_assert(noexcept(codecs::encode(test::be16, test::number{})));
static_assert(!noexcept(codecs::encode(test::be16, encode_only_number{})));
static_assert(!noexcept(codecs::encode(test::be16, test::hex_number{})));

// The buffer forms: bytes for a value codec of bytes, characters for one of text; noexcept.
static_assert(noexcept(codecs::encode(test::be16, test::number{}, std::span<std::uint8_t>{})));
static_assert(noexcept(codecs::encode(test::be16, test::hex_number{}, std::span<char>{})));
template <class Value, class Buffer>
concept encodes_into = requires(Value held_value, Buffer output_buffer) {
    codecs::encode(test::be16, held_value, output_buffer);
};
static_assert(encodes_into<test::number, std::span<std::uint8_t>>);
static_assert(!encodes_into<test::number, std::span<char>>);
static_assert(encodes_into<test::hex_number, std::span<char>>);
static_assert(!encodes_into<test::hex_number, std::span<std::uint8_t>>);

// The decode bound the core reads: the value codec's, or none (std::dynamic_extent).
static_assert(codecs::detail::value_decode_bound<test::bounded_t, test::short_record>() == 16);
static_assert(codecs::detail::value_decode_bound<test::bounded_t, test::sealed_record>() == 16);
static_assert(codecs::detail::value_decode_bound<test::bounded_t, test::tight_record>() == 15);
static_assert(codecs::detail::value_decode_bound<test::bounded_t, test::wide_record>() == 4097);
static_assert(codecs::detail::value_decode_bound<test::bounded_t, test::short_text>() == 20);
static_assert(codecs::detail::value_decode_bound<test::be16_t, test::number>() ==
              std::dynamic_extent);
static_assert(codecs::detail::value_decode_bound<test::be16_t, test::hex_number>() ==
              std::dynamic_extent);
static_assert(codecs::detail::has_decode_input_bound<
              codecs::value_codec<test::bounded_t, test::short_record>>);
static_assert(
    !codecs::detail::has_decode_input_bound<codecs::value_codec<test::be16_t, test::number>>);
// The order of the two bounds: a decode bound at or above the encoded bound, or either missing.
static_assert(codecs::detail::value_bounds_ordered<test::bounded_t, test::short_record>);
static_assert(codecs::detail::value_bounds_ordered<test::bounded_t, test::sealed_record>);
static_assert(codecs::detail::value_bounds_ordered<test::bounded_t, test::tight_record>);
static_assert(codecs::detail::value_bounds_ordered<test::bounded_t, test::wide_record>);
static_assert(codecs::detail::value_bounds_ordered<test::bounded_t, test::short_text>);
static_assert(codecs::detail::value_bounds_ordered<test::be16_t, test::number>);
static_assert(codecs::detail::value_bounds_ordered<test::be16_t, test::hex_number>);
// The encoding of a record is the fixed result of its encoded bound, not of its decode bound.
static_assert(std::is_same_v<decltype(codecs::encode(test::bounded, test::short_record{})),
                             codecs::result<codecs::bytes<12>>>);

void the_size_is_the_value_codecs() {
    BOOST_TEST_EQ(codecs::encoded_size(test::be16, test::number{}), 2U);
    BOOST_TEST_EQ(codecs::encoded_size(test::be16, test::hex_number{}), 4U);
}

template <class Element>
void the_size_refusal_precedes_the_buffer_check() {
    unsigned writes{};
    std::array<Element, 4> storage{};
    storage.fill(Element{17});
    auto const original = storage;
    auto const buffer = std::span<Element>(storage).subspan(1, 2);
    auto const refused = [&](std::size_t size, codecs::error expected) {
        auto const result = codecs::encode(test::be16, sized_value<Element>{size, writes}, buffer);
        BOOST_TEST(!result && result.error() == expected);
        BOOST_TEST_EQ(writes, 0U);
        BOOST_TEST(storage == original);
    };
    refused(std::numeric_limits<std::size_t>::max(), codecs::error::input_too_long);
    refused(buffer.size() + 1, codecs::error::output_too_small);

    sized_value<Element> const exact{buffer.size(), writes};
    auto const written = codecs::encode(test::be16, exact, buffer);
    BOOST_TEST(written && *written == buffer.size());
    BOOST_TEST_EQ(writes, 1U);
    BOOST_TEST(storage.front() == original.front() && storage.back() == original.back());
    BOOST_TEST(buffer.front() == Element{42} && buffer.back() == Element{42});
}

template <class Element>
void only_an_exact_nonempty_output_uses_the_checked_write() {
    unsigned writes{};
    unsigned checked{};
    std::array<Element, 3> storage{};
    auto const output = std::span<Element>(storage);
    auto const value = [&](std::size_t n) { return sized_value<Element>{n, writes, &checked}; };

    BOOST_TEST(!codecs::encode(test::be16, value(4), output));
    BOOST_TEST(
        !codecs::encode(test::be16, value((std::numeric_limits<std::size_t>::max)()), output));
    BOOST_TEST_EQ(writes, 0U);
    BOOST_TEST(codecs::encode(test::be16, value(0), output).has_value());
    BOOST_TEST_EQ(writes, 1U);
    BOOST_TEST_EQ(checked, 0U);
    auto const exact = codecs::encode(test::be16, value(2), output);
    BOOST_TEST(exact && *exact == 2 && storage.back() == Element{});
    BOOST_TEST_EQ(checked, 1U);
    auto const owned = codecs::encode(test::be16, value(3));
    BOOST_TEST(owned && owned->size() == 3);
    BOOST_TEST_EQ(checked, 2U);
    BOOST_TEST_EQ(writes, 3U);
    auto const fixed = codecs::encode(test::be16, value(2), codecs::tokens::fixed<4>{});
    BOOST_TEST(fixed && fixed->size() == 2);
    BOOST_TEST_EQ(checked, 3U);

    using token = std::conditional_t<std::is_same_v<Element, char>, test::secret_text_token,
                                     test::secret_byte_token>;
    auto const secret = codecs::encode(test::be16, value(2), token{});
    BOOST_TEST(secret && secret->size() == 2);
    BOOST_TEST_EQ(writes, 5U);
    BOOST_TEST_EQ(checked, 3U);

    constexpr auto chain = codecs::over{test::letters, test::be16};
    auto const composed = codecs::encode(chain, value(2));
    BOOST_TEST(composed && composed->size() == 4);
    BOOST_TEST_GT(checked, 3U);
}

void the_buffer_form_of_bytes() {
    std::array<std::uint8_t, 4> output_bytes{0xee, 0xee, 0xee, 0xee};
    auto const written = codecs::encode(test::be16, test::number{0x1234}, output_bytes);
    BOOST_TEST(written.has_value());
    BOOST_TEST_EQ(written.value(), 2U);
    BOOST_TEST_EQ(output_bytes[0], 0x12);
    BOOST_TEST_EQ(output_bytes[1], 0x34);
    BOOST_TEST_EQ(output_bytes[2], 0xee);
    BOOST_TEST_EQ(output_bytes[3], 0xee);
    // Too small: refused, nothing written.
    std::array<std::uint8_t, 1> short_bytes{0xee};
    auto const refused = codecs::encode(test::be16, test::number{0x1234}, short_bytes);
    BOOST_TEST(!refused.has_value());
    BOOST_TEST(refused.error() == codecs::error::output_too_small);
    BOOST_TEST_EQ(short_bytes[0], 0xee);
}

void the_buffer_form_of_text() {
    std::array<char, 6> output_characters{'-', '-', '-', '-', '-', '-'};
    auto const written = codecs::encode(test::be16, test::hex_number{0xbeef}, output_characters);
    BOOST_TEST(written.has_value());
    BOOST_TEST_EQ(written.value(), 4U);
    BOOST_TEST((std::string_view{output_characters.data(), 6} == "beef--"));
    std::array<char, 3> short_characters{'-', '-', '-'};
    auto const refused = codecs::encode(test::be16, test::hex_number{0xbeef}, short_characters);
    BOOST_TEST(refused.error() == codecs::error::output_too_small);
    BOOST_TEST((std::string_view{short_characters.data(), 3} == "---"));
}

void the_default_results() {
    auto const fixed_bytes = codecs::encode(test::be16, test::number{0x1234});
    BOOST_TEST(fixed_bytes.has_value());
    BOOST_TEST_EQ(fixed_bytes.value().size(), 2U);
    auto const heap_bytes = codecs::encode(test::be16, encode_only_number{0x1234});
    BOOST_TEST(heap_bytes.has_value());
    BOOST_TEST((heap_bytes.value() == std::vector<std::uint8_t>{0x12, 0x34}));
    auto const heap_text = codecs::encode(test::be16, test::hex_number{0x0a1f});
    BOOST_TEST(heap_text.has_value());
    BOOST_TEST(heap_text.value() == "0a1f");
}

void a_value_of_text_decodes_from_text() {
    auto const decoded = codecs::decode<test::hex_number>(test::be16, "0a1f");
    BOOST_TEST(decoded.has_value());
    BOOST_TEST_EQ(decoded.value().value, 0x0a1fU);
    auto const wrong_length = codecs::decode<test::hex_number>(test::be16, std::string{"0a1"});
    BOOST_TEST(wrong_length.error() == codecs::error::invalid_length);
    auto const wrong_digit = codecs::decode<test::hex_number>(test::be16, std::string_view{"0a1g"});
    BOOST_TEST(wrong_digit.error() == codecs::error::invalid_character);
}

void the_round_trip() {
    auto const encoded = codecs::encode(test::be16, test::number{0xa1b2});
    BOOST_TEST(encoded.has_value());
    auto const decoded = codecs::decode<test::number>(test::be16, encoded.value());
    BOOST_TEST(decoded.has_value());
    BOOST_TEST(decoded.value() == test::number{0xa1b2});
}

void a_record_decoded_encodes_back() {
    constexpr auto const& version_1 = test::record_version_1_example;
    auto const decoded = codecs::decode<test::short_record>(test::bounded, version_1);
    BOOST_TEST(decoded.has_value());
    codecs::result<codecs::bytes<12>> const encoded =
        codecs::encode(test::bounded, decoded.value());
    BOOST_TEST(encoded.has_value());
    BOOST_TEST(std::ranges::equal(encoded.value().view(), version_1));
    // The form of version 2 decodes to the same record, which encodes as version 1.
    constexpr auto const& version_2 = test::record_version_2_example;
    auto const from_version_2 = codecs::decode<test::short_record>(test::bounded, version_2);
    BOOST_TEST(from_version_2.has_value());
    BOOST_TEST(from_version_2.value() == decoded.value());
}

}  // namespace

int main() {
    the_size_is_the_value_codecs();
    the_size_refusal_precedes_the_buffer_check<std::uint8_t>();
    the_size_refusal_precedes_the_buffer_check<char>();
    only_an_exact_nonempty_output_uses_the_checked_write<std::uint8_t>();
    only_an_exact_nonempty_output_uses_the_checked_write<char>();
    the_buffer_form_of_bytes();
    the_buffer_form_of_text();
    the_default_results();
    a_value_of_text_decodes_from_text();
    the_round_trip();
    a_record_decoded_encodes_back();
    return boost::report_errors();
}
