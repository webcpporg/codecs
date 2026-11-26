// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The typed decode: into std::array (exactly N bytes), bytes<N> (up to N), a library's fixed type
// (exactly its size), the heap types, and a value of a value codec.

#include "support/be16.hpp"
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
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace {

namespace codecs = webcpp::codecs;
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
        unsigned const bits = (static_cast<unsigned>(input_bytes[0]) << 8U) | input_bytes[1];
        return heap_number{static_cast<std::uint16_t>(bits)};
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

}  // namespace

int main() {
    into_an_array();
    into_fixed_bytes();
    into_a_library_type();
    into_a_value();
    a_value_codecs_exception_propagates();
    into_the_heap();
    an_input_whose_bound_saturates_is_too_long();
    return boost::report_errors();
}
