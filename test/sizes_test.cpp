// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The sizes and the buffer forms over letters: the exact size and the bound in constant
// expressions (D6); a buffer form writes what fits and nothing on an error, in B23's order
// (input_too_long, the data's errors with the lowest value first, then output_too_small);
// empty inputs (Review Focus 3); bounds saturate at SIZE_MAX and an input whose bound saturates
// is refused (Review Focus 2).

#include "support/letters.hpp"
#include "support/saturating.hpp"

#include <webcpp/codecs.hpp>

#include <boost/core/lightweight_test.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace {

namespace codecs = webcpp::codecs;
namespace test = webcpp::codecs::test;

constexpr std::size_t size_maximum = SIZE_MAX;

// The exact size and the bound, in constant expressions.
static_assert(codecs::encoded_size(test::letters, std::array<std::uint8_t, 3>{}) == 6);
static_assert(codecs::max_decoded_size(test::letters, std::string_view{"abcd"}) == 2);
static_assert(codecs::max_decoded_size(test::letters, "abcde") == 2);
static_assert(codecs::encoded_size(test::letters, std::array<std::uint8_t, 0>{}) == 0);

// Saturating arithmetic.
static_assert(codecs::detail::saturating_multiply(size_maximum / 2, 3) == size_maximum);
static_assert(codecs::detail::saturating_multiply(size_maximum / 2, 2) == size_maximum - 1);
static_assert(codecs::detail::saturating_multiply(0, size_maximum) == 0);
static_assert(codecs::detail::saturating_multiply(size_maximum, 0) == 0);
static_assert(codecs::detail::saturating_multiply(size_maximum, 1) == size_maximum);
static_assert(codecs::detail::saturating_add(size_maximum, 1) == size_maximum);
static_assert(codecs::detail::saturating_add(size_maximum - 1, 1) == size_maximum);
static_assert(codecs::detail::saturating_add(3, 4) == 7);

// A bound that saturates means "does not fit", and the input is refused before it is read.
static_assert(codecs::codec<test::letters_t>::max_encoded_size((size_maximum / 2) + 1) ==
              size_maximum);
static_assert(codecs::detail::input_size_fault(test::letters, (size_maximum / 2) + 1) ==
              codecs::error::input_too_long);
static_assert(!codecs::detail::input_size_fault(test::letters, size_maximum / 4).has_value());
static_assert(!codecs::detail::input_size_fault(test::letters, 0).has_value());
// letters' decoded bound never saturates: no text is too long to decode.
static_assert(!codecs::detail::text_size_fault(test::letters, size_maximum).has_value());

/** Bytes as a std::string_view, to compare. */
std::string_view as_text(std::span<std::uint8_t const> viewed) {
    return {reinterpret_cast<char const*>(viewed.data()), viewed.size()};
}

/** Two bytes encode to four letters and decode back. */
void round_trip() {
    std::array<std::uint8_t, 2> const input{0x01, 0xff};
    std::array<char, 8> output{};
    output.fill('#');
    auto const written = codecs::encode(test::letters, input, output);
    if (!BOOST_TEST(written.has_value())) {
        return;
    }
    BOOST_TEST_EQ(*written, 4U);
    BOOST_TEST_EQ((std::string_view{output.data(), output.size()}), "abpp####");
    std::array<std::uint8_t, 4> decoded{};
    decoded.fill(0x23);
    auto const read = codecs::decode(test::letters, std::string_view{output.data(), *written},
                                     std::span<std::uint8_t>{decoded});
    if (!BOOST_TEST(read.has_value())) {
        return;
    }
    BOOST_TEST_EQ(*read, 2U);
    BOOST_TEST_EQ(decoded[0], 0x01U);
    BOOST_TEST_EQ(decoded[1], 0xffU);
    BOOST_TEST_EQ(decoded[2], 0x23U);
    // An exact output is enough.
    std::array<char, 4> exact{};
    auto const exactly = codecs::encode(test::letters, input, exact);
    BOOST_TEST(exactly.has_value() && *exactly == 4U);
    BOOST_TEST_EQ((std::string_view{exact.data(), exact.size()}), "abpp");
}

/** Every kind of byte input encodes, a string literal as its characters without the zero (B5). */
void each_byte_input() {
    std::array<char, 4> output{};
    auto const from_literal = codecs::encode(test::letters, "A", output);
    BOOST_TEST(from_literal.has_value() && *from_literal == 2U);
    BOOST_TEST_EQ((std::string_view{output.data(), 2}), "eb");
    std::vector<std::uint8_t> const heap_input{0x10};
    auto const from_vector = codecs::encode(test::letters, heap_input, output);
    BOOST_TEST(from_vector.has_value() && *from_vector == 2U);
    BOOST_TEST_EQ((std::string_view{output.data(), 2}), "ba");
    std::array<std::byte, 1> const raw_input{std::byte{0x2f}};
    auto const from_bytes = codecs::encode(test::letters, raw_input, output);
    BOOST_TEST(from_bytes.has_value() && *from_bytes == 2U);
    BOOST_TEST_EQ((std::string_view{output.data(), 2}), "cp");
    std::string const text_input{"ab"};
    std::array<std::uint8_t, 1> decoded{};
    auto const from_string = codecs::decode(test::letters, text_input, decoded);
    BOOST_TEST(from_string.has_value() && *from_string == 1U);
    BOOST_TEST_EQ(decoded[0], 0x01U);
    // A range of char is a text, read whole, with no std::string_view around it.
    std::array<char, 2> const array_text{'p', 'a'};
    auto const from_array = codecs::decode(test::letters, array_text, decoded);
    BOOST_TEST(from_array.has_value() && *from_array == 1U);
    BOOST_TEST_EQ(decoded[0], 0xf0U);
    BOOST_TEST_EQ(codecs::max_decoded_size(test::letters, array_text), 1U);
}

/** 32 bytes need 64 letters: 63 are refused, and the buffer is unchanged. */
void short_output() {
    std::array<std::uint8_t, 32> input{};
    input.fill(0x5a);
    std::array<char, 63> output{};
    output.fill('#');
    auto const written = codecs::encode(test::letters, input, output);
    BOOST_TEST(!written.has_value());
    BOOST_TEST(written.error() == codecs::error::output_too_small);
    BOOST_TEST(std::ranges::all_of(output, [](char held) { return held == '#'; }));
    // A decode into too few bytes, after the text was found valid.
    std::array<std::uint8_t, 1> decoded{0x23};
    auto const read = codecs::decode(test::letters, std::string_view{"abab"}, decoded);
    BOOST_TEST(!read.has_value());
    BOOST_TEST(read.error() == codecs::error::output_too_small);
    BOOST_TEST_EQ(decoded[0], 0x23U);
}

/** A text with several faults reports the lowest value, and nothing is written. */
void refused_text() {
    std::array<std::uint8_t, 4> decoded{};
    decoded.fill(0x23);
    // Both an odd length and a character past 'p': invalid_character, the lower value.
    auto const both = codecs::decode(test::letters, std::string_view{"abq"}, decoded);
    BOOST_TEST(!both.has_value());
    BOOST_TEST(both.error() == codecs::error::invalid_character);
    // An odd length alone.
    auto const odd = codecs::decode(test::letters, std::string_view{"abc"}, decoded);
    BOOST_TEST(!odd.has_value());
    BOOST_TEST(odd.error() == codecs::error::invalid_length);
    // A data error wins over a short output.
    std::array<std::uint8_t, 0> no_room{};
    auto const bad_and_short = codecs::decode(test::letters, std::string_view{"zz"}, no_room);
    BOOST_TEST(!bad_and_short.has_value());
    BOOST_TEST(bad_and_short.error() == codecs::error::invalid_character);
    BOOST_TEST_EQ(as_text(decoded), "####");
    // Each byte value as a character, with char signed: only 'a' to 'p' decode.
    for (unsigned value = 0; value < 256; ++value) {
        std::array<char, 2> const pair{static_cast<char>(value), 'a'};
        auto const verdict =
            codecs::decode(test::letters, std::string_view{pair.data(), pair.size()}, decoded);
        bool const in_alphabet = value >= 'a' && value <= 'p';
        BOOST_TEST_EQ(verdict.has_value(), in_alphabet);
        if (!in_alphabet) {
            BOOST_TEST(verdict.error() == codecs::error::invalid_character);
        }
    }
    BOOST_TEST_EQ(as_text(std::span<std::uint8_t const>{decoded}.subspan(2)), "##");
}

/** Empty inputs give 0 and write nothing (Review Focus 3). */
void empty_input() {
    std::array<char, 2> output{'#', '#'};
    auto const written =
        codecs::encode(test::letters, std::span<std::uint8_t const>{}, std::span<char>{output});
    BOOST_TEST(written.has_value() && *written == 0U);
    BOOST_TEST_EQ((std::string_view{output.data(), output.size()}), "##");
    auto const into_nothing =
        codecs::encode(test::letters, std::span<std::uint8_t const>{}, std::span<char>{});
    BOOST_TEST(into_nothing.has_value() && *into_nothing == 0U);
    std::array<std::uint8_t, 1> decoded{0x23};
    auto const read = codecs::decode(test::letters, std::string_view{}, decoded);
    BOOST_TEST(read.has_value() && *read == 0U);
    BOOST_TEST_EQ(decoded[0], 0x23U);
    auto const from_empty_literal = codecs::decode(test::letters, "", std::span<std::uint8_t>{});
    BOOST_TEST(from_empty_literal.has_value() && *from_empty_literal == 0U);
    BOOST_TEST_EQ(codecs::encoded_size(test::letters, std::vector<std::uint8_t>{}), 0U);
    BOOST_TEST_EQ(codecs::max_decoded_size(test::letters, std::string{}), 0U);
}

/**
 An input whose bound saturates is input_too_long in every form, before the codec runs, and the
 output is untouched (Review Focus 2); one byte or character less reaches the codec, the control.
*/
void saturated_bounds() {
    constexpr std::size_t most_bytes = test::saturating_t::most_bytes;
    constexpr std::size_t most_characters = test::saturating_t::most_characters;
    std::array<std::uint8_t, most_bytes + 1> const long_input{};
    std::array<char, 16> output{};
    output.fill('#');
    BOOST_TEST_EQ(codecs::encoded_size(test::saturating, long_input), size_maximum);
    auto const encoded = codecs::encode(test::saturating, long_input, output);
    BOOST_TEST(!encoded.has_value());
    BOOST_TEST(encoded.error() == codecs::error::input_too_long);
    BOOST_TEST(std::ranges::all_of(output, [](char held) { return held == '#'; }));
    std::array<std::uint8_t, most_bytes> const fitting_input{};
    auto const reached = codecs::encode(test::saturating, fitting_input, output);
    BOOST_TEST(!reached.has_value());
    BOOST_TEST(reached.error() == codecs::error::checksum_mismatch);
    BOOST_TEST_EQ(output[0], '!');

    std::array<char, most_characters + 1> long_text{};
    long_text.fill('a');
    std::array<std::uint8_t, 16> decoded{};
    decoded.fill(0x23);
    BOOST_TEST_EQ(codecs::max_decoded_size(test::saturating, long_text), size_maximum);
    auto const read = codecs::decode(test::saturating, long_text, decoded);
    BOOST_TEST(!read.has_value());
    BOOST_TEST(read.error() == codecs::error::input_too_long);
    BOOST_TEST(std::ranges::all_of(decoded, [](std::uint8_t held) { return held == 0x23U; }));
    auto const text_reached = codecs::decode(
        test::saturating, std::string_view{long_text.data(), most_characters}, decoded);
    BOOST_TEST(!text_reached.has_value());
    BOOST_TEST(text_reached.error() == codecs::error::checksum_mismatch);
}

/** A text decoded into its own storage (Review Focus 4). */
void in_place() {
    std::array<char, 6> buffer{'a', 'b', 'p', 'p', 'h', 'h'};
    auto const read =
        codecs::decode(test::letters, std::string_view{buffer.data(), buffer.size()},
                       std::span<std::uint8_t>{reinterpret_cast<std::uint8_t*>(buffer.data()), 3});
    if (!BOOST_TEST(read.has_value())) {
        return;
    }
    BOOST_TEST_EQ(*read, 3U);
    BOOST_TEST_EQ(static_cast<std::uint8_t>(buffer[0]), 0x01U);
    BOOST_TEST_EQ(static_cast<std::uint8_t>(buffer[1]), 0xffU);
    BOOST_TEST_EQ(static_cast<std::uint8_t>(buffer[2]), 0x77U);
}

}  // namespace

int main() {
    round_trip();
    each_byte_input();
    short_output();
    refused_text();
    empty_input();
    saturated_bounds();
    in_place();
    return boost::report_errors();
}
