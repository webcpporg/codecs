// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// Value codecs: the concepts look at each function, the default result follows the stated bound,
// and the buffer forms write into the caller's bytes or characters, noexcept and allocating
// nothing. The refusal of a typed decode with no decode is a message case (refused_encode_only).

#include "support/be16.hpp"
#include "support/letters.hpp"

#include <webcpp/codecs.hpp>

#include <boost/core/lightweight_test.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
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

/** A value of text with no stated bound, in be16: its four hexadecimal digits. */
struct hex_number {
    /** The bits. */
    std::uint16_t value;
};

}  // namespace

namespace webcpp::codecs {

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
        output_bytes[0] = static_cast<std::uint8_t>(held_value.value >> 8U);
        output_bytes[1] = static_cast<std::uint8_t>(held_value.value & 0xffU);
        return std::size_t{2};
    }
};

/** A value codec of text, with no stated bound. */
template <>
struct value_codec<test::be16_t, hex_number> {
    /** Text. */
    static constexpr output_kind output = output_kind::text;

    /** Four characters. */
    static std::size_t encoded_size(test::be16_t const& /*format*/,
                                    hex_number const& /*held_value*/) noexcept {
        return 4;
    }

    /** Writes the four digits. */
    static result<std::size_t> encode(test::be16_t const& /*format*/, hex_number const& held_value,
                                      std::span<char> output_characters) noexcept {
        constexpr std::string_view digits = "0123456789abcdef";
        for (std::size_t index = 0; index < 4; ++index) {
            output_characters[index] =
                digits[(static_cast<unsigned>(held_value.value) >> (12U - (4U * index))) & 15U];
        }
        return std::size_t{4};
    }

    /** Reads four digits. */
    static result<hex_number> decode(test::be16_t const& /*format*/,
                                     std::string_view text_value) noexcept {
        if (text_value.size() != 4) {
            return error::invalid_length;
        }
        unsigned bits = 0;
        constexpr std::string_view digits = "0123456789abcdef";
        for (char const digit : text_value) {
            auto const position = digits.find(digit);
            if (position == std::string_view::npos) {
                return error::invalid_character;
            }
            bits = (bits << 4U) | static_cast<unsigned>(position);
        }
        return hex_number{static_cast<std::uint16_t>(bits)};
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
static_assert(codecs::encodable<hex_number, test::be16_t>);
static_assert(codecs::decodable<hex_number, test::be16_t>);

// The default result: a stated bound is a fixed result; none is the heap.
static_assert(std::is_same_v<decltype(codecs::encode(test::be16, test::number{})),
                             codecs::result<codecs::bytes<2>>>);
static_assert(std::is_same_v<decltype(codecs::encode(test::be16, encode_only_number{})),
                             codecs::result<std::vector<std::uint8_t>>>);
static_assert(std::is_same_v<decltype(codecs::encode(test::be16, hex_number{})),
                             codecs::result<std::string>>);
static_assert(noexcept(codecs::encode(test::be16, test::number{})));
static_assert(!noexcept(codecs::encode(test::be16, encode_only_number{})));
static_assert(!noexcept(codecs::encode(test::be16, hex_number{})));

// The buffer forms: bytes for a value codec of bytes, characters for one of text; noexcept.
static_assert(noexcept(codecs::encode(test::be16, test::number{}, std::span<std::uint8_t>{})));
static_assert(noexcept(codecs::encode(test::be16, hex_number{}, std::span<char>{})));
template <class Value, class Buffer>
concept encodes_into = requires(Value held_value, Buffer output_buffer) {
    codecs::encode(test::be16, held_value, output_buffer);
};
static_assert(encodes_into<test::number, std::span<std::uint8_t>>);
static_assert(!encodes_into<test::number, std::span<char>>);
static_assert(encodes_into<hex_number, std::span<char>>);
static_assert(!encodes_into<hex_number, std::span<std::uint8_t>>);

void the_size_is_the_value_codecs() {
    BOOST_TEST_EQ(codecs::encoded_size(test::be16, test::number{}), 2U);
    BOOST_TEST_EQ(codecs::encoded_size(test::be16, hex_number{}), 4U);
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
    auto const written = codecs::encode(test::be16, hex_number{0xbeef}, output_characters);
    BOOST_TEST(written.has_value());
    BOOST_TEST_EQ(written.value(), 4U);
    BOOST_TEST((std::string_view{output_characters.data(), 6} == "beef--"));
    std::array<char, 3> short_characters{'-', '-', '-'};
    auto const refused = codecs::encode(test::be16, hex_number{0xbeef}, short_characters);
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
    auto const heap_text = codecs::encode(test::be16, hex_number{0x0a1f});
    BOOST_TEST(heap_text.has_value());
    BOOST_TEST(heap_text.value() == "0a1f");
}

void a_value_of_text_decodes_from_text() {
    auto const decoded = codecs::decode<hex_number>(test::be16, "0a1f");
    BOOST_TEST(decoded.has_value());
    BOOST_TEST_EQ(decoded.value().value, 0x0a1fU);
    auto const wrong_length = codecs::decode<hex_number>(test::be16, std::string{"0a1"});
    BOOST_TEST(wrong_length.error() == codecs::error::invalid_length);
    auto const wrong_digit = codecs::decode<hex_number>(test::be16, std::string_view{"0a1g"});
    BOOST_TEST(wrong_digit.error() == codecs::error::invalid_character);
}

void the_round_trip() {
    auto const encoded = codecs::encode(test::be16, test::number{0xa1b2});
    BOOST_TEST(encoded.has_value());
    auto const decoded = codecs::decode<test::number>(test::be16, encoded.value());
    BOOST_TEST(decoded.has_value());
    BOOST_TEST(decoded.value() == test::number{0xa1b2});
}

}  // namespace

int main() {
    the_size_is_the_value_codecs();
    the_buffer_form_of_bytes();
    the_buffer_form_of_text();
    the_default_results();
    a_value_of_text_decodes_from_text();
    the_round_trip();
    return boost::report_errors();
}
