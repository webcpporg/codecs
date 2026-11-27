// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

/**
 The arithmetic of hex, which its codec and its stream codec share (`<webcpp/codecs/hex.hpp>`): a
 nibble to its character and a character to its nibble by webcpp::secure's constant-time blocks,
 with no table indexed by a data byte and no branch on one, and the verdict over a text, which
 passes through `secure::declassify` before its one branch (D12). libsodium's `sodium_bin2hex` and
 `sodium_hex2bin` are the reference for the method, written here over secure's masks.
*/
#ifndef WEBCPP_CODECS_DETAIL_FORMATS_HEX_HPP
#define WEBCPP_CODECS_DETAIL_FORMATS_HEX_HPP

#include <webcpp/codecs/config.hpp>

#include <webcpp/codecs/detail/core/error.hpp>
#include <webcpp/secure/constant_time.hpp>
#include <webcpp/secure/declassify.hpp>

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string_view>

namespace webcpp::codecs::detail {

/**
 The character of a nibble: `0` to `9` for 0 to 9, then the letters from `letter_base`, chosen by
 a mask with no branch.

 @param nibble A value of 0 to 15, which may be secret.
 @param letter_base `a` or `A`, the format's case, which is public.
 @return The character.
*/
[[nodiscard]] constexpr char hex_character(std::uint8_t nibble, char letter_base) noexcept {
    // In unsigned, a mask word of secure's that no promotion turns signed.
    auto const value = static_cast<unsigned>(nibble);
    auto const digit_mask = secure::constant_time::is_less_mask(value, 10U);
    unsigned const digit = '0' + value;
    unsigned const letter =
        static_cast<unsigned>(static_cast<std::uint8_t>(letter_base)) + value - 10U;
    return static_cast<char>(secure::constant_time::select(digit_mask, digit, letter));
}

/** What a character reads as: its nibble, and the mask of whether it is no hex digit. */
struct hex_reading {
    /** The nibble, 0 for a character that is no hex digit. */
    std::uint8_t value;
    /** All ones when the character is no hex digit, else zero. */
    std::uint8_t invalid_mask;
};

/**
 Reads a character as a hex digit, either case: three range masks over its byte value, read as an
 unsigned byte first, since a `char` from 0x80 up is negative where `char` is signed.

 @param character The character, which may be secret.
 @return Its nibble and the mask of whether it is no hex digit.
*/
[[nodiscard]] constexpr hex_reading hex_nibble(char character) noexcept {
    // The byte value first, then the unsigned mask word of secure's.
    auto const code = static_cast<unsigned>(static_cast<std::uint8_t>(character));
    auto const digit_mask =
        secure::constant_time::is_in_range_mask(code, unsigned{'0'}, unsigned{'9'});
    auto const lower_mask =
        secure::constant_time::is_in_range_mask(code, unsigned{'a'}, unsigned{'f'});
    auto const upper_mask =
        secure::constant_time::is_in_range_mask(code, unsigned{'A'}, unsigned{'F'});
    unsigned const digit_value = code - unsigned{'0'};
    unsigned const lower_value = code - (unsigned{'a'} - 10U);
    unsigned const upper_value = code - (unsigned{'A'} - 10U);
    return hex_reading{
        .value = static_cast<std::uint8_t>((digit_mask & digit_value) | (lower_mask & lower_value) |
                                           (upper_mask & upper_value)),
        .invalid_mask = static_cast<std::uint8_t>(~(digit_mask | lower_mask | upper_mask)),
    };
}

/**
 Writes the two characters of each byte of `input_bytes`, its high nibble first.

 @param input_bytes The bytes.
 @param output_characters Their characters, two a byte: exactly `2 * input_bytes.size()`.
 @param letter_base `a` or `A`, the format's case.
*/
constexpr void hex_encode_bytes(std::span<std::uint8_t const> input_bytes,
                                std::span<char> output_characters, char letter_base) noexcept {
    std::size_t character_index = 0;
    for (std::uint8_t const input_byte : input_bytes) {
        output_characters[character_index] =
            hex_character(static_cast<std::uint8_t>(input_byte >> 4U), letter_base);
        output_characters[character_index + 1] =
            hex_character(static_cast<std::uint8_t>(input_byte & 15U), letter_base);
        character_index += 2;
    }
}

/**
 The mask of a text's characters that are no hex digit, accumulated over every character with no
 early exit.

 @param text_characters The text.
 @return Zero when every character is a hex digit, else all ones.
*/
[[nodiscard]] constexpr std::uint8_t hex_invalid_mask(std::string_view text_characters) noexcept {
    std::uint8_t invalid_mask = 0;
    for (char const text_character : text_characters) {
        invalid_mask |= hex_nibble(text_character).invalid_mask;
    }
    return invalid_mask;
}

/**
 Writes the byte of each pair of digits of a text found valid.

 Byte `i` is written after characters `2i` and `2i + 1` are read, so that `output_bytes` may be the
 text's own storage.

 @param text_characters The digits, `2 * output_bytes.size()` of them at least.
 @param output_bytes The bytes.
*/
constexpr void hex_decode_pairs(std::string_view text_characters,
                                std::span<std::uint8_t> output_bytes) noexcept {
    for (std::size_t byte_index = 0; byte_index < output_bytes.size(); ++byte_index) {
        unsigned const high_nibble = hex_nibble(text_characters[2 * byte_index]).value;
        unsigned const low_nibble = hex_nibble(text_characters[(2 * byte_index) + 1]).value;
        output_bytes[byte_index] = static_cast<std::uint8_t>((high_nibble << 4U) | low_nibble);
    }
}

/**
 The verdict over a whole text: @ref error::invalid_character when a character is no hex digit,
 else @ref error::invalid_length for an odd count of characters (the lowest value wins, B23).

 The mask passes through `secure::declassify` before the one branch on it: the result's success is
 public, the place of a bad character is not.

 @param invalid_mask The mask accumulated over the text, which is secret.
 @param character_count The text's characters, which is public.
 @return The fault, or `std::nullopt` for a valid text.
*/
[[nodiscard]] inline std::optional<error> hex_verdict(std::uint8_t invalid_mask,
                                                      std::size_t character_count) noexcept {
    std::uint8_t verdict = invalid_mask;
    secure::declassify(verdict);
    if (verdict != 0) {
        return error::invalid_character;
    }
    if (character_count % 2 != 0) {
        return error::invalid_length;
    }
    return std::nullopt;
}

}  // namespace webcpp::codecs::detail

#endif  // WEBCPP_CODECS_DETAIL_FORMATS_HEX_HPP
