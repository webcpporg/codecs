// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

/**
 The arithmetic of bech32 and bech32m (BIP-173 and BIP-350), which their codec, their value codec
 and their stream codec share (`<webcpp/codecs/bech32.hpp>`): a 5-bit value to its character by
 `secure::constant_time::lookup` over the 32 characters of the alphabet, a character to its value
 by masks against each of them, the checksum's `polymod`, whose conditional XOR of the five
 generator words is a `select` by a mask, the regrouping of 5-bit values into bytes and back, and
 the verdict over a whole text, which passes through `secure::declassify` once (D12).

 What is public: the text's length, the position of its separator (the last `1`), which is the
 length of its human-readable part, the format's own human-readable part, and the result's success;
 the characters themselves, those of the human-readable part included, are read by masks alone, so
 that no branch and no index depends on them. The two variants differ in the checksum's final
 constant alone, and the two data modes in the regrouping alone, so that one set of functions
 serves the four.
*/
#ifndef WEBCPP_CODECS_DETAIL_FORMATS_BECH32_HPP
#define WEBCPP_CODECS_DETAIL_FORMATS_BECH32_HPP

#include <webcpp/codecs/config.hpp>

#include <webcpp/codecs/detail/core/error.hpp>
#include <webcpp/codecs/detail/core/size_maximum.hpp>
#include <webcpp/codecs/detail/core/sizes.hpp>
#include <webcpp/secure/constant_time.hpp>
#include <webcpp/secure/declassify.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <span>
#include <string_view>

namespace webcpp::codecs::detail {

/** The word of bech32's masks and checksum: 32 bits, as BIP-173's `polymod` computes. */
using bech32_word = std::uint32_t;

/** The 32 characters of bech32's alphabet, the character of each 5-bit value in order. */
inline constexpr std::array<std::uint8_t, 32> bech32_alphabet{
    'q', 'p', 'z', 'r', 'y', '9', 'x', '8', 'g', 'f', '2', 't', 'v', 'd', 'w', '0',
    's', '3', 'j', 'n', '5', '4', 'k', 'h', 'c', 'e', '6', 'm', 'u', 'a', '7', 'l',
};

/** The five generator words of BIP-173's `polymod`. */
inline constexpr std::array<bech32_word, 5> bech32_generator{
    0x3b6a57b2U, 0x26508e6dU, 0x1ea119faU,  // XORed in for the top's bits 0 to 2
    0x3d4233ddU, 0x2a1462b3U,               // and for its bits 3 and 4
};

/** The characters of the checksum, at the end of every text. */
inline constexpr std::size_t bech32_checksum_size = 6;

/** The longest human-readable part, in characters (BIP-173). */
inline constexpr std::size_t bech32_longest_part = 83;

/**
 The shortest text: a human-readable part of one character, the separator and the checksum, which
 is the least maximum length an instance may have.
*/
inline constexpr std::size_t bech32_shortest_text = 1 + 1 + bech32_checksum_size;

/**
 The mask of a public condition: all ones when it holds, else zero.

 @param condition The condition, which is public.
 @return The mask.
*/
[[nodiscard]] constexpr bech32_word bech32_public_mask(bool condition) noexcept {
    return bech32_word{0} - static_cast<bech32_word>(condition);
}

/**
 The byte value of a character, read as an unsigned byte first, since a `char` from 0x80 up is
 negative where `char` is signed.

 @param character The character, which may be secret.
 @return Its value, 0 to 255.
*/
[[nodiscard]] constexpr bech32_word bech32_code(char character) noexcept {
    return static_cast<bech32_word>(static_cast<std::uint8_t>(character));
}

/**
 The value of a character with an ASCII capital letter folded to small, by a mask.

 @param code A byte value, which may be secret.
 @return The value folded.
*/
[[nodiscard]] constexpr bech32_word bech32_lower(bech32_word code) noexcept {
    bech32_word const capital_mask =
        secure::constant_time::is_in_range_mask(code, bech32_word{'A'}, bech32_word{'Z'});
    return code | (capital_mask & bech32_word{0x20});
}

/**
 The character of a 5-bit value, read from the whole alphabet by `lookup`.

 @param value A value of 0 to 31, which may be secret.
 @return The character.
*/
[[nodiscard]] constexpr char bech32_character(bech32_word value) noexcept {
    return static_cast<char>(secure::constant_time::lookup(
        std::span<std::uint8_t const, 32>{bech32_alphabet}, static_cast<std::size_t>(value)));
}

/** What a character of a data part reads as: its value, and the mask of whether it is none. */
struct bech32_reading {
    /** The 5-bit value, 0 for a character outside the alphabet. */
    bech32_word value;
    /** All ones when the character is outside the alphabet, in either case, else zero. */
    bech32_word invalid_mask;
};

/**
 Reads a character of a data part, either case: its byte, folded to small, against each of the 32
 characters of the alphabet by a mask, with no table indexed by it.

 @param character The character, which may be secret.
 @return Its value and the mask of whether it is outside the alphabet.
*/
[[nodiscard]] constexpr bech32_reading bech32_value(char character) noexcept {
    bech32_word const lowered = bech32_lower(bech32_code(character));
    bech32_word value = 0;
    bech32_word found = 0;
    for (bech32_word index = 0; index < bech32_alphabet.size(); ++index) {
        bech32_word const match =
            secure::constant_time::is_equal_mask(lowered, bech32_word{bech32_alphabet[index]});
        value |= match & index;
        found |= match;
    }
    return bech32_reading{.value = value, .invalid_mask = ~found};
}

/**
 One step of BIP-173's `polymod`: the checksum times x, plus the value, the conditional XOR of each
 generator word chosen by a mask of its bit.

 @param checksum The checksum so far, which may be secret.
 @param value The next 5-bit value, which may be secret.
 @return The checksum after it.
*/
[[nodiscard]] constexpr bech32_word bech32_step(bech32_word checksum, bech32_word value) noexcept {
    bech32_word const top = checksum >> 25U;
    bech32_word next = ((checksum & 0x1ffffffU) << 5U) ^ value;
    for (std::size_t index = 0; index < bech32_generator.size(); ++index) {
        bech32_word const bit_mask =
            secure::constant_time::mask_from_bit(static_cast<bech32_word>((top >> index) & 1U));
        next ^= secure::constant_time::select(bit_mask, bech32_generator[index], bech32_word{0});
    }
    return next;
}

/**
 The checksum after a human-readable part's expansion (BIP-173's `hrp_expand`: the high three bits
 of each character, a zero, then the low five of each), its letters folded to small.

 @param part The human-readable part, whose characters may be marked secret: they are read by
 masks.
 @return The checksum after it.
*/
[[nodiscard]] constexpr bech32_word bech32_part_checksum(std::string_view part) noexcept {
    bech32_word checksum = 1;
    for (char const character : part) {
        checksum = bech32_step(checksum, bech32_lower(bech32_code(character)) >> 5U);
    }
    checksum = bech32_step(checksum, 0);
    for (char const character : part) {
        checksum = bech32_step(checksum, bech32_lower(bech32_code(character)) & 31U);
    }
    return checksum;
}

/**
 The checksum's final value: six steps of zero, then the variant's constant.

 @param checksum The checksum after the data.
 @param final_constant 1 for bech32, 0x2bc830a3 for bech32m.
 @return The value whose six 5-bit groups are the checksum's characters.
*/
[[nodiscard]] constexpr bech32_word bech32_final(bech32_word checksum,
                                                 bech32_word final_constant) noexcept {
    for (std::size_t index = 0; index < bech32_checksum_size; ++index) {
        checksum = bech32_step(checksum, 0);
    }
    return checksum ^ final_constant;
}

/**
 The 5-bit value of the checksum's character at `index`, the first the highest.

 @param final_value The checksum's final value.
 @param index 0 to 5.
 @return The value.
*/
[[nodiscard]] constexpr bech32_word bech32_checksum_value(bech32_word final_value,
                                                          std::size_t index) noexcept {
    return (final_value >> (5U * (bech32_checksum_size - 1 - index))) & 31U;
}

/**
 The characters of the data of `count` elements: one a word, or one every five bits of the bytes,
 the last padded.

 @param count The bytes or the words.
 @param words Whether the elements are words.
 @return The characters, `SIZE_MAX` when they do not fit.
*/
[[nodiscard]] constexpr std::size_t bech32_data_characters(std::size_t count, bool words) noexcept {
    if (words) {
        return count;
    }
    if (count > detail::size_maximum / 8) {
        return detail::size_maximum;
    }
    return ((count * 8) + 4) / 5;
}

/**
 The elements of `data_characters` characters of data: one a character in words mode, else the
 whole bytes of five bits a character.

 @param data_characters The characters of the data, the checksum's not among them.
 @param words Whether the elements are words.
 @return The elements.
*/
[[nodiscard]] constexpr std::size_t bech32_data_count(std::size_t data_characters,
                                                      bool words) noexcept {
    if (words) {
        return data_characters;
    }
    return (data_characters / 8 * 5) + ((data_characters % 8) * 5 / 8);
}

/**
 The characters of a text: the human-readable part, the separator, the data and the checksum.

 @param part_size The human-readable part's characters.
 @param count The bytes or the words of the data.
 @param words Whether the elements are words.
 @return The characters, `SIZE_MAX` when they do not fit.
*/
[[nodiscard]] constexpr std::size_t bech32_text_size(std::size_t part_size, std::size_t count,
                                                     bool words) noexcept {
    return saturating_add(saturating_add(part_size, 1 + bech32_checksum_size),
                          bech32_data_characters(count, words));
}

/**
 A bound on the text of `count` elements over every human-readable part of an instance of
 `maximum_length` characters: `SIZE_MAX` when no text of that data fits, a one-character part's
 included, so that the core refuses the input before it reads it; else the longest part's text, at
 most `maximum_length`.

 @param count The bytes or the words.
 @param words Whether the elements are words.
 @param maximum_length The instance's longest text.
 @return The bound.
*/
[[nodiscard]] constexpr std::size_t bech32_max_text_size(std::size_t count, bool words,
                                                         std::size_t maximum_length) noexcept {
    if (bech32_text_size(1, count, words) > maximum_length) {
        return detail::size_maximum;
    }
    std::size_t const longest = bech32_text_size(bech32_longest_part, count, words);
    return longest < maximum_length ? longest : maximum_length;
}

/**
 A bound on the elements of a text of `text_size` characters in an instance of `maximum_length`:
 `SIZE_MAX` past it, so that the core refuses the text before it reads it; else the elements of
 the data of a one-character part.

 @param text_size The characters.
 @param words Whether the elements are words.
 @param maximum_length The instance's longest text.
 @return The bound.
*/
[[nodiscard]] constexpr std::size_t bech32_max_data_size(std::size_t text_size, bool words,
                                                         std::size_t maximum_length) noexcept {
    if (text_size > maximum_length) {
        return detail::size_maximum;
    }
    if (text_size < bech32_shortest_text) {
        return 0;
    }
    return bech32_data_count(text_size - bech32_shortest_text, words);
}

/** Where a valid text's parts are, and how many elements its data gives. */
struct bech32_layout {
    /** The position of the separator: the human-readable part's length, which is public. */
    std::size_t separator;
    /** The bytes or the words of the data. */
    std::size_t count;
};

/** What a text is checked against: the format's own part, the variant, the data mode. */
struct bech32_expectation {
    /** The format's human-readable part; empty, any part is accepted. */
    std::string_view part;
    /** The checksum's final constant: 1 for bech32, 0x2bc830a3 for bech32m. */
    bech32_word final_constant;
    /** Whether the data are words, whose padding is none of decode's to check. */
    bool words;
};

/**
 The human-readable part of a text: its characters before the separator.

 @param text The text.
 @param separator The separator's position, at most the text's size.
 @return The part.
*/
[[nodiscard]] constexpr std::string_view bech32_part_of(std::string_view text,
                                                        std::size_t separator) noexcept {
    text.remove_suffix(text.size() - separator);
    return text;
}

/**
 The data part of a text: its characters after the separator, the checksum's included.

 @param text The text.
 @param separator The separator's position, below the text's size.
 @return The data part.
*/
[[nodiscard]] constexpr std::string_view bech32_data_of(std::string_view text,
                                                        std::size_t separator) noexcept {
    text.remove_prefix(separator + 1);
    return text;
}

/**
 The separator of a text, its last `1`, found by masks over every character and made public by
 `secure::declassify`: it is the length of the human-readable part, which is public.

 @param text The text, whose characters may be secret.
 @return The separator's position, or the text's size when it has none.
*/
[[nodiscard]] inline std::size_t bech32_separator(std::string_view text) noexcept {
    std::size_t separator = text.size();
    for (std::size_t index = 0; index < text.size(); ++index) {
        std::size_t const separator_mask = secure::constant_time::is_equal_mask(
            static_cast<std::size_t>(bech32_code(text[index])), std::size_t{'1'});
        separator = secure::constant_time::select(separator_mask, index, separator);
    }
    secure::declassify(separator);
    return separator;
}

/**
 The mask of a text's mixed case: a capital letter and a small one anywhere in it.

 @param text The text, whose characters may be secret.
 @return All ones when it mixes case, else zero.
*/
[[nodiscard]] constexpr bech32_word bech32_mixed_case_mask(std::string_view text) noexcept {
    // Not named small: <windows.h> (rpcndr.h) defines it as a macro.
    bech32_word capital = 0;
    bech32_word lower = 0;
    for (char const character : text) {
        bech32_word const code = bech32_code(character);
        capital |=
            secure::constant_time::is_in_range_mask(code, bech32_word{'A'}, bech32_word{'Z'});
        lower |= secure::constant_time::is_in_range_mask(code, bech32_word{'a'}, bech32_word{'z'});
    }
    return capital & lower;
}

/**
 The mask of the faults of a text's human-readable part: none, or longer than 83 characters (both
 public), a character outside 33 to 126, or, when the format has a part of its own, another part
 than it, either case (public by its length, by masks over the characters).

 @param part The text's human-readable part, whose characters may be secret.
 @param expected The format's part; empty, any part is accepted.
 @return All ones for a fault, else zero.
*/
[[nodiscard]] constexpr bech32_word bech32_part_fault_mask(std::string_view part,
                                                           std::string_view expected) noexcept {
    bool const compared = !expected.empty();
    bech32_word fault = bech32_public_mask(part.empty() || part.size() > bech32_longest_part ||
                                           (compared && expected.size() != part.size()));
    bool const same_size = compared && expected.size() == part.size();
    for (std::size_t index = 0; index < part.size(); ++index) {
        bech32_word const code = bech32_code(part[index]);
        fault |= static_cast<bech32_word>(
            ~secure::constant_time::is_in_range_mask(code, bech32_word{33}, bech32_word{126}));
        if (same_size) {
            fault |= static_cast<bech32_word>(~secure::constant_time::is_equal_mask(
                bech32_lower(code), bech32_lower(bech32_code(expected[index]))));
        }
    }
    return fault;
}

/**
 The verdict over a whole text, every fault found by masks and the one of the lowest value
 reported (B23): @ref error::invalid_character for a character of the data outside the alphabet,
 @ref error::invalid_length for a data part shorter than the checksum, @ref error::invalid_padding
 over bytes for more than 4 padding bits or a non-zero one, @ref error::checksum_mismatch,
 @ref error::invalid_prefix for a human-readable part none may have or other than the format's,
 @ref error::mixed_case. A text with no separator has no human-readable part and no data:
 @ref error::invalid_prefix. The faults pass through `secure::declassify` as one value, the error's,
 before the one branch on it; the separator's position, the part's length, is the other value that
 does.

 @param text The text, at most the instance's maximum length, whose characters may be secret.
 @param expected The format's part, variant and data mode.
 @return Where its parts are, or the error.
*/
[[nodiscard]] inline result<bech32_layout> bech32_check(
    std::string_view text, bech32_expectation const& expected) noexcept {
    namespace constant_time = secure::constant_time;
    std::size_t const separator = bech32_separator(text);
    if (separator == text.size()) {
        return error::invalid_prefix;
    }
    std::string_view const part = bech32_part_of(text, separator);
    std::string_view const data = bech32_data_of(text, separator);
    bool const too_short = data.size() < bech32_checksum_size;
    std::size_t const word_count = too_short ? 0 : data.size() - bech32_checksum_size;

    bech32_word checksum = bech32_part_checksum(part);
    bech32_word character_fault = 0;
    bech32_word last_value = 0;
    for (std::size_t index = 0; index < data.size(); ++index) {
        bech32_reading const reading = bech32_value(data[index]);
        character_fault |= reading.invalid_mask;
        checksum = bech32_step(checksum, reading.value);
        // The index is public: the value is kept, not branched on.
        if (index + 1 == word_count) {
            last_value = reading.value;
        }
    }
    bech32_word padding_fault = 0;
    if (!expected.words) {
        std::size_t const padding_bits = (word_count * 5) % 8;
        bech32_word const padding_bit_mask = (bech32_word{1} << padding_bits) - 1U;
        padding_fault =
            bech32_public_mask(padding_bits > 4) |
            static_cast<bech32_word>(~constant_time::is_zero_mask(last_value & padding_bit_mask));
    }
    auto const checksum_fault =
        static_cast<bech32_word>(~constant_time::is_equal_mask(checksum, expected.final_constant));

    // The fault of the lowest value wins: each select from the highest to the lowest.
    auto const code_of = [](error fault) { return static_cast<bech32_word>(fault); };
    bech32_word fault_code = 0;
    fault_code =
        constant_time::select(bech32_mixed_case_mask(text), code_of(error::mixed_case), fault_code);
    fault_code = constant_time::select(bech32_part_fault_mask(part, expected.part),
                                       code_of(error::invalid_prefix), fault_code);
    fault_code =
        constant_time::select(checksum_fault, code_of(error::checksum_mismatch), fault_code);
    fault_code = constant_time::select(padding_fault, code_of(error::invalid_padding), fault_code);
    fault_code = constant_time::select(bech32_public_mask(too_short),
                                       code_of(error::invalid_length), fault_code);
    fault_code =
        constant_time::select(character_fault, code_of(error::invalid_character), fault_code);
    secure::declassify(fault_code);
    if (fault_code != 0) {
        return static_cast<error>(fault_code);
    }
    return bech32_layout{
        .separator = separator,
        .count = bech32_data_count(word_count, expected.words),
    };
}

/**
 Writes the data of a text found valid: its words as they are, or its 5-bit values regrouped into
 bytes. Element `j` is written after the characters it comes from are read, at or before the
 place of the first of them, so that `output` may start at the data's first character, as the
 stream decoder's hold does.

 @param text The text.
 @param layout Its layout, as @ref bech32_check gave it.
 @param words Whether the elements are words.
 @param output The elements: exactly `layout.count`.
*/
inline void bech32_write_data(std::string_view text, bech32_layout const& layout, bool words,
                              std::span<std::uint8_t> output) noexcept {
    std::string_view data = bech32_data_of(text, layout.separator);
    data.remove_suffix(bech32_checksum_size);
    bech32_word bits = 0;
    std::size_t bit_count = 0;
    std::size_t written = 0;
    for (std::size_t index = 0; index < data.size(); ++index) {
        bech32_word const value = bech32_value(data[index]).value;
        if (words) {
            output[index] = static_cast<std::uint8_t>(value);
            continue;
        }
        bits = ((bits << 5U) | value) & 0xfffU;
        bit_count += 5;
        if (bit_count >= 8) {
            bit_count -= 8;
            output[written++] = static_cast<std::uint8_t>(bits >> bit_count);
        }
    }
}

/**
 Writes a human-readable part with its letters folded to small, by masks.

 @param part The part, whose characters may be secret.
 @param output Its characters: exactly `part.size()`; it may be the part's own storage.
*/
constexpr void bech32_write_part(std::string_view part, std::span<char> output) noexcept {
    for (std::size_t index = 0; index < part.size(); ++index) {
        output[index] = static_cast<char>(bech32_lower(bech32_code(part[index])));
    }
}

/**
 The mask of words above 31, accumulated over every word with no early exit.

 @param words The words, which may be secret.
 @return All ones when a word is above 31, else zero.
*/
[[nodiscard]] constexpr bech32_word bech32_words_fault_mask(
    std::span<std::uint8_t const> words) noexcept {
    bech32_word fault = 0;
    for (std::uint8_t const word : words) {
        fault |= static_cast<bech32_word>(
            ~secure::constant_time::is_less_mask(bech32_word{word}, bech32_word{32}));
    }
    return fault;
}

/**
 Writes a whole text: the human-readable part in small letters, the separator, the data's
 characters and the checksum's.

 @param part The format's human-readable part, which is public.
 @param input The bytes, or the words, each read through its low five bits.
 @param words Whether the elements are words.
 @param final_constant The checksum's final constant.
 @param output The characters: exactly `bech32_text_size(part.size(), input.size(), words)`.
*/
inline void bech32_encode_text(std::string_view part, std::span<std::uint8_t const> input,
                               bool words, bech32_word final_constant,
                               std::span<char> output) noexcept {
    bech32_write_part(part, output.first(part.size()));
    std::size_t written = part.size();
    output[written++] = '1';
    bech32_word checksum = bech32_part_checksum(part);
    auto const emit = [&](bech32_word value) noexcept {
        output[written++] = bech32_character(value);
        checksum = bech32_step(checksum, value);
    };
    bech32_word bits = 0;
    std::size_t bit_count = 0;
    for (std::uint8_t const element : input) {
        if (words) {
            emit(element & 31U);
            continue;
        }
        bits = ((bits << 8U) | element) & 0xfffU;
        bit_count += 8;
        while (bit_count >= 5) {
            bit_count -= 5;
            emit((bits >> bit_count) & 31U);
        }
    }
    if (bit_count != 0) {
        emit((bits << (5 - bit_count)) & 31U);
    }
    bech32_word const final_value = bech32_final(checksum, final_constant);
    for (std::size_t index = 0; index < bech32_checksum_size; ++index) {
        output[written++] = bech32_character(bech32_checksum_value(final_value, index));
    }
}

}  // namespace webcpp::codecs::detail

#endif  // WEBCPP_CODECS_DETAIL_FORMATS_BECH32_HPP
