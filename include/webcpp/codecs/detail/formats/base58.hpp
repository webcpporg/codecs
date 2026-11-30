// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

/**
 The arithmetic of base58, which its codec runs (`<webcpp/codecs/base58.hpp>`): the length of the
 longest text of a number of bytes, computed at compile time in integers; an alphabet's tables,
 built at compile time from its characters; the public conversions, which follow Bitcoin Core's
 `EncodeBase58` and `DecodeBase58` (`src/base58.cpp`) line by line, quadratic, with their early
 exits (Bitcoin Core's MIT notice is the library's `LICENSE-BITCOIN.txt`); and the secret
 conversions, which process every limb of the scratch's bound for the input's length with no early
 exit, count the leading zeros by a mask scan, read the alphabet by `secure::constant_time::lookup`
 and its inverse by masks, so that the operations they run depend on the input's length alone
 (D12). Each conversion works in the scratch its caller gives, in place, and leaves the result at
 the scratch's end: the digits of a text, or the bytes of a decoded text, its leading zeros
 included.
*/
#ifndef WEBCPP_CODECS_DETAIL_FORMATS_BASE58_HPP
#define WEBCPP_CODECS_DETAIL_FORMATS_BASE58_HPP

#include <webcpp/codecs/config.hpp>

#include <webcpp/secure/constant_time.hpp>
#include <webcpp/secure/declassify.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <optional>
#include <span>
#include <string_view>

namespace webcpp::codecs::detail {

/** The bits below the binary point of the rational bounds of log(256) / log(58). */
inline constexpr unsigned base58_ratio_bits = 40;

/** log(256) / log(58) from below: floor(2^40 * log(256) / log(58)), over 2^40. */
inline constexpr std::uint64_t base58_ratio_below = 1'501'557'111'490;

/** log(256) / log(58) from above: the bound from below plus one, over 2^40. */
inline constexpr std::uint64_t base58_ratio_above = base58_ratio_below + 1;

/** The most bytes whose product with a bound fits in 64 bits: 2^23. */
inline constexpr std::uint64_t base58_largest_counted = std::uint64_t{1} << 23U;

/**
 The ceiling of `byte_count` times a bound of log(256) / log(58), in integers.

 @param byte_count The bytes, at most `base58_largest_counted`.
 @param ratio `base58_ratio_below` or `base58_ratio_above`.
 @return The ceiling.
*/
[[nodiscard]] constexpr std::uint64_t base58_ceiling(std::uint64_t byte_count,
                                                     std::uint64_t ratio) noexcept {
    std::uint64_t const scaled = byte_count * ratio;
    std::uint64_t const fraction_mask = (std::uint64_t{1} << base58_ratio_bits) - 1U;
    return (scaled >> base58_ratio_bits) + ((scaled & fraction_mask) != 0 ? 1U : 0U);
}

/**
 Whether `base58_encoded_length(byte_count)` is exact: both bounds of log(256) / log(58) give the
 same ceiling, so that it is ceil(byte_count * log(256) / log(58)), the base-58 digits of
 256^byte_count - 1 (true for every count below 2038748).

 @param byte_count The bytes.
 @return Whether the length is exact.
*/
[[nodiscard]] constexpr bool base58_length_is_exact(std::size_t byte_count) noexcept {
    return byte_count <= base58_largest_counted &&
           base58_ceiling(byte_count, base58_ratio_below) ==
               base58_ceiling(byte_count, base58_ratio_above);
}

/**
 The length of the longest text of `byte_count` bytes, ceil(byte_count * log(256) / log(58)), by
 the bound from above: never less than the exact length, and equal to it where
 @ref base58_length_is_exact holds. The leading-zero rule never gives more: k leading zero bytes
 write k characters, fewer than their share of the ceiling.

 @param byte_count The bytes.
 @return The characters, `SIZE_MAX` past `base58_largest_counted` bytes.
*/
[[nodiscard]] constexpr std::size_t base58_encoded_length(std::size_t byte_count) noexcept {
    if (byte_count > base58_largest_counted) {
        return (std::numeric_limits<std::size_t>::max)();
    }
    return static_cast<std::size_t>(base58_ceiling(byte_count, base58_ratio_above));
}

/**
 The limbs a decode of `character_count` characters needs: Bitcoin Core's `strlen(psz) * 733 /
 1000 + 1`, log(58) / log(256) rounded up, which bounds the bytes of 58^character_count - 1.

 @param character_count The characters.
 @return The bytes.
*/
[[nodiscard]] constexpr std::size_t base58_decoded_limbs(std::size_t character_count) noexcept {
    return static_cast<std::size_t>(std::uint64_t{character_count} * 733U / 1000U) + 1;
}

/**
 Whether `characters` are a base58 alphabet: 58 characters, no two the same.

 @param characters The alphabet's characters, digit 0 first.
 @return Whether they are 58 distinct characters.
*/
[[nodiscard]] constexpr bool is_base58_alphabet(std::string_view characters) noexcept {
    if (characters.size() != 58) {
        return false;
    }
    for (std::size_t first = 0; first < characters.size(); ++first) {
        for (std::size_t second = first + 1; second < characters.size(); ++second) {
            if (characters[first] == characters[second]) {
                return false;
            }
        }
    }
    return true;
}

/** The value of a byte that is no character of an alphabet, in @ref base58_values. */
inline constexpr std::uint8_t base58_no_value = 0xff;

/**
 The characters of `Alphabet` as bytes, digit 0 first: the table encode reads.

 @tparam Alphabet A type with `static constexpr std::string_view characters`, 58 of them.
 @return The table.
*/
template <class Alphabet>
[[nodiscard]] constexpr std::array<std::uint8_t, 58> base58_symbols_of() noexcept {
    std::array<std::uint8_t, 58> symbols{};
    for (std::size_t digit = 0; digit < symbols.size(); ++digit) {
        symbols[digit] = static_cast<std::uint8_t>(Alphabet::characters[digit]);
    }
    return symbols;
}

/** The characters of `Alphabet` as bytes, built at compile time. */
template <class Alphabet>
inline constexpr std::array<std::uint8_t, 58> base58_symbols = base58_symbols_of<Alphabet>();

/**
 The digit of each byte value as a character of `Alphabet`, @ref base58_no_value for a byte that is
 none: Bitcoin Core's `mapBase58`, the table the public decode reads.

 @tparam Alphabet A type with `static constexpr std::string_view characters`, 58 of them.
 @return The table.
*/
template <class Alphabet>
[[nodiscard]] constexpr std::array<std::uint8_t, 256> base58_values_of() noexcept {
    std::array<std::uint8_t, 256> values{};
    values.fill(base58_no_value);
    for (std::size_t digit = 0; digit < 58; ++digit) {
        values[static_cast<std::uint8_t>(Alphabet::characters[digit])] =
            static_cast<std::uint8_t>(digit);
    }
    return values;
}

/** The digit of each byte value as a character of `Alphabet`, built at compile time. */
template <class Alphabet>
inline constexpr std::array<std::uint8_t, 256> base58_values = base58_values_of<Alphabet>();

/**
 The bytes an encode converts: the payload, then the checksum its codec computed (empty with no
 checksum), read as one sequence without a copy.
*/
struct base58_bytes {
    /** The payload. */
    std::span<std::uint8_t const> payload;
    /** The checksum of the payload. */
    std::span<std::uint8_t const> checksum;

    /**
     The bytes of both.

     @return The count.
    */
    [[nodiscard]] constexpr std::size_t size() const noexcept {
        return payload.size() + checksum.size();
    }

    /**
     The byte at `index`, which is public: the branch reads no data.

     @param index The place, below `size()`.
     @return The byte.
    */
    [[nodiscard]] constexpr std::uint8_t operator[](std::size_t index) const noexcept {
        return index < payload.size() ? payload[index] : checksum[index - payload.size()];
    }
};

/**
 `value / 58` for `value` below 58 * 256, by a multiplication and a shift, so that no division
 instruction, whose time may depend on its operands, runs on a secret: floor(value * 565 / 2^15),
 exact for every value below 14848 (the test checks each).

 @param value The value, below 14848.
 @return Its quotient by 58.
*/
[[nodiscard]] constexpr std::uint32_t base58_quotient(std::uint32_t value) noexcept {
    return (value * 565U) >> 15U;
}

/**
 Bitcoin Core's `EncodeBase58`, its arithmetic: the leading zero bytes counted and skipped, then
 `b58 = b58 * 256 + ch` for each byte after them, over the digits touched so far and no further
 (its early exit), into the end of `digits`, zero before the call.

 @param input The bytes, which are public.
 @param digits The scratch, at least the digits of the text long.
 @return The text's length: a character a leading zero byte, and the number's digits, which are
 the last of `digits` (those before them zero).
*/
[[nodiscard]] constexpr std::size_t base58_public_digits(base58_bytes input,
                                                         std::span<std::uint8_t> digits) noexcept {
    // Skip & count leading zeroes.
    std::size_t zeroes = 0;
    while (zeroes < input.size() && input[zeroes] == 0) {
        ++zeroes;
    }
    std::size_t length = 0;
    // Process the bytes.
    for (std::size_t position = zeroes; position < input.size(); ++position) {
        std::uint32_t carry = input[position];
        std::size_t touched = 0;
        // Apply "b58 = b58 * 256 + ch".
        for (std::size_t index = digits.size(); (carry != 0 || touched < length) && index != 0;
             --index, ++touched) {
            carry += 256U * digits[index - 1];
            digits[index - 1] = static_cast<std::uint8_t>(carry % 58U);
            carry /= 58U;
        }
        length = touched;
    }
    // Skip leading zeroes in base58 result.
    while (length != 0 && digits[digits.size() - length] == 0) {
        --length;
    }
    return zeroes + length;
}

/**
 The secret encode's arithmetic: `b58 = b58 * 256 + ch` for every byte, the leading zeros
 included, over every digit of `digits`, with no early exit; then the leading zero bytes and the
 leading zero digits counted by mask scans. The text's length passes through
 `secure::declassify`: it is public (D12), as the text's is.

 @param input The bytes, which may be secret.
 @param digits The digits of the bound for the input's length, `base58_encoded_length(size)`,
 zero before the call.
 @return The text's length, its digits the last of `digits` (those before them zero).
*/
[[nodiscard]] inline std::size_t base58_secret_digits(base58_bytes input,
                                                      std::span<std::uint8_t> digits) noexcept {
    namespace constant_time = secure::constant_time;
    std::size_t leading_mask = (std::numeric_limits<std::size_t>::max)();
    std::size_t zeroes = 0;
    for (std::size_t position = 0; position < input.size(); ++position) {
        std::uint8_t const input_byte = input[position];
        leading_mask &= constant_time::is_zero_mask<std::size_t>(input_byte);
        zeroes += leading_mask & 1U;
        std::uint32_t carry = input_byte;
        for (std::size_t index = digits.size(); index != 0; --index) {
            std::uint32_t const value = carry + (256U * digits[index - 1]);
            carry = base58_quotient(value);
            digits[index - 1] = static_cast<std::uint8_t>(value - (58U * carry));
        }
    }
    std::size_t zero_mask = (std::numeric_limits<std::size_t>::max)();
    std::size_t zero_digits = 0;
    for (std::uint8_t const digit : digits) {
        zero_mask &= constant_time::is_zero_mask<std::size_t>(digit);
        zero_digits += zero_mask & 1U;
    }
    std::size_t text_size = zeroes + (digits.size() - zero_digits);
    secure::declassify(text_size);
    return text_size;
}

/**
 Writes the character of each digit: by indexing the alphabet when the operation is public, by
 `secure::constant_time::lookup`, which reads the whole alphabet, when it is secret.

 @tparam Alphabet The alphabet.
 @tparam Secret Whether the digits are secret.
 @param digits The digits, 0 to 57.
 @param output_characters The text, as long as `digits`.
*/
template <class Alphabet, bool Secret>
constexpr void base58_write_text(std::span<std::uint8_t const> digits,
                                 std::span<char> output_characters) noexcept {
    for (std::size_t index = 0; index < digits.size(); ++index) {
        if constexpr (Secret) {
            output_characters[index] = static_cast<char>(secure::constant_time::lookup(
                std::span<std::uint8_t const, 58>{base58_symbols<Alphabet>}, digits[index]));
        } else {
            output_characters[index] = static_cast<char>(base58_symbols<Alphabet>[digits[index]]);
        }
    }
}

/**
 Bitcoin Core's `DecodeBase58`, its arithmetic: the leading characters of digit 0 counted and
 skipped, then `b256 = b256 * 58 + digit` for each character after them, over the bytes touched so
 far and no further (its early exit), into the end of `bytes`, zero before the call; the first
 character outside the alphabet stops it. Unlike Bitcoin Core's, it skips no space.

 @tparam Alphabet The alphabet.
 @param text_characters The text, which is public.
 @param bytes The scratch, at least the text long.
 @return The decoded length, a zero byte a leading character of digit 0, and the number's bytes,
 which are the last of `bytes` (those before them zero); `std::nullopt` for a character outside
 the alphabet.
*/
template <class Alphabet>
[[nodiscard]] constexpr std::optional<std::size_t> base58_public_bytes(
    std::string_view text_characters, std::span<std::uint8_t> bytes) noexcept {
    // Skip and count leading '1's.
    std::size_t zeroes = 0;
    while (zeroes < text_characters.size() &&
           static_cast<std::uint8_t>(text_characters[zeroes]) == base58_symbols<Alphabet>[0]) {
        ++zeroes;
    }
    std::size_t length = 0;
    // Process the characters.
    for (std::size_t position = zeroes; position < text_characters.size(); ++position) {
        // Decode base58 character
        std::uint32_t carry =
            base58_values<Alphabet>[static_cast<std::uint8_t>(text_characters[position])];
        if (carry == base58_no_value) {
            // Invalid b58 character
            return std::nullopt;
        }
        std::size_t touched = 0;
        for (std::size_t index = bytes.size(); (carry != 0 || touched < length) && index != 0;
             --index, ++touched) {
            carry += 58U * bytes[index - 1];
            bytes[index - 1] = static_cast<std::uint8_t>(carry & 0xffU);
            carry >>= 8U;
        }
        length = touched;
    }
    return zeroes + length;
}

/**
 The secret decode's arithmetic: each character read as a digit by a mask against each of the 58
 characters, the verdict accumulated over the whole text; `b256 = b256 * 58 + digit` for every
 character, the leading ones included, over every limb of `limbs`, with no early exit; the leading
 characters of digit 0 and the leading zero limbs counted by mask scans. The verdict passes
 through `secure::declassify` before its one branch, then the decoded length, which is public
 (D12): the place of a bad character is not.

 @tparam Alphabet The alphabet.
 @param text_characters The text, which may be secret.
 @param limbs The bytes of the bound for the text's length, `base58_decoded_limbs(size)`, zero
 before the call.
 @return The decoded length, its number's bytes the last of `limbs` (those before them zero), or
 `std::nullopt` for a text holding a character outside the alphabet.
*/
template <class Alphabet>
[[nodiscard]] std::optional<std::size_t> base58_secret_bytes(
    std::string_view text_characters, std::span<std::uint8_t> limbs) noexcept {
    namespace constant_time = secure::constant_time;
    std::uint32_t invalid_mask = 0;
    std::size_t leading_mask = (std::numeric_limits<std::size_t>::max)();
    std::size_t zeroes = 0;
    for (char const text_character : text_characters) {
        // The byte value first, then the unsigned mask word of secure's.
        auto const code = static_cast<std::uint32_t>(static_cast<std::uint8_t>(text_character));
        std::uint32_t const zero_match =
            constant_time::is_equal_mask(code, std::uint32_t{base58_symbols<Alphabet>[0]});
        std::uint32_t found = zero_match;
        std::uint32_t value = 0;
        for (std::uint32_t digit = 1; digit < 58; ++digit) {
            std::uint32_t const match =
                constant_time::is_equal_mask(code, std::uint32_t{base58_symbols<Alphabet>[digit]});
            found |= match;
            value |= match & digit;
        }
        invalid_mask |= ~found;
        leading_mask &= constant_time::mask_from_bit<std::size_t>(zero_match & 1U);
        zeroes += leading_mask & 1U;
        std::uint32_t carry = value;
        for (std::size_t index = limbs.size(); index != 0; --index) {
            carry += 58U * limbs[index - 1];
            limbs[index - 1] = static_cast<std::uint8_t>(carry & 0xffU);
            carry >>= 8U;
        }
    }
    std::size_t zero_mask = (std::numeric_limits<std::size_t>::max)();
    std::size_t zero_limbs = 0;
    for (std::uint8_t const limb : limbs) {
        zero_mask &= constant_time::is_zero_mask<std::size_t>(limb);
        zero_limbs += zero_mask & 1U;
    }
    secure::declassify(invalid_mask);
    if (invalid_mask != 0) {
        return std::nullopt;
    }
    std::size_t decoded_size = zeroes + (limbs.size() - zero_limbs);
    secure::declassify(decoded_size);
    return decoded_size;
}

}  // namespace webcpp::codecs::detail

#endif  // WEBCPP_CODECS_DETAIL_FORMATS_BASE58_HPP
