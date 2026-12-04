// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

/**
 The arithmetic of base32 and base32hex, and of every format of five bytes as eight symbols, which
 their codec and stream codec share (`base32_codec.hpp`): a 5-bit value to its symbol and a symbol
 to its 5-bit value by webcpp::secure's constant-time blocks, as base64's 6-bit ones are, with no
 table indexed by a data byte and no branch on one, the 5-byte group to its 8 symbols, and the
 decoder's state machine, one character at a time, whose verdict is accumulated over the whole text
 and passes through `secure::declassify` before its one branch (D12).

 RFC 4648's two alphabets differ in where their digits and letters lie alone, so that one
 template, by a flag, is the arithmetic of both (section 6 and section 7), `base32_alphabet<Hex>`.
 The templates below take any alphabet of that shape: z-base-32's
 (`detail/formats/zbase32.hpp`) is the other.
*/
#ifndef WEBCPP_CODECS_DETAIL_FORMATS_BASE32_HPP
#define WEBCPP_CODECS_DETAIL_FORMATS_BASE32_HPP

#include <webcpp/codecs/config.hpp>

#include <webcpp/codecs/detail/core/error.hpp>
#include <webcpp/codecs/detail/core/size_maximum.hpp>
#include <webcpp/secure/constant_time.hpp>
#include <webcpp/secure/declassify.hpp>
#include <webcpp/secure/erase_secret.hpp>

#include <cstddef>
#include <cstdint>
#include <limits>
#include <span>

namespace webcpp::codecs::detail::base32_arithmetic {

/**
 The symbol of a 5-bit value: `A` to `Z` for 0 to 25 and `2` to `7` for 26 to 31, or, for the
 extended hex alphabet, `0` to `9` for 0 to 9 and `A` to `V` for 10 to 31, chosen by masks with no
 table and no branch.

 @tparam Hex Whether the alphabet is the extended hex one of RFC 4648 section 7.
 @param five_bits A value of 0 to 31, which may be secret; a value above 31 gives the symbol `\0`.
 @return The symbol.
*/
template <bool Hex>
[[nodiscard]] constexpr std::uint8_t symbol_of(std::uint8_t five_bits) noexcept {
    // In unsigned, a mask word of secure's that no promotion turns signed.
    auto const value = static_cast<unsigned>(five_bits);
    constexpr unsigned boundary = Hex ? 10U : 26U;
    // The symbol of a value is its value plus an offset, which wraps, for the run it is in.
    constexpr unsigned first_offset = Hex ? unsigned{'0'} : unsigned{'A'};
    constexpr unsigned second_offset = Hex ? unsigned{'A'} - 10U : unsigned{'2'} - 26U;
    auto const first_mask = secure::constant_time::is_less_mask(value, boundary);
    auto const second_mask = secure::constant_time::is_in_range_mask(value, boundary, 31U);
    // A run whose mask is clear contributes nothing, whatever the wrapped sum it was given.
    unsigned const symbol =
        (first_mask & (first_offset + value)) | (second_mask & (second_offset + value));
    return static_cast<std::uint8_t>(symbol);
}

/**
 The 5-bit value of a symbol, and a mask of whether it is no symbol of the alphabet, by masks over
 its byte value with no table and no branch. Either case is a symbol (B13). The byte is read as
 unsigned first, so that a `char` from 0x80 up, negative where `char` is signed, lands in no range.
 `=` is no symbol here: the padding is the format's to read.

 @tparam Hex Whether the alphabet is the extended hex one of RFC 4648 section 7.
 @param symbol The byte of the character, which may be secret.
 @param error_mask Set to all ones when `symbol` is no symbol of the alphabet; left as it was
 otherwise.
 @return The value, 0 for a byte that is no symbol.
*/
template <bool Hex>
[[nodiscard]] constexpr std::uint8_t five_bits_of(std::uint8_t symbol,
                                                  std::uint8_t& error_mask) noexcept {
    auto const code = static_cast<unsigned>(symbol);
    // The letters run from `A` to `Z` (to `V`, the 32nd symbol, in the hex alphabet); the digits
    // from `2` to `7` after them (from `0` to `9` before them).
    constexpr unsigned last_letter = Hex ? unsigned{'V'} : unsigned{'Z'};
    constexpr unsigned first_digit = Hex ? unsigned{'0'} : unsigned{'2'};
    constexpr unsigned last_digit = Hex ? unsigned{'9'} : unsigned{'7'};
    constexpr unsigned letter_value = Hex ? 10U : 0U;
    constexpr unsigned digit_value = Hex ? 0U : 26U;
    auto const upper_mask =
        secure::constant_time::is_in_range_mask(code, unsigned{'A'}, last_letter);
    auto const lower_mask = secure::constant_time::is_in_range_mask(
        code, unsigned{'a'}, last_letter - unsigned{'A'} + unsigned{'a'});
    auto const digit_mask = secure::constant_time::is_in_range_mask(code, first_digit, last_digit);
    unsigned const value = (upper_mask & (code - unsigned{'A'} + letter_value)) |
                           (lower_mask & (code - unsigned{'a'} + letter_value)) |
                           (digit_mask & (code - first_digit + digit_value));
    unsigned const symbol_mask = upper_mask | lower_mask | digit_mask;
    error_mask = static_cast<std::uint8_t>(error_mask | static_cast<std::uint8_t>(~symbol_mask));
    return static_cast<std::uint8_t>(value);
}

}  // namespace webcpp::codecs::detail::base32_arithmetic

namespace webcpp::codecs::detail {

/**
 The alphabet of base32 (RFC 4648 section 6) or of base32hex (section 7), as the templates of this
 header and of `base32_codec.hpp` read an alphabet: a 5-bit value's symbol, a symbol's 5-bit value
 and its fault, by the masks of @ref base32_arithmetic, and `=` as the padding.

 @tparam Hex Whether the alphabet is the extended hex one of RFC 4648 section 7.
*/
template <bool Hex>
struct base32_alphabet {
    /** `=` completes the last group, when the format writes its padding. */
    static constexpr bool has_padding = true;

    /**
     The symbol of a 5-bit value, in upper case.

     @param five_bits A value of 0 to 31, which may be secret; a value above 31 gives `\0`.
     @return The symbol.
    */
    [[nodiscard]] static constexpr std::uint8_t symbol_of(std::uint8_t five_bits) noexcept {
        return base32_arithmetic::symbol_of<Hex>(five_bits);
    }

    /**
     The 5-bit value of a symbol in either case, and whether it is no symbol of the alphabet.

     @param symbol The byte of the character, which may be secret.
     @param error_mask Set to all ones when `symbol` is no symbol; left as it was otherwise.
     @return The value, 0 for a byte that is no symbol.
    */
    [[nodiscard]] static constexpr std::uint8_t five_bits_of(std::uint8_t symbol,
                                                             std::uint8_t& error_mask) noexcept {
        return base32_arithmetic::five_bits_of<Hex>(symbol, error_mask);
    }
};

/** The padding character of RFC 4648 section 3.2. */
inline constexpr char base32_padding_character = '=';

/** How many bytes a group holds, and how many characters it is written as. */
inline constexpr std::size_t base32_group_bytes = 5;
/** How many characters a group of five bytes is written as. */
inline constexpr std::size_t base32_group_characters = 8;

/**
 The symbols of a group of one to five bytes: the bytes' bits taken five at a time, the last
 symbol's missing bits zero, written as `(8 * group_bytes.size() + 4) / 5` symbols (2, 4, 5, 7 or 8)
 at the start of `symbols`.

 @tparam Alphabet The alphabet: its symbols, and whether `=` is its padding.
 @param group_bytes One to five bytes, which may be secret; their count is public.
 @param symbols Room for the symbols of the group at least; the ones past them are left as they
 were.
 @return The symbols written: 2, 4, 5, 7 or 8.
*/
template <class Alphabet>
constexpr std::size_t base32_group_symbols(std::span<std::uint8_t const> group_bytes,
                                           std::span<char> symbols) noexcept {
    std::uint64_t bits = 0;
    for (std::size_t index = 0; index < base32_group_bytes; ++index) {
        bits = (bits << 8U) | (index < group_bytes.size() ? std::uint64_t{group_bytes[index]} : 0U);
    }
    std::size_t const count = ((8 * group_bytes.size()) + 4) / 5;
    for (std::size_t index = 0; index < count; ++index) {
        auto const five_bits = static_cast<std::uint8_t>((bits >> (35U - (5U * index))) & 31U);
        symbols[index] = static_cast<char>(Alphabet::symbol_of(five_bits));
    }
    // Nothing of the group stays in a temporary but this word, which the caller's bytes made.
    return count;
}

/**
 The characters of the last group of one to four bytes, its padding `=` written when the format
 writes it.

 @tparam Alphabet The alphabet: its symbols, and whether `=` is its padding.
 @param group_bytes One to four bytes, which may be secret.
 @param padded Whether the padding is written, which is public.
 @param characters Room for the characters of the group: 8 when padded, else 2, 4, 5 or 7.
 @return The characters of the group: 8 when padded, else 2, 4, 5 or 7.
*/
template <class Alphabet>
constexpr std::size_t base32_last_group(std::span<std::uint8_t const> group_bytes, bool padded,
                                        std::span<char> characters) noexcept {
    std::size_t const symbol_count = base32_group_symbols<Alphabet>(group_bytes, characters);
    if (!padded) {
        return symbol_count;
    }
    for (std::size_t index = symbol_count; index < base32_group_characters; ++index) {
        characters[index] = base32_padding_character;
    }
    return base32_group_characters;
}

/**
 Writes the text of `input_bytes`: eight characters for each group of five bytes, then the last
 group of one to four bytes as @ref base32_last_group gives it.

 @tparam Alphabet The alphabet: its symbols, and whether `=` is its padding.
 @param input_bytes The bytes, which may be secret.
 @param output_characters The text, exactly as many characters as the format writes for the bytes.
 @param padded Whether the padding is written.
*/
template <class Alphabet>
constexpr void base32_encode_bytes(std::span<std::uint8_t const> input_bytes,
                                   std::span<char> output_characters, bool padded) noexcept {
    std::size_t byte_index = 0;
    std::size_t character_index = 0;
    for (; input_bytes.size() - byte_index >= base32_group_bytes;
         byte_index += base32_group_bytes, character_index += base32_group_characters) {
        static_cast<void>(base32_group_symbols<Alphabet>(
            input_bytes.subspan(byte_index, base32_group_bytes),
            output_characters.subspan(character_index).template first<base32_group_characters>()));
    }
    // The last group straight into the output, which has exactly its room: no secret symbol is
    // left in a temporary.
    if (byte_index != input_bytes.size()) {
        static_cast<void>(base32_last_group<Alphabet>(input_bytes.subspan(byte_index), padded,
                                                      output_characters.subspan(character_index)));
    }
}

/**
 The exact size of the text of `byte_count` bytes: eight characters a group of five bytes, and the
 last group of one to four bytes completed to eight with the padding, or as short as its bytes make
 it without.

 @param byte_count The bytes.
 @param padded Whether the padding is written.
 @return The characters, `SIZE_MAX` when they do not fit in `std::size_t`.
*/
[[nodiscard]] constexpr std::size_t base32_text_size(std::size_t byte_count, bool padded) noexcept {
    std::size_t const whole_groups = byte_count / base32_group_bytes;
    std::size_t const rest = byte_count % base32_group_bytes;
    std::size_t last_group = 0;
    if (rest != 0) {
        last_group = padded ? base32_group_characters : ((8 * rest) + 4) / 5;
    }
    if (whole_groups > (size_maximum - last_group) / base32_group_characters) {
        return size_maximum;
    }
    return (whole_groups * base32_group_characters) + last_group;
}

/**
 A bound on the text of `byte_count` bytes over both options: the padded size, which is at least
 the unpadded one.

 @param byte_count The bytes.
 @return The characters, `SIZE_MAX` when they do not fit in `std::size_t`.
*/
[[nodiscard]] constexpr std::size_t base32_max_text_size(std::size_t byte_count) noexcept {
    return base32_text_size(byte_count, true);
}

/**
 A bound on the bytes of `character_count` characters over both options: five bytes a group of
 eight characters, and of the characters of a last short group (2 to 7) 5/8 of a byte each, down.

 @param character_count The characters.
 @return The bytes, which never wrap.
*/
[[nodiscard]] constexpr std::size_t base32_max_byte_size(std::size_t character_count) noexcept {
    return (character_count / base32_group_characters * base32_group_bytes) +
           ((character_count % base32_group_characters) * base32_group_bytes /
            base32_group_characters);
}

/**
 Whether the character at `column` of a group completes a byte of it, which is public: the bits
 of the characters of a group are 5, 10, 15, ..., 40, and a byte is complete at the 10th, 20th,
 25th, 35th and 40th, the characters at columns 1, 3, 4, 6 and 7.

 @param column The place of the character in its group of eight, 0 to 7.
 @return Whether it completes a byte.
*/
[[nodiscard]] constexpr bool base32_completes_byte(unsigned column) noexcept {
    // Bit `column` of 0b11011010.
    return ((0xdaU >> column) & 1U) != 0;
}

/**
 The decoder's state machine, one character at a time, for the alphabet `Alphabet` and the format's
 padding, written or omitted.

 Each character is read by masks alone, and the reader decides nothing in the open about a
 character: at the columns that complete a byte it gives the byte the character's place completes,
 whatever the character is, so that a stream never holds more than the bits of a group. Which of
 those bytes are the result's is the caller's to know from public facts alone: the place, which is
 public, being a character's position in a text of a public length, and, for a padded text, how
 many bytes of the last group the `=` drop, which @ref verdict gives once the text is valid, as
 the result's length makes it public. A character that is no symbol and no `=` accumulates into a
 mask of invalid characters; a `=` that is not where the padding is (not starting a run of 1, 3, 4
 or 6, which ends the group), a symbol after a `=` of its group, a character after the padding,
 and non-zero bits at the end of the last group accumulate into a mask of padding faults. Neither
 is branched on before @ref verdict, which gives the fault of the lowest value of @ref error over
 the whole text (B23): @ref error::invalid_character, then @ref error::invalid_length, then @ref
 error::invalid_padding. Nothing else passes through `secure::declassify`: for an invalid text,
 where its `=` are stays secret.

 In an alphabet that has no padding (`Alphabet::has_padding` false), `=` is a character that is no
 symbol, @ref error::invalid_character, and the padding faults are the non-zero bits at the end.

 The state is what a stream decoder holds, and is wiped by a secret one and by the one-shot form.

 @tparam Alphabet The alphabet: its symbols, and whether `=` is its padding.
*/
template <class Alphabet>
class base32_reader {
public:
    /**
     A reader at the start of a text.

     @param padded Whether the format writes its padding, which decides what a `=` is.
    */
    explicit constexpr base32_reader(bool padded) noexcept : padded_(padded) {}

    /**
     Whether the format writes its padding, which is public.

     @return Whether a `=` completes the last group.
    */
    [[nodiscard]] constexpr bool padded() const noexcept { return padded_; }

    /**
     The column of the next character in its group of eight: 0 to 7, which is public.

     @return The column.
    */
    [[nodiscard]] constexpr unsigned column() const noexcept { return column_; }

    /**
     Reads a character: accumulates its faults, by masks, and gives the byte its place completes.

     @param character The character, which may be secret.
     @return At the columns that complete a byte (@ref base32_completes_byte), the byte, which is
     no byte of the result when the character is a `=` or the text is invalid; 0 elsewhere.
    */
    [[nodiscard]] std::uint8_t read(char character) noexcept {
        auto const code = static_cast<std::uint8_t>(character);
        std::uint8_t symbol_error = 0;
        unsigned const value = Alphabet::five_bits_of(code, symbol_error);
        // `=` is a padding character only in an alphabet that has one; elsewhere it is a character
        // that is no symbol, as any other.
        unsigned const padding_mask = Alphabet::has_padding ? secure::constant_time::is_equal_mask(
                                                                  unsigned{code}, unsigned{'='})
                                                            : 0U;
        unsigned const not_a_symbol = unsigned{symbol_error} & ~padding_mask;
        auto const padding_in_group = static_cast<unsigned>(state_.padding_in_group);
        // Every character after a group that ended in padding is a fault, and so is a symbol
        // after the `=` of its group.
        auto padding_fault =
            static_cast<unsigned>(state_.pad_seen) | (padding_in_group & ~padding_mask);
        if (!padded_) {
            padding_fault |= padding_mask;
        }
        // A `=` that starts a run: after 2, 4, 5 or 7 symbols alone (a run of 6, 4, 3 or 1), and
        // with the bits pending then zero.
        unsigned const starts_run = padding_mask & ~padding_in_group;
        unsigned const bits_pending =
            ~secure::constant_time::is_zero_mask(unsigned{state_.leftover});
        switch (column_) {
            case 0:
            case 1: padding_fault |= padding_mask; break;
            case 3:
            case 6: padding_fault |= starts_run; break;
            default: padding_fault |= starts_run & bits_pending; break;
        }
        state_.padding_fault = static_cast<std::uint8_t>(state_.padding_fault | padding_fault);
        state_.character_fault = static_cast<std::uint8_t>(state_.character_fault | not_a_symbol);
        std::uint8_t const byte = take(value);
        state_.padding_in_group = static_cast<std::uint8_t>(state_.padding_in_group | padding_mask);
        state_.padding_count =
            static_cast<std::uint8_t>(state_.padding_count + (padding_mask & 1U));
        if (column_ == 0) {
            // The group is whole: its padding, if any, ends the text, and its count is the end's.
            state_.pad_seen = static_cast<std::uint8_t>(state_.pad_seen | state_.padding_in_group);
            state_.last_padding = state_.padding_count;
            state_.padding_in_group = 0;
            state_.padding_count = 0;
        }
        return byte;
    }

    /**
     The verdict over the text read so far, as a text that ends here: @ref error::invalid_character
     when a character was no symbol and no `=`, else @ref error::invalid_length for a length no
     encoding has (not a multiple of 8 with the padding written, a remainder of 1, 3 or 6 without
     it), else @ref error::invalid_padding for a `=` out of its place, a `=` against the option, a
     character after the padding or non-zero bits at the end; for a valid text, how many bytes the
     `=` of its last group drop.

     The faults pass through `secure::declassify` as one value before the one branch: the result's
     success is public, the place of a bad character is not. Then, for a valid text alone, the
     count of `=` passes through it: the result's length, which is public.

     @return The bytes the padding of the last group drops, 0 to 4 (always 0 with the padding
     omitted), or the fault.
    */
    [[nodiscard]] result<std::size_t> verdict() const noexcept {
        // The bits left at the end of a last short group must be zero.
        unsigned const trailing_bits =
            ~secure::constant_time::is_zero_mask(unsigned{state_.leftover});
        unsigned const padding_fault = unsigned{state_.padding_fault} | trailing_bits;
        auto const character_fault = static_cast<unsigned>(state_.character_fault);
        // Bit 0: a bad character. Bit 1: a padding fault, when no character is bad.
        auto faults = static_cast<std::uint8_t>((character_fault & 1U) |
                                                (~character_fault & padding_fault & 2U));
        secure::declassify(faults);
        if ((faults & 1U) != 0) {
            return error::invalid_character;
        }
        bool const no_encoding =
            padded_ ? column_ != 0 : column_ == 1 || column_ == 3 || column_ == 6;
        if (no_encoding) {
            return error::invalid_length;
        }
        if ((faults & 2U) != 0) {
            return error::invalid_padding;
        }
        std::uint8_t padding_count = state_.last_padding;
        secure::declassify(padding_count);
        // A run of 1, 3, 4 or 6 `=` drops 1, 2, 3 or 4 bytes: those of the characters it stands for
        // that hold no bit of a byte.
        return ((std::size_t{padding_count} * base32_group_bytes) + 7) / base32_group_characters;
    }

    /** Wipes the state that may be secret: the bits, the masks and the padding seen. */
    void wipe() noexcept { secure::erase_secret(std::span<secret_state, 1>{&state_, 1}); }

    /** Back to the start of a text; the format's padding stays. */
    constexpr void reset() noexcept {
        column_ = 0;
        state_ = secret_state{};
    }

private:
    /** What the reader holds that may be secret, wiped as one. */
    struct secret_state {
        /** The bits of the group not yet in a byte, as a value of at most seven bits. */
        std::uint8_t leftover = 0;
        /** All ones once a character was no symbol and no `=`. */
        std::uint8_t character_fault = 0;
        /** All ones once a padding fault was found. */
        std::uint8_t padding_fault = 0;
        /** All ones once a group ended in padding: nothing may follow. */
        std::uint8_t pad_seen = 0;
        /** All ones once a `=` was read in this group. */
        std::uint8_t padding_in_group = 0;
        /** The count of `=` read in this group, 0 to 8. */
        std::uint8_t padding_count = 0;
        /** The count of `=` of the last whole group, 0 to 8. */
        std::uint8_t last_padding = 0;
    };

    /**
     Takes the 5 bits of a character into the group: its byte when its place completes one, and
     the bits that stay; the column moves on.

     @param value The five bits.
     @return The byte, 0 when the place completes none.
    */
    std::uint8_t take(unsigned value) noexcept {
        unsigned const bits = (unsigned{state_.leftover} << 5U) | value;
        std::uint8_t byte = 0;
        switch (column_) {
            case 0:
            case 2:
            case 5: state_.leftover = static_cast<std::uint8_t>(bits); break;
            case 1:
                byte = static_cast<std::uint8_t>(bits >> 2U);
                state_.leftover = static_cast<std::uint8_t>(bits & 3U);
                break;
            case 3:
                byte = static_cast<std::uint8_t>(bits >> 4U);
                state_.leftover = static_cast<std::uint8_t>(bits & 15U);
                break;
            case 4:
                byte = static_cast<std::uint8_t>(bits >> 1U);
                state_.leftover = static_cast<std::uint8_t>(bits & 1U);
                break;
            case 6:
                byte = static_cast<std::uint8_t>(bits >> 3U);
                state_.leftover = static_cast<std::uint8_t>(bits & 7U);
                break;
            default:
                byte = static_cast<std::uint8_t>(bits);
                state_.leftover = 0;
                break;
        }
        column_ = (column_ + 1) % base32_group_characters;
        return byte;
    }

    /** Whether the format writes its padding. */
    bool padded_;
    /** The column of the next character in its group: 0 to 7, public. */
    unsigned column_ = 0;
    /** The bits, the masks and the padding seen. */
    secret_state state_{};
};

}  // namespace webcpp::codecs::detail

#endif  // WEBCPP_CODECS_DETAIL_FORMATS_BASE32_HPP
