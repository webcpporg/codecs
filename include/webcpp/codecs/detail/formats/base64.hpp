// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

/**
 The arithmetic of base64 and base64url, which their codec and stream codec share
 (`<webcpp/codecs/base64.hpp>`) and which the armor reuses (`base64_arithmetic`): a 6-bit value to
 its symbol and a symbol to its 6-bit value by webcpp::secure's constant-time blocks, with no table
 indexed by a data byte and no branch on one, the 3-byte group to its 4 symbols, and the decoder's
 state machine, one character at a time, whose verdict is accumulated over the whole text and passes
 through `secure::declassify` before its one branch (D12). libsodium's `sodium_bin2base64` and
 `sodium_base642bin` are the reference for the method, written here over secure's masks.

 The two alphabets differ in their last two symbols alone, so that one template, by a flag, is the
 implementation of both formats (RFC 4648's section 4 and section 5).
*/
#ifndef WEBCPP_CODECS_DETAIL_FORMATS_BASE64_HPP
#define WEBCPP_CODECS_DETAIL_FORMATS_BASE64_HPP

#include <webcpp/codecs/config.hpp>

#include <webcpp/codecs/detail/core/error.hpp>
#include <webcpp/secure/constant_time.hpp>
#include <webcpp/secure/declassify.hpp>
#include <webcpp/secure/erase_secret.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <optional>
#include <span>

namespace webcpp::codecs::detail::base64_arithmetic {

/**
 The symbol of a 6-bit value: `A` to `Z` for 0 to 25, `a` to `z` for 26 to 51, `0` to `9` for 52 to
 61, then `+` and `/` (`-` and `_` for the URL alphabet), chosen by masks with no table and no
 branch.

 @tparam Url Whether the alphabet is the URL one of RFC 4648 section 5.
 @param six_bits A value of 0 to 63, which may be secret; a value above 63 gives the symbol `\0`.
 @return The symbol.
*/
template <bool Url>
[[nodiscard]] constexpr std::uint8_t symbol_of(std::uint8_t six_bits) noexcept {
    // In unsigned, a mask word of secure's that no promotion turns signed.
    auto const value = static_cast<unsigned>(six_bits);
    auto const upper_mask = secure::constant_time::is_less_mask(value, 26U);
    auto const lower_mask = secure::constant_time::is_in_range_mask(value, 26U, 51U);
    auto const digit_mask = secure::constant_time::is_in_range_mask(value, 52U, 61U);
    auto const sixty_two_mask = secure::constant_time::is_equal_mask(value, 62U);
    auto const sixty_three_mask = secure::constant_time::is_equal_mask(value, 63U);
    constexpr unsigned sixty_two_symbol = Url ? unsigned{'-'} : unsigned{'+'};
    constexpr unsigned sixty_three_symbol = Url ? unsigned{'_'} : unsigned{'/'};
    // A symbol whose mask is clear contributes nothing, whatever the wrapped sum it was given.
    unsigned const symbol =
        (upper_mask & (unsigned{'A'} + value)) | (lower_mask & (unsigned{'a'} - 26U + value)) |
        (digit_mask & (unsigned{'0'} - 52U + value)) | (sixty_two_mask & sixty_two_symbol) |
        (sixty_three_mask & sixty_three_symbol);
    return static_cast<std::uint8_t>(symbol);
}

/**
 The 6-bit value of a symbol, and a mask of whether it is no symbol of the alphabet, by masks over
 its byte value with no table and no branch. The byte is read as unsigned first, so that a `char`
 from 0x80 up, negative where `char` is signed, lands in no range. `=` is no symbol here: the
 padding is the format's to read.

 @tparam Url Whether the alphabet is the URL one of RFC 4648 section 5.
 @param symbol The byte of the character, which may be secret.
 @param error_mask Set to all ones when `symbol` is no symbol of the alphabet; left as it was
 otherwise.
 @return The value, 0 for a byte that is no symbol.
*/
template <bool Url>
[[nodiscard]] constexpr std::uint8_t six_bits_of(std::uint8_t symbol,
                                                 std::uint8_t& error_mask) noexcept {
    auto const code = static_cast<unsigned>(symbol);
    auto const upper_mask =
        secure::constant_time::is_in_range_mask(code, unsigned{'A'}, unsigned{'Z'});
    auto const lower_mask =
        secure::constant_time::is_in_range_mask(code, unsigned{'a'}, unsigned{'z'});
    auto const digit_mask =
        secure::constant_time::is_in_range_mask(code, unsigned{'0'}, unsigned{'9'});
    auto const sixty_two_mask =
        secure::constant_time::is_equal_mask(code, Url ? unsigned{'-'} : unsigned{'+'});
    auto const sixty_three_mask =
        secure::constant_time::is_equal_mask(code, Url ? unsigned{'_'} : unsigned{'/'});
    unsigned const value = (upper_mask & (code - unsigned{'A'})) |
                           (lower_mask & (code - unsigned{'a'} + 26U)) |
                           (digit_mask & (code - unsigned{'0'} + 52U)) | (sixty_two_mask & 62U) |
                           (sixty_three_mask & 63U);
    unsigned const symbol_mask =
        upper_mask | lower_mask | digit_mask | sixty_two_mask | sixty_three_mask;
    error_mask = static_cast<std::uint8_t>(error_mask | static_cast<std::uint8_t>(~symbol_mask));
    return static_cast<std::uint8_t>(value);
}

}  // namespace webcpp::codecs::detail::base64_arithmetic

namespace webcpp::codecs::detail {

/** The padding character of RFC 4648 section 3.2. */
inline constexpr char base64_padding_character = '=';

/**
 The symbols of a group of one to three bytes: the bytes' bits taken six at a time, the last
 group's missing bits zero, written as `group_bytes.size() + 1` symbols at the start of
 `symbols`.

 @tparam Url Whether the alphabet is the URL one.
 @param group_bytes One to three bytes, which may be secret; their count is public.
 @param symbols The four characters of a full group; the ones past the count are left as they were.
 @return The symbols written: 2, 3 or 4.
*/
template <bool Url>
constexpr std::size_t base64_group_symbols(std::span<std::uint8_t const> group_bytes,
                                           std::span<char, 4> symbols) noexcept {
    unsigned const first_byte = group_bytes[0];
    unsigned const second_byte = group_bytes.size() > 1 ? unsigned{group_bytes[1]} : 0U;
    unsigned const third_byte = group_bytes.size() > 2 ? unsigned{group_bytes[2]} : 0U;
    auto const symbol_at = [](unsigned six_bits) {
        return static_cast<char>(
            base64_arithmetic::symbol_of<Url>(static_cast<std::uint8_t>(six_bits)));
    };
    symbols[0] = symbol_at(first_byte >> 2U);
    symbols[1] = symbol_at(((first_byte & 3U) << 4U) | (second_byte >> 4U));
    if (group_bytes.size() > 1) {
        symbols[2] = symbol_at(((second_byte & 15U) << 2U) | (third_byte >> 6U));
    }
    if (group_bytes.size() > 2) {
        symbols[3] = symbol_at(third_byte & 63U);
    }
    return group_bytes.size() + 1;
}

/**
 The characters of the last group of one or two bytes, its padding `=` written when the format
 writes it.

 @tparam Url Whether the alphabet is the URL one.
 @param group_bytes One or two bytes, which may be secret.
 @param padded Whether the padding is written, which is public.
 @param characters The four characters of a full group.
 @return The characters of the group: 4 when padded, else 2 or 3.
*/
template <bool Url>
constexpr std::size_t base64_last_group(std::span<std::uint8_t const> group_bytes, bool padded,
                                        std::span<char, 4> characters) noexcept {
    std::size_t const symbol_count = base64_group_symbols<Url>(group_bytes, characters);
    if (!padded) {
        return symbol_count;
    }
    for (std::size_t index = symbol_count; index < 4; ++index) {
        characters[index] = base64_padding_character;
    }
    return 4;
}

/**
 Writes the text of `input_bytes`: four characters for each group of three bytes, then the last
 group of one or two bytes as @ref base64_last_group gives it.

 @tparam Url Whether the alphabet is the URL one.
 @param input_bytes The bytes, which may be secret.
 @param output_characters The text, exactly as many characters as the format writes for the bytes.
 @param padded Whether the padding is written.
*/
template <bool Url>
constexpr void base64_encode_bytes(std::span<std::uint8_t const> input_bytes,
                                   std::span<char> output_characters, bool padded) noexcept {
    std::size_t byte_index = 0;
    std::size_t character_index = 0;
    for (; input_bytes.size() - byte_index >= 3; byte_index += 3, character_index += 4) {
        static_cast<void>(base64_group_symbols<Url>(
            input_bytes.subspan(byte_index, 3),
            output_characters.subspan(character_index).template first<4>()));
    }
    if (std::size_t const rest = input_bytes.size() - byte_index; rest != 0) {
        std::array<char, 4> last{};
        std::size_t const last_count =
            base64_last_group<Url>(input_bytes.subspan(byte_index), padded, last);
        for (std::size_t index = 0; index < last_count; ++index) {
            output_characters[character_index + index] = last[index];
        }
    }
}

/**
 The exact size of the text of `byte_count` bytes: four characters a group of three bytes, and the
 last group of one or two bytes completed to four with the padding, or as short as its bytes make
 it without.

 @param byte_count The bytes.
 @param padded Whether the padding is written.
 @return The characters, `SIZE_MAX` when they do not fit in `std::size_t`.
*/
[[nodiscard]] constexpr std::size_t base64_text_size(std::size_t byte_count, bool padded) noexcept {
    constexpr std::size_t size_maximum = std::numeric_limits<std::size_t>::max();
    std::size_t const whole_groups = byte_count / 3;
    std::size_t const rest = byte_count % 3;
    std::size_t last_group = 0;
    if (rest != 0) {
        last_group = padded ? 4 : rest + 1;
    }
    if (whole_groups > (size_maximum - last_group) / 4) {
        return size_maximum;
    }
    return (whole_groups * 4) + last_group;
}

/**
 A bound on the text of `byte_count` bytes over both options: the padded size, which is at least
 the unpadded one.

 @param byte_count The bytes.
 @return The characters, `SIZE_MAX` when they do not fit in `std::size_t`.
*/
[[nodiscard]] constexpr std::size_t base64_max_text_size(std::size_t byte_count) noexcept {
    return base64_text_size(byte_count, true);
}

/**
 A bound on the bytes of `character_count` characters over both options: three bytes a group of
 four characters, and of the characters of a last short group (2 or 3) one byte and two.

 @param character_count The characters.
 @return The bytes, which never wrap.
*/
[[nodiscard]] constexpr std::size_t base64_max_byte_size(std::size_t character_count) noexcept {
    return (character_count / 4 * 3) + ((character_count % 4) * 3 / 4);
}

/**
 The decoder's state machine, one character at a time, for the alphabet of `Url` and the format's
 padding, written or omitted.

 Each character is read by masks alone. A byte is delivered as soon as its two characters are in:
 the second of a group gives the first byte, the third the second and the fourth the third, so that
 a stream never holds more than the bits of a group. A character that is no symbol and no `=`
 accumulates into a mask of invalid characters; a `=` that is not where the padding is, a character
 after the padding, and non-zero bits at the end of the last group accumulate into a mask of
 padding faults. Neither is branched on before @ref verdict, which gives the fault of the lowest
 value of @ref error over the whole text (B23): @ref error::invalid_character, then
 @ref error::invalid_length, then @ref error::invalid_padding. Whether a character delivers a
 byte is the one thing a character decides in the open: the count of the bytes is the result's
 length, which is public, and it passes through `secure::declassify`. The column of a character in
 its group is public, being its place in a text of a public length.

 The state is what a stream decoder holds, and is wiped by a secret one.

 @tparam Url Whether the alphabet is the URL one.
*/
template <bool Url>
class base64_reader {
public:
    /** What a character delivered. */
    struct reading {
        /** Whether the character completes a byte. */
        bool delivers;
        /** The byte, when it does. */
        std::uint8_t byte;
    };

    /**
     A reader at the start of a text.

     @param padded Whether the format writes its padding, which decides what a `=` is.
    */
    explicit constexpr base64_reader(bool padded) noexcept : padded_(padded) {}

    /**
     The column of the next character in its group of four: 0 to 3, which is public.

     @return The column.
    */
    [[nodiscard]] constexpr unsigned column() const noexcept { return column_; }

    /**
     Reads a character: accumulates its faults and delivers a byte when it completes one.

     @param character The character, which may be secret.
     @return The byte it completes, if any.
    */
    [[nodiscard]] reading read(char character) noexcept {
        auto const code = static_cast<std::uint8_t>(character);
        std::uint8_t symbol_error = 0;
        unsigned const value = base64_arithmetic::six_bits_of<Url>(code, symbol_error);
        unsigned const padding_mask =
            secure::constant_time::is_equal_mask(unsigned{code}, unsigned{'='});
        unsigned const not_a_symbol = unsigned{symbol_error} & ~padding_mask;
        // Every character after a group that ended in padding is a fault.
        auto padding_fault = static_cast<unsigned>(pad_seen_);
        if (!padded_) {
            padding_fault |= padding_mask;
        }
        reading outcome{.delivers = false, .byte = 0};
        switch (column_) {
            case 0: outcome = read_first(value, padding_mask, padding_fault); break;
            case 1: outcome = read_second(value, padding_mask, padding_fault); break;
            case 2: outcome = read_third(value, padding_mask, padding_fault); break;
            default: outcome = read_fourth(value, padding_mask, padding_fault); break;
        }
        character_fault_ = static_cast<std::uint8_t>(character_fault_ | not_a_symbol);
        return outcome;
    }

    /**
     The verdict over the text read so far, as a text that ends here: @ref error::invalid_character
     when a character was no symbol and no `=`, else @ref error::invalid_length for a length no
     encoding has (not a multiple of 4 with the padding written, 4k + 1 without it), else
     @ref error::invalid_padding for a `=` out of its place, a `=` against the option, a
     character after the padding or non-zero bits at the end.

     The faults pass through `secure::declassify` as one value before the one branch: the result's
     success is public, the place of a bad character is not.

     @return The fault, or `std::nullopt` for a valid text.
    */
    [[nodiscard]] std::optional<error> verdict() const noexcept {
        // The bits left at the end of a last short group must be zero.
        unsigned const trailing_bits = ~secure::constant_time::is_zero_mask(unsigned{leftover_});
        unsigned const padding_fault = unsigned{padding_fault_} | trailing_bits;
        auto const character_fault = static_cast<unsigned>(character_fault_);
        // Bit 0: a bad character. Bit 1: a padding fault, when no character is bad.
        auto faults = static_cast<std::uint8_t>((character_fault & 1U) |
                                                (~character_fault & padding_fault & 2U));
        secure::declassify(faults);
        if ((faults & 1U) != 0) {
            return error::invalid_character;
        }
        if (padded_ ? column_ != 0 : column_ == 1) {
            return error::invalid_length;
        }
        if ((faults & 2U) != 0) {
            return error::invalid_padding;
        }
        return std::nullopt;
    }

    /** Wipes the state a secret stream holds: the bits, the masks and the padding seen. */
    void wipe() noexcept {
        secure::erase_secret(std::span<std::uint8_t, 1>{&leftover_, 1});
        secure::erase_secret(std::span<std::uint8_t, 1>{&character_fault_, 1});
        secure::erase_secret(std::span<std::uint8_t, 1>{&padding_fault_, 1});
        secure::erase_secret(std::span<std::uint8_t, 1>{&pad_seen_, 1});
        secure::erase_secret(std::span<std::uint8_t, 1>{&padding_at_third_, 1});
    }

    /** Back to the start of a text; the format's padding stays. */
    constexpr void reset() noexcept {
        column_ = 0;
        leftover_ = 0;
        character_fault_ = 0;
        padding_fault_ = 0;
        pad_seen_ = 0;
        padding_at_third_ = 0;
    }

private:
    /** Whether a mask, all ones or zero, is set, passed to `secure::declassify` first. */
    [[nodiscard]] static bool is_set_in_the_open(unsigned mask) noexcept {
        auto flag = static_cast<std::uint8_t>(mask & 1U);
        secure::declassify(flag);
        return flag != 0;
    }

    /** Accumulates a mask of padding faults. */
    void add_padding_fault(unsigned padding_fault) noexcept {
        padding_fault_ = static_cast<std::uint8_t>(padding_fault_ | padding_fault);
    }

    /** The first character of a group: six bits, no byte; a `=` here is a fault. */
    reading read_first(unsigned value, unsigned padding_mask, unsigned padding_fault) noexcept {
        add_padding_fault(padding_fault | padding_mask);
        leftover_ = static_cast<std::uint8_t>(value);
        column_ = 1;
        return reading{.delivers = false, .byte = 0};
    }

    /** The second: the group's first byte, four bits left; a `=` here is a fault. */
    reading read_second(unsigned value, unsigned padding_mask, unsigned padding_fault) noexcept {
        add_padding_fault(padding_fault | padding_mask);
        unsigned const bits = (unsigned{leftover_} << 6U) | value;
        leftover_ = static_cast<std::uint8_t>(bits & 15U);
        column_ = 2;
        return reading{.delivers = true, .byte = static_cast<std::uint8_t>(bits >> 4U)};
    }

    /**
     The third: the second byte, two bits left; or a `=`, which ends the group, whose four bits
     left must be zero.
    */
    reading read_third(unsigned value, unsigned padding_mask, unsigned padding_fault) noexcept {
        unsigned const four_bits_left = ~secure::constant_time::is_zero_mask(unsigned{leftover_});
        add_padding_fault(padding_fault | (padding_mask & four_bits_left));
        padding_at_third_ = static_cast<std::uint8_t>(padding_mask);
        unsigned const bits = (unsigned{leftover_} << 6U) | value;
        // A padding character leaves the bits as they were: they were checked above.
        leftover_ = static_cast<std::uint8_t>(
            secure::constant_time::select(padding_mask, unsigned{leftover_}, bits & 3U));
        column_ = 3;
        return reading{
            .delivers = !is_set_in_the_open(padding_mask),
            .byte = static_cast<std::uint8_t>(bits >> 2U),
        };
    }

    /**
     The fourth: the third byte; or a `=`, which ends the group: after a symbol its two bits left
     must be zero, after a `=` there is nothing left. A symbol after a `=` is a fault.
    */
    reading read_fourth(unsigned value, unsigned padding_mask, unsigned padding_fault) noexcept {
        auto const padded_third = static_cast<unsigned>(padding_at_third_);
        unsigned const two_bits_left = ~secure::constant_time::is_zero_mask(unsigned{leftover_});
        add_padding_fault(padding_fault | (padding_mask & ~padded_third & two_bits_left) |
                          (padded_third & ~padding_mask));
        unsigned const bits = (unsigned{leftover_} << 6U) | value;
        bool const delivers = !is_set_in_the_open(padding_mask | padded_third);
        pad_seen_ = static_cast<std::uint8_t>(pad_seen_ | padding_mask | padded_third);
        padding_at_third_ = 0;
        leftover_ = 0;
        column_ = 0;
        return reading{.delivers = delivers, .byte = static_cast<std::uint8_t>(bits)};
    }

    /** Whether the format writes its padding. */
    bool padded_;
    /** The column of the next character in its group: 0 to 3, public. */
    unsigned column_ = 0;
    /** The bits of the group not yet in a byte: six after the first character, then four, two. */
    std::uint8_t leftover_ = 0;
    /** All ones once a character was no symbol and no `=`. */
    std::uint8_t character_fault_ = 0;
    /** All ones once a padding fault was found. */
    std::uint8_t padding_fault_ = 0;
    /** All ones once a group ended in padding: nothing may follow. */
    std::uint8_t pad_seen_ = 0;
    /** All ones when the third character of this group was a `=`. */
    std::uint8_t padding_at_third_ = 0;
};

}  // namespace webcpp::codecs::detail

#endif  // WEBCPP_CODECS_DETAIL_FORMATS_BASE64_HPP
