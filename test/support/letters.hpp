// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// letters, a format of the tests' own: every byte is written as two letters `a` to `p`, its high
// half then its low half, so that the contract is proven before any real format exists. Its codec
// is the six functions of D3 and nothing else; it is not constant time.

#ifndef WEBCPP_CODECS_TEST_SUPPORT_LETTERS_HPP
#define WEBCPP_CODECS_TEST_SUPPORT_LETTERS_HPP

#include <webcpp/codecs.hpp>

#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>

namespace webcpp::codecs::test {

/** The type of the format letters. */
struct letters_t {
    /** The format's name. */
    static constexpr std::string_view name = "letters";
};

/** The format letters: byte `b` as `'a' + (b >> 4)` then `'a' + (b & 15)`. */
inline constexpr letters_t letters{};

}  // namespace webcpp::codecs::test

namespace webcpp::codecs {

/** The codec of letters. */
template <>
struct codec<test::letters_t> {
    /** letters branches on its data. */
    static constexpr bool constant_time = false;

    /** Two letters a byte, saturated at `SIZE_MAX`. */
    static constexpr std::size_t max_encoded_size(std::size_t input_size) noexcept {
        return detail::saturating_multiply(input_size, 2);
    }

    /** One byte every two letters. */
    static constexpr std::size_t max_decoded_size(std::size_t text_size) noexcept {
        return text_size / 2;
    }

    /** Two letters a byte. */
    static constexpr std::size_t encoded_size(test::letters_t const& /*format*/,
                                              std::span<std::uint8_t const> input_bytes) noexcept {
        return max_encoded_size(input_bytes.size());
    }

    /**
     The bytes of a text: `invalid_character` for a character outside `a` to `p`, else
     `invalid_length` for an odd length (the lowest value wins, B23).
    */
    static result<std::size_t> decoded_size(test::letters_t const& /*format*/,
                                            std::string_view text_characters) noexcept {
        for (char const text_character : text_characters) {
            // Read as an unsigned byte first: a signed char from 0x80 up is negative.
            auto const character_value = static_cast<std::uint8_t>(text_character);
            if (character_value < static_cast<std::uint8_t>('a') ||
                character_value > static_cast<std::uint8_t>('p')) {
                return error::invalid_character;
            }
        }
        if (text_characters.size() % 2 != 0) {
            return error::invalid_length;
        }
        return text_characters.size() / 2;
    }

    /** Writes two letters a byte into `output_characters`, which must hold them. */
    static result<std::size_t> encode(test::letters_t const& format_value,
                                      std::span<std::uint8_t const> input_bytes,
                                      std::span<char> output_characters) noexcept {
        std::size_t const written_size = encoded_size(format_value, input_bytes);
        if (output_characters.size() < written_size) {
            return error::output_too_small;
        }
        std::size_t character_index = 0;
        for (std::uint8_t const input_byte : input_bytes) {
            output_characters[character_index] = static_cast<char>('a' + (input_byte >> 4U));
            output_characters[character_index + 1] = static_cast<char>('a' + (input_byte & 15U));
            character_index += 2;
        }
        return written_size;
    }

    /**
     Writes the bytes of a valid text into `output_bytes`, which must hold them; refuses the text
     as `decoded_size` does, writing nothing. The output may be the text's own storage: byte `i`
     is written after letters `2i` and `2i + 1` are read.
    */
    static result<std::size_t> decode(test::letters_t const& format_value,
                                      std::string_view text_characters,
                                      std::span<std::uint8_t> output_bytes) noexcept {
        result<std::size_t> const decoded_count = decoded_size(format_value, text_characters);
        if (!decoded_count) {
            return decoded_count;
        }
        // Read unchecked: the error was returned above.
        std::size_t const byte_count = decoded_count.unsafe_value();
        if (output_bytes.size() < byte_count) {
            return error::output_too_small;
        }
        for (std::size_t byte_index = 0; byte_index < byte_count; ++byte_index) {
            auto const high_half = static_cast<unsigned>(text_characters[2 * byte_index] - 'a');
            auto const low_half =
                static_cast<unsigned>(text_characters[(2 * byte_index) + 1] - 'a');
            output_bytes[byte_index] = static_cast<std::uint8_t>((high_half << 4U) | low_half);
        }
        return byte_count;
    }
};

}  // namespace webcpp::codecs

#endif  // WEBCPP_CODECS_TEST_SUPPORT_LETTERS_HPP
