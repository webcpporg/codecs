// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// shrinking, a format of the tests' own that breaks the contract's exactness on purpose: its
// `encoded_size` and `decoded_size` report one more than its `encode` and `decode` write (and
// return), so that a test sees that a result holds the count the format wrote, not the size it was
// asked for. Its bytes are letters', two letters a byte, `a` to `p`.

#ifndef WEBCPP_CODECS_TEST_SUPPORT_SHRINKING_HPP
#define WEBCPP_CODECS_TEST_SUPPORT_SHRINKING_HPP

#include <webcpp/codecs.hpp>

#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>

namespace webcpp::codecs::test {

/** The type of the format shrinking. */
struct shrinking_t {
    /** The format's name. */
    static constexpr std::string_view name = "shrinking";
};

/** The format shrinking. */
inline constexpr shrinking_t shrinking{};

}  // namespace webcpp::codecs::test

namespace webcpp::codecs {

/** The codec of shrinking: sizes one past what the functions write. */
template <>
struct codec<test::shrinking_t> {
    /** Not constant time. */
    static constexpr bool constant_time = false;

    /** Two letters a byte, and one more. */
    static constexpr std::size_t max_encoded_size(std::size_t input_size) noexcept {
        return detail::saturating_add(detail::saturating_multiply(input_size, 2), 1);
    }

    /** One byte every two letters, and one more. */
    static constexpr std::size_t max_decoded_size(std::size_t text_size) noexcept {
        return detail::saturating_add(text_size / 2, 1);
    }

    /** The bound itself: one more than `encode` writes. */
    static constexpr std::size_t encoded_size(test::shrinking_t const& /*format*/,
                                              std::span<std::uint8_t const> input_bytes) noexcept {
        return max_encoded_size(input_bytes.size());
    }

    /** One more than `decode` writes; the text is not checked. */
    static result<std::size_t> decoded_size(test::shrinking_t const& /*format*/,
                                            std::string_view text_characters) noexcept {
        return max_decoded_size(text_characters.size());
    }

    /** Writes two letters a byte, returns that count. */
    static result<std::size_t> encode(test::shrinking_t const& /*format*/,
                                      std::span<std::uint8_t const> input_bytes,
                                      std::span<char> output_characters) noexcept {
        std::size_t character_index = 0;
        for (std::uint8_t const input_byte : input_bytes) {
            output_characters[character_index] = static_cast<char>('a' + (input_byte >> 4U));
            output_characters[character_index + 1] = static_cast<char>('a' + (input_byte & 15U));
            character_index += 2;
        }
        return character_index;
    }

    /** Writes a byte every two letters, returns that count. */
    static result<std::size_t> decode(test::shrinking_t const& /*format*/,
                                      std::string_view text_characters,
                                      std::span<std::uint8_t> output_bytes) noexcept {
        std::size_t const byte_count = text_characters.size() / 2;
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

#endif  // WEBCPP_CODECS_TEST_SUPPORT_SHRINKING_HPP
