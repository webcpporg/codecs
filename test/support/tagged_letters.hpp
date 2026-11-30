// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// tagged_letters, a format of the tests' own whose arithmetic differs when the operation is secret,
// as base58's does (ruling R7): its codec is letters' six functions, and it also offers the
// overloads of encoded_size, decoded_size, encode and decode that take detail::secret_tag first,
// which the core calls in a secret operation. Each overload counts its calls in tagged_calls and
// then converts as letters does, so that a test sees which arithmetic an operation ran.

#ifndef WEBCPP_CODECS_TEST_SUPPORT_TAGGED_LETTERS_HPP
#define WEBCPP_CODECS_TEST_SUPPORT_TAGGED_LETTERS_HPP

#include "letters.hpp"

#include <webcpp/codecs.hpp>

#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>

namespace webcpp::codecs::test {

/** The type of the format tagged_letters. */
struct tagged_letters_t {
    /** The format's name. */
    static constexpr std::string_view name = "tagged letters";
};

/** The format tagged_letters: letters, with the overloads of a secret operation. */
inline constexpr tagged_letters_t tagged_letters{};

/** The calls of the overloads that take `detail::secret_tag`, since the last `reset`. */
struct tagged_call_counts {
    /** The calls of `encoded_size`. */
    std::size_t encoded_size = 0;
    /** The calls of `decoded_size`. */
    std::size_t decoded_size = 0;
    /** The calls of `encode`. */
    std::size_t encode = 0;
    /** The calls of `decode`. */
    std::size_t decode = 0;

    /** Forgets the calls so far. */
    void reset() noexcept { *this = tagged_call_counts{}; }

    /** Every call. */
    [[nodiscard]] std::size_t total() const noexcept {
        return encoded_size + decoded_size + encode + decode;
    }
};

/** The calls of the secret overloads. */
// NOLINTNEXTLINE(cppcoreguidelines-avoid-non-const-global-variables): the test's record
inline tagged_call_counts tagged_calls;

}  // namespace webcpp::codecs::test

namespace webcpp::codecs {

/** The codec of tagged_letters: letters', and the overloads of a secret operation. */
template <>
struct codec<test::tagged_letters_t> {
    /** letters branches on its data. */
    static constexpr bool constant_time = false;

    /** The letters of `input_size` bytes. */
    static constexpr std::size_t max_encoded_size(std::size_t input_size) noexcept {
        return codec<test::letters_t>::max_encoded_size(input_size);
    }

    /** The bytes of `text_size` letters. */
    static constexpr std::size_t max_decoded_size(std::size_t text_size) noexcept {
        return codec<test::letters_t>::max_decoded_size(text_size);
    }

    /** The letters of `input_bytes`. */
    static constexpr std::size_t encoded_size(test::tagged_letters_t const& /*format*/,
                                              std::span<std::uint8_t const> input_bytes) noexcept {
        return codec<test::letters_t>::encoded_size(test::letters, input_bytes);
    }

    /** The bytes of `text_characters`, as letters checks them. */
    static result<std::size_t> decoded_size(test::tagged_letters_t const& /*format*/,
                                            std::string_view text_characters) noexcept {
        return codec<test::letters_t>::decoded_size(test::letters, text_characters);
    }

    /** Writes the letters of `input_bytes`. */
    static result<std::size_t> encode(test::tagged_letters_t const& /*format*/,
                                      std::span<std::uint8_t const> input_bytes,
                                      std::span<char> output_characters) noexcept {
        return codec<test::letters_t>::encode(test::letters, input_bytes, output_characters);
    }

    /** Writes the bytes of `text_characters`. */
    static result<std::size_t> decode(test::tagged_letters_t const& /*format*/,
                                      std::string_view text_characters,
                                      std::span<std::uint8_t> output_bytes) noexcept {
        return codec<test::letters_t>::decode(test::letters, text_characters, output_bytes);
    }

    /** The secret operation's `encoded_size`: counted, then letters'. */
    static std::size_t encoded_size(detail::secret_tag /*secret*/,
                                    test::tagged_letters_t const& format_value,
                                    std::span<std::uint8_t const> input_bytes) noexcept {
        ++test::tagged_calls.encoded_size;
        return encoded_size(format_value, input_bytes);
    }

    /** The secret operation's `decoded_size`: counted, then letters'. */
    static result<std::size_t> decoded_size(detail::secret_tag /*secret*/,
                                            test::tagged_letters_t const& format_value,
                                            std::string_view text_characters) noexcept {
        ++test::tagged_calls.decoded_size;
        return decoded_size(format_value, text_characters);
    }

    /** The secret operation's `encode`: counted, then letters'. */
    static result<std::size_t> encode(detail::secret_tag /*secret*/,
                                      test::tagged_letters_t const& format_value,
                                      std::span<std::uint8_t const> input_bytes,
                                      std::span<char> output_characters) noexcept {
        ++test::tagged_calls.encode;
        return encode(format_value, input_bytes, output_characters);
    }

    /** The secret operation's `decode`: counted, then letters'. */
    static result<std::size_t> decode(detail::secret_tag /*secret*/,
                                      test::tagged_letters_t const& format_value,
                                      std::string_view text_characters,
                                      std::span<std::uint8_t> output_bytes) noexcept {
        ++test::tagged_calls.decode;
        return decode(format_value, text_characters, output_bytes);
    }
};

}  // namespace webcpp::codecs

#endif  // WEBCPP_CODECS_TEST_SUPPORT_TAGGED_LETTERS_HPP
