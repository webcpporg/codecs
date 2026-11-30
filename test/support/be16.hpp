// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// be16, a format of the tests' own for a typed value: a `number` is written as two bytes, big
// endian, by a value codec of bytes that states its bound, so that the default result is a fixed
// one. Decoding any other length is invalid_length. A `hex_number` is written as four hexadecimal
// digits by a value codec of text that states no bound, so that the default result is a string.
// A `failing_number` and a `bounded_failing_number` write their two bytes and then fail, the
// second with a stated bound. write_be16 and read_be16 are the two bytes every value codec of
// sixteen bits in the tests writes and reads.

#ifndef WEBCPP_CODECS_TEST_SUPPORT_BE16_HPP
#define WEBCPP_CODECS_TEST_SUPPORT_BE16_HPP

#include <webcpp/codecs.hpp>

#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>

namespace webcpp::codecs::test {

/** The type of the format be16. */
struct be16_t {
    /** The format's name. */
    static constexpr std::string_view name = "be16";
};

/** The format be16. */
inline constexpr be16_t be16{};

/** A value of be16: sixteen bits. */
struct number {
    /** The bits. */
    std::uint16_t value;

    /** Equal when the bits are. */
    bool operator==(number const&) const = default;
};

/** A value of be16 that is text: sixteen bits, as four lowercase hexadecimal digits. */
struct hex_number {
    /** The bits. */
    std::uint16_t value;

    /** Equal when the bits are. */
    bool operator==(hex_number const&) const = default;
};

/** A value of be16 whose encoding fails after its size is known: checksum_mismatch. */
struct failing_number {
    /** The bits. */
    std::uint16_t value;
};

/** A failing_number whose value codec states its bound, so that its result is a fixed one. */
struct bounded_failing_number {
    /** The bits. */
    std::uint16_t value;
};

/** Writes `bits` into the two bytes of `output_bytes`, the high byte first, and returns 2. */
inline std::size_t write_be16(std::uint16_t bits, std::span<std::uint8_t> output_bytes) noexcept {
    output_bytes[0] = static_cast<std::uint8_t>(bits >> 8U);
    output_bytes[1] = static_cast<std::uint8_t>(bits & 0xffU);
    return 2;
}

/** The sixteen bits of the two bytes of `input_bytes`, the high byte first. */
inline std::uint16_t read_be16(std::span<std::uint8_t const> input_bytes) noexcept {
    unsigned const bits = (static_cast<unsigned>(input_bytes[0]) << 8U) | input_bytes[1];
    return static_cast<std::uint16_t>(bits);
}

}  // namespace webcpp::codecs::test

namespace webcpp::codecs {

/** The value codec of be16 for a `number`. */
template <>
struct value_codec<test::be16_t, test::number> {
    /** Bytes. */
    static constexpr output_kind output = output_kind::bytes;
    /** Two bytes, always. */
    static constexpr std::size_t max_encoded_size = 2;

    /** Two bytes. */
    static std::size_t encoded_size(test::be16_t const& /*format*/,
                                    test::number const& /*held_value*/) noexcept {
        return 2;
    }

    /** Writes the high byte then the low byte into `output_bytes`, which must hold them. */
    static result<std::size_t> encode(test::be16_t const& /*format*/,
                                      test::number const& held_value,
                                      std::span<std::uint8_t> output_bytes) noexcept {
        if (output_bytes.size() < 2) {
            return error::output_too_small;
        }
        return test::write_be16(held_value.value, output_bytes);
    }

    /** Reads two bytes, big endian; any other length is invalid_length. */
    static result<test::number> decode(test::be16_t const& /*format*/,
                                       std::span<std::uint8_t const> input_bytes) noexcept {
        if (input_bytes.size() != 2) {
            return error::invalid_length;
        }
        return test::number{test::read_be16(input_bytes)};
    }
};

/** The value codec of be16 for a `failing_number`: two bytes, written, then a failure. */
template <>
struct value_codec<test::be16_t, test::failing_number> {
    /** Bytes. */
    static constexpr output_kind output = output_kind::bytes;

    /** Two bytes. */
    static std::size_t encoded_size(test::be16_t const& /*format*/,
                                    test::failing_number const& /*held_value*/) noexcept {
        return 2;
    }

    /** Writes the two bytes of its own, then reports checksum_mismatch. */
    static result<std::size_t> encode(test::be16_t const& /*format*/,
                                      test::failing_number const& held_value,
                                      std::span<std::uint8_t> output_bytes) noexcept {
        static_cast<void>(test::write_be16(held_value.value, output_bytes));
        return error::checksum_mismatch;
    }
};

/** The value codec of be16 for a `bounded_failing_number`: as failing_number's, with a bound. */
template <>
struct value_codec<test::be16_t, test::bounded_failing_number> {
    /** Bytes. */
    static constexpr output_kind output = output_kind::bytes;
    /** Two bytes, always. */
    static constexpr std::size_t max_encoded_size = 2;

    /** Two bytes. */
    static std::size_t encoded_size(test::be16_t const& /*format*/,
                                    test::bounded_failing_number const& /*held_value*/) noexcept {
        return 2;
    }

    /** Writes the two bytes of its own, then reports checksum_mismatch. */
    static result<std::size_t> encode(test::be16_t const& /*format*/,
                                      test::bounded_failing_number const& held_value,
                                      std::span<std::uint8_t> output_bytes) noexcept {
        static_cast<void>(test::write_be16(held_value.value, output_bytes));
        return error::checksum_mismatch;
    }
};

/** The value codec of be16 for a `hex_number`: text with no stated bound. */
template <>
struct value_codec<test::be16_t, test::hex_number> {
    /** Text. */
    static constexpr output_kind output = output_kind::text;

    /** Four characters. */
    static std::size_t encoded_size(test::be16_t const& /*format*/,
                                    test::hex_number const& /*held_value*/) noexcept {
        return 4;
    }

    /** Writes the four digits into `output_characters`, which must hold them. */
    static result<std::size_t> encode(test::be16_t const& /*format*/,
                                      test::hex_number const& held_value,
                                      std::span<char> output_characters) noexcept {
        if (output_characters.size() < 4) {
            return error::output_too_small;
        }
        constexpr std::string_view digits = "0123456789abcdef";
        for (std::size_t index = 0; index < 4; ++index) {
            output_characters[index] =
                digits[(static_cast<unsigned>(held_value.value) >> (12U - (4U * index))) & 15U];
        }
        return std::size_t{4};
    }

    /** Reads four digits: another length is invalid_length, another character invalid_character. */
    static result<test::hex_number> decode(test::be16_t const& /*format*/,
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
        return test::hex_number{static_cast<std::uint16_t>(bits)};
    }
};

}  // namespace webcpp::codecs

#endif  // WEBCPP_CODECS_TEST_SUPPORT_BE16_HPP
