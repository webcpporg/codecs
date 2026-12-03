// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// Value types of the tests' own that the core also reads as bytes, each with a value codec of hex
// that writes "VC!" and reads it back, so that a test sees which of the two converted. A
// declared_byte_input is a byte input (an array of 4 bytes) whose declaration refuses hex by a
// reason of its own in both directions; a declared_byte_result is a byte result (a
// fixed_byte_storage of 4 bytes) whose declaration lists no format; an undeclared_byte_input is a
// byte input with no declaration, whose value codec converts as the genesis says. A declaration
// governs every pair that has a value codec, a byte input's and a byte result's included: such a
// declared pair is refused by it, never converted as bytes.

#ifndef WEBCPP_CODECS_TEST_SUPPORT_DECLARED_BYTE_VALUES_HPP
#define WEBCPP_CODECS_TEST_SUPPORT_DECLARED_BYTE_VALUES_HPP

#include <webcpp/codecs.hpp>
#include <webcpp/codecs/hex.hpp>

#include <algorithm>
#include <array>
#include <concepts>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>

namespace webcpp::codecs::test {

/** A byte input whose declaration refuses hex by a reason. */
struct declared_byte_input : std::array<std::uint8_t, 4> {};

/** A byte result, by its fixed_byte_storage, whose declaration lists no format. */
struct declared_byte_result {
    /** The bytes. */
    std::array<std::uint8_t, 4> held_bytes{};

    /** Equal when the bytes are. */
    bool operator==(declared_byte_result const&) const = default;
};

/** A byte input with no declaration. */
struct undeclared_byte_input : std::array<std::uint8_t, 4> {};

/** What every value codec of this header writes, and the only text it reads. */
inline constexpr std::string_view value_codec_mark = "VC!";

/** A value codec of hex that writes value_codec_mark and reads it back into a `Value`. */
template <class Value>
struct mark_codec {
    /** Text. */
    static constexpr output_kind output = output_kind::text;

    /** The mark's size. */
    static std::size_t encoded_size(formats::hex_t const& /*format*/,
                                    Value const& /*held_value*/) noexcept {
        return value_codec_mark.size();
    }

    /** Writes the mark into `output_text`, which must hold it. */
    static result<std::size_t> encode(formats::hex_t const& /*format*/, Value const& /*held_value*/,
                                      std::span<char> output_text) noexcept {
        if (output_text.size() < value_codec_mark.size()) {
            return error::output_too_small;
        }
        std::ranges::copy(value_codec_mark, output_text.begin());
        return value_codec_mark.size();
    }

    /** Reads the mark: a default `Value`; any other text is invalid_character. */
    static result<Value> decode(formats::hex_t const& /*format*/,
                                std::string_view input_text) noexcept {
        if (input_text != value_codec_mark) {
            return error::invalid_character;
        }
        return Value{};
    }
};

}  // namespace webcpp::codecs::test

namespace webcpp::codecs {

/** hex for a declared_byte_input: the mark. */
template <>
struct value_codec<formats::hex_t, test::declared_byte_input>
    : test::mark_codec<test::declared_byte_input> {};

/** hex for a declared_byte_result: the mark. */
template <>
struct value_codec<formats::hex_t, test::declared_byte_result>
    : test::mark_codec<test::declared_byte_result> {};

/** hex for an undeclared_byte_input: the mark. */
template <>
struct value_codec<formats::hex_t, test::undeclared_byte_input>
    : test::mark_codec<test::undeclared_byte_input> {};

/** A declared_byte_result is a fixed target of 4 bytes. */
template <>
struct fixed_byte_storage<test::declared_byte_result> {
    /** The size. */
    static constexpr std::size_t size = 4;

    /** The bytes a decode fills. */
    static std::span<std::uint8_t, size> writable(test::declared_byte_result& target) noexcept {
        return target.held_bytes;
    }
};

/** A declared_byte_input lists hex and refuses it by a reason of its own, in both directions. */
template <>
struct value_formats<test::declared_byte_input> {
    /** hex. */
    using formats = format_list<codecs::formats::hex_t>;

    /** hex is refused. */
    template <class Format, direction Direction>
    static constexpr bool has_reason = std::same_as<Format, codecs::formats::hex_t>;

    /** The reason's sentence. */
    template <class Format, direction Direction>
    static constexpr void refuse() noexcept {
        static_assert(!std::same_as<Format, codecs::formats::hex_t>,
                      "webcpp::codecs::test: a byte value's hex is the declaration's to refuse");
    }
};

/** A declared_byte_result lists no format. */
template <>
struct value_formats<test::declared_byte_result> {
    /** None. */
    using formats = format_list<>;
};

}  // namespace webcpp::codecs

#endif  // WEBCPP_CODECS_TEST_SUPPORT_DECLARED_BYTE_VALUES_HPP
