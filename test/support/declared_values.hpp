// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// Two value types of the tests' own that declare their formats to codecs (value_formats, design
// D9), the shape of crypto's keys and signatures. Three formats of bytes: toy_raw (the value's
// bytes), toy_spki (the prefix 30 0c 03 00, then the bytes) and toy_der (the prefix 04 and the
// count, then the bytes). A toy_point is 8 bytes, with value codecs of all three formats in both
// directions but toy_der's, which encodes only; a toy_signature is 4 bytes, with toy_raw's alone.
// One partial specialization constrained by the concept toy_value declares both: a toy_point has
// toy_raw and toy_spki (not toy_der, whose value codec exists), a toy_signature toy_raw. Its
// reasons: an armor_t over toy_spki is refused in both directions ("a point's armor is the toy's
// own", the shape of crypto's PEM), and, only when a test defines
// WEBCPP_CODECS_TEST_DECODE_REASON, a toy_point does not decode from toy_raw, which still encodes
// ("a point decodes from its spki form"). toy_label is a label of the tests' own for an armor
// whose label is in its type. encode_forms_are_well_formed and decode_forms_are_well_formed say
// whether every form of an operation of a pair is well-formed and noexcept in an unevaluated
// context, which a refused pair's forms are, so that its refusal is the build's only error.

#ifndef WEBCPP_CODECS_TEST_SUPPORT_DECLARED_VALUES_HPP
#define WEBCPP_CODECS_TEST_SUPPORT_DECLARED_VALUES_HPP

#include <webcpp/codecs.hpp>
#include <webcpp/codecs/armor.hpp>

#include <algorithm>
#include <array>
#include <concepts>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>
#include <type_traits>

namespace webcpp::codecs::test {

/** The type of the format toy_raw: a value's bytes as they are. */
struct toy_raw_t {
    /** The format's name. */
    static constexpr std::string_view name = "toy raw";
};

/** The format toy_raw. */
inline constexpr toy_raw_t toy_raw{};

/** The type of the format toy_spki: a fixed prefix, then a value's bytes. */
struct toy_spki_t {
    /** The format's name. */
    static constexpr std::string_view name = "toy spki";
};

/** The format toy_spki. */
inline constexpr toy_spki_t toy_spki{};

/** The type of the format toy_der: the tag 04 and the count, then a value's bytes. */
struct toy_der_t {
    /** The format's name. */
    static constexpr std::string_view name = "toy der";
};

/** The format toy_der. */
inline constexpr toy_der_t toy_der{};

/** A point of 8 bytes, which lists toy_raw and toy_spki. */
struct toy_point {
    /** The bytes. */
    std::array<std::uint8_t, 8> held_bytes{};

    /** Equal when the bytes are. */
    bool operator==(toy_point const&) const = default;
};

/** A signature of 4 bytes, which lists toy_raw. */
struct toy_signature {
    /** The bytes. */
    std::array<std::uint8_t, 4> held_bytes{};

    /** Equal when the bytes are. */
    bool operator==(toy_signature const&) const = default;
};

/** The types the declaration of this header declares. */
template <class T>
concept toy_value = std::same_as<T, toy_point> || std::same_as<T, toy_signature>;

/** The prefix `Format` writes before a value's bytes, `Size` of them. */
template <class Format, std::size_t Size>
inline constexpr std::array<std::uint8_t, 0> toy_prefix{};

/** toy_spki's prefix. */
template <std::size_t Size>
inline constexpr std::array<std::uint8_t, 4> toy_prefix<toy_spki_t, Size>{0x30, 0x0c, 0x03, 0x00};

/** toy_der's prefix: the tag 04 and the count. */
template <std::size_t Size>
inline constexpr std::array<std::uint8_t, 2> toy_prefix<toy_der_t, Size>{
    0x04,
    static_cast<std::uint8_t>(Size),
};

/** The number of bytes of a `Value`. */
template <class Value>
inline constexpr std::size_t toy_size = std::tuple_size_v<decltype(Value::held_bytes)>;

/** The encoding half of a toy value codec: the prefix of `Format`, then the value's bytes. */
template <class Format, class Value>
struct toy_encoding {
    /** Bytes. */
    static constexpr output_kind output = output_kind::bytes;
    /** The prefix and the bytes, always. */
    static constexpr std::size_t max_encoded_size =
        toy_prefix<Format, toy_size<Value>>.size() + toy_size<Value>;

    /** The prefix and the bytes. */
    static std::size_t encoded_size(Format const& /*format*/,
                                    Value const& /*held_value*/) noexcept {
        return max_encoded_size;
    }

    /** Writes the prefix and the bytes into `output_bytes`, which must hold them. */
    static result<std::size_t> encode(Format const& /*format*/, Value const& held_value,
                                      std::span<std::uint8_t> output_bytes) noexcept {
        if (output_bytes.size() < max_encoded_size) {
            return error::output_too_small;
        }
        constexpr auto const& prefix = toy_prefix<Format, toy_size<Value>>;
        auto const after_prefix = std::ranges::copy(prefix, output_bytes.begin()).out;
        std::ranges::copy(held_value.held_bytes, after_prefix);
        return max_encoded_size;
    }
};

/**
 The decoding half of a toy value codec: the prefix of `Format` and the value's bytes; another
 length is invalid_length, another prefix invalid_prefix.
*/
template <class Format, class Value>
struct toy_decoding {
    /** Reads the prefix and the bytes. */
    static result<Value> decode(Format const& /*format*/,
                                std::span<std::uint8_t const> input_bytes) noexcept {
        constexpr auto const& prefix = toy_prefix<Format, toy_size<Value>>;
        if (input_bytes.size() != prefix.size() + toy_size<Value>) {
            return error::invalid_length;
        }
        if (!std::ranges::equal(input_bytes.first(prefix.size()), prefix)) {
            return error::invalid_prefix;
        }
        Value decoded{};
        std::ranges::copy(input_bytes.subspan(prefix.size()), decoded.held_bytes.begin());
        return decoded;
    }
};

/** A toy value codec that encodes and decodes. */
template <class Format, class Value>
struct toy_codec : toy_encoding<Format, Value>, toy_decoding<Format, Value> {};

/** Whether a test asks for the reason of a toy_point's decode from toy_raw. */
#ifdef WEBCPP_CODECS_TEST_DECODE_REASON
inline constexpr bool decode_reason_asked = true;
#else
inline constexpr bool decode_reason_asked = false;
#endif

/** The reason of a toy_point's decode from toy_raw, when a test asks for it. */
template <class Value, class Format, direction Direction>
consteval bool raw_point_decode_reason() noexcept {
    if constexpr (Direction == direction::decode) {
        return decode_reason_asked && std::same_as<Value, toy_point> &&
               std::same_as<Format, toy_raw_t>;
    } else {
        return false;
    }
}

/** Whether `Format` is an armor_t over toy_spki: the toy's armor is its own. */
template <class Format>
inline constexpr bool foreign_armor_reason = false;

/** An armor_t over toy_spki, whatever its allocator. */
template <class Allocator>
inline constexpr bool foreign_armor_reason<over<formats::armor_t, toy_spki_t, Allocator>> = true;

/** A label of the tests' own for an armor whose label is in its type. */
struct toy_label {
    /** The label. */
    static constexpr std::string_view value = "TOY KEY";
};

/** A point of the example bytes 01 to 08. */
inline constexpr toy_point toy_point_example{{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08}};

/** A signature of the example bytes a1 to a4. */
inline constexpr toy_signature toy_signature_example{{0xa1, 0xa2, 0xa3, 0xa4}};

/**
 Whether each form of an encode of `Value` in `Format` is well-formed and noexcept, unevaluated:
 the default result, a token of codecs', each buffer, and the size.
*/
template <class Value, class Format>
constexpr bool encode_forms_are_well_formed() {
    return requires(Format const& format_value, Value const& held_value,
                    std::span<std::uint8_t> output_bytes, std::span<char> output_characters) {
        { codecs::encode(format_value, held_value) } noexcept;
        { codecs::encode(format_value, held_value, codecs::tokens::fixed<16>{}) } noexcept;
        { codecs::encode(format_value, held_value, codecs::tokens::return_string) } noexcept;
        { codecs::encode(format_value, held_value, output_bytes) } noexcept;
        { codecs::encode(format_value, held_value, output_characters) } noexcept;
        { codecs::encoded_size(format_value, held_value) } noexcept;
    };
}

/** Whether the typed decode of `Value` in `Format` is well-formed and noexcept, unevaluated. */
template <class Value, class Format>
constexpr bool decode_forms_are_well_formed() {
    return requires(Format const& format_value, std::span<std::uint8_t const> input_bytes,
                    std::string_view input_text) {
        { codecs::decode<Value>(format_value, input_bytes) } noexcept;
        { codecs::decode<Value>(format_value, input_text) } noexcept;
    };
}

}  // namespace webcpp::codecs::test

namespace webcpp::codecs {

/** toy_raw for a toy_point. */
template <>
struct value_codec<test::toy_raw_t, test::toy_point>
    : test::toy_codec<test::toy_raw_t, test::toy_point> {};

/** toy_spki for a toy_point. */
template <>
struct value_codec<test::toy_spki_t, test::toy_point>
    : test::toy_codec<test::toy_spki_t, test::toy_point> {};

/** toy_der for a toy_point: encode only. */
template <>
struct value_codec<test::toy_der_t, test::toy_point>
    : test::toy_encoding<test::toy_der_t, test::toy_point> {};

/** toy_raw for a toy_signature. */
template <>
struct value_codec<test::toy_raw_t, test::toy_signature>
    : test::toy_codec<test::toy_raw_t, test::toy_signature> {};

/**
 The declaration of the toy types, one partial specialization for both (the shape of a library's
 family of types): each its own list, and the reasons of this header.

 @tparam Value A toy_point or a toy_signature.
*/
template <test::toy_value Value>
struct value_formats<Value> {
    /** A point has toy_raw and toy_spki; a signature has toy_raw. */
    using formats = std::conditional_t<std::same_as<Value, test::toy_point>,
                                       format_list<test::toy_raw_t, test::toy_spki_t>,
                                       format_list<test::toy_raw_t>>;

    /** The pairs refused by a reason of the tests' own. */
    template <class Format, direction Direction>
    static constexpr bool has_reason = test::raw_point_decode_reason<Value, Format, Direction>() ||
                                       test::foreign_armor_reason<Format>;

    /** The sentence of each reason. */
    template <class Format, direction Direction>
    static constexpr void refuse() noexcept {
        static_assert(!test::raw_point_decode_reason<Value, Format, Direction>(),
                      "webcpp::codecs::test: a point decodes from its spki form");
        static_assert(!test::foreign_armor_reason<Format>,
                      "webcpp::codecs::test: a point's armor is the toy's own");
    }
};

}  // namespace webcpp::codecs

#endif  // WEBCPP_CODECS_TEST_SUPPORT_DECLARED_VALUES_HPP
