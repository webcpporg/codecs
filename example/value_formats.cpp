// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// A library declares the formats its value type has, and a reason for a pair it refuses in its
// own words: value_formats. codecs' verbs then convert the pairs the type has and refuse every
// other with one error, the library's sentence or the list of the formats the type has.

#include <webcpp/codecs.hpp>
#include <webcpp/codecs/armor.hpp>
#include <webcpp/codecs/hex.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <span>
#include <string_view>

namespace codecs = webcpp::codecs;
namespace formats = webcpp::codecs::formats;

namespace example {

// A library's types are public: external linkage is the intent. The span covers them and the
// trait the declaration below names; the program's own helpers are in the anonymous namespace.
// NOLINTBEGIN(misc-use-internal-linkage)

// Three formats that convert a typed value to bytes: the point's bytes as they are, the point
// behind a fixed prefix, and the point behind a tag and a count.
struct raw_t {
    static constexpr std::string_view name = "raw";
};

struct spki_t {
    static constexpr std::string_view name = "spki";
};

struct der_t {
    static constexpr std::string_view name = "der";
};

inline constexpr raw_t raw{};
inline constexpr spki_t spki{};

// A point of 8 bytes.
struct point {
    std::array<std::uint8_t, 8> bytes{};
};

// Whether a format is the armor over spki: this library's reason for refusing it.
template <class Format>
inline constexpr bool is_armored_spki = false;
template <class Allocator>
inline constexpr bool is_armored_spki<codecs::over<formats::armor_t, spki_t, Allocator>> = true;

// NOLINTEND(misc-use-internal-linkage)

namespace {

// The prefix each format writes before the point's bytes.
template <class Format>
inline constexpr std::array<std::uint8_t, 0> prefix_of{};
template <>
inline constexpr std::array<std::uint8_t, 4> prefix_of<spki_t>{0x30, 0x0c, 0x03, 0x00};
// der's, which nothing reads: the point does not list der, so no verb runs its value codec.
template <>
[[maybe_unused]] inline constexpr std::array<std::uint8_t, 2> prefix_of<der_t>{0x04, 0x08};

// The value codecs' shared parts, of this program alone.
template <class Format>
struct point_encoding {
    static constexpr codecs::output_kind output = codecs::output_kind::bytes;
    static constexpr std::size_t max_encoded_size = prefix_of<Format>.size() + 8;

    static std::size_t encoded_size(Format const& /*format*/, point const& /*value*/) noexcept {
        return max_encoded_size;
    }

    static codecs::result<std::size_t> encode(Format const& /*format*/, point const& value,
                                              std::span<std::uint8_t> buffer) noexcept {
        if (buffer.size() < max_encoded_size) {
            return codecs::error::output_too_small;
        }
        auto const end = std::ranges::copy(prefix_of<Format>, buffer.begin()).out;
        std::ranges::copy(value.bytes, end);
        return max_encoded_size;
    }
};

template <class Format>
struct point_codec : point_encoding<Format> {
    static codecs::result<point> decode(Format const& /*format*/,
                                        std::span<std::uint8_t const> input) noexcept {
        constexpr auto const& prefix = prefix_of<Format>;
        if (input.size() != prefix.size() + 8) {
            return codecs::error::invalid_length;
        }
        if (!std::ranges::equal(input.first(prefix.size()), prefix)) {
            return codecs::error::invalid_prefix;
        }
        point decoded;
        std::ranges::copy(input.subspan(prefix.size()), decoded.bytes.begin());
        return decoded;
    }
};

}  // namespace

}  // namespace example

namespace webcpp::codecs {

// A value codec of a point for each format, as a library writes them: der's encodes only.
template <>
struct value_codec<example::raw_t, example::point> : example::point_codec<example::raw_t> {};

template <>
struct value_codec<example::spki_t, example::point> : example::point_codec<example::spki_t> {};

template <>
struct value_codec<example::der_t, example::point> : example::point_encoding<example::der_t> {};

// tag::declaration[]
// The declaration is the point's whole list of formats, and the place of the library's reasons.
template <>
struct value_formats<example::point> {
    // Required: the formats the point has, which a refusal prints. der has a value codec and is
    // not listed, so that no verb converts a point in der.
    using formats = format_list<example::raw_t, example::spki_t>;

    // Optional, together: whether a pair has a reason of its own, and the library's sentence, a
    // static_assert that is false for those pairs alone. A point's armor is its own, not the
    // armor over its spki: any verb that meets the pair stops the build with this sentence.
    template <class Format, direction Direction>
    static constexpr bool has_reason = example::is_armored_spki<Format>;

    template <class Format, direction Direction>
    static constexpr void refuse() noexcept {
        static_assert(!has_reason<Format, Direction>, "point: a point's armor is its own");
    }
};

// end::declaration[]

}  // namespace webcpp::codecs

// tag::main[]
namespace {

using example::der_t;
using example::point;
using example::raw;
using example::raw_t;
using example::spki;
using example::spki_t;

// The bytes of an encoding, as hex.
template <class Bytes>
void print_hex(std::string_view label, Bytes const& encoded) {
    auto const text = codecs::encode(formats::hex, encoded).value();
    std::cout << label << ": " << text.view() << '\n';
}

}  // namespace

int main() {
    point const value{{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08}};

    // The two formats the point has, encoded and decoded.
    auto const raw_bytes = codecs::encode(raw, value);
    auto const spki_bytes = codecs::encode(spki, value);
    if (!raw_bytes || !spki_bytes) {
        return 1;
    }
    print_hex("raw", *raw_bytes);
    print_hex("spki", *spki_bytes);
    auto const from_raw = codecs::decode<point>(raw, *raw_bytes);
    auto const from_spki = codecs::decode<point>(spki, *spki_bytes);
    if (!from_raw || !from_spki) {
        return 1;
    }
    std::cout << "decoded: "
              << (from_raw->bytes == value.bytes && from_spki->bytes == value.bytes ? "equal"
                                                                                    : "different")
              << '\n';

    // codecs::encodable and decodable say, for a pair, whether the verb builds: true exactly
    // where it does. The others are refused at build time with one error, which the program
    // cannot show: the sentence of the library's reason, or the list of the point's formats.
    auto const say = [](std::string_view pair, bool converts) {
        std::cout << pair << ": " << (converts ? "encodable" : "refused") << '\n';
    };
    say("point in raw", codecs::encodable<point, raw_t>);
    say("point in der", codecs::encodable<point, der_t>);
    say("point in armor over spki",
        codecs::encodable<point, codecs::over<formats::armor_t, spki_t>>);
    // A composition is the point's when its inner link is: the armor over raw is.
    say("point in armor over raw", codecs::encodable<point, codecs::over<formats::armor_t, raw_t>>);
}

// end::main[]
