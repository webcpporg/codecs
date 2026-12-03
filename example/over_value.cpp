// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// A value of a program's own through a chain: over{armor, format} armors what a value codec
// writes, and decodes a text back to the value. The value codec states max_decode_input_size, the
// longest input its decode accepts, so the chain decodes a text of any size with its intermediate
// in place, never on the heap, and refuses a longer one with input_too_long.

// tag::example[]
#include <webcpp/codecs.hpp>
#include <webcpp/codecs/armor.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <span>
#include <string>
#include <string_view>

namespace codecs = webcpp::codecs;
namespace formats = webcpp::codecs::formats;

namespace {

// A format whose only job is to convert a record, and the record: 8 bytes.
struct record_t {
    static constexpr std::string_view name = "record";
};

inline constexpr record_t record_format{};

struct record {
    std::array<std::uint8_t, 8> bytes{};
};

// Version 1 writes 12 bytes: the prefix 30 0a 02 00 and the record. Version 2 is 16 bytes: the
// prefix 30 0e 02 01, the record and 4 bytes of an extension that decode ignores.
constexpr std::size_t version_1_size = 12;
constexpr std::size_t version_2_size = 16;

}  // namespace

namespace webcpp::codecs {

template <>
struct value_codec<record_t, record> {
    static constexpr output_kind output = output_kind::bytes;

    // The longest the encode writes: the default result is a bytes<12> in place.
    static constexpr std::size_t max_encoded_size = version_1_size;

    // The longest input decode accepts, which the core enforces on every path: a longer input is
    // input_too_long, and decode is not called. It is never below max_encoded_size, and it is
    // what sizes the intermediate of over, in place.
    static constexpr std::size_t max_decode_input_size = version_2_size;

    static std::size_t encoded_size(record_t const& /*format*/, record const& /*value*/) noexcept {
        return version_1_size;
    }

    static result<std::size_t> encode(record_t const& /*format*/, record const& value,
                                      std::span<std::uint8_t> buffer) noexcept {
        if (buffer.size() < version_1_size) {
            return error::output_too_small;
        }
        constexpr std::array<std::uint8_t, 4> prefix{0x30, 0x0a, 0x02, 0x00};
        std::ranges::copy(prefix, buffer.begin());
        std::ranges::copy(value.bytes, buffer.begin() + 4);
        return version_1_size;
    }

    static result<record> decode(record_t const& /*format*/,
                                 std::span<std::uint8_t const> input) noexcept {
        if (input.size() != version_1_size && input.size() != version_2_size) {
            return error::invalid_length;
        }
        constexpr std::array<std::uint8_t, 4> prefix_1{0x30, 0x0a, 0x02, 0x00};
        constexpr std::array<std::uint8_t, 4> prefix_2{0x30, 0x0e, 0x02, 0x01};
        auto const& prefix = input.size() == version_1_size ? prefix_1 : prefix_2;
        if (!std::ranges::equal(input.first(prefix.size()), prefix)) {
            return error::invalid_prefix;
        }
        record decoded;
        std::ranges::copy(input.subspan(prefix.size(), 8), decoded.bytes.begin());
        return decoded;
    }
};

}  // namespace webcpp::codecs

int main() {
    // The armor of the record's 12 bytes.
    auto const chain = codecs::over{formats::armor("RECORD"), record_format};
    record const value{{0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17}};
    auto const text = codecs::encode(chain, value);
    if (!text) {
        return 1;
    }
    std::cout << text->view();

    // The decode from a std::string: the text's size is not static, and the intermediate is
    // still in place, sized by max_decode_input_size, so that nothing is allocated.
    std::string const armor_text{text->view()};
    auto const decoded = codecs::decode<record>(chain, armor_text);
    if (!decoded) {
        return 1;
    }
    std::cout << "decoded: " << (decoded->bytes == value.bytes ? "equal" : "different") << '\n';

    // The 16-byte form, the largest the value codec accepts, decodes as well.
    std::array<std::uint8_t, version_2_size> version_2{0x30, 0x0e, 0x02, 0x01};
    std::ranges::copy(value.bytes, version_2.begin() + 4);
    auto const version_2_text = codecs::encode(formats::armor("RECORD"), version_2);
    if (!version_2_text) {
        return 1;
    }
    auto const from_version_2 = codecs::decode<record>(chain, version_2_text->view());
    std::cout << "16 bytes: " << (from_version_2 ? "decoded" : "refused") << '\n';

    // A payload of 17 bytes is past the bound: input_too_long, before the intermediate is made
    // and before the value codec is called.
    std::array<std::uint8_t, version_2_size + 1> const too_long{};
    auto const too_long_text = codecs::encode(formats::armor("RECORD"), too_long);
    if (!too_long_text) {
        return 1;
    }
    auto const refused = codecs::decode<record>(chain, too_long_text->view());
    std::cout << "17 bytes: " << refused.error().message() << '\n';

    // The decode of a text of a dynamic size is noexcept: it makes no allocation.
    std::cout << "decoded with no heap: "
              << (noexcept(codecs::decode<record>(chain, std::string_view{})) ? "yes" : "no")
              << '\n';
}

// end::example[]
