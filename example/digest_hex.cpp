// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// A digest as hex: the default result of a fixed-size input is a text held in place, no heap, and
// the typed decode gives the digest back as a std::array.

// tag::example[]
#include <webcpp/codecs.hpp>
#include <webcpp/codecs/hex.hpp>

#include <array>
#include <cstdint>
#include <iostream>
#include <span>
#include <string>
#include <string_view>

namespace codecs = webcpp::codecs;
namespace formats = webcpp::codecs::formats;

int main() {
    // tag::quick[]
    // SHA-256 of "abc", 32 bytes whose size the type states.
    std::array<std::uint8_t, 32> const digest{
        0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40,
        0xde, 0x5d, 0xae, 0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17,
        0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad,
    };

    // The size is known at compile time, so the result is a text<64>: in place, no allocation.
    auto const text = codecs::encode(formats::hex, digest);
    if (!text) {
        return 1;
    }
    std::cout << "hex: " << text->view() << '\n';

    // The case is an option of the format; decode takes either.
    auto const upper = codecs::encode(formats::hex(formats::letter_case::upper), digest);
    if (!upper) {
        return 1;
    }
    std::cout << "upper: " << upper->view() << '\n';

    // The typed decode: exactly 32 bytes, or an error.
    auto const back = codecs::decode<std::array<std::uint8_t, 32>>(formats::hex, upper->view());
    if (!back || *back != digest) {
        return 1;
    }
    std::cout << "decoded " << back->size() << " bytes, the first is 0x" << std::hex
              << static_cast<unsigned>(back->front()) << ", the last is 0x"
              << static_cast<unsigned>(back->back()) << std::dec << '\n';

    // end::quick[]

    // The buffer form decodes into the text's own storage: byte i is written after the characters
    // 2i and 2i + 1 are read.
    std::string buffer = "ba78";
    std::span<std::uint8_t> const storage{reinterpret_cast<std::uint8_t*>(buffer.data()), 2};
    auto const in_place = codecs::decode(formats::hex, std::string_view{buffer}, storage);
    if (!in_place) {
        return 1;
    }
    std::cout << "in place: ba78 -> " << *in_place << " bytes, 0x" << std::hex
              << static_cast<unsigned>(storage[0]) << " 0x" << static_cast<unsigned>(storage[1])
              << std::dec << '\n';

    // A fault is a value, never an exception: 62 digits are no 32 bytes.
    auto const short_text =
        codecs::decode<std::array<std::uint8_t, 32>>(formats::hex, upper->view().substr(0, 62));
    std::cout << "62 digits: " << short_text.error().message() << '\n';
    auto const bad_digit = codecs::decode(formats::hex, std::string_view{"0z"});
    std::cout << "a 'z': " << bad_digit.error().message() << '\n';
}

// end::example[]
