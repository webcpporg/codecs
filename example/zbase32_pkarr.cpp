// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// z-base-32 in a program: a pkarr public key, the 32 bytes of an Ed25519 key, as the 52 characters
// of a pkarr name, held in place both ways, and the texts a canonical decode refuses. codecs reads
// the text alone: the `pk:` prefix, a key in a URL's host and the check that the bytes are a point
// of the curve are pkarr's.

// tag::example[]
#include <webcpp/codecs.hpp>
#include <webcpp/codecs/zbase32.hpp>

#include <array>
#include <cstdint>
#include <iostream>
#include <string_view>

namespace codecs = webcpp::codecs;
namespace formats = webcpp::codecs::formats;

namespace {

// The public key of pkarr's own tests: 32 bytes, so its text is a text<52>, with no heap.
constexpr std::array<std::uint8_t, 32> public_key{
    0x01, 0xb4, 0x67, 0xa3, 0xb7, 0x91, 0x3a, 0xb2, 0x7a, 0x04, 0xa8, 0xed, 0xf2, 0xf3, 0xfb, 0x07,
    0x4c, 0xfe, 0x0e, 0xcf, 0x4b, 0xab, 0xe1, 0x08, 0xd6, 0x7b, 0xe3, 0x85, 0x3b, 0x0f, 0x26, 0xc5,
};

// What a decode says of a text.
void show(std::string_view label, std::string_view text) {
    auto const key = codecs::decode<std::array<std::uint8_t, 32>>(formats::zbase32, text);
    std::cout << label << ": " << (key ? "a key" : key.error().message()) << '\n';
}

}  // namespace

int main() {
    codecs::text<52> const name = codecs::encode(formats::zbase32, public_key).value();
    std::cout << "pkarr name: " << name.view() << '\n';

    // The name back to the key, into an array of exactly 32 bytes.
    auto const key = codecs::decode<std::array<std::uint8_t, 32>>(formats::zbase32, name);
    std::cout << "decodes back: " << (key && *key == public_key) << '\n';

    // z-base-32 is lower case alone, has no padding, and its bits past the last byte are zero: a
    // 52nd character other than `y` or `o` is no encoding of 32 bytes.
    show("upper case", "YG4GXE7Z1R7MR6ORIDS9FH95Y7GXHDSXJQI6NNGSXXTAKQAXR5NO");
    show("a trailing bit", "yg4gxe7z1r7mr6orids9fh95y7gxhdsxjqi6nngsxxtakqaxr5nt");
    show("51 characters", "yg4gxe7z1r7mr6orids9fh95y7gxhdsxjqi6nngsxxtakqaxr5n");
    // A valid text of another length is no key: decode into 32 bytes is exact.
    codecs::text<7> const four_bytes =
        codecs::encode(formats::zbase32, std::array<std::uint8_t, 4>{}).value();
    show("4 bytes", four_bytes.view());
}

// end::example[]
