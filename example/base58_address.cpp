// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// base58 as a program meets it: a Bitcoin address, the bound of formats::base58 and a larger
// instance, an alphabet and a checksum of the program's own, a secret key, and the stream, which
// base58 has only through buffered. The checksum here is a toy: webcpp::hash's double SHA-256 is
// what Bitcoin calls Base58Check.

// tag::example[]
#include <webcpp/codecs.hpp>
#include <webcpp/codecs/base58.hpp>
#include <webcpp/secure/secret.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <numeric>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace codecs = webcpp::codecs;
namespace formats = webcpp::codecs::formats;
namespace secure = webcpp::secure;

// tag::policies[]
namespace {

// An alphabet is a type with its 58 characters, digit 0 first; basic_base58 checks that they are
// 58 distinct characters. This one is Bitcoin's read backwards.
struct reversed_alphabet {
    static constexpr std::string_view characters =
        "zyxwvutsrqponmkjihgfedcbaZYXWVUTSRQPNMLKJHGFEDCBA987654321";
};

// A checksum is a type with its size and a constant-time compute, which runs on secrets. This is a
// toy of 4 bytes: use webcpp::hash's double SHA-256 for Bitcoin's.
struct rotate_xor_checksum {
    static constexpr std::size_t size = 4;

    static void compute(std::span<std::uint8_t const> payload,
                        std::span<std::uint8_t, size> out) noexcept {
        std::ranges::fill(out, std::uint8_t{0});
        for (std::size_t index = 0; index < payload.size(); ++index) {
            // Rotate the byte of the checksum this payload byte falls on, then mix the byte in.
            unsigned const held = out[index % size];
            auto const rotated = static_cast<std::uint8_t>(((held << 1U) | (held >> 7U)) & 0xffU);
            out[index % size] = static_cast<std::uint8_t>(rotated ^ payload[index]);
        }
    }
};

// A format of the program's own: its alphabet, its checksum, its bound of 100 bytes.
using reversed_base58 = formats::basic_base58<100, reversed_alphabet>;
using checked_base58 = formats::basic_base58<100, formats::bitcoin_alphabet, rotate_xor_checksum>;

}  // namespace

// end::policies[]

int main() {
    // A P2PKH address's 25 bytes: the version, 20 bytes of a hash and 4 bytes of checksum.
    std::array<std::uint8_t, 25> const address_bytes{
        0x00, 0x77, 0xbf, 0xf2, 0x0c, 0x60, 0xe5, 0x22, 0xdf, 0xaa, 0x33, 0x50, 0xc3,
        0x9b, 0x03, 0x0a, 0x5d, 0x00, 0x4e, 0x83, 0x9a, 0xf4, 0x15, 0x76, 0x6b,
    };

    auto const address = codecs::encode(formats::base58, address_bytes);
    if (!address) {
        return 1;
    }
    std::cout << "address: " << address->view() << '\n';
    auto const decoded = codecs::decode(formats::base58, address->view());
    if (!decoded) {
        return 1;
    }
    std::cout << "decoded: " << decoded->size() << " bytes, version byte "
              << static_cast<unsigned>(decoded->front()) << '\n';

    // formats::base58 holds 100 bytes; its scratch is on the stack, sized by the bound, and the
    // conversion is quadratic in the length. A larger instance names its bound.
    std::vector<std::uint8_t> big(101);
    std::iota(big.begin(), big.end(), std::uint8_t{1});
    auto const refused = codecs::encode(formats::base58, big);
    std::cout << "101 bytes with formats::base58: " << refused.error().message() << '\n';
    auto const larger =
        codecs::encode(formats::basic_base58<1024, formats::bitcoin_alphabet>{}, big);
    if (!larger) {
        return 1;
    }
    std::cout << "101 bytes with basic_base58<1024>: " << larger->size() << " characters\n";

    // The version byte and the hash, 21 bytes, in an alphabet and with a checksum of the program's
    // own.
    std::span<std::uint8_t const> const payload = std::span{address_bytes}.first(21);
    auto const reversed = codecs::encode(reversed_base58{}, payload);
    if (!reversed) {
        return 1;
    }
    std::cout << "alphabet of the program's own: " << *reversed << '\n';

    auto const checked = codecs::encode(checked_base58{}, payload);
    if (!checked) {
        return 1;
    }
    std::cout << "with a checksum: " << *checked << '\n';
    auto const payload_back = codecs::decode(checked_base58{}, *checked);
    if (!payload_back) {
        return 1;
    }
    std::cout << "checksum round trip: "
              << (std::ranges::equal(*payload_back, payload) ? "yes" : "no") << ", payload of "
              << payload_back->size() << " bytes\n";
    std::string damaged = *checked;
    damaged[5] = damaged[5] == 'E' ? 'F' : 'E';
    std::cout << "a changed character: "
              << codecs::decode(checked_base58{}, damaged).error().message() << '\n';

    // A secret input runs the constant-time conversion and gives a secret text of the bound's size.
    secure::secret<32> key;
    std::iota(key.writable().begin(), key.writable().end(), std::uint8_t{0});
    auto const secret_text = codecs::encode(formats::base58, key);
    if (!secret_text) {
        return 1;
    }
    std::cout << "a secret key: secret text of " << secret_text->size() << " characters\n";

    // base58 has no stream codec of its own: buffered accumulates the input and converts at flush.
    auto stream = codecs::buffered(codecs::encoder(formats::base58), codecs::capacity<100>);
    std::string streamed;
    auto const collect = [&streamed](std::span<char const> piece) {
        streamed.append(piece.data(), piece.size());
    };
    if (!stream.send(std::span{address_bytes}.first(10)) ||
        !stream.send(std::span{address_bytes}.subspan(10)) || !stream.flush() ||
        !codecs::drain(stream, collect)) {
        return 1;
    }
    std::cout << "buffered: " << streamed << '\n';
}

// end::example[]
