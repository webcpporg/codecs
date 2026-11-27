// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// A base58 checksum of the tests' own, registered outside codecs, as a library registers its own
// (owner decision 26: codecs has no hash, and webcpp::hash's double SHA-256 is hash's follow-up):
// rotate_xor_checksum, four bytes, a 32-bit state from 0 that each byte of the payload turns left
// by five bits and XORs into, written big-endian, with no branch and no table on the data, so that
// it is constant time as the concept asks; and base58_with_checksum, the format of 100 bytes of
// Bitcoin's alphabet with that checksum, the form of hash::formats::base58_with_checksum, which is
// what Bitcoin calls Base58Check over double SHA-256. A program that does not include this header
// does not see the name (the message case base58_with_checksum_unseen).

#ifndef WEBCPP_CODECS_TEST_SUPPORT_BASE58_CHECKSUM_HPP
#define WEBCPP_CODECS_TEST_SUPPORT_BASE58_CHECKSUM_HPP

#include <webcpp/codecs/base58.hpp>

#include <bit>
#include <cstddef>
#include <cstdint>
#include <span>

namespace webcpp::codecs::test {

/** A 4-byte checksum: each byte XORed into a 32-bit state turned left by five bits first. */
struct rotate_xor_checksum {
    /** The checksum's bytes. */
    static constexpr std::size_t size = 4;

    /**
     Writes the checksum of `payload`, its state big-endian.

     @param payload The payload, which may be secret.
     @param out The checksum.
    */
    static constexpr void compute(std::span<std::uint8_t const> payload,
                                  std::span<std::uint8_t, size> out) noexcept {
        std::uint32_t state = 0;
        for (std::uint8_t const payload_byte : payload) {
            state = std::rotl(state, 5) ^ payload_byte;
        }
        out[0] = static_cast<std::uint8_t>(state >> 24U);
        out[1] = static_cast<std::uint8_t>(state >> 16U);
        out[2] = static_cast<std::uint8_t>(state >> 8U);
        out[3] = static_cast<std::uint8_t>(state);
    }
};

/** The type of base58_with_checksum: 100 bytes of Bitcoin's alphabet and rotate_xor_checksum. */
using base58_with_checksum_t =
    formats::basic_base58<100, formats::bitcoin_alphabet, rotate_xor_checksum>;

/** base58 with the tests' own checksum, the form of webcpp::hash's base58_with_checksum. */
inline constexpr base58_with_checksum_t base58_with_checksum{};

}  // namespace webcpp::codecs::test

#endif  // WEBCPP_CODECS_TEST_SUPPORT_BASE58_CHECKSUM_HPP
