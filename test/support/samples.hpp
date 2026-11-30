// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The inputs every format's tests build the same way, once for all of them: random_bytes, the low
// bytes of std::mt19937_64{20261126}'s outputs, the seed of chunkings.hpp, through no distribution,
// so that every lane and every run sees the same; digest_bytes, 32 bytes in which every nibble
// appears; bytes_of and characters_of, a text read as the span an encoder reads and as the span a
// decoder reads; text_of and bytes_in, the characters and the bytes a result holds, as views.

#ifndef WEBCPP_CODECS_TEST_SUPPORT_SAMPLES_HPP
#define WEBCPP_CODECS_TEST_SUPPORT_SAMPLES_HPP

#include <array>
#include <cstddef>
#include <cstdint>
#include <random>
#include <span>
#include <string_view>
#include <vector>

namespace webcpp::codecs::test {

/** `size` bytes from a generator of a fixed seed. */
inline std::vector<std::uint8_t> random_bytes(std::size_t size) {
    // A fixed seed, so that every lane and every run sees the same bytes: std::mt19937_64's output
    // is fixed by the standard, a distribution's is each standard library's own, so each byte is
    // the low byte of the engine's output, through no distribution.
    // NOLINTNEXTLINE(bugprone-random-generator-seed,cert-msc32-c,cert-msc51-cpp)
    std::mt19937_64 generator{20261126};
    std::vector<std::uint8_t> bytes(size);
    for (std::uint8_t& byte : bytes) {
        byte = static_cast<std::uint8_t>(generator());
    }
    return bytes;
}

/** 32 bytes, 0x00 to 0xf8 by steps of 8, then turned so that every digit appears. */
inline std::array<std::uint8_t, 32> digest_bytes() {
    std::array<std::uint8_t, 32> digest{};
    for (std::size_t index = 0; index < digest.size(); ++index) {
        digest[index] = static_cast<std::uint8_t>((index * 8U) ^ (index >> 1U));
    }
    return digest;
}

/** The characters of `text` as the span a decoder reads. */
inline std::span<char const> characters_of(std::string_view text) {
    return {text.data(), text.size()};
}

/** The bytes of `characters` as the span an encoder reads. */
inline std::span<std::uint8_t const> bytes_of(std::string_view characters) {
    // A char is read through an unsigned char, which may alias any object.
    return {reinterpret_cast<std::uint8_t const*>(characters.data()), characters.size()};
}

/** The text of a result that holds characters. */
template <class Text>
std::string_view text_of(Text const& held_text) {
    return {held_text.data(), held_text.size()};
}

/** The bytes of a result that holds bytes. */
template <class Bytes>
std::span<std::uint8_t const> bytes_in(Bytes const& held_bytes) {
    return {held_bytes.data(), held_bytes.size()};
}

}  // namespace webcpp::codecs::test

#endif
