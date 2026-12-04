// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// z-base-32's reference, which every test of it compares the library with: the plain table, the
// plain branches and the rules of the change zbase32's canonical decode written out once, in the
// order of the error values (B23). encode writes the text by the table, in lower case, the bytes'
// bits most significant first and the last symbol's unused bits zero; decode reads it by the rules:
// every character a symbol of the alphabet, lower case alone, `=` none (invalid_character), then
// the length (invalid_length: a remainder of 1, 3 or 6), then the bits at the end of the last group
// (invalid_padding: zero), and the bytes of a text with no fault.

#ifndef WEBCPP_CODECS_TEST_SUPPORT_ZBASE32_REFERENCE_HPP
#define WEBCPP_CODECS_TEST_SUPPORT_ZBASE32_REFERENCE_HPP

#include <webcpp/codecs.hpp>

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace webcpp::codecs::test {

/** The 32 symbols of z-base-32, the value of each its index. */
inline constexpr std::string_view zbase32_symbols = "ybndrfg8ejkmcpqxot1uwisza345h769";

/** The text of `bytes` by the plain table. */
inline std::string reference_zbase32_encode(std::span<std::uint8_t const> bytes) {
    std::string text;
    unsigned bits = 0;
    std::size_t bit_count = 0;
    for (std::uint8_t const byte : bytes) {
        bits = ((bits << 8U) | byte) & 0xfffU;
        bit_count += 8;
        while (bit_count >= 5) {
            bit_count -= 5;
            text += zbase32_symbols[(bits >> bit_count) & 31U];
        }
    }
    if (bit_count != 0) {
        text += zbase32_symbols[(bits << (5 - bit_count)) & 31U];
    }
    return text;
}

/** What the reference reads in a text: its fault, or its bytes. */
struct zbase32_reading {
    /** The fault of the lowest value, if the text has one. */
    std::optional<error> fault;
    /** The bytes of a text with no fault. */
    std::vector<std::uint8_t> bytes;
};

/** The plain reading of `text`, by the rules of the header's comment. */
inline zbase32_reading reference_zbase32_decode(std::string_view text) {
    for (char const character : text) {
        if (zbase32_symbols.find(character) == std::string_view::npos) {
            return {.fault = error::invalid_character, .bytes = {}};
        }
    }
    std::size_t const rest = text.size() % 8;
    if (rest == 1 || rest == 3 || rest == 6) {
        return {.fault = error::invalid_length, .bytes = {}};
    }
    std::vector<std::uint8_t> bytes;
    unsigned bits = 0;
    std::size_t bit_count = 0;
    for (char const character : text) {
        bits = ((bits << 5U) | static_cast<unsigned>(zbase32_symbols.find(character))) & 0xfffU;
        bit_count += 5;
        if (bit_count >= 8) {
            bit_count -= 8;
            bytes.push_back(static_cast<std::uint8_t>((bits >> bit_count) & 255U));
        }
    }
    // The bits past the last whole byte must be zero.
    if ((bits & ((1U << bit_count) - 1U)) != 0) {
        return {.fault = error::invalid_padding, .bytes = {}};
    }
    return {.fault = std::nullopt, .bytes = bytes};
}

}  // namespace webcpp::codecs::test

#endif  // WEBCPP_CODECS_TEST_SUPPORT_ZBASE32_REFERENCE_HPP
