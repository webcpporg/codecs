// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// Bitcoin Core's base58 vectors, src/test/data/base58_encode_decode.json of the superproject's
// submodule third_party/libs/bitcoin (ruling R8, MIT), read at run time from the directory the
// define WEBCPP_TEST_BITCOIN_BASE58_VECTORS of the test-data target bitcoin_base58_vectors gives
// (wasmtime is given it): a JSON array of pairs, each the bytes in hex and their base58 text. The
// file holds strings of hex digits and of base58 characters alone, no escape, so that its strings
// are read in order, two a pair, with no JSON library; the reader refuses a file of another shape.

#ifndef WEBCPP_CODECS_TEST_SUPPORT_BITCOIN_BASE58_VECTORS_HPP
#define WEBCPP_CODECS_TEST_SUPPORT_BITCOIN_BASE58_VECTORS_HPP

#ifndef WEBCPP_TEST_BITCOIN_BASE58_VECTORS
#error "the test needs /webcpp/third_party//bitcoin_base58_vectors, which defines its directory"
#endif

#include <cstddef>
#include <cstdint>
#include <fstream>
#include <iterator>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace webcpp::codecs::test {

/** A pair of Bitcoin Core's file: the bytes and their base58 text. */
struct bitcoin_base58_vector {
    /** The bytes. */
    std::vector<std::uint8_t> bytes;
    /** Their text in Bitcoin's alphabet. */
    std::string text;
};

namespace vectors_detail {

/** The value of a hex digit, or nothing for another character. */
inline std::optional<std::uint8_t> hex_value(char digit) {
    if (digit >= '0' && digit <= '9') {
        return static_cast<std::uint8_t>(digit - '0');
    }
    if (digit >= 'a' && digit <= 'f') {
        return static_cast<std::uint8_t>(digit - 'a' + 10);
    }
    if (digit >= 'A' && digit <= 'F') {
        return static_cast<std::uint8_t>(digit - 'A' + 10);
    }
    return std::nullopt;
}

/** The bytes of a text of hex digits, by a plain reading, or nothing for another text. */
inline std::optional<std::vector<std::uint8_t>> bytes_of_hex(std::string_view digits) {
    if (digits.size() % 2 != 0) {
        return std::nullopt;
    }
    std::vector<std::uint8_t> bytes;
    for (std::size_t index = 0; index < digits.size(); index += 2) {
        auto const high = hex_value(digits[index]);
        auto const low = hex_value(digits[index + 1]);
        if (!high || !low) {
            return std::nullopt;
        }
        bytes.push_back(static_cast<std::uint8_t>((unsigned{*high} << 4U) | unsigned{*low}));
    }
    return bytes;
}

}  // namespace vectors_detail

/**
 Reads Bitcoin Core's base58_encode_decode.json.

 @return Its pairs in order, or none when the file cannot be read or is not of its shape.
*/
inline std::vector<bitcoin_base58_vector> read_bitcoin_base58_vectors() {
    std::ifstream file{WEBCPP_TEST_BITCOIN_BASE58_VECTORS "/base58_encode_decode.json",
                       std::ios::binary};
    if (!file) {
        return {};
    }
    std::string const contents{std::istreambuf_iterator<char>{file},
                               std::istreambuf_iterator<char>{}};
    std::vector<std::string> strings;
    for (std::size_t position = contents.find('"'); position != std::string::npos;) {
        std::size_t const end = contents.find('"', position + 1);
        if (end == std::string::npos) {
            return {};
        }
        std::string_view const content =
            std::string_view{contents}.substr(position + 1, end - position - 1);
        if (content.find('\\') != std::string_view::npos) {
            return {};
        }
        strings.emplace_back(content);
        position = contents.find('"', end + 1);
    }
    if (strings.size() % 2 != 0) {
        return {};
    }
    std::vector<bitcoin_base58_vector> vectors;
    for (std::size_t index = 0; index < strings.size(); index += 2) {
        auto bytes = vectors_detail::bytes_of_hex(strings[index]);
        if (!bytes) {
            return {};
        }
        vectors.push_back(
            bitcoin_base58_vector{.bytes = std::move(*bytes), .text = strings[index + 1]});
    }
    return vectors;
}

}  // namespace webcpp::codecs::test

#endif  // WEBCPP_CODECS_TEST_SUPPORT_BITCOIN_BASE58_VECTORS_HPP
