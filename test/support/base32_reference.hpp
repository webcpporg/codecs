// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// base32's and base32hex's reference, which every test of them compares the library with: the
// plain table, the plain branches and the rules of the spec's canonical decode written out once,
// in the order of the error values (B23). encode writes the text by the table, in upper case;
// decode reads the text by the rules: every character in the alphabet, in either case, or `=`
// (invalid_character), then the length (invalid_length: not a multiple of 8 with the padding
// written, a remainder of 1, 3 or 6 without it), then the padding (invalid_padding: `=` only as
// the 1, 3, 4 or 6 last characters, and none at all when the padding is omitted) and the bits at
// the end of the last group (invalid_padding: zero), and the bytes of a text with no fault.

#ifndef WEBCPP_CODECS_TEST_SUPPORT_BASE32_REFERENCE_HPP
#define WEBCPP_CODECS_TEST_SUPPORT_BASE32_REFERENCE_HPP

#include <webcpp/codecs.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace webcpp::codecs::test {

/** The 32 symbols of RFC 4648 section 6's alphabet, or of section 7's. */
inline std::string_view base32_symbols(bool hex) {
    return hex ? "0123456789ABCDEFGHIJKLMNOPQRSTUV" : "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
}

/** The text of `bytes` by the plain table, in upper case. */
inline std::string reference_base32_encode(std::span<std::uint8_t const> bytes, bool hex,
                                           bool padded) {
    std::string_view const symbols = base32_symbols(hex);
    std::string text;
    for (std::size_t index = 0; index < bytes.size(); index += 5) {
        std::size_t const count = std::min<std::size_t>(5, bytes.size() - index);
        std::uint64_t group = 0;
        for (std::size_t offset = 0; offset < 5; ++offset) {
            group = (group << 8U) | (offset < count ? bytes[index + offset] : 0U);
        }
        std::size_t const symbol_count = ((count * 8) + 4) / 5;
        for (std::size_t symbol = 0; symbol < symbol_count; ++symbol) {
            text += symbols[(group >> (35U - (5U * symbol))) & 31U];
        }
        for (std::size_t symbol = symbol_count; padded && symbol < 8; ++symbol) {
            text += '=';
        }
    }
    return text;
}

/** What the reference reads in a text: its fault, or its bytes. */
struct base32_reading {
    /** The fault of the lowest value, if the text has one. */
    std::optional<error> fault;
    /** The bytes of a text with no fault. */
    std::vector<std::uint8_t> bytes;
};

/** `character` in upper case when it is a small letter of ASCII, else as it is. */
inline char base32_folded(char character) {
    return character >= 'a' && character <= 'z' ? static_cast<char>(character - 'a' + 'A')
                                                : character;
}

/** The plain reading of `text`, by the rules of the header's comment. */
inline base32_reading reference_base32_decode(std::string_view text, bool hex, bool padded) {
    std::string_view const symbols = base32_symbols(hex);
    for (char const character : text) {
        if (character != '=' && symbols.find(base32_folded(character)) == std::string_view::npos) {
            return {.fault = error::invalid_character, .bytes = {}};
        }
    }
    std::size_t const rest = text.size() % 8;
    if (padded ? rest != 0 : (rest == 1 || rest == 3 || rest == 6)) {
        return {.fault = error::invalid_length, .bytes = {}};
    }
    std::size_t trailing = 0;
    while (trailing < text.size() && text[text.size() - 1 - trailing] == '=') {
        ++trailing;
    }
    auto const padding_characters = static_cast<std::size_t>(std::ranges::count(text, '='));
    bool const padding_in_place =
        padding_characters == trailing &&
        (trailing == 0 ||
         (padded && (trailing == 1 || trailing == 3 || trailing == 4 || trailing == 6)));
    if (!padding_in_place) {
        return {.fault = error::invalid_padding, .bytes = {}};
    }
    std::vector<unsigned> values;
    for (char const character : text.substr(0, text.size() - trailing)) {
        values.push_back(static_cast<unsigned>(symbols.find(base32_folded(character))));
    }
    // The bits past the last whole byte must be zero: the last symbol's low bits.
    static constexpr std::array<unsigned, 8> trailing_masks{0U, 0U, 3U, 0U, 15U, 1U, 0U, 7U};
    if (!values.empty() && (values.back() & trailing_masks[values.size() % 8]) != 0) {
        return {.fault = error::invalid_padding, .bytes = {}};
    }
    std::vector<std::uint8_t> bytes;
    std::uint64_t bits = 0;
    std::size_t bit_count = 0;
    for (unsigned const value : values) {
        bits = (bits << 5U) | value;
        bit_count += 5;
        if (bit_count >= 8) {
            bit_count -= 8;
            bytes.push_back(static_cast<std::uint8_t>((bits >> bit_count) & 255U));
        }
    }
    return {.fault = std::nullopt, .bytes = bytes};
}

}  // namespace webcpp::codecs::test

#endif  // WEBCPP_CODECS_TEST_SUPPORT_BASE32_REFERENCE_HPP
