// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// base64's and base64url's reference, which every test of them compares the library with: the
// plain table, the plain branches and the rules of the spec's canonical decode written out once,
// in the order of the error values (B23). encode writes the text by the table; decode reads the
// text by the rules: every character in the alphabet or `=` (invalid_character), then the length
// (invalid_length: not a multiple of 4 with the padding written, 4k + 1 without it), then the
// padding (invalid_padding: `=` only as the one or two last characters, and none at all when the
// padding is omitted) and the bits at the end of the last group (invalid_padding: zero), and the
// bytes of a text with no fault. The armor's tests (Task 21) read the same rules.

#ifndef WEBCPP_CODECS_TEST_SUPPORT_BASE64_REFERENCE_HPP
#define WEBCPP_CODECS_TEST_SUPPORT_BASE64_REFERENCE_HPP

#include <webcpp/codecs.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace webcpp::codecs::test {

/** The 64 symbols of RFC 4648 section 4's alphabet, or of section 5's. */
inline std::string_view base64_symbols(bool url) {
    return url ? "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
               : "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
}

/** The text of `bytes` by the plain table. */
inline std::string reference_base64_encode(std::span<std::uint8_t const> bytes, bool url,
                                           bool padded) {
    std::string_view const symbols = base64_symbols(url);
    std::string text;
    for (std::size_t index = 0; index < bytes.size(); index += 3) {
        std::size_t const count = std::min<std::size_t>(3, bytes.size() - index);
        unsigned group = 0;
        for (std::size_t offset = 0; offset < 3; ++offset) {
            group = (group << 8U) | (offset < count ? bytes[index + offset] : 0U);
        }
        for (std::size_t symbol = 0; symbol < count + 1; ++symbol) {
            text += symbols[(group >> (18U - (6U * symbol))) & 63U];
        }
        for (std::size_t symbol = count + 1; padded && symbol < 4; ++symbol) {
            text += '=';
        }
    }
    return text;
}

/** What the reference reads in a text: its fault, or its bytes. */
struct reference_reading {
    /** The fault of the lowest value, if the text has one. */
    std::optional<error> fault;
    /** The bytes of a text with no fault. */
    std::vector<std::uint8_t> bytes;
};

/**
 Whether `text`'s `=` are where the padding is: none when the padding is omitted, else at most the
 two last characters of the text.
*/
inline bool reference_padding_in_place(std::string_view text, bool padded) {
    std::size_t trailing = 0;
    while (trailing < text.size() && text[text.size() - 1 - trailing] == '=') {
        ++trailing;
    }
    auto const padding_characters = static_cast<std::size_t>(std::ranges::count(text, '='));
    return padding_characters == trailing && trailing <= 2 && (padded || trailing == 0);
}

/** The bytes of the 6-bit `values` of a text with no fault: three a group of four, by shifts. */
inline std::vector<std::uint8_t> reference_base64_bytes(std::vector<unsigned> const& values) {
    std::vector<std::uint8_t> bytes;
    for (std::size_t index = 0; index < values.size(); index += 4) {
        std::size_t const count = std::min<std::size_t>(4, values.size() - index);
        unsigned group = 0;
        for (std::size_t offset = 0; offset < 4; ++offset) {
            group = (group << 6U) | (offset < count ? values[index + offset] : 0U);
        }
        for (std::size_t byte = 0; byte < count * 6 / 8; ++byte) {
            bytes.push_back(static_cast<std::uint8_t>((group >> (16U - (8U * byte))) & 255U));
        }
    }
    return bytes;
}

/** The plain reading of `text`, by the rules of the header's comment. */
inline reference_reading reference_base64_decode(std::string_view text, bool url, bool padded) {
    std::string_view const symbols = base64_symbols(url);
    for (char const character : text) {
        if (character != '=' && symbols.find(character) == std::string_view::npos) {
            return {.fault = error::invalid_character, .bytes = {}};
        }
    }
    if (padded ? text.size() % 4 != 0 : text.size() % 4 == 1) {
        return {.fault = error::invalid_length, .bytes = {}};
    }
    if (!reference_padding_in_place(text, padded)) {
        return {.fault = error::invalid_padding, .bytes = {}};
    }
    auto const trailing = static_cast<std::size_t>(std::ranges::count(text, '='));
    std::vector<unsigned> values;
    for (char const character : text.substr(0, text.size() - trailing)) {
        values.push_back(static_cast<unsigned>(symbols.find(character)));
    }
    std::size_t const rest = values.size() % 4;
    if ((rest == 2 && (values.back() & 15U) != 0) || (rest == 3 && (values.back() & 3U) != 0)) {
        return {.fault = error::invalid_padding, .bytes = {}};
    }
    return {.fault = std::nullopt, .bytes = reference_base64_bytes(values)};
}

}  // namespace webcpp::codecs::test

#endif  // WEBCPP_CODECS_TEST_SUPPORT_BASE64_REFERENCE_HPP
