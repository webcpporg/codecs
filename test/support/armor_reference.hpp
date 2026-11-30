// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The armor's reference, which every test of it compares the library with: RFC 7468's strict form
// written plainly, by splitting the text at its line feeds. encode writes the BEGIN line, the
// padded base64 of the bytes by base64_reference.hpp's table in lines of 64 characters and the END
// line, each ended by a line feed. decode reads, in the format's order: the boundaries
// (invalid_prefix: the first line is `-----BEGIN <label>-----` with a label of RFC 7468's grammar,
// of 1 to 64 characters, the format's when it has one; the last line, the final line ending
// dropped, is
// `-----END <label>-----` with the same label), then the lines between them (invalid_length: each
// of 64 characters but the last, of 1 to 64), each line's carriage return before its line feed
// dropped, then base64's rules over the lines joined, as base64_reference.hpp reads them.

#ifndef WEBCPP_CODECS_TEST_SUPPORT_ARMOR_REFERENCE_HPP
#define WEBCPP_CODECS_TEST_SUPPORT_ARMOR_REFERENCE_HPP

#include "base64_reference.hpp"

#include <webcpp/codecs.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace webcpp::codecs::test {

/** The armor of `bytes` under `label`, by the plain table. */
inline std::string reference_armor_encode(std::string_view label,
                                          std::span<std::uint8_t const> bytes) {
    std::string const symbols = reference_base64_encode(bytes, false, true);
    std::string text = "-----BEGIN " + std::string{label} + "-----\n";
    for (std::size_t index = 0; index < symbols.size(); index += 64) {
        text += symbols.substr(index, 64);
        text += '\n';
    }
    text += "-----END " + std::string{label} + "-----\n";
    return text;
}

/** What the reference reads in an armor: its fault, or its label and bytes. */
struct armor_reference_reading {
    /** The fault, if the text has one. */
    std::optional<error> fault;
    /** The label of a text with no fault. */
    std::string label;
    /** The bytes of a text with no fault. */
    std::vector<std::uint8_t> bytes;
};

/** Whether `label` is of RFC 7468's grammar, 1 to 64 characters, by plain branches. */
inline bool reference_armor_label(std::string_view label) {
    auto const label_character = [](char character) {
        return character >= '!' && character <= '~' && character != '-';
    };
    if (label.empty() || label.size() > 64 || !label_character(label.front()) ||
        !label_character(label.back())) {
        return false;
    }
    for (std::size_t index = 0; index < label.size(); ++index) {
        char const character = label[index];
        bool const separator = character == '-' || character == ' ';
        bool const after_label_character = index > 0 && label_character(label[index - 1]);
        if (!label_character(character) && (!separator || !after_label_character)) {
            return false;
        }
    }
    return true;
}

/** The plain reading of `text`, with the format's label `expected_label` (none when empty). */
inline armor_reference_reading reference_armor_decode(std::string_view text,
                                                      std::string_view expected_label) {
    auto const prefix_fault = [] {
        return armor_reference_reading{
            .fault = error::invalid_prefix,
            .label = {},
            .bytes = {},
        };
    };
    std::vector<std::string> lines;
    std::string_view rest = text;
    if (rest.ends_with('\n')) {
        rest.remove_suffix(1);
        if (rest.ends_with('\r')) {
            rest.remove_suffix(1);
        }
    }
    for (;;) {
        std::size_t const line_feed = rest.find('\n');
        std::string_view line = rest.substr(0, line_feed);
        if (line_feed != std::string_view::npos && line.ends_with('\r')) {
            line.remove_suffix(1);
        }
        lines.emplace_back(line);
        if (line_feed == std::string_view::npos) {
            break;
        }
        rest.remove_prefix(line_feed + 1);
    }
    // A text with no line feed after its first line has no END line: its one line is the BEGIN
    // line, whose line feed is missing.
    if (lines.size() < 2 || text.find('\n') == std::string_view::npos) {
        return prefix_fault();
    }
    std::string const& begin = lines.front();
    if (!begin.starts_with("-----BEGIN ") || !begin.ends_with("-----") || begin.size() < 16) {
        return prefix_fault();
    }
    std::string const label = begin.substr(11, begin.size() - 16);
    if (!reference_armor_label(label) || (!expected_label.empty() && label != expected_label)) {
        return prefix_fault();
    }
    if (lines.back() != "-----END " + label + "-----") {
        return prefix_fault();
    }
    std::string symbols;
    for (std::size_t index = 1; index + 1 < lines.size(); ++index) {
        std::size_t const size = lines[index].size();
        bool const last = index + 2 == lines.size();
        if (last ? size == 0 || size > 64 : size != 64) {
            return {.fault = error::invalid_length, .label = {}, .bytes = {}};
        }
        symbols += lines[index];
    }
    reference_reading const payload = reference_base64_decode(symbols, false, true);
    if (payload.fault) {
        return {.fault = payload.fault, .label = {}, .bytes = {}};
    }
    return {.fault = std::nullopt, .label = label, .bytes = payload.bytes};
}

}  // namespace webcpp::codecs::test

#endif  // WEBCPP_CODECS_TEST_SUPPORT_ARMOR_REFERENCE_HPP
