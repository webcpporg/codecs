// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// A plain bech32 and bech32m, written from BIP-173's and BIP-350's reference code with a table
// indexed by the character and branches on every fault, none of the library's arithmetic, against
// which the tests check the constant-time codec: the verdict over a text (every fault found, the
// one of the lowest value of codecs::error reported, B23), the human-readable part and the data,
// and the text of a part and data. Its rules are the format's: the separator is the last `1`, a
// text with none is invalid_prefix; a data part shorter than the checksum is invalid_length; over
// bytes, more than 4 padding bits or a non-zero one is invalid_padding; a human-readable part
// empty, over 83 characters, holding one outside 33 to 126 or other than the expected one is
// invalid_prefix; a capital and a small letter anywhere are mixed_case. Also the ASCII case folds
// the tests' texts are made with.

#ifndef WEBCPP_CODECS_TEST_SUPPORT_BECH32_REFERENCE_HPP
#define WEBCPP_CODECS_TEST_SUPPORT_BECH32_REFERENCE_HPP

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

/** bech32's alphabet, the character of each 5-bit value. */
inline constexpr std::string_view bech32_characters = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";

/** `text` with its ASCII capital letters folded to small. */
inline std::string ascii_lower(std::string_view text) {
    std::string folded{text};
    for (char& character : folded) {
        if (character >= 'A' && character <= 'Z') {
            character = static_cast<char>(character - 'A' + 'a');
        }
    }
    return folded;
}

/** `text` with its ASCII small letters raised to capital. */
inline std::string ascii_upper(std::string_view text) {
    std::string raised{text};
    for (char& character : raised) {
        if (character >= 'a' && character <= 'z') {
            character = static_cast<char>(character - 'a' + 'A');
        }
    }
    return raised;
}

namespace bech32_reference_detail {

/** BIP-173's `polymod`, with its branches. */
inline std::uint32_t polymod(std::vector<std::uint32_t> const& values) {
    constexpr std::array<std::uint32_t, 5> generator{
        0x3b6a57b2U, 0x26508e6dU, 0x1ea119faU,  // XORed in for the top's bits 0 to 2
        0x3d4233ddU, 0x2a1462b3U,               // and for its bits 3 and 4
    };
    std::uint32_t checksum = 1;
    for (std::uint32_t const value : values) {
        std::uint32_t const top = checksum >> 25U;
        checksum = ((checksum & 0x1ffffffU) << 5U) ^ value;
        for (std::size_t index = 0; index < generator.size(); ++index) {
            if (((top >> index) & 1U) != 0) {
                checksum ^= generator[index];
            }
        }
    }
    return checksum;
}

/** BIP-173's `hrp_expand` of a part already in small letters. */
inline std::vector<std::uint32_t> expand(std::string_view part) {
    std::vector<std::uint32_t> values;
    for (char const character : part) {
        values.push_back(static_cast<std::uint8_t>(character) >> 5U);
    }
    values.push_back(0);
    for (char const character : part) {
        values.push_back(static_cast<std::uint8_t>(character) & 31U);
    }
    return values;
}

/** The checksum's final constant of a variant. */
inline std::uint32_t final_constant(bool bech32m) {
    return bech32m ? 0x2bc830a3U : 1U;
}

}  // namespace bech32_reference_detail

/** The plain reading of a text: its fault, or its part, in small letters, and its data. */
struct bech32_reference_reading {
    /** The fault of the lowest value, or std::nullopt for a valid text. */
    std::optional<codecs::error> fault;
    /** The human-readable part, in small letters, of a valid text. */
    std::string part;
    /** The data, bytes or words, of a valid text. */
    std::vector<std::uint8_t> data;
};

namespace bech32_reference_detail {

/** Whether `text` holds a small letter and a capital one. */
inline bool mixes_case(std::string_view text) {
    bool const has_small = std::ranges::any_of(text, [](char c) { return c >= 'a' && c <= 'z'; });
    bool const has_capital = std::ranges::any_of(text, [](char c) { return c >= 'A' && c <= 'Z'; });
    return has_small && has_capital;
}

/** Whether `part` is no human-readable part, or not the `expected` one when that is not empty. */
inline bool bad_part(std::string_view part, std::string_view expected) {
    bool const out_of_range = std::ranges::any_of(part, [](char c) {
        auto const code = static_cast<std::uint8_t>(c);
        return code < 33 || code > 126;
    });
    return part.empty() || part.size() > 83 || out_of_range ||
           (!expected.empty() && ascii_lower(part) != ascii_lower(expected));
}

/** The values of a data part's characters, 0 for one outside the alphabet, which `bad` says. */
inline std::vector<std::uint32_t> values_of(std::string_view data, bool& bad) {
    std::vector<std::uint32_t> values;
    for (char const character : ascii_lower(data)) {
        std::size_t const value = bech32_characters.find(character);
        bad = bad || value == std::string_view::npos;
        values.push_back(value == std::string_view::npos ? 0U : static_cast<std::uint32_t>(value));
    }
    return values;
}

/**
 BIP-173's convertbits from 5 to 8 of the first `count` values, with no padding added, into
 `bytes`; whether the padding is right: at most 4 bits, all zero.
*/
inline bool regroup(std::vector<std::uint32_t> const& values, std::size_t count,
                    std::vector<std::uint8_t>& bytes) {
    std::uint32_t bits = 0;
    std::size_t bit_count = 0;
    for (std::size_t index = 0; index < count; ++index) {
        bits = (bits << 5U) | values[index];
        bit_count += 5;
        if (bit_count >= 8) {
            bit_count -= 8;
            bytes.push_back(static_cast<std::uint8_t>(bits >> bit_count));
        }
    }
    return bit_count <= 4 && (bits & ((1U << bit_count) - 1U)) == 0;
}

}  // namespace bech32_reference_detail

/**
 Decodes `text` plainly: in bech32m when `bech32m`, in words mode when `words`, in an instance of
 `maximum_length`, accepting the part `expected` alone, or any when it is empty.
*/
inline bech32_reference_reading reference_bech32_decode(std::string_view text,
                                                        std::string_view expected, bool bech32m,
                                                        bool words,
                                                        std::size_t maximum_length = 90) {
    namespace reference = bech32_reference_detail;
    bech32_reference_reading reading;
    std::size_t const separator = text.rfind('1');
    if (text.size() > maximum_length || separator == std::string_view::npos) {
        reading.fault = text.size() > maximum_length ? codecs::error::input_too_long
                                                     : codecs::error::invalid_prefix;
        return reading;
    }
    std::string_view const part = text.substr(0, separator);
    std::string_view const data = text.substr(separator + 1);
    std::vector<codecs::error> faults;
    if (reference::mixes_case(text)) {
        faults.push_back(codecs::error::mixed_case);
    }
    if (reference::bad_part(part, expected)) {
        faults.push_back(codecs::error::invalid_prefix);
    }
    bool bad_character = false;
    std::vector<std::uint32_t> const values = reference::values_of(data, bad_character);
    if (bad_character) {
        faults.push_back(codecs::error::invalid_character);
    }
    std::vector<std::uint32_t> checked = reference::expand(ascii_lower(part));
    checked.insert(checked.end(), values.begin(), values.end());
    if (data.size() < 6) {
        faults.push_back(codecs::error::invalid_length);
    } else if (!bad_character &&
               reference::polymod(checked) != reference::final_constant(bech32m)) {
        faults.push_back(codecs::error::checksum_mismatch);
    }
    std::size_t const word_count = data.size() < 6 ? 0 : data.size() - 6;
    if (words) {
        reading.data.assign(values.begin(),
                            values.begin() + static_cast<std::ptrdiff_t>(word_count));
    } else if (!reference::regroup(values, word_count, reading.data)) {
        faults.push_back(codecs::error::invalid_padding);
    }
    if (!faults.empty()) {
        reading.fault = *std::ranges::min_element(faults);
        reading.data.clear();
        return reading;
    }
    reading.part = ascii_lower(part);
    return reading;
}

/** Encodes `data` plainly under the part `part`: bytes regrouped with zero padding, or words. */
inline std::string reference_bech32_encode(std::string_view part,
                                           std::span<std::uint8_t const> data, bool bech32m,
                                           bool words) {
    namespace reference = bech32_reference_detail;
    std::vector<std::uint32_t> values;
    if (words) {
        values.assign(data.begin(), data.end());
    } else {
        std::uint32_t bits = 0;
        std::size_t bit_count = 0;
        for (std::uint8_t const byte : data) {
            bits = (bits << 8U) | byte;
            bit_count += 8;
            while (bit_count >= 5) {
                bit_count -= 5;
                values.push_back((bits >> bit_count) & 31U);
            }
        }
        if (bit_count != 0) {
            values.push_back((bits << (5 - bit_count)) & 31U);
        }
    }
    std::string const lowered = ascii_lower(part);
    std::vector<std::uint32_t> checked = reference::expand(lowered);
    checked.insert(checked.end(), values.begin(), values.end());
    checked.insert(checked.end(), 6, 0);
    std::uint32_t const final_value =
        reference::polymod(checked) ^ reference::final_constant(bech32m);
    std::string text = lowered + "1";
    for (std::uint32_t const value : values) {
        text.push_back(bech32_characters[value]);
    }
    for (std::size_t index = 0; index < 6; ++index) {
        text.push_back(bech32_characters[(final_value >> (5 * (5 - index))) & 31U]);
    }
    return text;
}

}  // namespace webcpp::codecs::test

#endif
