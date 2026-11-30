// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The case changes the tests of a case-insensitive format (hex, base32's lower case, bech32's
// all-lower or all-upper) make of a text, once for all of them. mixed_case and lower_case change
// the letters `a` to `f` and `A` to `F`, the digits of hex; ascii_mixed_case and ascii_lower_case
// every letter of ASCII, base32's; other characters stay.

#ifndef WEBCPP_CODECS_TEST_SUPPORT_LETTER_CASES_HPP
#define WEBCPP_CODECS_TEST_SUPPORT_LETTER_CASES_HPP

#include <cstddef>
#include <string>
#include <string_view>

namespace webcpp::codecs::test {

/** `text` with every other letter's case changed: mixed case. */
inline std::string mixed_case(std::string_view text) {
    std::string mixed{text};
    for (std::size_t index = 0; index < mixed.size(); index += 2) {
        char const character = mixed[index];
        if (character >= 'a' && character <= 'f') {
            mixed[index] = static_cast<char>(character - 'a' + 'A');
        } else if (character >= 'A' && character <= 'F') {
            mixed[index] = static_cast<char>(character - 'A' + 'a');
        }
    }
    return mixed;
}

/** `text` in lower case. */
inline std::string lower_case(std::string_view text) {
    std::string lowered{text};
    for (char& character : lowered) {
        if (character >= 'A' && character <= 'F') {
            character = static_cast<char>(character - 'A' + 'a');
        }
    }
    return lowered;
}

/** `text` with every letter of ASCII, `A` to `Z`, in lower case. */
inline std::string ascii_lower_case(std::string_view text) {
    std::string lowered{text};
    for (char& character : lowered) {
        if (character >= 'A' && character <= 'Z') {
            character = static_cast<char>(character - 'A' + 'a');
        }
    }
    return lowered;
}

/** `text` with every other letter of ASCII, `A` to `Z` or `a` to `z`, in the other case. */
inline std::string ascii_mixed_case(std::string_view text) {
    std::string mixed{text};
    for (std::size_t index = 0; index < mixed.size(); index += 2) {
        char const character = mixed[index];
        if (character >= 'a' && character <= 'z') {
            mixed[index] = static_cast<char>(character - 'a' + 'A');
        } else if (character >= 'A' && character <= 'Z') {
            mixed[index] = static_cast<char>(character - 'A' + 'a');
        }
    }
    return mixed;
}

}  // namespace webcpp::codecs::test

#endif
