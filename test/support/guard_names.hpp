// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// Which function holds the first timing guard that support/timing_seam.hpp recorded, read from its
// `function_name()` as every compiler spells it: a qualified name whole, after a space or at the
// start, and before its parameters or its template arguments. MSVC writes a function template's
// arguments after its name (`webcpp::codecs::decode<...>(...)`), clang and GCC do not.

#ifndef WEBCPP_CODECS_TEST_SUPPORT_GUARD_NAMES_HPP
#define WEBCPP_CODECS_TEST_SUPPORT_GUARD_NAMES_HPP

#include "timing_seam.hpp"

#include <cstddef>
#include <string_view>

namespace webcpp::codecs::test {

/**
 Whether the first guard since the last reset is held by `function`, a qualified name, as the
 compiler spells it (so that `webcpp::codecs::encode` is not `webcpp::codecs::encoded_size`).
*/
inline bool first_guard_in(std::string_view function) {
    if (timing_first_entry == nullptr) {
        return false;
    }
    std::string_view const spelled{timing_first_entry};
    for (std::size_t at = spelled.find(function); at != std::string_view::npos;
         at = spelled.find(function, at + 1)) {
        std::size_t const after = at + function.size();
        bool const starts = at == 0 || spelled[at - 1] == ' ';
        bool const ends =
            after < spelled.size() && (spelled[after] == '(' || spelled[after] == '<');
        if (starts && ends) {
            return true;
        }
    }
    return false;
}

}  // namespace webcpp::codecs::test

#endif  // WEBCPP_CODECS_TEST_SUPPORT_GUARD_NAMES_HPP
