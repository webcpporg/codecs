// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// A declared type decoded from a format its declaration does not list: the list's assertion alone,
// before the absence of a decode in the pair's value codec (design D10's order).
// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so the
// whole text stays on one line.
// clang-format off
// expected-error@webcpp/codecs/detail/core/contract.hpp:* {{static assertion failed due to requirement 'webcpp::codecs::detail::format_listed<webcpp::codecs::test::toy_der_t, webcpp::codecs::test::toy_point, webcpp::codecs::format_list<webcpp::codecs::test::toy_raw_t, webcpp::codecs::test::toy_spki_t>>': webcpp::codecs: this type has no such format; the formats it has are the format_list named in this assertion}}
// clang-format on

#include "../../support/declared_values.hpp"

#include <webcpp/codecs.hpp>

#include <array>
#include <cstdint>
#include <span>

int main() {
    namespace codecs = webcpp::codecs;
    std::array<std::uint8_t, 10> const bytes{0x04, 0x08, 1, 2, 3, 4, 5, 6, 7, 8};
    auto const decoded = codecs::decode<codecs::test::toy_point>(
        codecs::test::toy_der, std::span<std::uint8_t const>{bytes});
    return decoded.has_value() ? 0 : 1;
}
