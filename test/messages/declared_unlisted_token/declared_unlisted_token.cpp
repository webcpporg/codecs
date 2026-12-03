// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The unlisted pair of declared_unlisted encoded into a token of codecs': the list's assertion
// alone.
// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so the
// whole text stays on one line.
// clang-format off
// expected-error@webcpp/codecs/detail/core/contract.hpp:* {{static assertion failed due to requirement 'webcpp::codecs::detail::format_listed<webcpp::codecs::test::toy_der_t, webcpp::codecs::test::toy_point, webcpp::codecs::format_list<webcpp::codecs::test::toy_raw_t, webcpp::codecs::test::toy_spki_t>>': webcpp::codecs: this type has no such format; the formats it has are the format_list named in this assertion}}
// clang-format on

#include "../../support/declared_values.hpp"

#include <webcpp/codecs.hpp>

int main() {
    namespace codecs = webcpp::codecs;
    auto const encoded = codecs::encode(codecs::test::toy_der, codecs::test::toy_point_example,
                                        codecs::tokens::fixed<16>{});
    return encoded.has_value() ? 0 : 1;
}
