// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// A composition the declaration refuses by a reason of its own, an armor_t over toy_spki whatever
// its label (the shape of crypto's PEM): the declaration's sentence alone, before the composition's
// inner link, which converts.
// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so the
// whole text stays on one line.
// clang-format off
// expected-error@../../support/declared_values.hpp:* {{webcpp::codecs::test: a point's armor is the toy's own}}
// clang-format on

#include "../../support/declared_values.hpp"

#include <webcpp/codecs.hpp>
#include <webcpp/codecs/armor.hpp>

int main() {
    namespace codecs = webcpp::codecs;
    auto const encoded =
        codecs::encode(codecs::over{codecs::formats::armor("CERTIFICATE"), codecs::test::toy_spki},
                       codecs::test::toy_point_example);
    return encoded.has_value() ? 0 : 1;
}
