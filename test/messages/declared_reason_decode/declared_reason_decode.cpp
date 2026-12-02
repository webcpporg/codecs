// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// A reason of the declaration in the decode direction alone (its Jamfile defines
// WEBCPP_CODECS_TEST_DECODE_REASON): the decode of a toy_point from toy_raw, a listed pair, stops
// in the declaration's own assertion, in the test's header, with its sentence alone (design D10's
// first refusal). The encode of the same pair builds: the run test declared_reason_encode_builds.
// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so the
// whole text stays on one line.
// clang-format off
// expected-error@../../support/declared_values.hpp:* {{webcpp::codecs::test: a point decodes from its spki form}}
// clang-format on

#include "../../support/declared_values.hpp"

#include <webcpp/codecs.hpp>

#include <array>
#include <cstdint>
#include <span>

int main() {
    namespace codecs = webcpp::codecs;
    std::array<std::uint8_t, 8> const bytes{1, 2, 3, 4, 5, 6, 7, 8};
    auto const decoded = codecs::decode<codecs::test::toy_point>(
        codecs::test::toy_raw, std::span<std::uint8_t const>{bytes});
    return decoded.has_value() ? 0 : 1;
}
