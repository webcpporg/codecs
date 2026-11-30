// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// codecs::capacity<N> sets the hold of a decoder that holds its input, as bech32's (D20, B47):
// letters' decoder holds one letter of a pair and nothing more, so the build stops with a message
// that says so.

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so the
// whole text stays on one line.
// clang-format off
// expected-error@webcpp/codecs/detail/core/format_transformer.hpp:* {{static assertion failed: webcpp::codecs: codecs::capacity<N> sets the hold of a decoder that holds its input, as bech32's; this format's decoder holds nothing}}
// clang-format on

#include "../../support/letters.hpp"

#include <webcpp/codecs.hpp>

int main() {
    namespace codecs = webcpp::codecs;
    codecs::decoder(codecs::test::letters, codecs::capacity<8>);
    return 0;
}
