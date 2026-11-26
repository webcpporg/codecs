// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// A value codec's format has no transformer (D20): be16 converts typed values whole, so encoder
// of it stops the build with a message that says so. The note that follows the error names the
// format refused.

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so the
// whole text stays on one line.
// clang-format off
// expected-error@webcpp/codecs/detail/core/format_transformer.hpp:* {{static assertion failed: webcpp::codecs: a value codec's format has no transformer; typed values are converted whole by codecs::encode and codecs::decode}}
// expected-note@webcpp/codecs/detail/core/format_transformer.hpp:* {{because 'webcpp::codecs::test::be16_t' does not satisfy 'has_codec'}}
// clang-format on

#include "../../support/be16.hpp"

#include <webcpp/codecs.hpp>

int main() {
    namespace codecs = webcpp::codecs;
    codecs::encoder(codecs::test::be16);
    return 0;
}
