// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// A declared type that is also a byte input, encoded in hex, a pair that has a value codec and that
// its declaration refuses by a reason: the declaration governs the pair, as every value codec's,
// and its sentence is the build's only error (never the value codec's encoding, nor the bytes').

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so the
// whole text stays on one line.
// clang-format off
// expected-error@../../support/declared_byte_values.hpp:* {{webcpp::codecs::test: a byte value's hex is the declaration's to refuse}}
// clang-format on

#include "../../support/declared_byte_values.hpp"

#include <webcpp/codecs.hpp>
#include <webcpp/codecs/hex.hpp>

int main() {
    namespace codecs = webcpp::codecs;
    auto const encoded = codecs::encode(codecs::formats::hex, codecs::test::declared_byte_input{});
    return encoded.has_value() ? 0 : 1;
}
