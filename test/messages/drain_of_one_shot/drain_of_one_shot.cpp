// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// A format that does not stream natively has a one-shot transformer alone (D20): drain of
// whole_letters' encoder stops in drain's refusal, the message of pipe, which names the two ways
// to make it a stream (B31). The encoder is a named object, which drain's reference binds (ruling
// F2). The note that follows the error names the type refused.

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so the
// whole text stays on one line.
// clang-format off
// expected-error@webcpp/codecs/detail/core/pipe.hpp:* {{static assertion failed: webcpp::codecs: pipe and drain take stream transformers; make a one-shot transformer one with codecs::each (per item) or codecs::buffered (accumulating)}}
// expected-note@webcpp/codecs/detail/core/pipe.hpp:* {{because 'webcpp::codecs::format_encoder<webcpp::codecs::test::whole_letters_t, stream_options{false, 0}>' does not satisfy 'stream_transformer'}}
// clang-format on

#include "../../support/letters.hpp"

#include <webcpp/codecs.hpp>

#include <span>

int main() {
    namespace codecs = webcpp::codecs;
    auto encoder_object = codecs::encoder(codecs::test::whole_letters);
    auto const drained = codecs::drain(encoder_object, [](std::span<char const> /*piece*/) {});
    return drained.has_value() ? 0 : 1;
}
