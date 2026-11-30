// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The spec's "base58 streams only through buffered", its first half: base58 has no stream codec, so
// that codecs::encoder(formats::base58) is a one-shot transformer alone (D20), and drain of it
// stops in drain's refusal, whose message names codecs::buffered, the way to stream it (B31). The
// encoder is a named object, which drain's reference binds (ruling F2). The note that follows the
// error names the type refused.

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so the
// whole text stays on one line.
// clang-format off
// expected-error@webcpp/codecs/detail/core/pipe.hpp:* {{static assertion failed: webcpp::codecs: pipe and drain take stream transformers; make a one-shot transformer one with codecs::each (per item) or codecs::buffered (accumulating)}}
// expected-note@webcpp/codecs/detail/core/pipe.hpp:* {{because 'webcpp::codecs::format_encoder<webcpp::codecs::formats::basic_base58<100, webcpp::codecs::formats::bitcoin_alphabet>, stream_options{false, 0}>' does not satisfy 'stream_transformer'}}
// clang-format on

#include <webcpp/codecs.hpp>
#include <webcpp/codecs/base58.hpp>

#include <span>

int main() {
    namespace codecs = webcpp::codecs;
    auto encoder_object = codecs::encoder(codecs::formats::base58);
    auto const drained = codecs::drain(encoder_object, [](std::span<char const> /*piece*/) {});
    return drained.has_value() ? 0 : 1;
}
