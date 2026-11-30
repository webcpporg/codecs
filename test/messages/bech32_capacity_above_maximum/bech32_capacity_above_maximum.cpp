// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// A decoder's hold is at most its format's maximum_hold (bech32's maximum length): a larger hold
// could hold nothing the format accepts, so the bare call
// codecs::decoder(formats::bech32, codecs::capacity<128>) over an instance of maximum length 90
// stops the build with the core's message alone, which names no format, and so does its
// secret_operation overload. The hold is checked from the stream codec's maximum_hold before any
// decoder type is named, so nothing else fails (no stream_transformer and no "holds nothing" error,
// and no instantiation in the exception specification).

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so the
// whole text stays on one line.
// clang-format off
// expected-error@webcpp/codecs/detail/core/format_transformer.hpp:* 2 {{webcpp::codecs: codecs::capacity<N> asks a hold above the format's maximum_hold, the longest its stream decoder holds; give a capacity of at most maximum_hold, or a format whose maximum_hold is larger}}
// clang-format on

#include <webcpp/codecs.hpp>
#include <webcpp/codecs/bech32.hpp>

int main() {
    namespace codecs = webcpp::codecs;
    namespace formats = webcpp::codecs::formats;
    codecs::decoder(formats::bech32, codecs::capacity<128>);
    codecs::decoder(formats::bech32, codecs::secret_operation, codecs::capacity<128>);
    return 0;
}
