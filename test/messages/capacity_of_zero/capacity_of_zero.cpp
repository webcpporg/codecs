// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// codecs::capacity<N> sets the hold of a decoder that holds its input, as bech32's (D20, B47), and
// a hold is 1 or more: 0 in stream_options is the decoder's default, so capacity<0> would give the
// default in silence. holding_letters' decoder holds its input, so the build stops with this
// message alone, in each of the three overloads that take a capacity.

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so the
// whole text stays on one line.
// clang-format off
// expected-error@webcpp/codecs/detail/core/format_transformer.hpp:* 3 {{static assertion failed due to requirement 'webcpp::codecs::detail::hold_of_one_or_more<0>': webcpp::codecs: codecs::capacity<N> sets the hold of a decoder that holds its input, and a hold is 1 or more; for the decoder's default hold, call codecs::decoder(format) without a capacity}}
// clang-format on

#include "../../support/letters.hpp"

#include <webcpp/codecs.hpp>

int main() {
    namespace codecs = webcpp::codecs;
    codecs::decoder(codecs::test::holding_letters, codecs::capacity<0>);
    codecs::decoder(codecs::test::holding_letters, codecs::secret_operation, codecs::capacity<0>);
    codecs::decoder(codecs::test::holding_letters, codecs::capacity<0>, codecs::secret_operation);
    return 0;
}
