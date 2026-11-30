// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// each in place needs a bound stated as a constant expression: frame_to_bytes states none, so
// only the allocator form exists for it, and the build stops with each's message, which names the
// fix.

// The note that follows the error names the requirement the type does not satisfy.

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so the
// whole text stays on one line.
// clang-format off
// expected-error@webcpp/codecs/detail/core/adapters.hpp:* {{static assertion failed: webcpp::codecs: each(transformer, capacity<N>) needs T::max_output_size(1) as a constant expression and N >= it; declare max_output_size, raise N, or pass an allocator}}
// expected-note@webcpp/codecs/detail/core/adapters.hpp:* {{because 'webcpp::codecs::test::frame_to_bytes' does not satisfy 'has_constant_max_output_size'}}
// clang-format on

#include "../../support/toy_media.hpp"

#include <webcpp/codecs.hpp>

int main() {
    namespace codecs = webcpp::codecs;
    auto const adapter = codecs::each(codecs::test::frame_to_bytes{}, codecs::capacity<8>);
    static_cast<void>(adapter);
    return 0;
}
