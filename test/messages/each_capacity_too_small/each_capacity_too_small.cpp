// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// each in place holds one item's output: frame_to_bytes_bounded states four bytes a frame, which
// a capacity of two cannot hold, and the build stops with each's message, which names the fix.

// The note that follows the error gives the bound and the capacity.

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so the
// whole text stays on one line.
// clang-format off
// expected-error@webcpp/codecs/detail/core/adapters.hpp:* {{static assertion failed: webcpp::codecs: each(transformer, capacity<N>) needs T::max_output_size(1) as a constant expression and N >= it; declare max_output_size, raise N, or pass an allocator}}
// expected-note@webcpp/codecs/detail/core/adapters.hpp:* {{(4 <= 2) evaluated to false}}
// clang-format on

#include "../../support/toy_media.hpp"

#include <webcpp/codecs.hpp>

int main() {
    namespace codecs = webcpp::codecs;
    auto const adapter = codecs::each(codecs::test::frame_to_bytes_bounded{}, codecs::capacity<2>);
    static_cast<void>(adapter);
    return 0;
}
