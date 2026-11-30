// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// A pipe of a one-shot transformer stops in pipe's refusal, whose message names the two ways to
// make it a stream (B31): frame_to_image converts whole frames at once. The note that follows the
// error names the type refused.

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so the
// whole text stays on one line.
// clang-format off
// expected-error@webcpp/codecs/detail/core/pipe.hpp:* {{static assertion failed: webcpp::codecs: pipe and drain take stream transformers; make a one-shot transformer one with codecs::each (per item) or codecs::buffered (accumulating)}}
// expected-note@webcpp/codecs/detail/core/pipe.hpp:* {{because 'webcpp::codecs::test::frame_to_image' does not satisfy 'stream_transformer'}}
// clang-format on

#include "../../support/doubler.hpp"
#include "../../support/toy_media.hpp"

#include <webcpp/codecs.hpp>

int main() {
    namespace codecs = webcpp::codecs;
    static_cast<void>(codecs::pipe(codecs::test::doubler{}, codecs::test::frame_to_image{}));
    return 0;
}
