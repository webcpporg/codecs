// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// A pipe whose first transformer's output_type is not its second's input_type stops in pipe's
// refusal, whose requirement names both element types (ruling R2): a doubler writes characters
// and packets_to_frames reads packets. The requirement is a concept, which clang prints in the
// note that follows the error rather than in the error's own line.

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so the
// whole text stays on one line.
// clang-format off
// expected-error@webcpp/codecs/detail/core/pipe.hpp:* {{static assertion failed: webcpp::codecs: the first transformer's output_type is not the second's input_type}}
// expected-note@webcpp/codecs/detail/core/pipe.hpp:* {{because 'detail::compatible_elements<char, webcpp::codecs::test::packet>' evaluated to false}}
// clang-format on

#include "../../support/doubler.hpp"
#include "../../support/toy_media.hpp"

#include <webcpp/codecs.hpp>

int main() {
    namespace codecs = webcpp::codecs;
    static_cast<void>(codecs::pipe(codecs::test::doubler{}, codecs::test::packets_to_frames{}));
    return 0;
}
