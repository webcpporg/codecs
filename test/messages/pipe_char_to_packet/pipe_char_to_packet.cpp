// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The spec's scenario "Types refuse a wrong pipe": hex's encoder writes characters and
// packets_to_frames reads packets, so a pipe of the two stops in pipe's refusal, whose requirement
// names both element types, char and webcpp::codecs::test::packet (ruling R2). The requirement is
// a concept, which clang prints in the note that follows the error rather than in the error's own
// line.

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so the
// whole text stays on one line.
// clang-format off
// expected-error@webcpp/codecs/detail/core/pipe.hpp:* {{static assertion failed: webcpp::codecs: the first transformer's output_type is not the second's input_type}}
// expected-note@webcpp/codecs/detail/core/pipe.hpp:* {{because 'detail::compatible_elements<char, webcpp::codecs::test::packet>' evaluated to false}}
// clang-format on

#include "../../support/toy_media.hpp"

#include <webcpp/codecs.hpp>
#include <webcpp/codecs/hex.hpp>

int main() {
    namespace codecs = webcpp::codecs;
    static_cast<void>(
        codecs::pipe(codecs::encoder(codecs::formats::hex), codecs::test::packets_to_frames{}));
    return 0;
}
