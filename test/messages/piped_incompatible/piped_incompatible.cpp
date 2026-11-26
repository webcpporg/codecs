// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// A piped named directly, not made by pipe, whose first transformer's output_type is not its
// second's input_type stops in the class's own check, before its second part could read the
// intermediate's characters as packets: a doubler writes characters and packets_to_frames reads
// packets. The requirement clang prints in the error names both element types (ruling R2).

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so the
// whole text stays on one line.
// clang-format off
// expected-error@webcpp/codecs/detail/core/pipe.hpp:* {{static assertion failed due to requirement 'detail::elements_compatible(webcpp::codecs::detail::element_pair<char, webcpp::codecs::test::packet>{})': webcpp::codecs: the first transformer's output_type is not the second's input_type}}
// clang-format on

#include "../../support/doubler.hpp"
#include "../../support/toy_media.hpp"

#include <webcpp/codecs.hpp>

int main() {
    namespace codecs = webcpp::codecs;
    codecs::piped<codecs::test::doubler, codecs::test::packets_to_frames, 4> const piped{
        codecs::test::doubler{}, codecs::test::packets_to_frames{}};
    static_cast<void>(piped);
    return 0;
}
