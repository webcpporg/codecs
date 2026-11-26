// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// A secret pipe wipes its intermediate with secure::erase_secret, which writes bytes: elements that
// are not trivially copyable stop the build with the pipe's message.

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so the
// whole text stays on one line.
// clang-format off
// expected-error@webcpp/codecs/detail/core/pipe.hpp:* {{static assertion failed due to requirement 'detail::wipeable_elements_v<true, webcpp::codecs::test::wide>': webcpp::codecs: a secret pipe wipes its intermediate with secure::erase_secret, so the first transformer's output_type is trivially copyable}}
// clang-format on

#include "../../support/secret_wide.hpp"

#include <webcpp/codecs.hpp>

int main() {
    namespace codecs = webcpp::codecs;
    codecs::piped<codecs::test::secret_wide, codecs::test::secret_wide, 4> const piped{
        codecs::test::secret_wide{}, codecs::test::secret_wide{}};
    static_cast<void>(piped);
    return 0;
}
