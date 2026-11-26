// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// A secret buffered wipes its storage with secure::erase_secret, which writes bytes: elements that
// are not trivially copyable stop the build with buffered's message.

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so the
// whole text stays on one line.
// clang-format off
// expected-error@webcpp/codecs/detail/core/adapters.hpp:* {{static assertion failed due to requirement 'detail::wipeable_elements_v<true, webcpp::codecs::test::wide>': webcpp::codecs: a secret buffered wipes its storage with secure::erase_secret, so T's input_type and output_type are trivially copyable}}
// clang-format on

#include "../../support/secret_wide.hpp"

#include <webcpp/codecs.hpp>

int main() {
    namespace codecs = webcpp::codecs;
    auto const adapter = codecs::buffered(codecs::test::secret_wide{}, codecs::capacity<8>);
    static_cast<void>(adapter);
    return 0;
}
