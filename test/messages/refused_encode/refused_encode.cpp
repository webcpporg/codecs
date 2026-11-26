// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// A program that encodes a type the format does not convert, without a token, stops in the
// core's refusal, whose requirement names the type and the format's type (ruling R2).

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so the
// whole text stays on one line.
// clang-format off
// expected-error@webcpp/codecs/detail/core/contract.hpp:* {{static assertion failed due to requirement 'webcpp::codecs::detail::converts<int, webcpp::codecs::test::letters_t>': webcpp::codecs: this format does not convert this type; include the format's header, or specialize webcpp::codecs::value_codec for the format and the type}}
// clang-format on

#include "../../support/letters.hpp"

#include <webcpp/codecs.hpp>

int main() {
    namespace codecs = webcpp::codecs;
    auto const encoded = codecs::encode(codecs::test::letters, 42);
    return encoded.has_value() ? 0 : 1;
}
