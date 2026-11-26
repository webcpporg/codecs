// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// A program that decodes into a type the format does not convert stops in the core's refusal,
// whose requirement names the type and the format's type (ruling R2). The type is printed
// differently by libc++ and libstdc++, so the directive matches both.

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so the
// whole text stays on one line.
// clang-format off
// expected-error-re@webcpp/codecs/detail/core/contract.hpp:* {{static assertion failed due to requirement 'webcpp::codecs::detail::converts<std::chrono::duration<long{{( long)?}}, std::ratio<1, 1>>, webcpp::codecs::test::letters_t>': webcpp::codecs: this format does not convert this type; include the format's header, or specialize webcpp::codecs::value_codec for the format and the type}}
// clang-format on

#include "../../support/letters.hpp"

#include <webcpp/codecs.hpp>

#include <chrono>
#include <string_view>

int main() {
    namespace codecs = webcpp::codecs;
    auto const decoded =
        codecs::decode<std::chrono::seconds>(codecs::test::letters, std::string_view{"ab"});
    return decoded.has_value() ? 0 : 1;
}
