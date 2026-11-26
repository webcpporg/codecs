// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// A typed decode with an allocator into a type that is no string or vector of bytes stops in the
// core's refusal, whose requirement names the type and the format's type (ruling R2): only a heap
// result takes an allocator.

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so the
// whole text stays on one line.
// clang-format off
// expected-error@webcpp/codecs/detail/core/contract.hpp:* {{static assertion failed due to requirement 'webcpp::codecs::detail::converts<not_a_heap_result, webcpp::codecs::test::letters_t>': webcpp::codecs: this format does not convert this type; include the format's header, or specialize webcpp::codecs::value_codec for the format and the type}}
// clang-format on

#include "../../support/letters.hpp"

#include <webcpp/codecs.hpp>

#include <memory>

/** A type that is no heap result. */
struct not_a_heap_result {};

int main() {
    namespace codecs = webcpp::codecs;
    auto const decoded =
        codecs::decode<not_a_heap_result>(codecs::test::letters, "ab", std::allocator<char>{});
    return decoded.has_value() ? 0 : 1;
}
