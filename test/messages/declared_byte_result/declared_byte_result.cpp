// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// A declared type that is also a byte result (a fixed_byte_storage), decoded from hex, a pair that
// has a value codec and that its declaration does not list: the declaration governs the pair, as
// every value codec's, and the list's assertion is the build's only error (never a decode of the
// value codec, nor of the bytes).

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so the
// whole text stays on one line.
// clang-format off
// expected-error@webcpp/codecs/detail/core/contract.hpp:* {{static assertion failed due to requirement 'webcpp::codecs::detail::format_listed<webcpp::codecs::formats::hex_t, webcpp::codecs::test::declared_byte_result, webcpp::codecs::format_list<>>': webcpp::codecs: this type has no such format; the formats it has are the format_list named in this assertion}}
// clang-format on

#include "../../support/declared_byte_values.hpp"

#include <webcpp/codecs.hpp>
#include <webcpp/codecs/hex.hpp>

#include <string_view>

int main() {
    namespace codecs = webcpp::codecs;
    auto const decoded = codecs::decode<codecs::test::declared_byte_result>(
        codecs::formats::hex, std::string_view{"VC!"});
    return decoded.has_value() ? 0 : 1;
}
