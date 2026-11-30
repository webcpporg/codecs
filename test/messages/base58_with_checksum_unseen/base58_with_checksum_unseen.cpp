// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The spec's "A base58 checksum of hash's kind", its last clause (pre-flight F13): a program that
// includes <webcpp/codecs/base58.hpp> alone, and not the header that declares
// base58_with_checksum (test/support/base58_checksum.hpp, as hash's own header would), does not see
// the name, and stops at it. The namespace exists, as a library's namespace does that the program
// sees through its other headers; the format's name is not in it.

#include <webcpp/codecs/base58.hpp>

#include <cstdint>
#include <vector>

/** The tests' namespace, declared by the program's other headers, but not the format. */
namespace webcpp::codecs::test {}  // namespace webcpp::codecs::test

int main() {
    namespace codecs = webcpp::codecs;
    std::vector<std::uint8_t> const payload{0x01};
    // clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so the
    // whole text stays on one line.
    // clang-format off
    // expected-error@+2 {{no member named 'base58_with_checksum' in namespace 'webcpp::codecs::test'}}
    // clang-format on
    static_cast<void>(codecs::encode(codecs::test::base58_with_checksum, payload));
    return 0;
}
