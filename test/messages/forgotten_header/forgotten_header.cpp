// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// A program that names a format without including its header stops at the name: the core
// declares the namespace of the formats and no format in it.

#include <webcpp/codecs.hpp>

#include <cstdint>
#include <vector>

int main() {
    namespace codecs = webcpp::codecs;
    // clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so the
    // whole text stays on one line.
    // clang-format off
    // expected-error@+2 {{no member named 'base64' in namespace 'webcpp::codecs::formats'}}
    // clang-format on
    static_cast<void>(codecs::encode(codecs::formats::base64, std::vector<std::uint8_t>{}));
    return 0;
}
