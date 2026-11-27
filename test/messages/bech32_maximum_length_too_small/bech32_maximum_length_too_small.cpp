// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The spec's "A maximum length below the shortest text" (owner decision 27): a bech32 text is at
// least 8 characters, a one-character human-readable part, the separator and the six of the
// checksum, so that an instance of a shorter maximum could hold no text; naming
// basic_bech32<bech32_variant::bech32, 7> stops the build with this message alone.

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so the
// whole text stays on one line.
// clang-format off
// expected-error@webcpp/codecs/bech32.hpp:* {{webcpp::codecs: a bech32 maximum length is at least 8 characters}}
// clang-format on

#include <webcpp/codecs/bech32.hpp>

int main() {
    namespace formats = webcpp::codecs::formats;
    formats::basic_bech32<formats::bech32_variant::bech32, 7> const format{};
    return format.human_readable_part().empty() ? 0 : 1;
}
