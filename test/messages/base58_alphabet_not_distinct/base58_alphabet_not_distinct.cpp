// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The spec's "An alphabet of the program's own", its second half (owner decision 25): an alphabet
// of 58 characters with one repeated, Bitcoin's with `z` replaced by `1`, satisfies the concept
// base58_alphabet, but naming basic_base58<100, repeated> stops the build with this message alone.

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so the
// whole text stays on one line.
// clang-format off
// expected-error@webcpp/codecs/base58.hpp:* {{webcpp::codecs: a base58 alphabet is 58 distinct characters}}
// clang-format on

#include <webcpp/codecs/base58.hpp>

#include <string_view>

/** Bitcoin's alphabet with its last character, `z`, replaced by its first, `1`. */
struct repeated {
    /** The characters, `1` twice. */
    static constexpr std::string_view characters =
        "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxy1";
};

static_assert(webcpp::codecs::formats::base58_alphabet<repeated>);

int main() {
    namespace formats = webcpp::codecs::formats;
    formats::basic_base58<100, repeated> const format{};
    return format.name.empty() ? 1 : 0;
}
