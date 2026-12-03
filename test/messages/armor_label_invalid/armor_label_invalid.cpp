// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The spec's "An invalid label" (D11): the armor whose label is in its type checks its label in its
// codec, where the format is used, so that naming the type checks nothing (preflight F10); a label
// outside RFC 7468's grammar (two spaces between two labelchars) stops the build there with this
// message alone.

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so the
// whole text stays on one line.
// clang-format off
// expected-error@webcpp/codecs/armor.hpp:* {{webcpp::codecs: an armor's label is 1 to 64 characters of RFC 7468's grammar}}
// clang-format on

#include <webcpp/codecs.hpp>
#include <webcpp/codecs/armor.hpp>

#include <array>
#include <cstdint>
#include <string_view>

/** A label outside RFC 7468's grammar: two spaces between two labelchars. */
struct bad_label {
    /** The label. */
    static constexpr std::string_view value = "public  key!";
};

int main() {
    namespace codecs = webcpp::codecs;
    std::array<std::uint8_t, 4> const bytes{};
    auto const text = codecs::encode(codecs::formats::basic_armor<bad_label>{}, bytes);
    return text.has_value() ? 0 : 1;
}
