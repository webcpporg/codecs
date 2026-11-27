// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// A bech32 decoder's hold is at most its format's maximum length: a larger hold could hold nothing
// the format accepts, so a decoder of a capacity of 128 over an instance of maximum length 90 stops
// the build with this message alone.

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so the
// whole text stays on one line.
// clang-format off
// expected-error@webcpp/codecs/bech32.hpp:* {{webcpp::codecs: a bech32 decoder holds at most its format's maximum length; name a larger instance of basic_bech32 for a longer text}}
// clang-format on

#include <webcpp/codecs.hpp>
#include <webcpp/codecs/bech32.hpp>

int main() {
    namespace codecs = webcpp::codecs;
    namespace formats = webcpp::codecs::formats;
    // The decoder's class itself: the hold is what codecs::decoder(format, capacity<128>) names.
    using held_decoder =
        codecs::stream_codec<formats::basic_bech32<formats::bech32_variant::bech32>>::decoder<
            codecs::stream_options{.secret = false, .capacity = 128}>;
    return sizeof(held_decoder) == 0 ? 1 : 0;
}
