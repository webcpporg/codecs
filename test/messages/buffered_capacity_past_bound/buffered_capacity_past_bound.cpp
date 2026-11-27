// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// buffered in place sizes its output by the transformer's bound at the capacity, which saturates
// at SIZE_MAX past the bound of an instance of a bounded format (here base58's 256 bytes, in a
// capacity of 1024): the build stops with buffered's message, which names the fix, rather than
// with the size error of std::array.

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so the
// whole text stays on one line.
// clang-format off
// expected-error@webcpp/codecs/detail/core/adapters.hpp:* {{static assertion failed: webcpp::codecs: buffered(transformer, capacity<N>): the capacity is past the transformer's bound; choose a capacity within it or a larger instance}}
// clang-format on

#include <webcpp/codecs.hpp>
#include <webcpp/codecs/base58.hpp>

int main() {
    namespace codecs = webcpp::codecs;
    namespace formats = webcpp::codecs::formats;
    auto const adapter =
        codecs::buffered(codecs::encoder(formats::basic_base58<256, formats::bitcoin_alphabet>{}),
                         codecs::capacity<1024>);
    static_cast<void>(adapter);
    return 0;
}
