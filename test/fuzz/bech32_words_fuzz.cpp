// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The fuzz target of bech32 in words mode (D15): every input is a text decoded in
// formats::bech32.words(), which accepts any human-readable part, through the buffer form with no
// heap and through its public and secret stream decoders, which hold the text, each split where the
// input's seed chooses, which give the same words or the same error; what decodes encodes back,
// under the part its parts decode returned, to the same text case folded (pre-flight F8); the
// input's first bytes, their low five bits, are also encoded under "fuzz" as words, and their text
// checked alike (bech32_target.hpp, target.hpp).

#include "bech32_target.hpp"

#include <cstddef>
#include <cstdint>
#include <span>

// NOLINTNEXTLINE(readability-identifier-naming): libFuzzer's name for the target
extern "C" int LLVMFuzzerTestOneInput(std::uint8_t const* data, std::size_t size) {
    webcpp::codecs::test::check_bech32_decoder(webcpp::codecs::formats::bech32.words(),
                                               std::span{data, size});
    return 0;
}
