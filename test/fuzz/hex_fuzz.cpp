// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The fuzz target of hex (D15): every input is a text decoded in formats::hex, through the buffer
// form with no heap and through its public and secret streams, each split where the input's seed
// chooses, which give the same bytes or the same error; what decodes encodes back to the same text
// with its letters folded to one case, since decode takes either case and encode writes lower case;
// the input's bytes are also encoded, and their text checked alike (target.hpp).

#include "target.hpp"

#include <webcpp/codecs/hex.hpp>

#include <cstddef>
#include <cstdint>
#include <span>

// NOLINTNEXTLINE(readability-identifier-naming): libFuzzer's name for the target
extern "C" int LLVMFuzzerTestOneInput(std::uint8_t const* data, std::size_t size) {
    webcpp::codecs::test::check_decoder(webcpp::codecs::formats::hex, std::span{data, size},
                                        webcpp::codecs::test::round_trip::same_text_any_case);
    return 0;
}
