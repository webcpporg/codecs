// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The fuzz target of base58 (D15): every input is a text decoded in formats::base58, through the
// buffer form with no heap and through buffered(decoder(base58), capacity<137>) and its secret
// twin, each split where the input's seed chooses, which give the same bytes or the same error,
// texts past the bound and those whose payload would pass it included; what decodes encodes back to
// the same text, since decode is canonical; the input's first 100 bytes are also encoded, and their
// text checked alike (base58_target.hpp, target.hpp).

#include "base58_target.hpp"

#include <cstddef>
#include <cstdint>
#include <span>

// NOLINTNEXTLINE(readability-identifier-naming): libFuzzer's name for the target
extern "C" int LLVMFuzzerTestOneInput(std::uint8_t const* data, std::size_t size) {
    webcpp::codecs::test::check_base58_decoder(webcpp::codecs::formats::base58,
                                               std::span{data, size});
    return 0;
}
