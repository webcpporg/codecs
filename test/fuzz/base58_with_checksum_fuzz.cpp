// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The fuzz target of base58 with a checksum (D15): every input is a text decoded in the tests'
// test::base58_with_checksum (support/base58_checksum.hpp, owner decision 26), through the buffer
// form with no heap and through buffered(decoder(format), capacity<143>) and its secret twin, each
// split where the input's seed chooses, which give the same bytes or the same error: a checksum
// that does not match, fewer bytes than the checksum, texts past the bound and those whose payload
// would pass it among them; what decodes encodes back to the same text; the input's first 100 bytes
// are also encoded with their checksum, and their text checked alike, the one way the fuzzer's
// inputs reach a valid checksum (base58_target.hpp, target.hpp).

#include "base58_target.hpp"

#include "../support/base58_checksum.hpp"

#include <cstddef>
#include <cstdint>
#include <span>

// NOLINTNEXTLINE(readability-identifier-naming): libFuzzer's name for the target
extern "C" int LLVMFuzzerTestOneInput(std::uint8_t const* data, std::size_t size) {
    webcpp::codecs::test::check_base58_decoder(webcpp::codecs::test::base58_with_checksum,
                                               std::span{data, size});
    return 0;
}
