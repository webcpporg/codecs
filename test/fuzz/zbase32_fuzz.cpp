// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The fuzz target of z-base-32 (the change zbase32): every input is a text decoded in
// formats::zbase32, through the buffer form with no heap and through its public and secret
// streams, each split where the input's seed chooses, which give the same bytes or the same error;
// what decodes encodes back to the same text, since decode is canonical (lower case alone, no
// padding, zero trailing bits); the input's bytes are also encoded, and their text checked alike
// (target.hpp).

#include "target.hpp"

#include <webcpp/codecs/zbase32.hpp>

#include <cstddef>
#include <cstdint>
#include <span>

// NOLINTNEXTLINE(readability-identifier-naming): libFuzzer's name for the target
extern "C" int LLVMFuzzerTestOneInput(std::uint8_t const* data, std::size_t size) {
    namespace formats = webcpp::codecs::formats;
    namespace test = webcpp::codecs::test;
    test::check_decoder(formats::zbase32, std::span{data, size}, test::round_trip::same_text);
    return 0;
}
