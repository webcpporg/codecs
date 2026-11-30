// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The fuzz target of base64url (D15): every input is a text decoded in formats::base64url, through
// the buffer form with no heap and through its public and secret streams, each split where the
// input's seed chooses, which give the same bytes or the same error; what decodes encodes back to
// the same text, since decode is canonical; the input's bytes are also encoded, and their text
// checked alike (target.hpp). The same input is checked in base64url with its padding written, so
// that both paddings are run by the one target.

#include "target.hpp"

#include <webcpp/codecs/base64.hpp>

#include <cstddef>
#include <cstdint>
#include <span>

// NOLINTNEXTLINE(readability-identifier-naming): libFuzzer's name for the target
extern "C" int LLVMFuzzerTestOneInput(std::uint8_t const* data, std::size_t size) {
    namespace formats = webcpp::codecs::formats;
    namespace test = webcpp::codecs::test;
    test::check_decoder(formats::base64url, std::span{data, size}, test::round_trip::same_text);
    test::check_decoder(formats::base64url(formats::padding::written), std::span{data, size},
                        test::round_trip::same_text);
    return 0;
}
