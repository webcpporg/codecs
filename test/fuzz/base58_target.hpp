// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// How base58's fuzz targets check their format (target.hpp's check_decoder and its encoding
// policy, pre-flight F8): base58 has no stream codec, so that its stream is
// buffered(decoder(format), capacity<maximum_characters>), which accumulates the text and decodes
// it whole at flush, a text past its capacity reported there as input_too_long, as the one-shot
// form refuses it; base58's decode is canonical, so that a text that decodes encodes back to
// itself; and an input's bytes are made the payload of a valid text by keeping as many as the
// instance's bound, `maximum_bytes`, holds, since its ceiling is far below the fuzzer's inputs.

#ifndef WEBCPP_CODECS_TEST_FUZZ_BASE58_TARGET_HPP
#define WEBCPP_CODECS_TEST_FUZZ_BASE58_TARGET_HPP

#include "target.hpp"

#include <webcpp/codecs/base58.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>
#include <vector>

namespace webcpp::codecs::test {

/**
 base58's encoding policy for target.hpp's check_decoder: the format itself, and an input's first
 `maximum_bytes` bytes.

 @tparam Format An instance of `formats::basic_base58`.
*/
template <class Format>
struct base58_encoding {
    /** The format. */
    Format format;

    /**
     The format that encodes the bytes of a text that decoded.

     @param text The text.
     @return The format itself.
    */
    [[nodiscard]] Format reencoding(std::string_view text) const noexcept {
        static_cast<void>(text);
        return format;
    }

    /**
     The format that encodes an input's bytes into a valid text.

     @return The format itself.
    */
    [[nodiscard]] Format generating() const noexcept { return format; }

    /**
     The input's first bytes that the format's bound holds.

     @param input_bytes The input's bytes.
     @param storage A buffer the policy may write the bytes into, unused.
     @return The bytes kept.
    */
    [[nodiscard]] std::span<std::uint8_t const> valid_bytes(
        std::span<std::uint8_t const> input_bytes, std::vector<std::uint8_t>& storage) const {
        static_cast<void>(storage);
        return input_bytes.first(std::min(input_bytes.size(), Format::maximum_bytes));
    }
};

/**
 Checks a base58 format on a fuzzer's input, as target.hpp's check_decoder does, its stream through
 buffered in place, with base58's encoding policy; the round trip is the text itself.

 @param format The format.
 @param input The fuzzer's input.
*/
template <class Format>
void check_base58_decoder(Format const& format, std::span<std::uint8_t const> input) {
    check_decoder(
        format,
        codecs::buffered(codecs::decoder(format), codecs::capacity<Format::maximum_characters>),
        input, round_trip::same_text, base58_encoding<Format>{.format = format});
}

}  // namespace webcpp::codecs::test

#endif
