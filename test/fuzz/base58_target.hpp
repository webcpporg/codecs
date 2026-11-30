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
// base58's secret conversion is a separate algorithm, so that every input also runs through it, in
// a secret operation: the text decoded through tokens::secret and the valid bytes encoded through
// buffered(encoder(format, secret_operation)), each giving the public conversion's bytes, text or
// error.

#ifndef WEBCPP_CODECS_TEST_FUZZ_BASE58_TARGET_HPP
#define WEBCPP_CODECS_TEST_FUZZ_BASE58_TARGET_HPP

#include "target.hpp"

#include <webcpp/codecs/base58.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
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
 Checks that base58's secret conversion gives the public one's results on the fuzzer's input: the
 text decodes through `tokens::secret` to the same bytes or the same error, and the bytes the
 policy keeps encode, through a secret buffered encoder, to the public text, which decodes back
 through `tokens::secret` to them.

 @param format The format.
 @param input The fuzzer's input.
*/
template <class Format>
void check_base58_secret_conversion(Format const& format, std::span<std::uint8_t const> input) {
    std::size_t const seed_size = std::min(input.size(), split_seed_size);
    std::span<std::uint8_t const> const text_bytes = input.subspan(seed_size);
    std::string_view const text{reinterpret_cast<char const*>(text_bytes.data()),
                                text_bytes.size()};
    auto const expect_secret_decode = [&](std::string_view encoded) {
        auto const publicly = codecs::decode(format, encoded);
        auto const secretly = codecs::decode(format, encoded, tokens::secret);
        fuzz_detail::expect(publicly.has_value() == secretly.has_value(),
                            "the secret decode's verdict differs from the public decode's");
        if (!publicly) {
            fuzz_detail::expect(publicly.error() == secretly.error(),
                                "the secret decode's error differs from the public decode's");
            return;
        }
        std::span<std::uint8_t const> const secret_view = secretly->view();
        fuzz_detail::expect(std::ranges::equal(publicly.value(), secret_view),
                            "the secret decode's bytes differ from the public decode's");
    };
    expect_secret_decode(text);

    std::span<std::uint8_t const> const kept =
        text_bytes.first(std::min(text_bytes.size(), Format::maximum_bytes));
    std::string const expected_text = codecs::encode(format, kept).value();
    auto encoder = codecs::buffered(codecs::encoder(format, codecs::secret_operation),
                                    codecs::capacity<Format::maximum_bytes>);
    std::vector<char> encoded(Format::maximum_characters + 1, '\0');
    bool const sent = encoder.send(kept).has_value() && encoder.flush().has_value();
    auto const received = encoder.receive(std::span{encoded});
    fuzz_detail::expect(sent && received.has_value() && received->flow == codecs::flow::finished,
                        "the secret encode did not finish");
    fuzz_detail::expect(std::string_view{encoded.data(), received->count} == expected_text,
                        "the secret encode's text differs from the public encode's");
    expect_secret_decode(expected_text);
}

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
        codecs::buffered(codecs::decoder(format, codecs::secret_operation),
                         codecs::capacity<Format::maximum_characters>),
        input, round_trip::same_text, base58_encoding<Format>{.format = format});
    check_base58_secret_conversion(format, input);
}

}  // namespace webcpp::codecs::test

#endif
