// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// How bech32's fuzz targets make their texts (target.hpp's encoding policy, pre-flight F8): the
// format with no human-readable part decodes any, and the bytes of a text that decodes are
// encoded again under the part its parts decode returned, in small letters, so that the round trip
// is the text case folded; an input's bytes are made the data of a valid text under the part
// "fuzz" by keeping as many as its maximum length holds, and in words mode their low five bits.

#ifndef WEBCPP_CODECS_TEST_FUZZ_BECH32_TARGET_HPP
#define WEBCPP_CODECS_TEST_FUZZ_BECH32_TARGET_HPP

#include "target.hpp"

#include <webcpp/codecs/bech32.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>
#include <type_traits>
#include <vector>

namespace webcpp::codecs::test {

/**
 bech32's encoding policy for target.hpp's check_decoder.

 @tparam Format An instance of `formats::basic_bech32` with no human-readable part.
*/
template <class Format>
struct bech32_encoding {
    /** The part of the texts made from the input's bytes. */
    static constexpr std::string_view generated_part = "fuzz";

    /** Whether the data are words. */
    static constexpr bool words = std::is_same_v<typename Format::data_type, formats::bech32_words>;

    /** The most elements a text under `generated_part` holds. */
    static constexpr std::size_t most_elements = detail::bech32_data_count(
        Format::maximum_length - generated_part.size() - 1 - detail::bech32_checksum_size, words);

    /** The format, with no part: it decodes any. */
    Format format;

    /**
     The format of the part a text's parts decode returned, which encodes its bytes back.

     @param text The text, which decoded.
     @return The format with that part.
    */
    [[nodiscard]] Format reencoding(std::string_view text) const {
        auto const parts = codecs::decode<typename Format::parts_type>(format, text);
        fuzz_detail::expect(parts.has_value(), "a text that decodes has no parts");
        return format(parts.value().human_readable_part.view());
    }

    /**
     The format of the texts made from the input's bytes.

     @return The format with `generated_part`.
    */
    [[nodiscard]] Format generating() const noexcept { return format(generated_part); }

    /**
     The input's first bytes that a text under `generated_part` holds, as words their low five
     bits.

     @param input_bytes The input's bytes.
     @param storage The bytes kept, written here.
     @return The bytes kept.
    */
    [[nodiscard]] std::span<std::uint8_t const> valid_bytes(
        std::span<std::uint8_t const> input_bytes, std::vector<std::uint8_t>& storage) const {
        std::span<std::uint8_t const> const kept =
            input_bytes.first(std::min(input_bytes.size(), most_elements));
        storage.assign(kept.begin(), kept.end());
        if constexpr (words) {
            for (std::uint8_t& element : storage) {
                element = static_cast<std::uint8_t>(element & 31U);
            }
        }
        return storage;
    }
};

/**
 Checks a bech32 format on a fuzzer's input, as target.hpp's check_decoder does, with bech32's
 encoding policy; the round trip is the text case folded.

 @param format The format, with no part.
 @param input The fuzzer's input.
*/
template <class Format>
void check_bech32_decoder(Format const& format, std::span<std::uint8_t const> input) {
    check_decoder(format, codecs::decoder(format),
                  codecs::decoder(format, codecs::secret_operation), input,
                  round_trip::same_text_any_case, bech32_encoding<Format>{.format = format});
}

}  // namespace webcpp::codecs::test

#endif
