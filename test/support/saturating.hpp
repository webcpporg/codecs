// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// saturating, a format of the tests' own whose bounds saturate at SIZE_MAX past a few bytes or
// characters, so that a test reaches the refusal of an input too long to fit (Review Focus 2)
// with a small input. Past the core's size checks every function of its codec reports
// checksum_mismatch and the encode and decode write `!`, so that a form that reaches them is
// seen: a refused input leaves the output as it was and reports input_too_long.

#ifndef WEBCPP_CODECS_TEST_SUPPORT_SATURATING_HPP
#define WEBCPP_CODECS_TEST_SUPPORT_SATURATING_HPP

#include <webcpp/codecs.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <span>
#include <string_view>

namespace webcpp::codecs::test {

/** The type of the format saturating. */
struct saturating_t {
    /** The format's name. */
    static constexpr std::string_view name = "saturating";
    /** The most bytes whose encoding fits: past it, the encoded bound saturates. */
    static constexpr std::size_t most_bytes = 4;
    /** The most characters whose decoding fits: past it, the decoded bound saturates. */
    static constexpr std::size_t most_characters = 8;
};

/** The format saturating. */
inline constexpr saturating_t saturating{};

}  // namespace webcpp::codecs::test

namespace webcpp::codecs {

/** The codec of saturating: bounds that saturate early, and functions that must not run. */
template <>
struct codec<test::saturating_t> {
    /** Not used by the core's size checks. */
    static constexpr bool constant_time = false;

    /** Two characters a byte up to `most_bytes` bytes, else `SIZE_MAX`. */
    static constexpr std::size_t max_encoded_size(std::size_t input_size) noexcept {
        return input_size > test::saturating_t::most_bytes ? std::numeric_limits<std::size_t>::max()
                                                           : 2 * input_size;
    }

    /** One byte every two characters up to `most_characters` characters, else `SIZE_MAX`. */
    static constexpr std::size_t max_decoded_size(std::size_t text_size) noexcept {
        return text_size > test::saturating_t::most_characters
                   ? std::numeric_limits<std::size_t>::max()
                   : text_size / 2;
    }

    /** The bound itself, saturated as it is. */
    static constexpr std::size_t encoded_size(test::saturating_t const& /*format*/,
                                              std::span<std::uint8_t const> input_bytes) noexcept {
        return max_encoded_size(input_bytes.size());
    }

    /** Must not run for a refused text: reports checksum_mismatch. */
    static result<std::size_t> decoded_size(test::saturating_t const& /*format*/,
                                            std::string_view /*text*/) noexcept {
        return error::checksum_mismatch;
    }

    /** Must not run for a refused input: writes `!` and reports checksum_mismatch. */
    static result<std::size_t> encode(test::saturating_t const& /*format*/,
                                      std::span<std::uint8_t const> /*input*/,
                                      std::span<char> output_characters) noexcept {
        std::ranges::fill(output_characters, '!');
        return error::checksum_mismatch;
    }

    /** Must not run for a refused text: writes `!` and reports checksum_mismatch. */
    static result<std::size_t> decode(test::saturating_t const& /*format*/,
                                      std::string_view /*text*/,
                                      std::span<std::uint8_t> output_bytes) noexcept {
        std::ranges::fill(output_bytes, static_cast<std::uint8_t>('!'));
        return error::checksum_mismatch;
    }
};

}  // namespace webcpp::codecs

#endif  // WEBCPP_CODECS_TEST_SUPPORT_SATURATING_HPP
