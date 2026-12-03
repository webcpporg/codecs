// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// A value codec that states both bounds with its max_decode_input_size (8) below its
// max_encoded_size (12) stops the build in the core's check (ruling R2), whose requirement names
// the format's type and the value's: its decode would refuse its own longest encoding.

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so the
// whole text stays on one line.
// clang-format off
// expected-error@webcpp/codecs/detail/core/secrecy.hpp:* {{static assertion failed due to requirement 'webcpp::codecs::detail::value_bounds_ordered<inverted_t, record>': webcpp::codecs: a value codec's max_decode_input_size is below its max_encoded_size, so its decode would refuse its own longest encoding}}
// clang-format on

#include <webcpp/codecs.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>

/** A format whose value codec's decode bound is below its encoded bound. */
struct inverted_t {
    /** The format's name. */
    static constexpr std::string_view name = "inverted";
};

/** The value: 12 bytes. */
struct record {
    /** The bytes. */
    std::array<std::uint8_t, 12> held_bytes{};
};

namespace webcpp::codecs {

/** Encodes 12 bytes, and states that it decodes at most 8. */
template <>
struct value_codec<inverted_t, record> {
    /** Bytes. */
    static constexpr output_kind output = output_kind::bytes;
    /** The 12 bytes. */
    static constexpr std::size_t max_encoded_size = 12;
    /** Below the encoded bound. */
    static constexpr std::size_t max_decode_input_size = 8;

    /** The 12 bytes. */
    static std::size_t encoded_size(inverted_t const& /*format*/,
                                    record const& /*held_value*/) noexcept {
        return 12;
    }

    /** Writes the 12 bytes. */
    static result<std::size_t> encode(inverted_t const& /*format*/, record const& held_value,
                                      std::span<std::uint8_t> output_bytes) noexcept {
        std::ranges::copy(held_value.held_bytes, output_bytes.begin());
        return std::size_t{12};
    }

    /** Reads the 12 bytes. */
    static result<record> decode(inverted_t const& /*format*/,
                                 std::span<std::uint8_t const> input_bytes) noexcept {
        if (input_bytes.size() != 12) {
            return error::invalid_length;
        }
        record decoded;
        std::ranges::copy(input_bytes, decoded.held_bytes.begin());
        return decoded;
    }
};

}  // namespace webcpp::codecs

int main() {
    namespace codecs = webcpp::codecs;
    std::array<std::uint8_t, 12> const encoding{};
    auto const decoded = codecs::decode<record>(inverted_t{}, encoding);
    return decoded.has_value() ? 0 : 1;
}
