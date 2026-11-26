// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// A program that decodes into a value whose value codec only encodes stops in the core's refusal,
// whose requirement names the value's type and the format's type (ruling R2).

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so the
// whole text stays on one line.
// clang-format off
// expected-error@webcpp/codecs/detail/core/contract.hpp:* {{static assertion failed due to requirement 'webcpp::codecs::detail::converts<encode_only_number, webcpp::codecs::test::be16_t>': webcpp::codecs: this format does not convert this type; include the format's header, or specialize webcpp::codecs::value_codec for the format and the type}}
// clang-format on

#include "../../support/be16.hpp"

#include <webcpp/codecs.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

/** A value that only encodes, in be16. */
struct encode_only_number {
    /** The bits. */
    std::uint16_t value;
};

namespace webcpp::codecs {

/** A value codec that encodes only. */
template <>
struct value_codec<test::be16_t, encode_only_number> {
    /** Bytes. */
    static constexpr output_kind output = output_kind::bytes;

    /** Two bytes. */
    static std::size_t encoded_size(test::be16_t const& /*format*/,
                                    encode_only_number const& /*held_value*/) noexcept {
        return 2;
    }

    /** Writes the two bytes. */
    static result<std::size_t> encode(test::be16_t const& /*format*/,
                                      encode_only_number const& held_value,
                                      std::span<std::uint8_t> output_bytes) noexcept {
        output_bytes[0] = static_cast<std::uint8_t>(held_value.value >> 8U);
        output_bytes[1] = static_cast<std::uint8_t>(held_value.value & 0xffU);
        return std::size_t{2};
    }
};

}  // namespace webcpp::codecs

int main() {
    namespace codecs = webcpp::codecs;
    auto const decoded =
        codecs::decode<encode_only_number>(codecs::test::be16, std::array<std::uint8_t, 2>{});
    return decoded.has_value() ? 0 : 1;
}
