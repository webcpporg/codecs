// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// A codec's optional encode_fault (D3) is a static member function, which the core calls as
// codec<Format>::encode_fault(format_value, input_bytes): a non-static one, of the contract's
// signature otherwise, would be passed over, and a token prepared for an encode that then fails,
// so the build stops.

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so the
// whole text stays on one line.
// clang-format off
// expected-error@webcpp/codecs/detail/core/contract.hpp:* {{static assertion failed due to requirement '!webcpp::codecs::detail::names_encode_fault<member_hook_t> || webcpp::codecs::detail::takes_encode_fault<member_hook_t>': webcpp::codecs: a codec's encode_fault is a static member function, called as codec<Format>::encode_fault(format_value, input_bytes)}}
// clang-format on

#include "../../support/letters.hpp"

#include <webcpp/codecs.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string_view>

/** A format of letters whose encode_fault is a non-static member function. */
struct member_hook_t {
    /** The format's name. */
    static constexpr std::string_view name = "member_hook";
};

namespace webcpp::codecs {

/** whole_letters' codec, with a non-static encode_fault. */
template <>
struct codec<member_hook_t> : codec<test::whole_letters_t> {
    /** The fault of the encode, of the contract's signature but not static. */
    // NOLINTNEXTLINE(readability-convert-member-functions-to-static): the refused form
    [[nodiscard]] std::optional<error> encode_fault(
        member_hook_t const& /*format*/,
        std::span<std::uint8_t const> /*input_bytes*/) const noexcept {
        return error::invalid_prefix;
    }

    /** letters' size of the text. */
    static std::size_t encoded_size(member_hook_t const& /*format*/,
                                    std::span<std::uint8_t const> input_bytes) noexcept {
        return codec<test::whole_letters_t>::encoded_size(test::whole_letters, input_bytes);
    }

    /** letters' size of the bytes. */
    static result<std::size_t> decoded_size(member_hook_t const& /*format*/,
                                            std::string_view text_characters) noexcept {
        return codec<test::whole_letters_t>::decoded_size(test::whole_letters, text_characters);
    }

    /** letters' encode. */
    static result<std::size_t> encode(member_hook_t const& /*format*/,
                                      std::span<std::uint8_t const> input_bytes,
                                      std::span<char> output_characters) noexcept {
        return codec<test::whole_letters_t>::encode(test::whole_letters, input_bytes,
                                                    output_characters);
    }

    /** letters' decode. */
    static result<std::size_t> decode(member_hook_t const& /*format*/,
                                      std::string_view text_characters,
                                      std::span<std::uint8_t> output_bytes) noexcept {
        return codec<test::whole_letters_t>::decode(test::whole_letters, text_characters,
                                                    output_bytes);
    }
};

}  // namespace webcpp::codecs

int main() {
    namespace codecs = webcpp::codecs;
    std::array<std::uint8_t, 2> const bytes{1, 2};
    auto const encoded = codecs::encode(member_hook_t{}, bytes);
    return encoded.has_value() ? 0 : 1;
}
