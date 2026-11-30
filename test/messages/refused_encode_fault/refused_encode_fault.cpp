// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// A codec's optional encode_fault (D3) takes the format and the bytes, is noexcept and returns
// std::optional<error>: one of another signature would be passed over, and a token prepared for an
// encode that then fails, so the build stops. Here it returns a bool.

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so the
// whole text stays on one line.
// clang-format off
// expected-error@webcpp/codecs/detail/core/contract.hpp:* {{static assertion failed due to requirement '!webcpp::codecs::detail::takes_encode_fault<misencoded_t> || webcpp::codecs::detail::has_encode_fault<misencoded_t>': webcpp::codecs: a codec's encode_fault takes the format by reference to const and the bytes as std::span<const std::uint8_t>, is noexcept and returns std::optional<webcpp::codecs::error>}}
// clang-format on

#include "../../support/letters.hpp"

#include <webcpp/codecs.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>

/** A format of letters whose encode_fault returns a bool. */
struct misencoded_t {
    /** The format's name. */
    static constexpr std::string_view name = "misencoded";
};

namespace webcpp::codecs {

/** whole_letters' codec, with an encode_fault of the wrong return type. */
template <>
struct codec<misencoded_t> : codec<test::whole_letters_t> {
    /** The fault of the encode, as a bool. */
    static constexpr bool encode_fault(misencoded_t const& /*format*/,
                                       std::span<std::uint8_t const> /*input_bytes*/) noexcept {
        return false;
    }

    /** letters' size of the text. */
    static std::size_t encoded_size(misencoded_t const& /*format*/,
                                    std::span<std::uint8_t const> input_bytes) noexcept {
        return codec<test::whole_letters_t>::encoded_size(test::whole_letters, input_bytes);
    }

    /** letters' size of the bytes. */
    static result<std::size_t> decoded_size(misencoded_t const& /*format*/,
                                            std::string_view text_characters) noexcept {
        return codec<test::whole_letters_t>::decoded_size(test::whole_letters, text_characters);
    }

    /** letters' encode. */
    static result<std::size_t> encode(misencoded_t const& /*format*/,
                                      std::span<std::uint8_t const> input_bytes,
                                      std::span<char> output_characters) noexcept {
        return codec<test::whole_letters_t>::encode(test::whole_letters, input_bytes,
                                                    output_characters);
    }

    /** letters' decode. */
    static result<std::size_t> decode(misencoded_t const& /*format*/,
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
    auto const encoded = codecs::encode(misencoded_t{}, bytes);
    return encoded.has_value() ? 0 : 1;
}
