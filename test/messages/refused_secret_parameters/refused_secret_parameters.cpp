// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// A format whose codec offers an overload that takes detail::secret_tag first (ruling R7) but
// takes other parameters than the function without the tag (here encode's input, a
// std::span<std::uint8_t> where the core passes a std::span<std::uint8_t const>) stops the build
// in the core's check, whose requirement names the format's type: a secret operation never falls
// back to the public arithmetic in silence.

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so the
// whole text stays on one line.
// clang-format off
// expected-error@webcpp/codecs/detail/core/secrecy.hpp:* {{static assertion failed due to requirement 'webcpp::codecs::detail::secret_overloads_match<parameters_t>': webcpp::codecs: an overload of a codec's encoded_size, decoded_size, encode or decode that takes detail::secret_tag first takes the parameters of the function without it and returns what it returns: std::size_t for encoded_size, webcpp::codecs::result<std::size_t> for the others}}
// clang-format on

#include "../../support/letters.hpp"

#include <webcpp/codecs.hpp>
#include <webcpp/secure/secret.hpp>

#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>

/** A format of letters whose secret encode takes a span of mutable bytes. */
struct parameters_t {
    /** The format's name. */
    static constexpr std::string_view name = "parameters";
};

namespace webcpp::codecs {

/**
 letters' codec (whole_letters', of no configuration, as its base), with a secret encode of
 parameters the core's arguments do not convert to.
*/
template <>
struct codec<parameters_t> : codec<test::whole_letters_t> {
    /** letters' size of the text. */
    static std::size_t encoded_size(parameters_t const& /*format*/,
                                    std::span<std::uint8_t const> input_bytes) noexcept {
        return codec<test::letters_t>::encoded_size(test::letters, input_bytes);
    }

    /** letters' size of the bytes. */
    static result<std::size_t> decoded_size(parameters_t const& /*format*/,
                                            std::string_view text_characters) noexcept {
        return codec<test::letters_t>::decoded_size(test::letters, text_characters);
    }

    /** letters' encode. */
    static result<std::size_t> encode(parameters_t const& /*format*/,
                                      std::span<std::uint8_t const> input_bytes,
                                      std::span<char> output_characters) noexcept {
        return codec<test::letters_t>::encode(test::letters, input_bytes, output_characters);
    }

    /** letters' decode. */
    static result<std::size_t> decode(parameters_t const& /*format*/,
                                      std::string_view text_characters,
                                      std::span<std::uint8_t> output_bytes) noexcept {
        return codec<test::letters_t>::decode(test::letters, text_characters, output_bytes);
    }

    /** The secret encode, whose input is a span of mutable bytes. */
    static result<std::size_t> encode(detail::secret_tag /*secret*/, parameters_t const& /*format*/,
                                      std::span<std::uint8_t> /*input_bytes*/,
                                      std::span<char> /*output_characters*/) noexcept {
        return std::size_t{0};
    }
};

}  // namespace webcpp::codecs

int main() {
    namespace codecs = webcpp::codecs;
    webcpp::secure::secret<2> const key;
    auto const encoded = codecs::encode(parameters_t{}, key);
    return encoded.has_value() ? 0 : 1;
}
