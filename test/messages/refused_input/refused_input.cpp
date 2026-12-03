// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// A typed decode of a pair that converts, given an input the pair does not read, stops in the
// core's refusal, whose requirement names the input's type and the format's type (ruling R2): a
// type that is no text given to a decode into bytes (the format does not convert it), and a type
// that is no byte input given to a value codec of bytes (it decodes from bytes, ruling R25).

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so the
// whole text stays on one line.
// clang-format off
// expected-error@webcpp/codecs/detail/core/contract.hpp:* {{static assertion failed due to requirement 'webcpp::codecs::detail::converts<not_an_input, webcpp::codecs::test::letters_t>': webcpp::codecs: this format does not convert this type; include the format's header, or specialize webcpp::codecs::value_codec for the format and the type}}
// expected-error@webcpp/codecs/detail/core/contract.hpp:* {{static assertion failed due to requirement 'webcpp::codecs::detail::converts<not_an_input, webcpp::codecs::test::be16_t>': webcpp::codecs: this value codec decodes from bytes: a std::span<std::uint8_t const>, or a byte input}}
// clang-format on

#include "../../support/be16.hpp"
#include "../../support/letters.hpp"

#include <webcpp/codecs.hpp>

#include <array>
#include <cstdint>

/** A type that is neither a text nor a byte input. */
struct not_an_input {};

int main() {
    namespace codecs = webcpp::codecs;
    auto const bytes_decoded =
        codecs::decode<std::array<std::uint8_t, 2>>(codecs::test::letters, not_an_input{});
    auto const value_decoded =
        codecs::decode<codecs::test::number>(codecs::test::be16, not_an_input{});
    return bytes_decoded.has_value() || value_decoded.has_value() ? 1 : 0;
}
