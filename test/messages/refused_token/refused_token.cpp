// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// A program that encodes into a token that takes bytes but not text (a pointer to `unsigned char`
// from `prepare`, as `append_to` of a vector gives) stops in the core's refusal, whose requirement
// names the token's type and the format's type (ruling R2) and whose message says what a token
// must be: the encoding of bytes is text.

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so the
// whole text stays on one line.
// clang-format off
// expected-error@webcpp/codecs/detail/core/contract.hpp:* {{static assertion failed due to requirement 'webcpp::codecs::detail::token_accepted<bytes_only_token, webcpp::codecs::test::letters_t>': webcpp::codecs: this token does not take the result of this operation; give encode a token whose prepare returns a char*, decode a token whose prepare returns a pointer to a one-byte element, or a tag of webcpp::codecs::tokens}}
// clang-format on

#include "../../support/letters.hpp"

#include <webcpp/codecs.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <vector>

/** A byte token that is no text token. */
struct bytes_only_token {
    /** What the token gives. */
    using result_type = std::vector<std::uint8_t>;

    /** Makes room for `size` bytes. */
    std::uint8_t* prepare(std::size_t size) {
        storage.assign(size, 0);
        return storage.data();
    }

    /** The bytes. */
    [[nodiscard]] result_type result() const { return storage; }

    /** The bytes. */
    std::vector<std::uint8_t> storage;
};

int main() {
    namespace codecs = webcpp::codecs;
    auto const encoded =
        codecs::encode(codecs::test::letters, std::array<std::uint8_t, 2>{}, bytes_only_token{});
    return encoded.has_value() ? 0 : 1;
}
