// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// A declaration that lists a format no value codec of the pair decodes: a value type of this
// file's own, with toy_raw's value codecs, whose declaration lists toy_raw and toy_der, decoded
// from toy_der, stops in codecs' assertion that the type lists the format and no value codec of the
// pair decodes it (design D10's third refusal), alone. clang's -verify reads a directive from one
// comment line: wrapped, it checks nothing, so the whole text stays on one line.
// clang-format off
// expected-error@webcpp/codecs/detail/core/contract.hpp:* {{static assertion failed due to requirement 'webcpp::codecs::detail::converts<unlisted_codec_value, webcpp::codecs::test::toy_der_t>': webcpp::codecs: this type lists the format, and no value_codec of the pair decodes it}}
// clang-format on

#include "../../support/declared_values.hpp"

#include <webcpp/codecs.hpp>

#include <array>
#include <cstdint>
#include <span>

/** A value of 4 bytes with toy_raw's value codecs alone. */
struct unlisted_codec_value {
    /** The bytes. */
    std::array<std::uint8_t, 4> held_bytes{};
};

/** toy_raw for the value. */
template <>
struct webcpp::codecs::value_codec<webcpp::codecs::test::toy_raw_t, unlisted_codec_value>
    : webcpp::codecs::test::toy_codec<webcpp::codecs::test::toy_raw_t, unlisted_codec_value> {};

/** A declaration that lists toy_der, of which the value has no value codec. */
template <>
struct webcpp::codecs::value_formats<unlisted_codec_value> {
    /** toy_raw and toy_der. */
    using formats = webcpp::codecs::format_list<webcpp::codecs::test::toy_raw_t,
                                                webcpp::codecs::test::toy_der_t>;
};

int main() {
    namespace codecs = webcpp::codecs;
    std::array<std::uint8_t, 6> const bytes{0x04, 0x04, 1, 2, 3, 4};
    auto const decoded = codecs::decode<unlisted_codec_value>(codecs::test::toy_der,
                                                              std::span<std::uint8_t const>{bytes});
    return decoded.has_value() ? 0 : 1;
}
