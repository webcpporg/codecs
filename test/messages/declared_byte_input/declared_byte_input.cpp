// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// A declared type that is also a byte input, encoded into a std::span<char> in a format it does not
// list and that has no codec: the value's buffer form alone takes it, and refuses it with the
// list's assertion, the build's only error (never an ambiguous call with the bytes' buffer form).

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so the
// whole text stays on one line.
// clang-format off
// expected-error@webcpp/codecs/detail/core/contract.hpp:* {{static assertion failed due to requirement 'webcpp::codecs::detail::format_listed<webcpp::codecs::test::toy_der_t, byte_value, webcpp::codecs::format_list<webcpp::codecs::test::toy_raw_t>>': webcpp::codecs: this type has no such format; the formats it has are the format_list named in this assertion}}
// clang-format on

#include "../../support/declared_values.hpp"

#include <webcpp/codecs.hpp>

#include <array>
#include <cstdint>
#include <span>

/** A value that is a byte input, 4 bytes, and declares toy_raw. */
struct byte_value : std::array<std::uint8_t, 4> {};

/** The value's declaration. */
template <>
struct webcpp::codecs::value_formats<byte_value> {
    /** toy_raw. */
    using formats = webcpp::codecs::format_list<webcpp::codecs::test::toy_raw_t>;
};

int main() {
    namespace codecs = webcpp::codecs;
    std::array<char, 16> output{};
    auto const written =
        codecs::encode(codecs::test::toy_der, byte_value{}, std::span<char>{output});
    return written.has_value() ? 0 : 1;
}
