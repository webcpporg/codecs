// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// A reason in one direction alone (design D9): with WEBCPP_CODECS_TEST_DECODE_REASON, which its
// Jamfile line defines, the toy declaration refuses a toy_point's decode from toy_raw (the message
// case declared_reason_decode), and the encode of the same pair, which the declaration lists,
// builds and writes the value codec's bytes, in every form.

#include "support/declared_values.hpp"

#include <webcpp/codecs.hpp>
#include <webcpp/codecs/hex.hpp>

#include <boost/core/lightweight_test.hpp>

#include <algorithm>
#include <array>
#include <cstdint>
#include <span>

#ifndef WEBCPP_CODECS_TEST_DECODE_REASON
#error "this test is built with WEBCPP_CODECS_TEST_DECODE_REASON"
#endif

namespace {

namespace codecs = webcpp::codecs;
namespace test = webcpp::codecs::test;

using codecs::direction;

static_assert(test::decode_reason_asked);
static_assert(codecs::encodable<test::toy_point, test::toy_raw_t>);
static_assert(!codecs::decodable<test::toy_point, test::toy_raw_t>);
// The reason is the point's: the signature still decodes from toy_raw, and the point from spki.
static_assert(codecs::decodable<test::toy_signature, test::toy_raw_t>);
static_assert(codecs::decodable<test::toy_point, test::toy_spki_t>);
// A composition over the refused pair is refused in the same direction alone.
static_assert(
    codecs::encodable<test::toy_point, codecs::over<codecs::formats::hex_t, test::toy_raw_t>>);
static_assert(
    !codecs::decodable<test::toy_point, codecs::over<codecs::formats::hex_t, test::toy_raw_t>>);
// The refused direction's forms are well-formed and noexcept, so that the reason is the build's
// only error; the encode direction's forms are those of a pair that converts.
static_assert(test::decode_forms_are_well_formed<test::toy_point, test::toy_raw_t>());
static_assert(test::decode_forms_are_well_formed<
              test::toy_point, codecs::over<codecs::formats::hex_t, test::toy_raw_t>>());

/** The encode of the pair the reason refuses in decode builds and writes the point's bytes. */
void the_encode_of_the_pair_builds() {
    test::toy_point const point = test::toy_point_example;
    constexpr std::array<std::uint8_t, 8> expected{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08};

    auto const encoded = codecs::encode(test::toy_raw, point);
    BOOST_TEST(encoded.has_value() && std::ranges::equal(encoded.value().view(), expected));
    BOOST_TEST_EQ(codecs::encoded_size(test::toy_raw, point), expected.size());

    std::array<std::uint8_t, 8> buffer{};
    auto const written = codecs::encode(test::toy_raw, point, std::span<std::uint8_t>{buffer});
    BOOST_TEST(written.has_value() && written.value() == expected.size());
    BOOST_TEST(std::ranges::equal(buffer, expected));

    auto const fixed = codecs::encode(test::toy_raw, point, codecs::tokens::fixed<8>{});
    BOOST_TEST(fixed.has_value() && std::ranges::equal(fixed.value().view(), expected));

    codecs::check_conversion<direction::encode, test::toy_point, test::toy_raw_t>();
}

}  // namespace

int main() {
    the_encode_of_the_pair_builds();
    return boost::report_errors();
}
