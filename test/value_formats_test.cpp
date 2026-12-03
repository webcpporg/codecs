// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// A value type's formats, declared (design D9 and D10): the concepts follow the declaration of the
// toy types (support/declared_values.hpp) and of a type of this file's own that names its formats
// by has_format, and are unchanged for be16's undeclared number; every refused pair's operation, in
// each of its forms, is well-formed and noexcept in an unevaluated context, so that its refusal is
// the build's only error (the refusals themselves are message cases, declared_*); a listed pair
// and a composition through its inner link convert to the bytes the value codec writes, the
// declaration changing no conversion; check_conversion of a pair that converts does nothing.

#include "support/be16.hpp"
#include "support/declared_byte_values.hpp"
#include "support/declared_values.hpp"

#include <webcpp/codecs.hpp>
#include <webcpp/codecs/armor.hpp>
#include <webcpp/codecs/base64.hpp>
#include <webcpp/codecs/hex.hpp>

#include <boost/core/lightweight_test.hpp>

#include <algorithm>
#include <array>
#include <concepts>
#include <cstdint>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace {

namespace codecs = webcpp::codecs;
namespace test = webcpp::codecs::test;

using codecs::direction;

/** A value of this file's own whose declaration names its formats by has_format. */
struct family_member {
    /** The bytes. */
    std::array<std::uint8_t, 8> held_bytes{};
};

/** A value of this file's own whose declaration lists toy_der, which no value codec of it has. */
struct listed_without_codec {
    /** The bytes. */
    std::array<std::uint8_t, 4> held_bytes{};
};

}  // namespace

namespace webcpp::codecs {

/** toy_raw for a family_member. */
template <>
struct value_codec<test::toy_raw_t, family_member>
    : test::toy_codec<test::toy_raw_t, family_member> {};

/** toy_spki for a family_member. */
template <>
struct value_codec<test::toy_spki_t, family_member>
    : test::toy_codec<test::toy_spki_t, family_member> {};

/**
 A declaration whose list names both formats and whose has_format has toy_raw alone: has_format is
 what the core asks, the list what a refusal prints.
*/
template <>
struct value_formats<family_member> {
    /** The family's formats. */
    using formats = format_list<test::toy_raw_t, test::toy_spki_t>;

    /** This member has toy_raw alone. */
    template <class Format>
    static constexpr bool has_format = std::same_as<Format, test::toy_raw_t>;
};

/** toy_raw for a listed_without_codec. */
template <>
struct value_codec<test::toy_raw_t, listed_without_codec>
    : test::toy_codec<test::toy_raw_t, listed_without_codec> {};

/** A declaration that lists toy_der, of which the value has no value codec. */
template <>
struct value_formats<listed_without_codec> {
    /** toy_raw and toy_der. */
    using formats = format_list<test::toy_raw_t, test::toy_der_t>;
};

}  // namespace webcpp::codecs

namespace {

using base64_spki = codecs::over<codecs::formats::base64_t, test::toy_spki_t>;
using hex_raw = codecs::over<codecs::formats::hex_t, test::toy_raw_t>;
using hex_der = codecs::over<codecs::formats::hex_t, test::toy_der_t>;
using armor_spki = codecs::over<codecs::formats::armor_t, test::toy_spki_t>;

// A listed pair converts in both directions.
static_assert(codecs::encodable<test::toy_point, test::toy_raw_t>);
static_assert(codecs::decodable<test::toy_point, test::toy_raw_t>);
static_assert(codecs::encodable<test::toy_point, test::toy_spki_t>);
static_assert(codecs::decodable<test::toy_point, test::toy_spki_t>);
static_assert(codecs::encodable<test::toy_signature, test::toy_raw_t>);
static_assert(codecs::decodable<test::toy_signature, test::toy_raw_t>);
// A composition through its inner link.
static_assert(codecs::encodable<test::toy_point, base64_spki>);
static_assert(codecs::decodable<test::toy_point, base64_spki>);
static_assert(codecs::encodable<test::toy_point, hex_raw>);
static_assert(codecs::decodable<test::toy_point, hex_raw>);
// A value codec exists and the list lacks the format.
static_assert(!codecs::encodable<test::toy_point, test::toy_der_t>);
static_assert(!codecs::decodable<test::toy_point, test::toy_der_t>);
// Neither listed nor a value codec.
static_assert(!codecs::encodable<test::toy_signature, test::toy_spki_t>);
static_assert(!codecs::decodable<test::toy_signature, test::toy_spki_t>);
// A composition over an unlisted inner format.
static_assert(!codecs::encodable<test::toy_point, hex_der>);
static_assert(!codecs::decodable<test::toy_point, hex_der>);
// A composition refused by a reason, in both directions.
static_assert(!codecs::encodable<test::toy_point, armor_spki>);
static_assert(!codecs::decodable<test::toy_point, armor_spki>);
// The same armor over the listed format but through another outer link converts.
static_assert(codecs::encodable<test::toy_point, codecs::over<codecs::formats::armor_t, hex_raw>>);
// has_format, not the list, says what the type has.
static_assert(codecs::encodable<family_member, test::toy_raw_t>);
static_assert(codecs::decodable<family_member, test::toy_raw_t>);
static_assert(!codecs::encodable<family_member, test::toy_spki_t>);
static_assert(!codecs::decodable<family_member, test::toy_spki_t>);
// The declaration is the value's: a cv-qualified value is the same.
static_assert(codecs::encodable<test::toy_point const, test::toy_raw_t>);
static_assert(!codecs::encodable<test::toy_point const, test::toy_der_t>);
// An undeclared type keeps the genesis' concepts.
static_assert(!codecs::detail::declared_v<test::number>);
static_assert(codecs::detail::declared_v<test::toy_point>);
static_assert(codecs::encodable<test::number, test::be16_t>);
static_assert(codecs::decodable<test::number, test::be16_t>);
static_assert(!codecs::encodable<test::number, test::toy_raw_t>);
static_assert(!codecs::decodable<test::number, test::toy_raw_t>);
// Bytes encoded by a codec are never declared.
static_assert(codecs::encodable<std::vector<std::uint8_t>, codecs::formats::hex_t>);
static_assert(codecs::decodable<std::vector<std::uint8_t>, codecs::formats::hex_t>);

// Every refused pair is taken by every form, noexcept: its refusal is its only error.
// The list: a value codec exists, the list lacks the format.
static_assert(test::encode_forms_are_well_formed<test::toy_point, test::toy_der_t>());
static_assert(test::decode_forms_are_well_formed<test::toy_point, test::toy_der_t>());
// The list, with no value codec either.
static_assert(test::encode_forms_are_well_formed<test::toy_signature, test::toy_spki_t>());
static_assert(test::decode_forms_are_well_formed<test::toy_signature, test::toy_spki_t>());
// A composition's reason, in both directions.
static_assert(test::encode_forms_are_well_formed<test::toy_point, armor_spki>());
static_assert(test::decode_forms_are_well_formed<test::toy_point, armor_spki>());
// A composition over an unlisted inner format.
static_assert(test::encode_forms_are_well_formed<test::toy_point, hex_der>());
static_assert(test::decode_forms_are_well_formed<test::toy_point, hex_der>());
// Listed with no value codec of the pair (design D10's third refusal), directly and as a
// composition's inner link.
static_assert(codecs::encodable<listed_without_codec, test::toy_raw_t>);
static_assert(codecs::decodable<listed_without_codec, test::toy_raw_t>);
static_assert(!codecs::encodable<listed_without_codec, test::toy_der_t>);
static_assert(!codecs::decodable<listed_without_codec, test::toy_der_t>);
static_assert(!codecs::encodable<listed_without_codec, hex_der>);
static_assert(!codecs::decodable<listed_without_codec, hex_der>);
static_assert(test::encode_forms_are_well_formed<listed_without_codec, test::toy_der_t>());
static_assert(test::decode_forms_are_well_formed<listed_without_codec, test::toy_der_t>());
static_assert(test::encode_forms_are_well_formed<listed_without_codec, hex_der>());
static_assert(test::decode_forms_are_well_formed<listed_without_codec, hex_der>());
// Listed by has_format's family, not had: the list.
static_assert(test::encode_forms_are_well_formed<family_member, test::toy_spki_t>());
static_assert(test::decode_forms_are_well_formed<family_member, test::toy_spki_t>());

// A declared type that the core also reads as bytes, whose pair has a value codec: the declaration
// governs the pair, as every value codec's, and refuses it, in every form, never converted as
// bytes. A byte input refused by a reason, in both directions.
static_assert(!codecs::encodable<test::declared_byte_input, codecs::formats::hex_t>);
static_assert(!codecs::decodable<test::declared_byte_input, codecs::formats::hex_t>);
static_assert(
    test::encode_forms_are_well_formed<test::declared_byte_input, codecs::formats::hex_t>());
static_assert(
    test::decode_forms_are_well_formed<test::declared_byte_input, codecs::formats::hex_t>());
// A byte result of a declaration that lists no format.
static_assert(!codecs::decodable<test::declared_byte_result, codecs::formats::hex_t>);
static_assert(!codecs::encodable<test::declared_byte_result, codecs::formats::hex_t>);
static_assert(
    test::encode_forms_are_well_formed<test::declared_byte_result, codecs::formats::hex_t>());
static_assert(
    test::decode_forms_are_well_formed<test::declared_byte_result, codecs::formats::hex_t>());
// The same byte input undeclared: its value codec converts, as the genesis says.
static_assert(codecs::encodable<test::undeclared_byte_input, codecs::formats::hex_t>);
static_assert(codecs::decodable<test::undeclared_byte_input, codecs::formats::hex_t>);

/** The bytes of `held_value` written by the value codec of `Format` itself, outside the core. */
template <class Format, class Value>
std::vector<std::uint8_t> value_codec_bytes(Format const& format_value, Value const& held_value) {
    using value_type = codecs::value_codec<Format, Value>;
    std::vector<std::uint8_t> written(value_type::encoded_size(format_value, held_value));
    auto const written_size = value_type::encode(format_value, held_value, written);
    BOOST_TEST(written_size.has_value());
    return written;
}

/** The bytes a fixed result of bytes holds. */
template <class Bytes>
std::vector<std::uint8_t> held(Bytes const& fixed_bytes) {
    auto const view = fixed_bytes.view();
    return {view.begin(), view.end()};
}

/**
 A listed pair's encodings are the value codec's own bytes, through every form, and decode back:
 the declaration changes no conversion.
*/
void a_listed_pair_converts_as_before() {
    test::toy_point const point = test::toy_point_example;
    std::vector<std::uint8_t> const raw = value_codec_bytes(test::toy_raw, point);
    std::vector<std::uint8_t> const spki = value_codec_bytes(test::toy_spki, point);
    BOOST_TEST((raw == std::vector<std::uint8_t>{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08}));
    BOOST_TEST((spki == std::vector<std::uint8_t>{0x30, 0x0c, 0x03, 0x00, 0x01, 0x02, 0x03, 0x04,
                                                  0x05, 0x06, 0x07, 0x08}));

    auto const raw_encoded = codecs::encode(test::toy_raw, point);
    BOOST_TEST(raw_encoded.has_value() && held(raw_encoded.value()) == raw);
    auto const spki_encoded = codecs::encode(test::toy_spki, point);
    BOOST_TEST(spki_encoded.has_value() && held(spki_encoded.value()) == spki);
    BOOST_TEST_EQ(codecs::encoded_size(test::toy_spki, point), spki.size());

    std::array<std::uint8_t, 12> buffer{};
    auto const written = codecs::encode(test::toy_spki, point, std::span<std::uint8_t>{buffer});
    BOOST_TEST(written.has_value() && written.value() == spki.size());
    BOOST_TEST(std::ranges::equal(buffer, spki));
    auto const fixed = codecs::encode(test::toy_spki, point, codecs::tokens::fixed<16>{});
    BOOST_TEST(fixed.has_value() && held(fixed.value()) == spki);

    auto const raw_decoded = codecs::decode<test::toy_point>(test::toy_raw, raw);
    BOOST_TEST(raw_decoded.has_value() && raw_decoded.value() == point);
    auto const spki_decoded = codecs::decode<test::toy_point>(test::toy_spki, spki);
    BOOST_TEST(spki_decoded.has_value() && spki_decoded.value() == point);
    // The value codec's own errors reach the caller unchanged.
    auto const wrong_length = codecs::decode<test::toy_point>(test::toy_spki, raw);
    BOOST_TEST(!wrong_length.has_value() &&
               wrong_length.error() == codecs::make_error_code(codecs::error::invalid_length));

    test::toy_signature const signature = test::toy_signature_example;
    auto const signature_encoded = codecs::encode(test::toy_raw, signature);
    BOOST_TEST(signature_encoded.has_value() &&
               held(signature_encoded.value()) == value_codec_bytes(test::toy_raw, signature));
    auto const signature_decoded =
        codecs::decode<test::toy_signature>(test::toy_raw, held(signature_encoded.value()));
    BOOST_TEST(signature_decoded.has_value() && signature_decoded.value() == signature);

    family_member const member{{0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80}};
    auto const member_encoded = codecs::encode(test::toy_raw, member);
    BOOST_TEST(member_encoded.has_value() &&
               held(member_encoded.value()) == value_codec_bytes(test::toy_raw, member));
}

/** A composition the type does not list converts through its inner link. */
void a_composition_converts_through_its_inner_link() {
    test::toy_point const point = test::toy_point_example;
    std::vector<std::uint8_t> const spki = value_codec_bytes(test::toy_spki, point);
    auto const spki_base64 = codecs::encode(codecs::formats::base64, spki);
    BOOST_TEST(spki_base64.has_value());

    auto const encoded =
        codecs::encode(codecs::over{codecs::formats::base64, test::toy_spki}, point);
    BOOST_TEST(encoded.has_value());
    BOOST_TEST_EQ(std::string{encoded.value().view()}, spki_base64.value());
    BOOST_TEST_EQ(std::string{encoded.value().view()}, std::string{"MAwDAAECAwQFBgcI"});
    auto const decoded = codecs::decode<test::toy_point>(
        codecs::over{codecs::formats::base64, test::toy_spki}, encoded.value().view());
    BOOST_TEST(decoded.has_value() && decoded.value() == point);

    auto const hex_encoded =
        codecs::encode(codecs::over{codecs::formats::hex, test::toy_raw}, point);
    BOOST_TEST(hex_encoded.has_value());
    BOOST_TEST_EQ(std::string{hex_encoded.value().view()}, std::string{"0102030405060708"});
    auto const hex_decoded = codecs::decode<test::toy_point>(
        codecs::over{codecs::formats::hex, test::toy_raw}, hex_encoded.value().view());
    BOOST_TEST(hex_decoded.has_value() && hex_decoded.value() == point);
}

/**
 An undeclared byte input whose pair has a value codec converts through the value codec, as before
 the declaration existed; the bytes of an array with no value codec convert as bytes.
*/
void an_undeclared_byte_input_converts_by_its_value_codec() {
    test::undeclared_byte_input const value{{0x01, 0x02, 0x03, 0x04}};
    auto const encoded = codecs::encode(codecs::formats::hex, value);
    BOOST_TEST(encoded.has_value());
    BOOST_TEST_EQ(encoded.value(), std::string{test::value_codec_mark});
    auto const decoded =
        codecs::decode<test::undeclared_byte_input>(codecs::formats::hex, test::value_codec_mark);
    BOOST_TEST(decoded.has_value() && decoded.value() == test::undeclared_byte_input{});
    std::array<std::uint8_t, 4> const bytes{0x01, 0x02, 0x03, 0x04};
    auto const bytes_encoded = codecs::encode(codecs::formats::hex, bytes);
    BOOST_TEST(bytes_encoded.has_value());
    BOOST_TEST_EQ(std::string{bytes_encoded.value().view()}, std::string{"01020304"});
}

/** check_conversion of a pair that converts does nothing, at compile time and at run time. */
void check_conversion_of_a_converting_pair_does_nothing() {
    static_assert(
        noexcept(codecs::check_conversion<direction::encode, test::toy_point, test::toy_raw_t>()));
    static_assert(
        (codecs::check_conversion<direction::encode, test::toy_point, test::toy_raw_t>(), true));
    codecs::check_conversion<direction::encode, test::toy_point, test::toy_raw_t>();
    codecs::check_conversion<direction::decode, test::toy_point, test::toy_spki_t>();
    codecs::check_conversion<direction::encode, test::toy_point, base64_spki>();
    codecs::check_conversion<direction::decode, test::number, test::be16_t>();
    codecs::check_conversion<direction::decode, std::vector<std::uint8_t>,
                             codecs::formats::hex_t>();
    BOOST_TEST(true);
}

}  // namespace

int main() {
    a_listed_pair_converts_as_before();
    a_composition_converts_through_its_inner_link();
    an_undeclared_byte_input_converts_by_its_value_codec();
    check_conversion_of_a_converting_pair_does_nothing();
    return boost::report_errors();
}
