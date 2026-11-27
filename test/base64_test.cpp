// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// base64 and base64url, the formats (D13, the spec's "Format: base64 and base64url"): RFC 4648
// section 10's vectors with either padding and either alphabet, through the buffer, token, default
// and typed forms; the bytes 0xfb 0xff as "+/8=" and "-_8"; every error of the format, one input
// each, and an input of two faults giving the lowest value (B23); every byte value as a character
// at every place of a group against a plain reference, `char` signed (Review Focus 1), and 20000
// texts near the valid ones; a text decoded into its own storage (Review Focus 4); empty input in
// every form (Review Focus 3); the bounds saturating at SIZE_MAX with an input of 3 * (SIZE_MAX /
// 4) + 1 bytes refused (Review Focus 2); the spec's scenarios "The exact size and the bound" and
// "A run-time input" (the others, with the token, over and stream forms, are in tokens_test,
// over_test, format_transformer_test and base64_stream_test). The one implementation of the pair
// is run through both formats and both paddings: base64 and base64url differ in the two last
// symbols, and in the padding they default to, alone.

#include "support/counting.hpp"

#include "support/base64_reference.hpp"
#include "support/samples.hpp"

#include <webcpp/codecs.hpp>
#include <webcpp/codecs/base64.hpp>

#include <boost/core/lightweight_test.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <optional>
#include <random>
#include <span>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <vector>

namespace {

namespace codecs = webcpp::codecs;
namespace detail = webcpp::codecs::detail;
namespace formats = webcpp::codecs::formats;
namespace test = webcpp::codecs::test;
namespace tokens = webcpp::codecs::tokens;

using base64_codec = codecs::codec<formats::base64_t>;
using base64url_codec = codecs::codec<formats::base64url_t>;

constexpr std::size_t size_maximum = std::numeric_limits<std::size_t>::max();

/** The result of a buffer decode: the count of bytes written. */
using result_count = codecs::result<std::size_t>;

// The formats: values whose call configures the padding (D2); base64 writes it, base64url omits it.
static_assert(codecs::format<formats::base64_t> && codecs::format<formats::base64url_t>);
static_assert(!std::is_same_v<formats::base64_t, formats::base64url_t>);
static_assert(formats::base64_t::name == "base64");
static_assert(formats::base64url_t::name == "base64url");
static_assert(formats::base64.padding_option == formats::padding::written);
static_assert(formats::base64url.padding_option == formats::padding::omitted);
static_assert(formats::base64(formats::padding::omitted).padding_option ==
              formats::padding::omitted);
static_assert(formats::base64url(formats::padding::written).padding_option ==
              formats::padding::written);
static_assert(
    std::is_same_v<decltype(formats::base64(formats::padding::omitted)), formats::base64_t>);
static_assert(
    std::is_same_v<decltype(formats::base64url(formats::padding::written)), formats::base64url_t>);
static_assert(static_cast<unsigned>(formats::padding::written) == 1U);
static_assert(static_cast<unsigned>(formats::padding::omitted) == 2U);
static_assert(std::is_same_v<std::underlying_type_t<formats::padding>, unsigned char>);
// A value of neither enumerator, cast from another integer, is read as written, RFC 4648's own
// form: the padding is omitted for padding::omitted alone (formats::padding's rule).
static_assert(codecs::detail::padding_is_written(formats::base64(formats::padding{0})));
static_assert(codecs::detail::padding_is_written(formats::base64url(formats::padding{3})));
static_assert(!codecs::detail::padding_is_written(formats::base64(formats::padding::omitted)));
static_assert(codecs::encoded_size(formats::base64url(formats::padding{0}),
                                   std::array<std::uint8_t, 1>{}) == 4);

// Their codecs: constant time; one implementation, the same functions under both names.
static_assert(base64_codec::constant_time && base64url_codec::constant_time);
static_assert(std::is_base_of_v<detail::base64_codec<false, formats::base64_t>, base64_codec>);
static_assert(std::is_base_of_v<detail::base64_codec<true, formats::base64url_t>, base64url_codec>);

// The spec's "The exact size and the bound": "foob" is 8 characters and "Zm9vYg==" holds at most 6
// bytes, in a static_assert, and decode writes 4 (below).
constexpr std::array<std::uint8_t, 4> foob{'f', 'o', 'o', 'b'};
static_assert(codecs::encoded_size(formats::base64, foob) == 8);
static_assert(codecs::max_decoded_size(formats::base64, std::string_view{"Zm9vYg=="}) == 6);
static_assert(codecs::max_decoded_size(formats::base64, "Zm9vYg==") == 6);
// The exact size follows the padding, the bound is over both.
static_assert(codecs::encoded_size(formats::base64(formats::padding::omitted), foob) == 6);
static_assert(codecs::encoded_size(formats::base64url, foob) == 6);
static_assert(codecs::encoded_size(formats::base64url(formats::padding::written), foob) == 8);
static_assert(codecs::encoded_size(formats::base64, std::array<std::uint8_t, 0>{}) == 0);
static_assert(codecs::encoded_size(formats::base64, std::array<std::uint8_t, 3>{}) == 4);
static_assert(codecs::encoded_size(formats::base64(formats::padding::omitted),
                                   std::array<std::uint8_t, 3>{}) == 4);
static_assert(codecs::encoded_size(formats::base64(formats::padding::omitted),
                                   std::array<std::uint8_t, 5>{}) == 7);
static_assert(base64_codec::max_encoded_size(0) == 0);
static_assert(base64_codec::max_encoded_size(1) == 4);
static_assert(base64_codec::max_encoded_size(32) == 44);
static_assert(base64_codec::max_decoded_size(0) == 0);
static_assert(base64_codec::max_decoded_size(1) == 0);
static_assert(base64_codec::max_decoded_size(2) == 1);
static_assert(base64_codec::max_decoded_size(3) == 2);
static_assert(base64_codec::max_decoded_size(4) == 3);
static_assert(base64_codec::max_decoded_size(43) == 32);
static_assert(base64_codec::max_decoded_size(44) == 33);

// Review Focus 2: the bound is 4 * ceil(n / 3), which saturates past 3 * (SIZE_MAX / 4) bytes, on a
// 32-bit std::size_t too; the core refuses such an input before it reads it. A text's bound never
// saturates.
constexpr std::size_t longest_input = 3 * (size_maximum / 4);
static_assert(base64_codec::max_encoded_size(longest_input) == 4 * (size_maximum / 4));
static_assert(base64_codec::max_encoded_size(longest_input + 1) == size_maximum);
static_assert(base64_codec::max_encoded_size(size_maximum) == size_maximum);
static_assert(base64url_codec::max_encoded_size(longest_input + 1) == size_maximum);
static_assert(!codecs::detail::input_size_fault(formats::base64, longest_input).has_value());
static_assert(codecs::detail::input_size_fault(formats::base64, longest_input + 1) ==
              codecs::error::input_too_long);
static_assert(codecs::detail::input_size_fault(formats::base64url, longest_input + 1) ==
              codecs::error::input_too_long);
static_assert(codecs::detail::input_size_fault(formats::base64, size_maximum) ==
              codecs::error::input_too_long);
static_assert(base64_codec::max_decoded_size(size_maximum) == (size_maximum / 4 * 3) + 2);
static_assert(!codecs::detail::text_size_fault(formats::base64, size_maximum).has_value());
// The padded bound is the unpadded size's bound.
static_assert(detail::base64_text_size(1, false) == 2 && detail::base64_text_size(2, false) == 3);
static_assert(detail::base64_text_size(1, true) == 4 && detail::base64_text_size(3, false) == 4);

// base64 has no configuration to be at fault.
static_assert(!codecs::detail::takes_configuration_fault<formats::base64_t>);
static_assert(!codecs::detail::configuration_fault_of(formats::base64).has_value());
static_assert(!codecs::detail::configuration_fault_of(formats::base64url).has_value());

// The default results (D9): in place for a size known at compile time, the heap otherwise. The
// spec's "A run-time input": a std::vector of bytes gives a std::string.
static_assert(
    std::is_same_v<decltype(codecs::encode(formats::base64,
                                           std::declval<std::array<std::uint8_t, 32> const&>())),
                   codecs::result<codecs::text<44>>>);
static_assert(
    std::is_same_v<decltype(codecs::encode(formats::base64url,
                                           std::declval<std::array<std::uint8_t, 32> const&>())),
                   codecs::result<codecs::text<44>>>);
static_assert(std::is_same_v<decltype(codecs::decode(formats::base64,
                                                     std::declval<codecs::text<44> const&>())),
                             codecs::result<codecs::bytes<33>>>);
static_assert(
    std::is_same_v<decltype(codecs::encode(formats::base64,
                                           std::declval<std::vector<std::uint8_t> const&>())),
                   codecs::result<std::string>>);
static_assert(std::is_same_v<decltype(codecs::decode(formats::base64, std::string_view{})),
                             codecs::result<std::vector<std::uint8_t>>>);

// The arithmetic, as constant expressions: a value's symbol in either alphabet, and a symbol's
// value and verdict.
static_assert(detail::base64_arithmetic::symbol_of<false>(0) == 'A');
static_assert(detail::base64_arithmetic::symbol_of<false>(25) == 'Z');
static_assert(detail::base64_arithmetic::symbol_of<false>(26) == 'a');
static_assert(detail::base64_arithmetic::symbol_of<false>(51) == 'z');
static_assert(detail::base64_arithmetic::symbol_of<false>(52) == '0');
static_assert(detail::base64_arithmetic::symbol_of<false>(61) == '9');
static_assert(detail::base64_arithmetic::symbol_of<false>(62) == '+');
static_assert(detail::base64_arithmetic::symbol_of<false>(63) == '/');
static_assert(detail::base64_arithmetic::symbol_of<true>(62) == '-');
static_assert(detail::base64_arithmetic::symbol_of<true>(63) == '_');
static_assert(detail::base64_arithmetic::symbol_of<true>(51) == 'z');

/** The value of `symbol` in an alphabet as the arithmetic gives it, and whether it is no symbol. */
template <bool Url>
constexpr std::pair<unsigned, bool> read_symbol(char symbol) {
    std::uint8_t mask = 0;
    unsigned const value =
        detail::base64_arithmetic::six_bits_of<Url>(static_cast<std::uint8_t>(symbol), mask);
    return {value, mask != 0};
}

static_assert(read_symbol<false>('A') == std::pair{0U, false});
static_assert(read_symbol<false>('z') == std::pair{51U, false});
static_assert(read_symbol<false>('9') == std::pair{61U, false});
static_assert(read_symbol<false>('+') == std::pair{62U, false});
static_assert(read_symbol<false>('/') == std::pair{63U, false});
static_assert(read_symbol<false>('-').second && read_symbol<false>('_').second);
static_assert(read_symbol<true>('-') == std::pair{62U, false});
static_assert(read_symbol<true>('_') == std::pair{63U, false});
static_assert(read_symbol<true>('+').second && read_symbol<true>('/').second);
static_assert(read_symbol<false>('=').second);
static_assert(read_symbol<false>(static_cast<char>(0xc1)).second);

/** RFC 4648 section 10's vectors: the input, and its base64 as the RFC writes it. */
struct rfc_vector {
    /** The input. */
    std::string_view input;
    /** Its base64, with the padding. */
    std::string_view padded;
};

/** RFC 4648 section 10's test vectors. */
constexpr std::array<rfc_vector, 7> rfc4648_vectors{
    rfc_vector{.input = "", .padded = ""},
    rfc_vector{.input = "f", .padded = "Zg=="},
    rfc_vector{.input = "fo", .padded = "Zm8="},
    rfc_vector{.input = "foo", .padded = "Zm9v"},
    rfc_vector{.input = "foob", .padded = "Zm9vYg=="},
    rfc_vector{.input = "fooba", .padded = "Zm9vYmE="},
    rfc_vector{.input = "foobar", .padded = "Zm9vYmFy"},
};

/** `text` without its `=`. */
std::string without_padding(std::string_view text) {
    std::string stripped{text};
    std::erase(stripped, '=');
    return stripped;
}

/** Whether `decoded` holds the bytes of `expected`. */
bool decodes_to(codecs::result<std::vector<std::uint8_t>> const& decoded,
                std::string_view expected) {
    return decoded.has_value() && std::ranges::equal(decoded.value(), test::bytes_of(expected));
}

/**
 One vector's encode through the forms of one configuration: the default form, the buffer form
 (the characters past the text unchanged, a short buffer refused) and the tokens.

 @return The text the default form gave.
*/
template <class Format>
std::string expect_encodes(Format const& format, bool url, rfc_vector const& vector, bool padded) {
    std::string const expected =
        padded ? std::string{vector.padded} : without_padding(vector.padded);
    // The reference agrees with the RFC.
    BOOST_TEST(test::reference_base64_encode(test::bytes_of(vector.input), false, padded) ==
               expected);
    auto const defaulted = codecs::encode(format, vector.input);
    BOOST_TEST(defaulted.has_value() &&
               defaulted.value() ==
                   test::reference_base64_encode(test::bytes_of(vector.input), url, padded));
    BOOST_TEST_EQ(codecs::encoded_size(format, vector.input), expected.size());

    std::array<char, 16> buffer{};
    buffer.fill('x');
    auto const written = codecs::encode(format, vector.input, std::span{buffer});
    BOOST_TEST(written.has_value() && written.value() == expected.size());
    BOOST_TEST(std::string_view(buffer.data(), expected.size()) == expected);
    // The characters past the text are unchanged.
    BOOST_TEST(std::all_of(buffer.begin() + static_cast<std::ptrdiff_t>(expected.size()),
                           buffer.end(), [](char character) { return character == 'x'; }));
    if (!expected.empty()) {
        auto const short_buffer =
            codecs::encode(format, vector.input, std::span{buffer}.first(expected.size() - 1));
        BOOST_TEST(!short_buffer.has_value() &&
                   short_buffer.error() == codecs::error::output_too_small);
    }

    auto const returned = codecs::encode(format, vector.input, tokens::return_string);
    BOOST_TEST(returned.has_value() && returned.value() == expected);
    std::string appended{"<"};
    BOOST_TEST(codecs::encode(format, vector.input, tokens::append_to(appended)).has_value());
    BOOST_TEST(appended == "<" + expected);
    auto const fixed = codecs::encode(format, vector.input, tokens::fixed<8>{});
    BOOST_TEST(fixed.has_value() && fixed.value().view() == expected);
    return expected;
}

/**
 One vector's decode through the forms of one configuration: the default form, the typed forms,
 the tokens and the buffer form, and the sizes.
*/
template <class Format>
void expect_decodes(Format const& format, rfc_vector const& vector, std::string const& text) {
    BOOST_TEST_EQ(codecs::max_decoded_size(format, text) >= vector.input.size(), true);
    auto const decoded = codecs::decode(format, text);
    BOOST_TEST(decodes_to(decoded, vector.input));
    auto const typed = codecs::decode<std::vector<std::uint8_t>>(format, text);
    BOOST_TEST(decodes_to(typed, vector.input));
    auto const fixed_bytes = codecs::decode(format, text, tokens::fixed<6>{});
    BOOST_TEST(fixed_bytes.has_value() &&
               std::ranges::equal(fixed_bytes.value().view(), test::bytes_of(vector.input)));
    std::vector<std::uint8_t> appended_bytes{0x5a};
    BOOST_TEST(codecs::decode(format, text, tokens::append_to(appended_bytes)).has_value());
    BOOST_TEST_EQ(appended_bytes.size(), vector.input.size() + 1);
    std::array<std::uint8_t, 8> byte_buffer{};
    auto const decoded_count = codecs::decode(format, text, std::span<std::uint8_t>{byte_buffer});
    BOOST_TEST(decoded_count.has_value() && decoded_count.value() == vector.input.size());
    BOOST_TEST(std::ranges::equal(std::span{byte_buffer}.first(vector.input.size()),
                                  test::bytes_of(vector.input)));
    auto const size = codecs::codec<Format>::decoded_size(format, text);
    BOOST_TEST(size.has_value() && size.value() == vector.input.size());
    // A buffer larger than the result, filled with a sentinel, given to the core and to the
    // codec's own decode: the bytes past the count are unchanged, also where the text's `=` read
    // as bytes that are no bytes of the result.
    auto const expect_tail_unchanged = [&](auto&& decode_into) {
        std::array<std::uint8_t, 12> sentinel_buffer{};
        sentinel_buffer.fill(0xa5);
        result_count const written = decode_into(std::span<std::uint8_t>{sentinel_buffer});
        BOOST_TEST(written.has_value() && written.value() == vector.input.size());
        BOOST_TEST(std::ranges::equal(std::span{sentinel_buffer}.first(vector.input.size()),
                                      test::bytes_of(vector.input)));
        BOOST_TEST(std::ranges::all_of(std::span{sentinel_buffer}.subspan(vector.input.size()),
                                       [](std::uint8_t byte) { return byte == 0xa5; }));
    };
    expect_tail_unchanged(
        [&](std::span<std::uint8_t> output) { return codecs::decode(format, text, output); });
    expect_tail_unchanged([&](std::span<std::uint8_t> output) {
        return codecs::codec<Format>::decode(format, text, output);
    });
}

/**
 One vector through every form of one configuration, and the other padding refused, whichever the
 format writes (a fault of the text, not of the format): the unpadded form where the padding is
 written is invalid_length, and the padded one where it is not invalid_padding.
*/
template <class Format>
void expect_vector(Format const& format, bool url, rfc_vector const& vector, bool padded) {
    std::string const text = expect_encodes(format, url, vector, padded);
    expect_decodes(format, vector, text);
    if (!vector.padded.empty() && vector.padded.back() == '=') {
        auto const other = padded ? without_padding(vector.padded) : std::string{vector.padded};
        auto const refused = codecs::decode(format, other);
        BOOST_TEST(!refused.has_value());
        BOOST_TEST(refused.error() ==
                   (padded ? codecs::error::invalid_length : codecs::error::invalid_padding));
    }
}

/** RFC 4648 section 10's vectors through one configuration. */
template <class Format>
void expect_every_vector(Format const& format, bool url, bool padded) {
    for (rfc_vector const& vector : rfc4648_vectors) {
        expect_vector(format, url, vector, padded);
    }
}

/**
 The spec's "RFC 4648's vectors and the URL alphabet": section 10's inputs with base64 and with
 base64url, in both paddings, and the bytes 0xfb 0xff as "+/8=" and "-_8", each decoding back.
*/
void rfc4648_vectors_and_the_url_alphabet() {
    expect_every_vector(formats::base64, false, true);
    expect_every_vector(formats::base64(formats::padding::omitted), false, false);
    expect_every_vector(formats::base64url, true, false);
    expect_every_vector(formats::base64url(formats::padding::written), true, true);

    std::array<std::uint8_t, 2> const bytes{0xfb, 0xff};
    auto const standard = codecs::encode(formats::base64, bytes);
    auto const url = codecs::encode(formats::base64url, bytes);
    BOOST_TEST(standard.has_value() && standard.value().view() == "+/8=");
    BOOST_TEST(url.has_value() && url.value().view() == "-_8");
    auto const unpadded = codecs::encode(formats::base64(formats::padding::omitted), bytes);
    auto const padded_url = codecs::encode(formats::base64url(formats::padding::written), bytes);
    BOOST_TEST(unpadded.has_value() && unpadded.value().view() == "+/8");
    BOOST_TEST(padded_url.has_value() && padded_url.value().view() == "-_8=");
    auto const standard_back = codecs::decode(formats::base64, standard.value());
    auto const url_back = codecs::decode(formats::base64url, url.value());
    BOOST_TEST(standard_back.has_value() &&
               std::ranges::equal(standard_back.value().view(), bytes));
    BOOST_TEST(url_back.has_value() && std::ranges::equal(url_back.value().view(), bytes));
    // A character of the other alphabet is no character of this one.
    BOOST_TEST(codecs::decode(formats::base64, url.value().view()).error() ==
               codecs::error::invalid_character);
    BOOST_TEST(codecs::decode(formats::base64url, std::string_view{"+/8"}).error() ==
               codecs::error::invalid_character);
    BOOST_TEST(codecs::decode(formats::base64url, std::string_view{"-_8="}).error() ==
               codecs::error::invalid_padding);
}

/** The spec's "The exact size and the bound", at run time as well: decode writes 4 bytes. */
void the_exact_size_and_the_bound() {
    std::string_view const text = "Zm9vYg==";
    BOOST_TEST_EQ(codecs::encoded_size(formats::base64, foob), 8U);
    BOOST_TEST_EQ(codecs::max_decoded_size(formats::base64, text), 6U);
    auto const decoded = codecs::decode(formats::base64, text);
    BOOST_TEST(decoded.has_value() && decoded.value().size() == 4);
    BOOST_TEST_EQ(base64_codec::decoded_size(formats::base64, text).value(), 4U);
    std::array<std::uint8_t, 6> buffer{};
    auto const written = codecs::decode(formats::base64, text, std::span{buffer});
    BOOST_TEST(written.has_value() && written.value() == 4);
    // The buffer of the bound is enough, the one of the exact size is as well, one less is not.
    BOOST_TEST(codecs::decode(formats::base64, text, std::span{buffer}.first(4)).has_value());
    BOOST_TEST(codecs::decode(formats::base64, text, std::span{buffer}.first(3)).error() ==
               codecs::error::output_too_small);
}

/** An input and the text base64 refuses it with, in the configurations the entry names. */
struct refusal {
    /** The text. */
    std::string_view text;
    /** The format's configuration it is read with: padding written or omitted. */
    bool padded;
    /** The error. */
    codecs::error expected;
};

/** Checks that `format` refuses `text` with `expected` in every form, writing nothing. */
template <class Format>
void expect_refusal(Format const& format, std::string_view text, codecs::error expected) {
    auto const defaulted = codecs::decode(format, text);
    BOOST_TEST(!defaulted.has_value() && defaulted.error() == expected);
    auto const size = codecs::codec<Format>::decoded_size(format, text);
    BOOST_TEST(!size.has_value() && size.error() == expected);
    std::array<std::uint8_t, 64> buffer{};
    buffer.fill(0x5a);
    auto const written = codecs::decode(format, text, std::span{buffer});
    BOOST_TEST(!written.has_value() && written.error() == expected);
    BOOST_TEST(std::ranges::all_of(buffer, [](std::uint8_t byte) { return byte == 0x5a; }));
    std::vector<std::uint8_t> appended{0x5a};
    auto const token = codecs::decode(format, text, tokens::append_to(appended));
    BOOST_TEST(!token.has_value() && token.error() == expected);
    BOOST_TEST(appended == std::vector<std::uint8_t>{0x5a});
    auto const typed = codecs::decode<std::vector<std::uint8_t>>(format, text);
    BOOST_TEST(!typed.has_value() && typed.error() == expected);
    // The reference gives the same verdict.
    auto const reference =
        test::reference_base64_decode(text, std::is_same_v<Format, formats::base64url_t>,
                                      format.padding_option == formats::padding::written);
    BOOST_TEST(reference.fault == std::optional{expected});
}

/**
 Every error of the format, one input each, with the padding written (base64's default): a
 character outside the alphabet, whitespace and a line break (invalid_character), a length that is
 no multiple of 4 (invalid_length), a `=` against the rules and non-zero trailing bits
 (invalid_padding); the spec's "Zh==", "Zm9v" and a line feed, "Zm9v Zm9v", "Zm9" and a base64url
 character.
*/
void every_error_with_the_padding_written() {
    auto const& base64 = formats::base64;
    constexpr auto character = codecs::error::invalid_character;
    constexpr auto length = codecs::error::invalid_length;
    constexpr auto padding = codecs::error::invalid_padding;
    // The spec's scenario "A non-canonical text": the trailing bits of "Zh==" are not zero.
    expect_refusal(base64, "Zh==", padding);
    expect_refusal(base64, "Zm9v\n", character);
    expect_refusal(base64, "Zm9v Zm9v", character);
    expect_refusal(base64, "\nZm9v", character);
    expect_refusal(base64, "Zm9v\r\n", character);
    expect_refusal(base64, "Zm9 v", character);
    expect_refusal(base64, "Zm9", length);
    expect_refusal(base64, "Zg", length);
    expect_refusal(base64, "Z", length);
    expect_refusal(base64, "Zg=", length);
    expect_refusal(base64, "Zm9vYg=", length);
    expect_refusal(base64, "Zm9vY", length);
    // A character of base64url in base64, and the other way.
    expect_refusal(base64, "Zm9-", character);
    expect_refusal(base64, "Zm9_", character);
    expect_refusal(base64, std::string_view{"Zm9\0", 4}, character);
    expect_refusal(base64, "Zm9\xc1", character);
    expect_refusal(base64, "Zm9\xff", character);
    expect_refusal(base64, "Zm9*", character);
    expect_refusal(base64, "Zm9v====", padding);
    // Padding where it is not: before the last group, in the middle of one, alone, and the third
    // character padded with a fourth that is not.
    expect_refusal(base64, "Zg==Zm9v", padding);
    expect_refusal(base64, "Zg==Zg==", padding);
    expect_refusal(base64, "Zm9v=Zm9", padding);
    expect_refusal(base64, "Z===", padding);
    expect_refusal(base64, "====", padding);
    expect_refusal(base64, "=Zg=", padding);
    expect_refusal(base64, "Zg=a", padding);
    expect_refusal(base64, "Zm=9", padding);
    // Non-zero trailing bits: one byte ends in four bits, two in two.
    expect_refusal(base64, "Zm9=", padding);
    expect_refusal(base64, "Zh==", padding);
    expect_refusal(base64, "Zm9vZh==", padding);
    // Two faults give the lowest value (B23): an invalid character before the length, which comes
    // before the padding.
    expect_refusal(base64, "Zh==\n", character);
    expect_refusal(base64, "Zh=\n", character);
    expect_refusal(base64, "Zh=", length);
    expect_refusal(base64, "Zm9=Zm9", length);
    expect_refusal(base64, "Zg==Zm9\n", character);
    expect_refusal(base64, "Zm9=\n", character);
    // The valid texts of the same shapes.
    BOOST_TEST(codecs::decode(base64, std::string_view{"Zg=="}).has_value());
    BOOST_TEST(codecs::decode(base64, std::string_view{"Zm8="}).has_value());
}

/**
 Every error with the padding omitted (base64url's default, base64's by option): a `=` anywhere is
 padding against the option (invalid_padding), a length of 4k + 1 has no encoding (invalid_length),
 non-zero trailing bits are invalid_padding, and the faults of two kinds give the lowest value.
*/
void every_error_with_the_padding_omitted() {
    auto const& base64url = formats::base64url;
    constexpr auto character = codecs::error::invalid_character;
    constexpr auto length = codecs::error::invalid_length;
    constexpr auto padding = codecs::error::invalid_padding;
    expect_refusal(base64url, "Zg==", padding);
    expect_refusal(base64url, "Zg=", padding);
    expect_refusal(base64url, "Zm8=", padding);
    expect_refusal(base64url, "Zm9v=", length);
    expect_refusal(base64url, "Zm9vYg==", padding);
    expect_refusal(base64url, "Z=", padding);
    expect_refusal(base64url, "Zh", padding);
    expect_refusal(base64url, "Zm9", padding);
    expect_refusal(base64url, "Zm9vZh", padding);
    expect_refusal(base64url, "Z", length);
    expect_refusal(base64url, "Zm9vY", length);
    expect_refusal(base64url, "Zm9vYmFyZ", length);
    expect_refusal(base64url, "Zm9v\n", character);
    expect_refusal(base64url, "Zm9v Zm9v", character);
    expect_refusal(base64url, "Zm+/", character);
    expect_refusal(base64url, "Zm9v\xc1", character);
    // Two faults: the lowest value of error.
    expect_refusal(base64url, "Zh=\n", character);
    expect_refusal(base64url, "Zh==\n", character);
    expect_refusal(base64url, "Zm9v=", length);
    expect_refusal(base64url, "Zh=Zm", length);
    BOOST_TEST(codecs::decode(base64url, std::string_view{"Zg"}).has_value());
    BOOST_TEST(codecs::decode(base64url, std::string_view{"Zm8"}).has_value());
    // base64 with its padding omitted is the same format of the other alphabet.
    auto const unpadded = formats::base64(formats::padding::omitted);
    expect_refusal(unpadded, "Zg==", padding);
    expect_refusal(unpadded, "Zm9v-", character);
    expect_refusal(unpadded, "Zm9vY", length);
    BOOST_TEST(codecs::decode(unpadded, std::string_view{"+/8"}).has_value());
    // base64url with its padding written.
    auto const padded_url = formats::base64url(formats::padding::written);
    expect_refusal(padded_url, "-_8", length);
    expect_refusal(padded_url, "-_9=", padding);
    expect_refusal(padded_url, "+/8=", character);
    BOOST_TEST(codecs::decode(padded_url, std::string_view{"-_8="}).has_value());
}

/**
 The plain reading of `text`, compared with the library's decode and decoded_size for a
 configuration: the same bytes, or the same error.
*/
template <class Format>
void expect_the_reference_reading(Format const& format, bool url, bool padded,
                                  std::string_view text) {
    test::reference_reading const reference = test::reference_base64_decode(text, url, padded);
    auto const size = codecs::codec<Format>::decoded_size(format, text);
    std::array<std::uint8_t, 64> buffer{};
    std::span<std::uint8_t> const output = std::span{buffer}.first(
        std::min<std::size_t>(buffer.size(), codecs::max_decoded_size(format, text)));
    auto const written = codecs::decode(format, text, output);
    if (reference.fault) {
        BOOST_TEST(!size.has_value() && size.error() == *reference.fault);
        BOOST_TEST(!written.has_value() && written.error() == *reference.fault);
        return;
    }
    BOOST_TEST(size.has_value() && size.value() == reference.bytes.size());
    BOOST_TEST(written.has_value() && written.value() == reference.bytes.size());
    BOOST_TEST(std::ranges::equal(output.first(reference.bytes.size()), reference.bytes));
}

/** Runs @ref expect_the_reference_reading in every configuration: both alphabets and paddings. */
void expect_the_reference_reading_everywhere(std::string_view text) {
    expect_the_reference_reading(formats::base64, false, true, text);
    expect_the_reference_reading(formats::base64(formats::padding::omitted), false, false, text);
    expect_the_reference_reading(formats::base64url, true, false, text);
    expect_the_reference_reading(formats::base64url(formats::padding::written), true, true, text);
}

/**
 Review Focus 1: each of the 256 byte values as a character, `char` signed, at each place of a
 text, in every configuration: the verdict and the bytes equal a plain reference's. NUL, 0x80 to
 0xff, the characters one past each range (the slash, the colon, the at sign, `[`, the backquote,
 `{`), `=`, and the symbols of the other alphabet are among them. The places are the four of a
 group, in the first group and in the last, with the padding written and with it omitted, and as the
 lone last character of a text of 4k + 1 characters.
*/
void every_byte_value_as_a_character() {
    for (std::string_view const base : {
             "Zm9vYmFy",
             "Zm9vYg==",
             "Zm9vYmE=",
             "Zm9vYg",
             "Zm9vYmE",
             "AAAAAAAA",
             "Zg==",
             "Zm9v",
             "Zg",
             "Zm8",
             "Zm9vY",
         }) {
        std::string const text{base};
        for (std::size_t place = 0; place <= base.size(); ++place) {
            for (unsigned value = 0; value < 256; ++value) {
                auto const character = static_cast<char>(static_cast<unsigned char>(value));
                std::string replaced = text;
                if (place == base.size()) {
                    replaced.push_back(character);
                } else {
                    replaced[place] = character;
                }
                expect_the_reference_reading_everywhere(replaced);
            }
        }
    }
    // The arithmetic alone: every byte against the plain table, in both alphabets.
    for (bool const url : {false, true}) {
        std::string_view const symbols = test::base64_symbols(url);
        for (unsigned value = 0; value < 256; ++value) {
            auto const character = static_cast<char>(static_cast<unsigned char>(value));
            std::size_t const at = symbols.find(character);
            auto const [six_bits, invalid] =
                url ? read_symbol<true>(character) : read_symbol<false>(character);
            BOOST_TEST_EQ(invalid, at == std::string_view::npos);
            BOOST_TEST_EQ(six_bits, at == std::string_view::npos ? 0U : static_cast<unsigned>(at));
        }
        for (unsigned value = 0; value < 64; ++value) {
            std::uint8_t const symbol =
                url ? detail::base64_arithmetic::symbol_of<true>(static_cast<std::uint8_t>(value))
                    : detail::base64_arithmetic::symbol_of<false>(static_cast<std::uint8_t>(value));
            BOOST_TEST_EQ(static_cast<char>(symbol), symbols[value]);
        }
    }
}

/**
 Texts near the valid ones, against the plain reference in every configuration: the base64 of
 random bytes, from 0 to 40, with up to three characters replaced by a symbol of either alphabet,
 `=`, a line feed or any byte, and cut or lengthened by up to two characters; decode and
 decoded_size give the reference's bytes or error.
*/
void texts_near_the_valid_ones() {
    // NOLINTNEXTLINE(bugprone-random-generator-seed,cert-msc32-c,cert-msc51-cpp): a fixed seed
    std::mt19937_64 generator{20261126};
    constexpr std::string_view odd_characters = "=+/-_ \n*\x7f\x80\xc1\xff";
    for (int iteration = 0; iteration < 5000; ++iteration) {
        std::size_t const size = generator() % 41;
        std::vector<std::uint8_t> bytes(size);
        for (std::uint8_t& byte : bytes) {
            byte = static_cast<std::uint8_t>(generator());
        }
        bool const url = (generator() & 1U) != 0;
        bool const padded = (generator() & 1U) != 0;
        std::string text = test::reference_base64_encode(bytes, url, padded);
        for (std::size_t edits = generator() % 4; edits > 0 && !text.empty(); --edits) {
            std::size_t const at = generator() % text.size();
            std::size_t const kind = generator() % 4;
            if (kind == 0) {
                text[at] = odd_characters[generator() % odd_characters.size()];
            } else if (kind == 1) {
                text[at] = test::base64_symbols(false)[generator() % 64];
            } else if (kind == 2) {
                text[at] = static_cast<char>(generator());
            } else {
                text[at] = '=';
            }
        }
        if (generator() % 4 == 0 && !text.empty()) {
            text.resize(text.size() - (generator() % std::min<std::size_t>(3, text.size() + 1)));
        } else if (generator() % 8 == 0) {
            text.append(generator() % 3, 'A');
        }
        expect_the_reference_reading_everywhere(text);
    }
}

/**
 A text of `bytes` in `format` decoded into its own storage by the core and by the codec gives the
 bytes, and one with an invalid last character leaves the storage as it was.
*/
template <class Format>
void expect_in_place(Format const& format, std::vector<std::uint8_t> const& bytes, bool padded) {
    std::string const text = test::reference_base64_encode(bytes, false, padded);
    std::vector<char> storage(text.size() + 8, 'q');
    std::ranges::copy(text, storage.begin());
    // The bytes are written over the characters, through an unsigned char, which may alias them.
    std::span<std::uint8_t> const output{reinterpret_cast<std::uint8_t*>(storage.data()),
                                         storage.size()};
    auto const written =
        codecs::decode(format, std::string_view{storage.data(), text.size()}, output);
    BOOST_TEST(written.has_value() && written.value() == bytes.size());
    BOOST_TEST(std::ranges::equal(output.first(bytes.size()), bytes));
    // The codec's own decode, likewise.
    std::ranges::copy(text, storage.begin());
    auto const codec_written =
        base64_codec::decode(format, std::string_view{storage.data(), text.size()}, output);
    BOOST_TEST(codec_written.has_value() && codec_written.value() == bytes.size());
    BOOST_TEST(std::ranges::equal(output.first(bytes.size()), bytes));
    // An invalid last character: nothing is written.
    if (!text.empty()) {
        std::ranges::copy(text, storage.begin());
        storage[text.size() - 1] = '*';
        std::vector<char> const before = storage;
        auto const refused =
            codecs::decode(format, std::string_view{storage.data(), text.size()}, output);
        BOOST_TEST(!refused.has_value() && refused.error() == codecs::error::invalid_character);
        BOOST_TEST(storage == before);
    }
}

/**
 Review Focus 4: a text decoded into its own storage gives the right bytes, byte `i` written after
 the characters it comes from are read; an invalid one leaves the storage as it was. Both
 paddings, each length of the last group.
*/
void decoding_in_place() {
    for (std::size_t const size : {0U, 1U, 2U, 3U, 4U, 5U, 6U, 31U, 32U, 33U, 100U}) {
        std::vector<std::uint8_t> const bytes = test::random_bytes(size);
        expect_in_place(formats::base64, bytes, true);
        expect_in_place(formats::base64(formats::padding::omitted), bytes, false);
    }
}

/**
 Review Focus 3, the encodes: empty input in every form gives an empty result: the default results
 in place and on the heap, the buffer form (0 written), the tokens, the secret token and the size.
*/
void empty_input_in_every_encode() {
    std::array<std::uint8_t, 0> const nothing{};
    auto const fixed = codecs::encode(formats::base64, nothing);
    static_assert(std::is_same_v<decltype(fixed), codecs::result<codecs::text<0>> const>);
    BOOST_TEST(fixed.has_value() && fixed.value().size() == 0);
    auto const heap = codecs::encode(formats::base64, std::vector<std::uint8_t>{});
    BOOST_TEST(heap.has_value() && heap.value().empty());
    auto const url = codecs::encode(formats::base64url, std::string{});
    BOOST_TEST(url.has_value() && url.value().empty());
    auto const unpadded = codecs::encode(formats::base64(formats::padding::omitted), std::string{});
    BOOST_TEST(unpadded.has_value() && unpadded.value().empty());
    auto const padded_url =
        codecs::encode(formats::base64url(formats::padding::written), std::string{});
    BOOST_TEST(padded_url.has_value() && padded_url.value().empty());
    auto const buffer_written =
        codecs::encode(formats::base64, std::span<std::uint8_t const>{}, std::span<char>{});
    BOOST_TEST(buffer_written.has_value() && buffer_written.value() == 0);
    auto const returned = codecs::encode(formats::base64, nothing, tokens::return_string);
    BOOST_TEST(returned.has_value() && returned.value().empty());
    std::string kept{"kept"};
    BOOST_TEST(codecs::encode(formats::base64, nothing, tokens::append_to(kept)).has_value());
    BOOST_TEST(kept == "kept");
    auto const secret_empty = codecs::encode(formats::base64, nothing, tokens::secret);
    BOOST_TEST(secret_empty.has_value() && secret_empty.value().size() == 0);
    BOOST_TEST_EQ(codecs::encoded_size(formats::base64, std::vector<std::uint8_t>{}), 0U);
    BOOST_TEST_EQ(codecs::encoded_size(formats::base64url, std::vector<std::uint8_t>{}), 0U);
}

/** An empty text gives an empty result in every decode form of `format`. */
template <class Format>
void expect_empty_text_decodes(Format const& format) {
    auto const decoded = codecs::decode(format, std::string_view{});
    BOOST_TEST(decoded.has_value() && decoded.value().empty());
    auto const fixed_decoded = codecs::decode(format, codecs::text<0>{});
    BOOST_TEST(fixed_decoded.has_value() && fixed_decoded.value().size() == 0);
    auto const literal_decoded = codecs::decode(format, "");
    BOOST_TEST(literal_decoded.has_value() && literal_decoded.value().empty());
    auto const buffer_decoded =
        codecs::decode(format, std::string_view{}, std::span<std::uint8_t>{});
    BOOST_TEST(buffer_decoded.has_value() && buffer_decoded.value() == 0);
    auto const typed = codecs::decode<std::vector<std::uint8_t>>(format, std::string{});
    BOOST_TEST(typed.has_value() && typed.value().empty());
    auto const typed_array = codecs::decode<std::array<std::uint8_t, 0>>(format, "");
    BOOST_TEST(typed_array.has_value());
    auto const into_secret = codecs::decode(format, std::string_view{}, tokens::secret);
    BOOST_TEST(into_secret.has_value() && into_secret.value().empty());
    auto const size = codecs::codec<Format>::decoded_size(format, std::string_view{});
    BOOST_TEST(size.has_value() && size.value() == 0);
    BOOST_TEST_EQ(codecs::max_decoded_size(format, std::string_view{}), 0U);
}

/** Review Focus 3, the decodes: an empty text gives an empty result in every form. */
void empty_text_in_every_decode() {
    for (formats::padding const option : {formats::padding::written, formats::padding::omitted}) {
        expect_empty_text_decodes(formats::base64(option));
        expect_empty_text_decodes(formats::base64url(option));
    }
}

/**
 The typed decodes: into an array of exactly N bytes (invalid_length otherwise), into bytes<N> (up
 to N, output_too_small otherwise), the heap, and a secret type, with no heap for the fixed ones.
*/
void the_typed_decodes() {
    std::array<std::uint8_t, 32> const digest = test::digest_bytes();
    auto const text = codecs::encode(formats::base64, digest);
    BOOST_TEST(text.has_value());
    bool volatile verdict = false;
    test::expect_no_allocation("typed decodes into fixed arrays", [&] {
        auto const key =
            codecs::decode<std::array<std::uint8_t, 32>>(formats::base64, text.value());
        auto const short_key =
            codecs::decode<std::array<std::uint8_t, 31>>(formats::base64, text.value());
        auto const fixed = codecs::decode<codecs::bytes<33>>(formats::base64, text.value());
        auto const too_small = codecs::decode<codecs::bytes<31>>(formats::base64, text.value());
        verdict = key.has_value() && key.value() == digest && !short_key.has_value() &&
                  short_key.error() == codecs::error::invalid_length && fixed.has_value() &&
                  fixed.value().size() == 32 && !too_small.has_value() &&
                  too_small.error() == codecs::error::output_too_small;
    });
    BOOST_TEST(verdict);
    // The text of 32 bytes without its padding, in base64url's default.
    auto const url_text = codecs::encode(formats::base64url, digest);
    BOOST_TEST(url_text.has_value() && url_text.value().size() == 43);
    auto const url_key =
        codecs::decode<std::array<std::uint8_t, 32>>(formats::base64url, url_text.value());
    BOOST_TEST(url_key.has_value() && url_key.value() == digest);
    auto const heap = codecs::decode<std::vector<std::uint8_t>>(formats::base64, text.value());
    BOOST_TEST(heap.has_value() && std::ranges::equal(heap.value(), digest));
    auto const as_string = codecs::decode<std::string>(formats::base64, text.value());
    BOOST_TEST(as_string.has_value() && as_string.value().size() == 32);
}

}  // namespace

int main() {
    rfc4648_vectors_and_the_url_alphabet();
    the_exact_size_and_the_bound();
    every_error_with_the_padding_written();
    every_error_with_the_padding_omitted();
    every_byte_value_as_a_character();
    texts_near_the_valid_ones();
    decoding_in_place();
    empty_input_in_every_encode();
    empty_text_in_every_decode();
    the_typed_decodes();
    return boost::report_errors();
}
