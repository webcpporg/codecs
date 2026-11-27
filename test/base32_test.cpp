// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// base32 and base32hex, the formats (D13, the spec's "Format: base32 and base32hex"): RFC 4648
// section 10's vectors with either padding and either alphabet, through the buffer, token, default
// and typed forms, each decoding back from lower case and from mixed case (B13); every error of the
// format, one input each, and an input of two faults giving the lowest value (B23), among them
// "MZXW6==="  with the padding omitted (invalid_padding), "MZXW6YQ" with the padding written
// (invalid_length), "MY======" (the byte "f") and "MZ======" (a non-zero trailing bit); every byte
// value as a character at every place of a group against a plain reference, `char` signed (Review
// Focus 1), and 5000 texts near the valid ones (each in four
// configurations); a text decoded into its own storage (Review Focus 4); empty input in every form
// (Review Focus 3); the bounds saturating at SIZE_MAX with an input of 5 * (SIZE_MAX / 8) + 1 bytes
// refused (Review Focus 2); the spec's "The exact size and the bound" on base32 (the others, with
// the token, over and stream forms, are in tokens_test, over_test, format_transformer_test and
// base32_stream_test). The one implementation of the pair is run through both formats and both
// paddings: base32 and base32hex differ in their alphabet alone.

#include "support/counting.hpp"

#include "support/base32_reference.hpp"
#include "support/letter_cases.hpp"
#include "support/samples.hpp"

#include <webcpp/codecs.hpp>
#include <webcpp/codecs/base32.hpp>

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

using base32_codec = codecs::codec<formats::base32_t>;
using base32hex_codec = codecs::codec<formats::base32hex_t>;

constexpr std::size_t size_maximum = std::numeric_limits<std::size_t>::max();

/** The result of a buffer decode: the count of bytes written. */
using result_count = codecs::result<std::size_t>;

// The formats: values whose call configures the padding (D2); both write it by default.
static_assert(codecs::format<formats::base32_t> && codecs::format<formats::base32hex_t>);
static_assert(!std::is_same_v<formats::base32_t, formats::base32hex_t>);
static_assert(formats::base32_t::name == "base32");
static_assert(formats::base32hex_t::name == "base32hex");
static_assert(formats::base32.padding_option == formats::padding::written);
static_assert(formats::base32hex.padding_option == formats::padding::written);
static_assert(formats::base32(formats::padding::omitted).padding_option ==
              formats::padding::omitted);
static_assert(formats::base32hex(formats::padding::omitted).padding_option ==
              formats::padding::omitted);
static_assert(
    std::is_same_v<decltype(formats::base32(formats::padding::omitted)), formats::base32_t>);
static_assert(
    std::is_same_v<decltype(formats::base32hex(formats::padding::omitted)), formats::base32hex_t>);
// A value of neither enumerator, cast from another integer, is read as written, RFC 4648's own
// form: the padding is omitted for padding::omitted alone (formats::padding's rule), here too.
static_assert(codecs::detail::padding_is_written(formats::base32(formats::padding{0})));
static_assert(codecs::detail::padding_is_written(formats::base32hex(formats::padding{3})));
static_assert(!codecs::detail::padding_is_written(formats::base32(formats::padding::omitted)));
static_assert(codecs::encoded_size(formats::base32(formats::padding{0}),
                                   std::array<std::uint8_t, 1>{}) == 8);
static_assert(codecs::encoded_size(formats::base32hex(formats::padding{9}),
                                   std::array<std::uint8_t, 1>{}) == 8);

// Their codecs: constant time; one implementation, the same functions under both names.
static_assert(base32_codec::constant_time && base32hex_codec::constant_time);
static_assert(std::is_base_of_v<detail::base32_codec<false, formats::base32_t>, base32_codec>);
static_assert(std::is_base_of_v<detail::base32_codec<true, formats::base32hex_t>, base32hex_codec>);

// The spec's "The exact size and the bound": "foob" is 8 characters and "MZXW6YQ=" holds at most 5
// bytes, in a static_assert, and decode writes 4 (below).
constexpr std::array<std::uint8_t, 4> foob{'f', 'o', 'o', 'b'};
static_assert(codecs::encoded_size(formats::base32, foob) == 8);
static_assert(codecs::max_decoded_size(formats::base32, std::string_view{"MZXW6YQ="}) == 5);
static_assert(codecs::max_decoded_size(formats::base32, "MZXW6YQ=") == 5);
// The exact size follows the padding, the bound is over both.
static_assert(codecs::encoded_size(formats::base32(formats::padding::omitted), foob) == 7);
static_assert(codecs::encoded_size(formats::base32hex(formats::padding::omitted), foob) == 7);
static_assert(codecs::encoded_size(formats::base32, std::array<std::uint8_t, 0>{}) == 0);
static_assert(codecs::encoded_size(formats::base32, std::array<std::uint8_t, 5>{}) == 8);
static_assert(codecs::encoded_size(formats::base32(formats::padding::omitted),
                                   std::array<std::uint8_t, 5>{}) == 8);
static_assert(codecs::encoded_size(formats::base32(formats::padding::omitted),
                                   std::array<std::uint8_t, 1>{}) == 2);
static_assert(codecs::encoded_size(formats::base32(formats::padding::omitted),
                                   std::array<std::uint8_t, 2>{}) == 4);
static_assert(codecs::encoded_size(formats::base32(formats::padding::omitted),
                                   std::array<std::uint8_t, 3>{}) == 5);
static_assert(codecs::encoded_size(formats::base32(formats::padding::omitted),
                                   std::array<std::uint8_t, 6>{}) == 10);
static_assert(base32_codec::max_encoded_size(0) == 0);
static_assert(base32_codec::max_encoded_size(1) == 8);
static_assert(base32_codec::max_encoded_size(5) == 8);
static_assert(base32_codec::max_encoded_size(6) == 16);
static_assert(base32_codec::max_encoded_size(32) == 56);
static_assert(base32_codec::max_decoded_size(0) == 0);
static_assert(base32_codec::max_decoded_size(1) == 0);
static_assert(base32_codec::max_decoded_size(2) == 1);
static_assert(base32_codec::max_decoded_size(3) == 1);
static_assert(base32_codec::max_decoded_size(4) == 2);
static_assert(base32_codec::max_decoded_size(5) == 3);
static_assert(base32_codec::max_decoded_size(6) == 3);
static_assert(base32_codec::max_decoded_size(7) == 4);
static_assert(base32_codec::max_decoded_size(8) == 5);
static_assert(base32_codec::max_decoded_size(52) == 32);
static_assert(base32_codec::max_decoded_size(56) == 35);

// Review Focus 2: the bound is 8 * ceil(n / 5), which saturates past 5 * (SIZE_MAX / 8) bytes, on a
// 32-bit std::size_t too; the core refuses such an input before it reads it. A text's bound never
// saturates.
constexpr std::size_t longest_input = 5 * (size_maximum / 8);
static_assert(base32_codec::max_encoded_size(longest_input) == 8 * (size_maximum / 8));
static_assert(base32_codec::max_encoded_size(longest_input + 1) == size_maximum);
static_assert(base32_codec::max_encoded_size(size_maximum) == size_maximum);
static_assert(base32hex_codec::max_encoded_size(longest_input + 1) == size_maximum);
static_assert(!codecs::detail::input_size_fault(formats::base32, longest_input).has_value());
static_assert(codecs::detail::input_size_fault(formats::base32, longest_input + 1) ==
              codecs::error::input_too_long);
static_assert(codecs::detail::input_size_fault(formats::base32hex, longest_input + 1) ==
              codecs::error::input_too_long);
static_assert(codecs::detail::input_size_fault(formats::base32, size_maximum) ==
              codecs::error::input_too_long);
static_assert(base32_codec::max_decoded_size(size_maximum) == (size_maximum / 8 * 5) + 4);
static_assert(!codecs::detail::text_size_fault(formats::base32, size_maximum).has_value());
// The padded bound is the unpadded size's bound; the sizes of the lengths of the last group.
static_assert(detail::base32_text_size(1, false) == 2 && detail::base32_text_size(2, false) == 4);
static_assert(detail::base32_text_size(3, false) == 5 && detail::base32_text_size(4, false) == 7);
static_assert(detail::base32_text_size(1, true) == 8 && detail::base32_text_size(5, false) == 8);
static_assert(detail::base32_text_size(longest_input, true) == 8 * (size_maximum / 8));
static_assert(detail::base32_text_size(longest_input + 1, false) == (8 * (size_maximum / 8)) + 2);
static_assert(detail::base32_text_size(longest_input + 4, false) == (8 * (size_maximum / 8)) + 7);

// base32 has no configuration to be at fault.
static_assert(!codecs::detail::takes_configuration_fault<formats::base32_t>);
static_assert(!codecs::detail::configuration_fault_of(formats::base32).has_value());
static_assert(!codecs::detail::configuration_fault_of(formats::base32hex).has_value());

// The default results (D9): in place for a size known at compile time, the heap otherwise.
static_assert(
    std::is_same_v<decltype(codecs::encode(formats::base32,
                                           std::declval<std::array<std::uint8_t, 32> const&>())),
                   codecs::result<codecs::text<56>>>);
static_assert(std::is_same_v<decltype(codecs::decode(formats::base32,
                                                     std::declval<codecs::text<56> const&>())),
                             codecs::result<codecs::bytes<35>>>);
static_assert(
    std::is_same_v<decltype(codecs::encode(formats::base32hex,
                                           std::declval<std::vector<std::uint8_t> const&>())),
                   codecs::result<std::string>>);
static_assert(std::is_same_v<decltype(codecs::decode(formats::base32, std::string_view{})),
                             codecs::result<std::vector<std::uint8_t>>>);

// The arithmetic, as constant expressions: a value's symbol in either alphabet, and a symbol's
// value and verdict, in either case.
static_assert(detail::base32_arithmetic::symbol_of<false>(0) == 'A');
static_assert(detail::base32_arithmetic::symbol_of<false>(25) == 'Z');
static_assert(detail::base32_arithmetic::symbol_of<false>(26) == '2');
static_assert(detail::base32_arithmetic::symbol_of<false>(31) == '7');
static_assert(detail::base32_arithmetic::symbol_of<true>(0) == '0');
static_assert(detail::base32_arithmetic::symbol_of<true>(9) == '9');
static_assert(detail::base32_arithmetic::symbol_of<true>(10) == 'A');
static_assert(detail::base32_arithmetic::symbol_of<true>(31) == 'V');

/** The value of `symbol` in an alphabet as the arithmetic gives it, and whether it is no symbol. */
template <bool Hex>
constexpr std::pair<unsigned, bool> read_symbol(char symbol) {
    std::uint8_t mask = 0;
    unsigned const value =
        detail::base32_arithmetic::five_bits_of<Hex>(static_cast<std::uint8_t>(symbol), mask);
    return {value, mask != 0};
}

static_assert(read_symbol<false>('A') == std::pair{0U, false});
static_assert(read_symbol<false>('a') == std::pair{0U, false});
static_assert(read_symbol<false>('z') == std::pair{25U, false});
static_assert(read_symbol<false>('2') == std::pair{26U, false});
static_assert(read_symbol<false>('7') == std::pair{31U, false});
static_assert(read_symbol<false>('0').second && read_symbol<false>('1').second);
static_assert(read_symbol<false>('8').second && read_symbol<false>('9').second);
static_assert(read_symbol<true>('0') == std::pair{0U, false});
static_assert(read_symbol<true>('9') == std::pair{9U, false});
static_assert(read_symbol<true>('A') == std::pair{10U, false});
static_assert(read_symbol<true>('v') == std::pair{31U, false});
static_assert(read_symbol<true>('W').second && read_symbol<true>('z').second);
static_assert(read_symbol<false>('=').second && read_symbol<true>('=').second);
static_assert(read_symbol<false>(static_cast<char>(0xc1)).second);

/** RFC 4648 section 10's test vectors: the input, and its base32 and base32hex as the RFC writes.
 */
struct rfc_vector {
    /** The input. */
    std::string_view input;
    /** Its base32, with the padding. */
    std::string_view padded;
    /** Its base32hex, with the padding. */
    std::string_view padded_hex;
};

/** RFC 4648 section 10's test vectors. */
constexpr std::array<rfc_vector, 7> rfc4648_vectors{
    rfc_vector{.input = "", .padded = "", .padded_hex = ""},
    rfc_vector{.input = "f", .padded = "MY======", .padded_hex = "CO======"},
    rfc_vector{.input = "fo", .padded = "MZXQ====", .padded_hex = "CPNG===="},
    rfc_vector{.input = "foo", .padded = "MZXW6===", .padded_hex = "CPNMU==="},
    rfc_vector{.input = "foob", .padded = "MZXW6YQ=", .padded_hex = "CPNMUOG="},
    rfc_vector{.input = "fooba", .padded = "MZXW6YTB", .padded_hex = "CPNMUOJ1"},
    rfc_vector{.input = "foobar", .padded = "MZXW6YTBOI======", .padded_hex = "CPNMUOJ1E8======"},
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
std::string expect_encodes(Format const& format, bool hex, rfc_vector const& vector, bool padded) {
    std::string const written_text{hex ? vector.padded_hex : vector.padded};
    std::string const expected = padded ? written_text : without_padding(written_text);
    // The reference agrees with the RFC.
    BOOST_TEST(test::reference_base32_encode(test::bytes_of(vector.input), hex, padded) ==
               expected);
    auto const defaulted = codecs::encode(format, vector.input);
    BOOST_TEST(defaulted.has_value() && defaulted.value() == expected);
    BOOST_TEST_EQ(codecs::encoded_size(format, vector.input), expected.size());

    std::array<char, 24> buffer{};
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
    auto const fixed = codecs::encode(format, vector.input, tokens::fixed<16>{});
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
    auto const fixed_bytes = codecs::decode(format, text, tokens::fixed<10>{});
    BOOST_TEST(fixed_bytes.has_value() &&
               std::ranges::equal(fixed_bytes.value().view(), test::bytes_of(vector.input)));
    std::vector<std::uint8_t> appended_bytes{0x5a};
    BOOST_TEST(codecs::decode(format, text, tokens::append_to(appended_bytes)).has_value());
    BOOST_TEST_EQ(appended_bytes.size(), vector.input.size() + 1);
    std::array<std::uint8_t, 12> byte_buffer{};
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
        std::array<std::uint8_t, 16> sentinel_buffer{};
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
 One vector through every form of one configuration, from the upper case the RFC writes, from lower
 case and from mixed case (B13), and the other padding refused, whichever the format writes (a
 fault of the text, not of the format): the unpadded form where the padding is written is
 invalid_length, and the padded one where it is not invalid_padding. The unpadded texts of
 lengths 1, 3 and 6 have no vector, so the refusal is the vector's own text.
*/
template <class Format>
void expect_vector(Format const& format, bool hex, rfc_vector const& vector, bool padded) {
    std::string const text = expect_encodes(format, hex, vector, padded);
    expect_decodes(format, vector, text);
    expect_decodes(format, vector, test::ascii_lower_case(text));
    expect_decodes(format, vector, test::ascii_mixed_case(text));
    std::string_view const written_text = hex ? vector.padded_hex : vector.padded;
    if (!written_text.empty() && written_text.back() == '=') {
        auto const other = padded ? without_padding(written_text) : std::string{written_text};
        auto const refused = codecs::decode(format, other);
        BOOST_TEST(!refused.has_value());
        // "MY" is a length of an unpadded text: written, it is a length of no padded one; "MZXW6YQ"
        // (7 characters), and the others, likewise, the padded text of 8 being refused for its `=`.
        BOOST_TEST(refused.error() ==
                   (padded ? codecs::error::invalid_length : codecs::error::invalid_padding));
    }
}

/** RFC 4648 section 10's vectors through one configuration. */
template <class Format>
void expect_every_vector(Format const& format, bool hex, bool padded) {
    for (rfc_vector const& vector : rfc4648_vectors) {
        expect_vector(format, hex, vector, padded);
    }
}

/**
 The spec's "RFC 4648's vectors": section 10's inputs with base32 and with base32hex, padded and
 unpadded, each decoding back.
*/
void rfc4648_vectors_in_both_alphabets() {
    expect_every_vector(formats::base32, false, true);
    expect_every_vector(formats::base32(formats::padding::omitted), false, false);
    expect_every_vector(formats::base32hex, true, true);
    expect_every_vector(formats::base32hex(formats::padding::omitted), true, false);

    // A character of the other alphabet is no character of this one.
    BOOST_TEST(codecs::decode(formats::base32, std::string_view{"CPNMUOJ1"}).error() ==
               codecs::error::invalid_character);
    BOOST_TEST(codecs::decode(formats::base32hex, std::string_view{"MZXW6YTB"}).error() ==
               codecs::error::invalid_character);
    // The same eight characters of both alphabets are the same bytes under a different symbol.
    std::array<std::uint8_t, 5> const bytes{0xff, 0x00, 0xab, 0xcd, 0x01};
    auto const standard = codecs::encode(formats::base32, bytes);
    auto const extended = codecs::encode(formats::base32hex, bytes);
    BOOST_TEST(standard.has_value() && standard.value().view() == "74AKXTIB");
    BOOST_TEST(extended.has_value() && extended.value().view() == "VS0ANJ81");
    auto const standard_back = codecs::decode(formats::base32, standard.value());
    auto const extended_back = codecs::decode(formats::base32hex, extended.value());
    BOOST_TEST(standard_back.has_value() &&
               std::ranges::equal(standard_back.value().view(), bytes));
    BOOST_TEST(extended_back.has_value() &&
               std::ranges::equal(extended_back.value().view(), bytes));
}

/** The spec's "The exact size and the bound", at run time as well: decode writes 4 bytes. */
void the_exact_size_and_the_bound() {
    std::string_view const text = "MZXW6YQ=";
    BOOST_TEST_EQ(codecs::encoded_size(formats::base32, foob), 8U);
    BOOST_TEST_EQ(codecs::max_decoded_size(formats::base32, text), 5U);
    auto const decoded = codecs::decode(formats::base32, text);
    BOOST_TEST(decoded.has_value() && decoded.value().size() == 4);
    BOOST_TEST_EQ(base32_codec::decoded_size(formats::base32, text).value(), 4U);
    std::array<std::uint8_t, 6> buffer{};
    auto const written = codecs::decode(formats::base32, text, std::span{buffer});
    BOOST_TEST(written.has_value() && written.value() == 4);
    // The buffer of the bound is enough, the one of the exact size is as well, one less is not.
    BOOST_TEST(codecs::decode(formats::base32, text, std::span{buffer}.first(4)).has_value());
    BOOST_TEST(codecs::decode(formats::base32, text, std::span{buffer}.first(3)).error() ==
               codecs::error::output_too_small);
}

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
        test::reference_base32_decode(text, std::is_same_v<Format, formats::base32hex_t>,
                                      format.padding_option == formats::padding::written);
    BOOST_TEST(reference.fault == std::optional{expected});
}

/**
 Every error of the format, one input each, with the padding written (the default): a character
 outside the alphabet, whitespace and a line break (invalid_character), a length that is no
 multiple of 8 (invalid_length), a `=` against the rules and non-zero trailing bits
 (invalid_padding); the spec's "MZXW6YQ" with the padding written, "MY======" and "MZ======".
*/
void every_error_with_the_padding_written() {
    auto const& base32 = formats::base32;
    constexpr auto character = codecs::error::invalid_character;
    constexpr auto length = codecs::error::invalid_length;
    constexpr auto padding = codecs::error::invalid_padding;
    // The spec's scenarios: the byte "f", and the text of a non-zero trailing bit.
    BOOST_TEST(codecs::decode(base32, std::string_view{"MY======"}).has_value());
    expect_refusal(base32, "MZ======", padding);
    // B23: the lowest value of two faults, "MZXW6YQ" with the padding written is a length.
    expect_refusal(base32, "MZXW6YQ", length);
    expect_refusal(base32, "MZXW6YTB\n", character);
    expect_refusal(base32, "MZXW6YTB MZXW6YTB", character);
    expect_refusal(base32, "\nMZXW6YTB", character);
    expect_refusal(base32, "MZXW6YT\r\n", character);
    expect_refusal(base32, "MZXW 6YT", character);
    // A length that is no multiple of 8: every remainder.
    for (std::size_t size = 1; size < 8; ++size) {
        expect_refusal(base32, std::string_view{"MZXW6YTB"}.substr(0, size), length);
        expect_refusal(base32, std::string{"MZXW6YTBMZXW6YTB"}.substr(0, 8 + size), length);
    }
    expect_refusal(base32, "MY=====", length);
    expect_refusal(base32, "MY=======", length);
    expect_refusal(base32, "MZXW6YQ==", length);
    // The characters outside the alphabet: the digits of base32hex that base32 lacks, a character
    // of the other alphabet, the NUL, the bytes with the high bit, and the ones past each range.
    expect_refusal(base32, "MZXW6YT0", character);
    expect_refusal(base32, "MZXW6YT1", character);
    expect_refusal(base32, "MZXW6YT8", character);
    expect_refusal(base32, "MZXW6YT9", character);
    expect_refusal(base32, "MZXW6YT-", character);
    expect_refusal(base32, "MZXW6YT_", character);
    expect_refusal(base32, "MZXW6YT@", character);
    expect_refusal(base32, "MZXW6YT[", character);
    expect_refusal(base32, "MZXW6YT`", character);
    expect_refusal(base32, "MZXW6YT{", character);
    expect_refusal(base32, "MZXW6YT/", character);
    expect_refusal(base32, "MZXW6YT:", character);
    expect_refusal(base32, std::string_view{"MZXW6YT\0", 8}, character);
    expect_refusal(base32, "MZXW6YT\xc1", character);
    expect_refusal(base32, "MZXW6YT\xff", character);
    expect_refusal(base32, "MZXW6YT\x80", character);
    expect_refusal(base32, "MZXW6YT*", character);
    // Padding where it is not: a run of other than 1, 3, 4 or 6, a run in the middle of a group
    // or of the text, after the padding, alone, and a run before a symbol.
    expect_refusal(base32, "MZXW6Y==", padding);
    expect_refusal(base32, "MZXW====", padding);
    expect_refusal(base32, "MZX=====", padding);
    expect_refusal(base32, "MZ=W6YTB", padding);
    expect_refusal(base32, "MZXW6=TB", padding);
    expect_refusal(base32, "M=======", padding);
    expect_refusal(base32, "========", padding);
    expect_refusal(base32, "=ZXW6YTB", padding);
    expect_refusal(base32, "=Y======", padding);
    expect_refusal(base32, "MY======MY======", padding);
    expect_refusal(base32, "MY======MZXW6YTB", padding);
    expect_refusal(base32, "MZXW6YTB========", padding);
    expect_refusal(base32, "MZXW6YT=MZXW6YTB", padding);
    expect_refusal(base32, "MY=====A", padding);
    expect_refusal(base32, "MY====A=", padding);
    expect_refusal(base32, "MZXW6=A=", padding);
    // Non-zero trailing bits: one byte ends in 2 bits, two in 4, three in 1, four in 3.
    expect_refusal(base32, "MZ======", padding);
    expect_refusal(base32, "MZXR====", padding);
    expect_refusal(base32, "MZXW7===", padding);
    expect_refusal(base32, "MZXW6YR=", padding);
    expect_refusal(base32, "MZXW6YTBMZ======", padding);
    // Two faults give the lowest value (B23): an invalid character before the length, which comes
    // before the padding.
    expect_refusal(base32, "MZ======\n", character);
    expect_refusal(base32, "MZ=====\n", character);
    expect_refusal(base32, "MZ=====", length);
    expect_refusal(base32, "MZXW6Y==M", length);
    expect_refusal(base32, "MY======MZXW6YT\n", character);
    expect_refusal(base32, "MZ==\n===", character);
    // The valid texts of the same shapes.
    BOOST_TEST(codecs::decode(base32, std::string_view{"MY======"}).has_value());
    BOOST_TEST(codecs::decode(base32, std::string_view{"MZXQ===="}).has_value());
    BOOST_TEST(codecs::decode(base32, std::string_view{"MZXW6==="}).has_value());
    BOOST_TEST(codecs::decode(base32, std::string_view{"MZXW6YQ="}).has_value());
    BOOST_TEST(codecs::decode(base32, std::string_view{"MZXW6YTB"}).has_value());
    BOOST_TEST(codecs::decode(base32, std::string_view{"MZXW6YTBMZXW6YQ="}).has_value());
}

/**
 Every error with the padding omitted (by option): a `=` anywhere is padding against the option
 (invalid_padding, "MZXW6===" the spec's), a length of remainder 1, 3 or 6 has no encoding
 (invalid_length, "MZXW6YQ" valid), non-zero trailing bits are invalid_padding, and the faults of
 two kinds give the lowest value.
*/
void every_error_with_the_padding_omitted() {
    auto const base32 = formats::base32(formats::padding::omitted);
    constexpr auto character = codecs::error::invalid_character;
    constexpr auto length = codecs::error::invalid_length;
    constexpr auto padding = codecs::error::invalid_padding;
    // The spec's scenarios: "MZXW6===" with the padding omitted, "MZXW6YQ" unpadded.
    expect_refusal(base32, "MZXW6===", padding);
    BOOST_TEST(codecs::decode(base32, std::string_view{"MZXW6YQ"}).has_value());
    expect_refusal(base32, "MY======", padding);
    expect_refusal(base32, "MZXW6YQ=", padding);
    expect_refusal(base32, "MZXW6YTB========", padding);
    expect_refusal(base32, "MZXW6YTB=", length);
    expect_refusal(base32, "M=", padding);
    expect_refusal(base32, "MZXW6=", length);
    expect_refusal(base32, "MZXW6Y=", padding);
    expect_refusal(base32, "========", padding);
    // Non-zero trailing bits.
    expect_refusal(base32, "MZ", padding);
    expect_refusal(base32, "MZXR", padding);
    expect_refusal(base32, "MZXW7", padding);
    expect_refusal(base32, "MZXW6YR", padding);
    expect_refusal(base32, "MZXW6YTBMZ", padding);
    // The remainders that have no encoding: 1, 3 and 6.
    expect_refusal(base32, "M", length);
    expect_refusal(base32, "MZX", length);
    expect_refusal(base32, "MZXW6Y", length);
    expect_refusal(base32, "MZXW6YTBM", length);
    expect_refusal(base32, "MZXW6YTBMZX", length);
    expect_refusal(base32, "MZXW6YTBMZXW6Y", length);
    expect_refusal(base32, "MZXW6YTB\n", character);
    expect_refusal(base32, "MZXW6YT\xc1", character);
    expect_refusal(base32, "MZXW6Y 8", character);
    // Two faults: the lowest value of error.
    expect_refusal(base32, "MZ=\n", character);
    expect_refusal(base32, "MZ======\n", character);
    expect_refusal(base32, "MZX=", padding);
    BOOST_TEST(codecs::decode(base32, std::string_view{"MY"}).has_value());
    BOOST_TEST(codecs::decode(base32, std::string_view{"MZXQ"}).has_value());
    BOOST_TEST(codecs::decode(base32, std::string_view{"MZXW6"}).has_value());
    BOOST_TEST(codecs::decode(base32, std::string_view{"MZXW6YTBMZXW6YQ"}).has_value());
    // base32hex, in both paddings, is the same format of the other alphabet.
    auto const hex_unpadded = formats::base32hex(formats::padding::omitted);
    expect_refusal(hex_unpadded, "CPNMU===", padding);
    expect_refusal(hex_unpadded, "CPNMUO", length);
    expect_refusal(hex_unpadded, "CPNMUOW", character);
    expect_refusal(hex_unpadded, "MZXW6YQ", character);
    BOOST_TEST(codecs::decode(hex_unpadded, std::string_view{"CPNMUOG"}).has_value());
    auto const hex_padded = formats::base32hex;
    expect_refusal(hex_padded, "CPNMUOG", length);
    expect_refusal(hex_padded, "CPNMUOH=", padding);
    expect_refusal(hex_padded, "CO======W", character);
    expect_refusal(hex_padded, "CO======0", length);
    expect_refusal(hex_padded, "CP======", padding);
    expect_refusal(hex_padded, "MZXW6YQ=", character);
    expect_refusal(hex_padded, "cpnmuogw", character);
    BOOST_TEST(codecs::decode(hex_padded, std::string_view{"CPNMUOG="}).has_value());
    BOOST_TEST(codecs::decode(hex_padded, std::string_view{"cpnmuog="}).has_value());
}

/**
 The plain reading of `text`, compared with the library's decode and decoded_size for a
 configuration: the same bytes, or the same error.
*/
template <class Format>
void expect_the_reference_reading(Format const& format, bool hex, bool padded,
                                  std::string_view text) {
    test::base32_reading const reference = test::reference_base32_decode(text, hex, padded);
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
    expect_the_reference_reading(formats::base32, false, true, text);
    expect_the_reference_reading(formats::base32(formats::padding::omitted), false, false, text);
    expect_the_reference_reading(formats::base32hex, true, true, text);
    expect_the_reference_reading(formats::base32hex(formats::padding::omitted), true, false, text);
}

/**
 Review Focus 1: each of the 256 byte values as a character, `char` signed, at each place of a
 text, in every configuration: the verdict and the bytes equal a plain reference's. NUL, 0x80 to
 0xff, the characters one past each range (the slash, the colon, the at sign, `[`, the backquote,
 `{`), `=`, and the symbols of the other alphabet are among them. The places are the eight of a
 group, in the first group and in the last, with the padding written and with it omitted, and as the
 lone last character of a text of every remainder.
*/
void every_byte_value_as_a_character() {
    for (std::string_view const base : {
             "MZXW6YTBOI======",
             "MZXW6YTB",
             "MY======",
             "MZXQ====",
             "MZXW6===",
             "MZXW6YQ=",
             "AAAAAAAAAAAAAAAA",
             "MY",
             "MZXQ",
             "MZXW6",
             "MZXW6YQ",
             "MZXW6YTBMZ",
             "cpnmuoj1e8======",
             "CPNMUOG=",
             "CPNMUOJ1",
             "VVVVVV",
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
    // The arithmetic alone: every byte against the plain table, in both alphabets and both cases.
    for (bool const hex : {false, true}) {
        std::string_view const symbols = test::base32_symbols(hex);
        for (unsigned value = 0; value < 256; ++value) {
            auto const character = static_cast<char>(static_cast<unsigned char>(value));
            std::size_t const at = symbols.find(test::base32_folded(character));
            auto const [five_bits, invalid] =
                hex ? read_symbol<true>(character) : read_symbol<false>(character);
            BOOST_TEST_EQ(invalid, at == std::string_view::npos);
            BOOST_TEST_EQ(five_bits, at == std::string_view::npos ? 0U : static_cast<unsigned>(at));
        }
        for (unsigned value = 0; value < 32; ++value) {
            std::uint8_t const symbol =
                hex ? detail::base32_arithmetic::symbol_of<true>(static_cast<std::uint8_t>(value))
                    : detail::base32_arithmetic::symbol_of<false>(static_cast<std::uint8_t>(value));
            BOOST_TEST_EQ(static_cast<char>(symbol), symbols[value]);
        }
    }
}

/**
 Texts near the valid ones, against the plain reference in every configuration: the base32 of
 random bytes, from 0 to 40, with up to three characters replaced by a symbol of either alphabet,
 `=`, a line feed or any byte, and cut or lengthened by up to two characters; decode and
 decoded_size give the reference's bytes or error.
*/
void texts_near_the_valid_ones() {
    // NOLINTNEXTLINE(bugprone-random-generator-seed,cert-msc32-c,cert-msc51-cpp): a fixed seed
    std::mt19937_64 generator{20261128};
    constexpr std::string_view odd_characters = "=01689 \n*\x7f\x80\xc1\xff-_azAZ";
    for (int iteration = 0; iteration < 5000; ++iteration) {
        std::size_t const size = generator() % 41;
        std::vector<std::uint8_t> bytes(size);
        for (std::uint8_t& byte : bytes) {
            byte = static_cast<std::uint8_t>(generator());
        }
        bool const hex = (generator() & 1U) != 0;
        bool const padded = (generator() & 1U) != 0;
        std::string text = test::reference_base32_encode(bytes, hex, padded);
        if ((generator() & 3U) == 0) {
            text = test::ascii_lower_case(text);
        }
        for (std::size_t edits = generator() % 4; edits > 0 && !text.empty(); --edits) {
            std::size_t const at = generator() % text.size();
            std::size_t const kind = generator() % 4;
            if (kind == 0) {
                text[at] = odd_characters[generator() % odd_characters.size()];
            } else if (kind == 1) {
                text[at] = test::base32_symbols((generator() & 1U) != 0)[generator() % 32];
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
void expect_in_place(Format const& format, bool hex, std::vector<std::uint8_t> const& bytes,
                     bool padded) {
    std::string const text = test::reference_base32_encode(bytes, hex, padded);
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
    auto const codec_written = codecs::codec<Format>::decode(
        format, std::string_view{storage.data(), text.size()}, output);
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
 alphabets, both paddings, each length of the last group.
*/
void decoding_in_place() {
    for (std::size_t const size :
         {0U, 1U, 2U, 3U, 4U, 5U, 6U, 7U, 8U, 9U, 10U, 31U, 32U, 33U, 100U}) {
        std::vector<std::uint8_t> const bytes = test::random_bytes(size);
        expect_in_place(formats::base32, false, bytes, true);
        expect_in_place(formats::base32(formats::padding::omitted), false, bytes, false);
        expect_in_place(formats::base32hex, true, bytes, true);
        expect_in_place(formats::base32hex(formats::padding::omitted), true, bytes, false);
    }
}

/**
 Review Focus 3, the encodes: empty input in every form gives an empty result: the default results
 in place and on the heap, the buffer form (0 written), the tokens, the secret token and the size.
*/
void empty_input_in_every_encode() {
    std::array<std::uint8_t, 0> const nothing{};
    auto const fixed = codecs::encode(formats::base32, nothing);
    static_assert(std::is_same_v<decltype(fixed), codecs::result<codecs::text<0>> const>);
    BOOST_TEST(fixed.has_value() && fixed.value().size() == 0);
    auto const heap = codecs::encode(formats::base32, std::vector<std::uint8_t>{});
    BOOST_TEST(heap.has_value() && heap.value().empty());
    auto const hex = codecs::encode(formats::base32hex, std::string{});
    BOOST_TEST(hex.has_value() && hex.value().empty());
    auto const unpadded = codecs::encode(formats::base32(formats::padding::omitted), std::string{});
    BOOST_TEST(unpadded.has_value() && unpadded.value().empty());
    auto const unpadded_hex =
        codecs::encode(formats::base32hex(formats::padding::omitted), std::string{});
    BOOST_TEST(unpadded_hex.has_value() && unpadded_hex.value().empty());
    auto const buffer_written =
        codecs::encode(formats::base32, std::span<std::uint8_t const>{}, std::span<char>{});
    BOOST_TEST(buffer_written.has_value() && buffer_written.value() == 0);
    auto const returned = codecs::encode(formats::base32, nothing, tokens::return_string);
    BOOST_TEST(returned.has_value() && returned.value().empty());
    std::string kept{"kept"};
    BOOST_TEST(codecs::encode(formats::base32, nothing, tokens::append_to(kept)).has_value());
    BOOST_TEST(kept == "kept");
    auto const secret_empty = codecs::encode(formats::base32, nothing, tokens::secret);
    BOOST_TEST(secret_empty.has_value() && secret_empty.value().size() == 0);
    BOOST_TEST_EQ(codecs::encoded_size(formats::base32, std::vector<std::uint8_t>{}), 0U);
    BOOST_TEST_EQ(codecs::encoded_size(formats::base32hex, std::vector<std::uint8_t>{}), 0U);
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
        expect_empty_text_decodes(formats::base32(option));
        expect_empty_text_decodes(formats::base32hex(option));
    }
}

/**
 The typed decodes: into an array of exactly N bytes (invalid_length otherwise), into bytes<N> (up
 to N, output_too_small otherwise), the heap, and a secret type, with no heap for the fixed ones.
*/
void the_typed_decodes() {
    std::array<std::uint8_t, 32> const digest = test::digest_bytes();
    auto const text = codecs::encode(formats::base32, digest);
    BOOST_TEST(text.has_value() && text.value().size() == 56);
    bool volatile verdict = false;
    test::expect_no_allocation("typed decodes into fixed arrays", [&] {
        auto const key =
            codecs::decode<std::array<std::uint8_t, 32>>(formats::base32, text.value());
        auto const short_key =
            codecs::decode<std::array<std::uint8_t, 31>>(formats::base32, text.value());
        auto const fixed = codecs::decode<codecs::bytes<35>>(formats::base32, text.value());
        auto const too_small = codecs::decode<codecs::bytes<31>>(formats::base32, text.value());
        verdict = key.has_value() && key.value() == digest && !short_key.has_value() &&
                  short_key.error() == codecs::error::invalid_length && fixed.has_value() &&
                  fixed.value().size() == 32 && !too_small.has_value() &&
                  too_small.error() == codecs::error::output_too_small;
    });
    BOOST_TEST(verdict);
    // The text of 32 bytes without its padding.
    auto const unpadded_text = codecs::encode(formats::base32(formats::padding::omitted), digest);
    BOOST_TEST(unpadded_text.has_value() && unpadded_text.value().size() == 52);
    auto const unpadded_key = codecs::decode<std::array<std::uint8_t, 32>>(
        formats::base32(formats::padding::omitted), unpadded_text.value());
    BOOST_TEST(unpadded_key.has_value() && unpadded_key.value() == digest);
    auto const hex_text = codecs::encode(formats::base32hex, digest);
    auto const hex_key =
        codecs::decode<std::array<std::uint8_t, 32>>(formats::base32hex, hex_text.value());
    BOOST_TEST(hex_key.has_value() && hex_key.value() == digest);
    auto const heap = codecs::decode<std::vector<std::uint8_t>>(formats::base32, text.value());
    BOOST_TEST(heap.has_value() && std::ranges::equal(heap.value(), digest));
    auto const as_string = codecs::decode<std::string>(formats::base32, text.value());
    BOOST_TEST(as_string.has_value() && as_string.value().size() == 32);
}

}  // namespace

int main() {
    rfc4648_vectors_in_both_alphabets();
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
