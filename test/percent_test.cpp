// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// percent, the format (D13, the spec's "Format: percent over Boost.URL"): Boost.URL's own functions
// as the oracle, in 1000 random byte strings encoded and decoded with percent(unreserved_chars),
// percent(pchars) and percent(pchars, encoding_opts(true)) and with every CharSet Boost.URL's
// rfc/ headers name and its grammar's, each text and each byte string equal to theirs; the examples
// of Boost.URL's documentation of encode and decode; every error of the format, "%4" an incomplete
// escape, "%4g" a bad digit and "%g" and "ab%4" pinned (pre-flight F26: a truncated escape that
// holds a bad digit is invalid_character, the lowest value), the oracle's error mapped and that
// rule applied; every byte value as a character at each place of an escape against a plain table,
// with `char` signed (Review Focus 1); the bounds saturating at SIZE_MAX (Review Focus 2); empty
// input in every form (Review Focus 3); a text decoded into its own storage (Review Focus 4). It is
// not constant time. The program links Boost.URL's compiled library, which percent's target brings.

#include "support/counting.hpp"

#include "support/percent_oracle.hpp"
#include "support/samples.hpp"

#include <webcpp/codecs.hpp>
#include <webcpp/codecs/percent.hpp>

#include <boost/core/lightweight_test.hpp>
#include <boost/url/decode.hpp>
#include <boost/url/encode.hpp>
#include <boost/url/encoding_opts.hpp>
#include <boost/url/grammar/all_chars.hpp>
#include <boost/url/grammar/alnum_chars.hpp>
#include <boost/url/grammar/alpha_chars.hpp>
#include <boost/url/grammar/digit_chars.hpp>
#include <boost/url/grammar/hexdig_chars.hpp>
#include <boost/url/grammar/lut_chars.hpp>
#include <boost/url/grammar/vchars.hpp>
#include <boost/url/rfc/gen_delim_chars.hpp>
#include <boost/url/rfc/pchars.hpp>
#include <boost/url/rfc/reserved_chars.hpp>
#include <boost/url/rfc/sub_delim_chars.hpp>
#include <boost/url/rfc/unreserved_chars.hpp>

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
namespace formats = webcpp::codecs::formats;
namespace test = webcpp::codecs::test;
namespace tokens = webcpp::codecs::tokens;
namespace urls = boost::urls;

using percent_codec = codecs::codec<formats::percent_t>;

constexpr std::size_t size_maximum = std::numeric_limits<std::size_t>::max();

// The format: a value whose call takes any CharSet and the options (D2), unreserved_chars and no
// option by default, and a CharSet held as lut_chars.
static_assert(codecs::format<formats::percent_t>);
static_assert(formats::percent_t::name == "percent");
static_assert(std::is_same_v<decltype(formats::percent_t::char_set), urls::grammar::lut_chars>);
static_assert(std::is_same_v<decltype(formats::percent_t::options), urls::encoding_opts>);
static_assert(formats::percent.char_set('A') && formats::percent.char_set('~') &&
              !formats::percent.char_set('%') && !formats::percent.char_set(' '));
static_assert(!formats::percent.options.space_as_plus && !formats::percent.options.lower_case);
static_assert(formats::percent(urls::pchars).char_set('@'));
static_assert(!formats::percent(urls::pchars).char_set('/'));
static_assert(formats::percent(urls::pchars, urls::encoding_opts(true)).options.space_as_plus);
static_assert(formats::percent(urls::grammar::alpha_chars).char_set('z') &&
              !formats::percent(urls::grammar::alpha_chars).char_set('0'));

// Its codec: not constant time; three characters a byte at most, saturated at SIZE_MAX, and a byte
// a character at most (Review Focus 2: on a 32-bit std::size_t too, the bound never wraps).
static_assert(!percent_codec::constant_time);
static_assert(percent_codec::max_encoded_size(0) == 0);
static_assert(percent_codec::max_encoded_size(32) == 96);
static_assert(percent_codec::max_encoded_size(size_maximum) == size_maximum);
static_assert(percent_codec::max_encoded_size((size_maximum / 3) - 1) == size_maximum - 3);
// SIZE_MAX is divisible by 3, so SIZE_MAX / 3 bytes already give the bound that means "does not
// fit".
static_assert(percent_codec::max_encoded_size(size_maximum / 3) == size_maximum);
static_assert(percent_codec::max_encoded_size((size_maximum / 3) + 1) == size_maximum);
static_assert(percent_codec::max_decoded_size(0) == 0);
static_assert(percent_codec::max_decoded_size(96) == 96);
static_assert(percent_codec::max_decoded_size(size_maximum) == size_maximum);
// The core refuses an input whose bound saturates, SIZE_MAX / 3 bytes or more, before it reads it,
// and a text of SIZE_MAX characters, whose bound is itself.
static_assert(codecs::detail::input_size_fault(formats::percent, size_maximum / 3) ==
              codecs::error::input_too_long);
static_assert(codecs::detail::input_size_fault(formats::percent, size_maximum) ==
              codecs::error::input_too_long);
static_assert(
    !codecs::detail::input_size_fault(formats::percent, (size_maximum / 3) - 1).has_value());
static_assert(codecs::detail::text_size_fault(formats::percent, size_maximum) ==
              codecs::error::input_too_long);
static_assert(!codecs::detail::text_size_fault(formats::percent, size_maximum - 1).has_value());
// The bound is a constant expression, and percent has no configuration to be at fault.
static_assert(codecs::max_decoded_size(formats::percent, std::string_view{"a%20b"}) == 5);
static_assert(!codecs::detail::takes_configuration_fault<formats::percent_t>);

// The default results (D9): in place for a size known at compile time, at its bound, the heap
// otherwise.
static_assert(
    std::is_same_v<decltype(codecs::encode(formats::percent,
                                           std::declval<std::array<std::uint8_t, 32> const&>())),
                   codecs::result<codecs::text<96>>>);
static_assert(std::is_same_v<decltype(codecs::decode(formats::percent,
                                                     std::declval<codecs::text<96> const&>())),
                             codecs::result<codecs::bytes<96>>>);
static_assert(
    std::is_same_v<decltype(codecs::encode(formats::percent,
                                           std::declval<std::vector<std::uint8_t> const&>())),
                   codecs::result<std::string>>);
static_assert(std::is_same_v<decltype(codecs::decode(formats::percent, std::string_view{})),
                             codecs::result<std::vector<std::uint8_t>>>);

// The arithmetic, as constant expressions: a digit's value and the reading of a character.
static_assert(codecs::detail::percent_digit('0') == 0);
static_assert(codecs::detail::percent_digit('f') == 15);
static_assert(codecs::detail::percent_digit('F') == 15);
static_assert(codecs::detail::percent_digit('g') == -1);
static_assert(codecs::detail::percent_digit(static_cast<char>(0xc1)) == -1);
static_assert(codecs::detail::percent_ends_in_bad_digit("%g"));
static_assert(!codecs::detail::percent_ends_in_bad_digit("%4"));
static_assert(!codecs::detail::percent_ends_in_bad_digit("g"));

/** The test's own encode, by a plain table: what `boost::urls::encode` writes for these bytes. */
template <class CharSet>
std::string plain_encode(std::span<std::uint8_t const> input, CharSet const& allowed,
                         urls::encoding_opts options) {
    std::string_view const digits = options.lower_case ? "0123456789abcdef" : "0123456789ABCDEF";
    std::string text;
    for (std::uint8_t const input_byte : input) {
        auto const character = static_cast<char>(input_byte);
        bool const one_character =
            options.space_as_plus ? (character == ' ' || (allowed(character) && character != '+'))
                                  : static_cast<bool>(allowed(character));
        if (character == '%') {
            text += "%25";
        } else if (options.space_as_plus && character == ' ') {
            text += '+';
        } else if (one_character) {
            text += character;
        } else {
            text += '%';
            text += digits[input_byte >> 4U];
            text += digits[input_byte & 15U];
        }
    }
    return text;
}

/**
 Checks one configuration against Boost.URL on one byte string: the size, the text through every
 form, and what the text decodes back to, which is the bytes, and Boost.URL's decode of the text.
*/
template <class CharSet>
void expect_oracle_encode_and_decode(CharSet const& allowed, urls::encoding_opts options,
                                     std::vector<std::uint8_t> const& bytes) {
    auto const format = formats::percent(allowed, options);
    std::string const raw = test::text_of_bytes(bytes);
    urls::grammar::lut_chars const oracle_chars = test::oracle_set(allowed);
    std::string const expected = urls::encode(raw, oracle_chars, options);
    BOOST_TEST_EQ(urls::encoded_size(raw, oracle_chars, options), expected.size());
    BOOST_TEST(plain_encode(bytes, oracle_chars, options) == expected);
    BOOST_TEST_EQ(codecs::encoded_size(format, bytes), expected.size());
    auto const text = codecs::encode(format, bytes);
    BOOST_TEST(text.has_value() && text.value() == expected);
    std::vector<char> buffer(expected.size() + 1, '~');
    auto const written = codecs::encode(format, bytes, std::span{buffer});
    BOOST_TEST(written.has_value() && written.value() == expected.size());
    BOOST_TEST(std::string_view(buffer.data(), expected.size()) == expected);
    BOOST_TEST_EQ(buffer.back(), '~');

    auto const decoded = codecs::decode(format, expected);
    BOOST_TEST(decoded.has_value() && decoded.value() == bytes);
    auto const oracle_decoded = urls::decode(expected, options);
    BOOST_TEST(oracle_decoded.has_value() && oracle_decoded.value() == raw);
    BOOST_TEST(codecs::max_decoded_size(format, std::string_view{expected}) >= bytes.size());
}

/**
 Checks one configuration against Boost.URL on one text, which may be no encoding at all: its
 size, its bytes through every form and its error.
*/
template <class CharSet>
void expect_oracle_decode(CharSet const& allowed, urls::encoding_opts options,
                          std::string_view text) {
    auto const format = formats::percent(allowed, options);
    auto const oracle = urls::decode(text, options);
    auto const oracle_size = urls::decoded_size(text);
    test::plain_reading const plain = test::plain_decode(text, options.space_as_plus);
    BOOST_TEST_EQ(oracle.has_value(), !plain.fault.has_value());
    auto const size = percent_codec::decoded_size(format, text);
    auto const decoded = codecs::decode(format, text);
    if (!oracle) {
        codecs::error const expected = test::oracle_error(oracle.error(), text);
        BOOST_TEST(plain.fault.has_value() && *plain.fault == expected);
        BOOST_TEST(!oracle_size.has_value());
        BOOST_TEST(!size.has_value() && size.error() == expected);
        BOOST_TEST(!decoded.has_value() && decoded.error() == expected);
        std::vector<std::uint8_t> output(text.size() + 1, 0x5a);
        auto const written = codecs::decode(format, text, std::span{output});
        BOOST_TEST(!written.has_value() && written.error() == expected);
        BOOST_TEST(std::ranges::all_of(output, [](std::uint8_t byte) { return byte == 0x5a; }));
        return;
    }
    BOOST_TEST(oracle_size.has_value() && size.has_value() && size.value() == oracle_size.value());
    BOOST_TEST(size.value() == oracle.value().size());
    BOOST_TEST(decoded.has_value() && test::text_of_bytes(decoded.value()) == oracle.value());
    BOOST_TEST(plain.bytes == decoded.value());
}

/** One byte string of 0 to 40 bytes: of every value, or of what a URL holds, a plus, a space and a
 percent sign among them, as `generator` draws it. */
std::vector<std::uint8_t> random_bytes_of(std::mt19937_64& generator) {
    std::vector<std::uint8_t> bytes(generator() % 41);
    bool const every_value = generator() % 2 == 0;
    constexpr std::string_view url_characters = "abcXYZ019-._~!$&'()*+,;=:@/? %#[]<>\"\\^`{|}";
    for (std::uint8_t& byte : bytes) {
        byte = every_value
                   ? static_cast<std::uint8_t>(generator())
                   : static_cast<std::uint8_t>(url_characters[generator() % url_characters.size()]);
    }
    return bytes;
}

/**
 One text of 0 to 24 characters, which may or may not be an encoding: of percent signs, hex digits,
 a digit's neighbours, a plus, a space, a tilde and a high byte, drawn by `generator`, so that
 escapes, bad digits and truncated escapes all come up.
*/
std::string random_text_of(std::mt19937_64& generator) {
    constexpr std::string_view characters = "%%%%0123456789abcdefABCDEFgG/:@`+ ~\xc1";
    std::string text(generator() % 25, ' ');
    for (char& character : text) {
        character = characters[generator() % characters.size()];
    }
    return text;
}

/** The sets of Boost.URL's rfc/ headers and its grammar's, each as a call of the checker. */
template <class Check>
void for_each_charset(Check check) {
    check(urls::unreserved_chars);
    check(urls::pchars);
    check(urls::gen_delim_chars);
    check(urls::sub_delim_chars);
    check(urls::reserved_chars);
    check(urls::grammar::alnum_chars);
    check(urls::grammar::alpha_chars);
    check(urls::grammar::digit_chars);
    check(urls::grammar::hexdig_chars);
    check(urls::grammar::vchars);
    check(urls::grammar::all_chars);
}

/** The options of each combination of Boost.URL's three. */
std::array<urls::encoding_opts, 8> every_options() {
    std::array<urls::encoding_opts, 8> options{};
    for (unsigned index = 0; index < options.size(); ++index) {
        options[index] =
            urls::encoding_opts((index & 1U) != 0, (index & 2U) != 0, (index & 4U) != 0);
    }
    return options;
}

/**
 The spec's "Boost.URL as the oracle": 1000 random byte strings encoded and decoded with
 percent(unreserved_chars), percent(pchars) and percent(pchars, encoding_opts(true)), every text
 and every byte string equal to Boost.URL's own functions' on the same input.
*/
void boost_url_as_the_oracle() {
    // NOLINTNEXTLINE(bugprone-random-generator-seed,cert-msc32-c,cert-msc51-cpp): a fixed seed
    std::mt19937_64 generator{20261129};
    for (int iteration = 0; iteration < 1000; ++iteration) {
        std::vector<std::uint8_t> const bytes = random_bytes_of(generator);
        expect_oracle_encode_and_decode(urls::unreserved_chars, urls::encoding_opts{}, bytes);
        expect_oracle_encode_and_decode(urls::pchars, urls::encoding_opts{}, bytes);
        expect_oracle_encode_and_decode(urls::pchars, urls::encoding_opts(true), bytes);
        // As texts, which are mostly no encoding of anything: the bytes themselves.
        std::string const raw = test::text_of_bytes(bytes);
        expect_oracle_decode(urls::unreserved_chars, urls::encoding_opts{}, raw);
        expect_oracle_decode(urls::pchars, urls::encoding_opts(true), raw);
        std::string const text = random_text_of(generator);
        expect_oracle_decode(urls::unreserved_chars, urls::encoding_opts{}, text);
        expect_oracle_decode(urls::pchars, urls::encoding_opts{}, text);
        expect_oracle_decode(urls::pchars, urls::encoding_opts(true), text);
    }
}

/**
 Every CharSet Boost.URL's rfc/ headers name and its grammar's, with each combination of the
 options, on 64 random byte strings and 64 random texts: Boost.URL's text and bytes, whatever the
 set, the percent sign always written as `%25`.
*/
void every_charset_of_boost_url() {
    // NOLINTNEXTLINE(bugprone-random-generator-seed,cert-msc32-c,cert-msc51-cpp): a fixed seed
    std::mt19937_64 generator{20261130};
    std::vector<std::vector<std::uint8_t>> inputs;
    std::vector<std::string> texts;
    for (int iteration = 0; iteration < 64; ++iteration) {
        inputs.push_back(random_bytes_of(generator));
        texts.push_back(random_text_of(generator));
    }
    // Every value, once, so that each CharSet meets each byte.
    std::vector<std::uint8_t> every_value(256);
    for (std::size_t index = 0; index < every_value.size(); ++index) {
        every_value[index] = static_cast<std::uint8_t>(index);
    }
    inputs.push_back(every_value);
    for_each_charset([&](auto const& allowed) {
        for (urls::encoding_opts const options : every_options()) {
            for (std::vector<std::uint8_t> const& bytes : inputs) {
                expect_oracle_encode_and_decode(allowed, options, bytes);
            }
            for (std::string const& text : texts) {
                expect_oracle_decode(allowed, options, text);
            }
        }
    });
    // The percent sign is never left as it is: reserved_chars names it, and gives "%25".
    auto const sign = codecs::encode(formats::percent(urls::reserved_chars), std::string_view{"%"});
    BOOST_TEST(sign.has_value() && sign.value() == "%25");
    auto const back = codecs::decode(formats::percent(urls::reserved_chars), sign.value());
    BOOST_TEST(back.has_value() && test::text_of_bytes(back.value()) == "%");
    auto const everything =
        codecs::encode(formats::percent(urls::grammar::all_chars), std::string_view{"a%b"});
    BOOST_TEST(everything.has_value() && everything.value() == "a%25b");
}

/** The examples of Boost.URL's documentation of `encoded_size`, `encode` and `decode`. */
void the_examples_of_boost_urls_documentation() {
    // encoded_size( "My Stuff", pchars ) == 10
    BOOST_TEST_EQ(
        codecs::encoded_size(formats::percent(urls::pchars), std::string_view{"My Stuff"}), 10U);
    // encode( buf, sizeof(buf), "Program Files", pchars ) == 15
    std::array<char, 100> buffer{};
    auto const program = codecs::encode(formats::percent(urls::pchars),
                                        std::string_view{"Program Files"}, std::span{buffer});
    BOOST_TEST(program.has_value() && program.value() == 15);
    BOOST_TEST(std::string_view(buffer.data(), 15) == "Program%20Files");
    // encode( "My Stuff", opt, pchars ) with space_as_plus == "My+Stuff"
    urls::encoding_opts plus;
    plus.space_as_plus = true;
    auto const stuff =
        codecs::encode(formats::percent(urls::pchars, plus), std::string_view{"My Stuff"});
    BOOST_TEST(stuff.has_value() && stuff.value() == "My+Stuff");
    // decoded_size( "My%20Stuff" ) == 8
    auto const stuff_size =
        percent_codec::decoded_size(formats::percent, std::string_view{"My%20Stuff"});
    BOOST_TEST(stuff_size.has_value() && stuff_size.value() == 8);
    // decode( buf, sizeof(buf), "Program%20Files" ) == 13
    std::array<std::uint8_t, 100> decoded_buffer{};
    auto const files = codecs::decode(formats::percent, std::string_view{"Program%20Files"},
                                      std::span{decoded_buffer});
    BOOST_TEST(files.has_value() && files.value() == 13);
    BOOST_TEST(std::string_view(reinterpret_cast<char const*>(decoded_buffer.data()), 13) ==
               "Program Files");
    // decode( "My%20Stuff" ) == "My Stuff", and the plus sign as a space.
    auto const plain = codecs::decode(formats::percent, std::string_view{"My%20Stuff"});
    BOOST_TEST(plain.has_value() && test::text_of_bytes(plain.value()) == "My Stuff");
    auto const plus_decoded =
        codecs::decode(formats::percent(urls::pchars, plus), std::string_view{"My+Stuff%2B"});
    BOOST_TEST(plus_decoded.has_value() &&
               test::text_of_bytes(plus_decoded.value()) == "My Stuff+");
    auto const plus_kept = codecs::decode(formats::percent, std::string_view{"My+Stuff"});
    BOOST_TEST(plus_kept.has_value() && test::text_of_bytes(plus_kept.value()) == "My+Stuff");
    // The digits in lower case on request, and a lower-case escape read.
    auto const lower =
        codecs::encode(formats::percent(urls::pchars, urls::encoding_opts(false, true)),
                       std::string_view{"\xde\xad/ "});
    BOOST_TEST(lower.has_value() && lower.value() == "%de%ad%2f%20");
    auto const upper = codecs::encode(formats::percent, std::string_view{"\xde\xad/ "});
    BOOST_TEST(upper.has_value() && upper.value() == "%DE%AD%2F%20");
    BOOST_TEST(codecs::decode(formats::percent, std::string_view{"%dE%aD%2f"}).value() ==
               (std::vector<std::uint8_t>{0xde, 0xad, 0x2f}));
}

/**
 The spec's refusals of the format, one input each, and the lowest value when an input has two
 faults (B23, pre-flight F26): "%4" is invalid_length, "%4g" invalid_character, "%g" both and so
 invalid_character, "ab%4" invalid_length and "ab%g" invalid_character.
*/
void the_refusals() {
    auto const refused_with = [](std::string_view text, codecs::error expected) {
        auto const decoded = codecs::decode(formats::percent, text);
        BOOST_TEST(!decoded.has_value() && decoded.error() == expected);
        auto const size = percent_codec::decoded_size(formats::percent, text);
        BOOST_TEST(!size.has_value() && size.error() == expected);
        auto const into_buffer = codecs::decode(formats::percent, text, std::span<std::uint8_t>{});
        BOOST_TEST(!into_buffer.has_value() && into_buffer.error() == expected);
        expect_oracle_decode(urls::unreserved_chars, urls::encoding_opts{}, text);
    };
    refused_with("%4", codecs::error::invalid_length);
    refused_with("%", codecs::error::invalid_length);
    refused_with("a%", codecs::error::invalid_length);
    refused_with("%41%", codecs::error::invalid_length);
    refused_with("ab%4", codecs::error::invalid_length);
    refused_with("%4g", codecs::error::invalid_character);
    refused_with("%g4", codecs::error::invalid_character);
    refused_with("%gg", codecs::error::invalid_character);
    refused_with("%g", codecs::error::invalid_character);
    refused_with("ab%g", codecs::error::invalid_character);
    refused_with("%%", codecs::error::invalid_character);
    refused_with("a%%", codecs::error::invalid_character);
    refused_with("%41%g", codecs::error::invalid_character);
    refused_with("%g%4", codecs::error::invalid_character);
    refused_with("%4%", codecs::error::invalid_character);
    refused_with(std::string_view{"%\0", 2}, codecs::error::invalid_character);
    refused_with(std::string_view{"%4\0", 3}, codecs::error::invalid_character);
    // With a plus a space, the texts are the same.
    for (std::string_view const text : {"%4", "%g", "%4g"}) {
        auto const decoded =
            codecs::decode(formats::percent(urls::pchars, urls::encoding_opts(true)), text);
        BOOST_TEST(!decoded.has_value() &&
                   decoded.error() == codecs::decode(formats::percent, text).error());
    }
    // A decode that fails leaves a token as it was.
    std::vector<std::uint8_t> appended{0x5a};
    BOOST_TEST(codecs::decode(formats::percent, "%4", tokens::append_to(appended)).error() ==
               codecs::error::invalid_length);
    BOOST_TEST(appended == std::vector<std::uint8_t>{0x5a});
    BOOST_TEST(codecs::decode<codecs::bytes<4>>(formats::percent, "%zz").error() ==
               codecs::error::invalid_character);
    // The text is refused before the buffer is looked at (B23), and a short one afterwards.
    std::array<std::uint8_t, 2> small{};
    BOOST_TEST(
        codecs::decode(formats::percent, std::string_view{"abc%g"}, std::span{small}).error() ==
        codecs::error::invalid_character);
    auto const too_small =
        codecs::decode(formats::percent, std::string_view{"abc"}, std::span{small});
    BOOST_TEST(!too_small.has_value() && too_small.error() == codecs::error::output_too_small);
}

/** A short buffer: the text of 32 bytes in 95 characters is refused, the buffer unchanged. */
void a_short_buffer() {
    std::array<std::uint8_t, 32> digest = test::digest_bytes();
    digest[0] = 0xff;  // nothing a set leaves as it is: 96 characters of escapes among the rest
    for (std::uint8_t& digest_byte : digest) {
        digest_byte |= 0x80U;
    }
    std::array<char, 100> buffer{};
    buffer.fill('x');
    auto const refused = codecs::encode(formats::percent, digest, std::span{buffer}.first(95));
    BOOST_TEST(!refused.has_value() && refused.error() == codecs::error::output_too_small);
    BOOST_TEST(std::ranges::all_of(buffer, [](char character) { return character == 'x'; }));
    auto const written = codecs::encode(formats::percent, digest, std::span{buffer});
    BOOST_TEST(written.has_value() && written.value() == 96);
    BOOST_TEST(buffer[96] == 'x');
    auto const exact = codecs::encode(formats::percent, digest, std::span{buffer}.first(96));
    BOOST_TEST(exact.has_value() && exact.value() == 96);

    // A decode into a short buffer likewise, after the text is found valid.
    std::array<std::uint8_t, 4> bytes{};
    bytes.fill(0x5a);
    auto const short_decode =
        codecs::decode(formats::percent, std::string_view{"a%31c"}, std::span{bytes}.first(2));
    BOOST_TEST(!short_decode.has_value() &&
               short_decode.error() == codecs::error::output_too_small);
    BOOST_TEST(std::ranges::all_of(bytes, [](std::uint8_t byte) { return byte == 0x5a; }));
    auto const fits =
        codecs::decode(formats::percent, std::string_view{"a%31c"}, std::span{bytes}.first(3));
    BOOST_TEST(fits.has_value() && fits.value() == 3);
    BOOST_TEST(bytes[0] == 'a' && bytes[1] == '1' && bytes[2] == 'c' && bytes[3] == 0x5a);
}

/**
 Review Focus 1, plain: `character` between two letters is its own byte, a plus too and a space,
 but for the percent sign, which begins an escape that "a%b" leaves truncated, its one digit a good
 one.
*/
void expect_character_plain(unsigned value) {
    auto const character = static_cast<char>(static_cast<unsigned char>(value));
    std::array<char, 3> const plain_text{'a', character, 'b'};
    std::string_view const plain_view{plain_text.data(), plain_text.size()};
    auto const plain = codecs::decode(formats::percent, plain_view);
    if (character == '%') {
        BOOST_TEST(!plain.has_value() && plain.error() == codecs::error::invalid_length);
    } else {
        BOOST_TEST(plain.has_value() && plain.value().size() == 3 &&
                   plain.value()[1] == static_cast<std::uint8_t>(value));
    }
    expect_oracle_decode(urls::unreserved_chars, urls::encoding_opts{}, plain_view);
    expect_oracle_decode(urls::pchars, urls::encoding_opts(true), plain_view);
}

/**
 Review Focus 1, in an escape: `character` as the first digit of `%c0` and as the second of `%0c`
 is the digit's value when it is a hex digit, and invalid_character when it is not.
*/
void expect_character_as_a_digit(unsigned value) {
    auto const character = static_cast<char>(static_cast<unsigned char>(value));
    bool const digit = test::plain_hex_digit(static_cast<unsigned char>(value));
    std::array<char, 3> const first{'%', character, '0'};
    std::array<char, 3> const second{'%', '0', character};
    for (std::size_t place = 0; place < 2; ++place) {
        std::array<char, 3> const& escape = place == 0 ? first : second;
        std::string_view const view{escape.data(), escape.size()};
        auto const decoded = codecs::decode(formats::percent, view);
        if (digit) {
            unsigned const nibble = test::plain_hex_value(static_cast<unsigned char>(value));
            unsigned const expected = place == 0 ? nibble << 4U : nibble;
            BOOST_TEST(decoded.has_value() && decoded.value().size() == 1 &&
                       decoded.value()[0] == expected);
        } else {
            BOOST_TEST(!decoded.has_value() && decoded.error() == codecs::error::invalid_character);
        }
        expect_oracle_decode(urls::unreserved_chars, urls::encoding_opts{}, view);
    }
}

/**
 Review Focus 1, as the last character of a text that ends inside an escape: "%" and the character
 is invalid_character for a bad digit and invalid_length for a good one, wherever the escape starts
 (F26).
*/
void expect_character_after_a_truncated_percent(unsigned value) {
    auto const character = static_cast<char>(static_cast<unsigned char>(value));
    bool const digit = test::plain_hex_digit(static_cast<unsigned char>(value));
    std::array<char, 4> const truncated{'a', 'b', '%', character};
    std::string_view const truncated_view{truncated.data(), truncated.size()};
    auto const cut = codecs::decode(formats::percent, truncated_view);
    codecs::error const expected =
        digit ? codecs::error::invalid_length : codecs::error::invalid_character;
    BOOST_TEST(!cut.has_value() && cut.error() == expected);
    expect_oracle_decode(urls::unreserved_chars, urls::encoding_opts{}, truncated_view);
}

/**
 Review Focus 1: each of the 256 byte values as a character, `char` signed, in each place of a
 text: plain, as the first digit after a `%`, as the second digit after `%0`, and as the last
 character of a text that ends inside an escape; the verdict and the byte equal a plain table's.
 NUL, 0x80 to 0xff and the characters one past each range of the digits (the slash, the colon, the
 at sign, `G`, the backquote and `g`) are invalid_character as a digit, and their own byte plain;
 as an encoded byte, each comes back whatever the set.
*/
void every_byte_value_as_a_character() {
    for (unsigned value = 0; value < 256; ++value) {
        expect_character_plain(value);
        expect_character_as_a_digit(value);
        expect_character_after_a_truncated_percent(value);
        std::vector<std::uint8_t> const one_byte{static_cast<std::uint8_t>(value)};
        auto const encoded = codecs::encode(formats::percent, one_byte);
        BOOST_TEST(encoded.has_value());
        auto const back = codecs::decode(formats::percent, encoded.value());
        BOOST_TEST(back.has_value() && back.value().size() == 1 && back.value()[0] == value);
    }
}

/** Every byte value at every place: 256 bytes, then the whole set of each configuration. */
void every_byte_round_trips() {
    std::vector<std::uint8_t> all_bytes(256);
    for (std::size_t index = 0; index < all_bytes.size(); ++index) {
        all_bytes[index] = static_cast<std::uint8_t>(index);
    }
    auto const text = codecs::encode(formats::percent, all_bytes);
    BOOST_TEST(text.has_value());
    std::string const expected = [&] {
        std::string unreserved;
        for (std::uint8_t const byte : all_bytes) {
            if (urls::unreserved_chars(static_cast<char>(byte))) {
                unreserved += static_cast<char>(byte);
            } else {
                constexpr std::string_view digits = "0123456789ABCDEF";
                unreserved += '%';
                unreserved += digits[byte >> 4U];
                unreserved += digits[byte & 15U];
            }
        }
        return unreserved;
    }();
    BOOST_TEST(text.value() == expected);
    auto const back = codecs::decode(formats::percent, text.value());
    BOOST_TEST(back.has_value() && back.value() == all_bytes);
}

/**
 Review Focus 4: a text decoded into its own storage gives the right bytes, which never run ahead
 of the characters; an invalid one leaves the storage as it was.
*/
void decoding_in_place() {
    std::string_view const text = "a%20b+c%2Bd%e9%00%FFz~";
    std::array<char, 22> buffer{};
    std::ranges::copy(text, buffer.begin());
    // The bytes are written over the characters, through an unsigned char, which may alias them.
    std::span<std::uint8_t> const bytes{reinterpret_cast<std::uint8_t*>(buffer.data()),
                                        buffer.size()};
    std::string_view const expected{"a b+c+d\xe9\x00\xffz~", 12};
    auto const written =
        codecs::decode(formats::percent, std::string_view{buffer.data(), buffer.size()}, bytes);
    BOOST_TEST(written.has_value() && written.value() == 12);
    BOOST_TEST(std::ranges::equal(bytes.first(12), test::bytes_of(expected)));

    // With a plus a space, and through the codec's own decode.
    std::ranges::copy(text, buffer.begin());
    auto const plus_written = codecs::codec<formats::percent_t>::decode(
        formats::percent(urls::unreserved_chars, urls::encoding_opts(true)),
        std::string_view{buffer.data(), buffer.size()}, bytes);
    BOOST_TEST(plus_written.has_value() && plus_written.value() == 12);
    BOOST_TEST(bytes[3] == ' ' && bytes[5] == '+');

    // An invalid text: nothing is written.
    std::ranges::copy(text, buffer.begin());
    buffer[20] = '%';
    buffer[21] = 'g';
    auto const refused =
        codecs::decode(formats::percent, std::string_view{buffer.data(), buffer.size()}, bytes);
    BOOST_TEST(!refused.has_value() && refused.error() == codecs::error::invalid_character);
    BOOST_TEST(std::string_view(buffer.data(), 20) == text.substr(0, 20));
}

/** Review Focus 3, the encodes: empty input in every form gives an empty result. */
void empty_input_in_every_encode() {
    std::array<std::uint8_t, 0> const nothing{};
    auto const fixed = codecs::encode(formats::percent, nothing);
    static_assert(std::is_same_v<decltype(fixed), codecs::result<codecs::text<0>> const>);
    BOOST_TEST(fixed.has_value() && fixed.value().size() == 0);
    auto const heap = codecs::encode(formats::percent, std::vector<std::uint8_t>{});
    BOOST_TEST(heap.has_value() && heap.value().empty());
    auto const chosen =
        codecs::encode(formats::percent(urls::pchars, urls::encoding_opts(true)), std::string{});
    BOOST_TEST(chosen.has_value() && chosen.value().empty());
    auto const buffer_written =
        codecs::encode(formats::percent, std::span<std::uint8_t const>{}, std::span<char>{});
    BOOST_TEST(buffer_written.has_value() && buffer_written.value() == 0);
    auto const returned = codecs::encode(formats::percent, nothing, tokens::return_string);
    BOOST_TEST(returned.has_value() && returned.value().empty());
    std::string kept{"kept"};
    BOOST_TEST(codecs::encode(formats::percent, nothing, tokens::append_to(kept)).has_value());
    BOOST_TEST(kept == "kept");
    auto const secret_empty = codecs::encode(formats::percent, nothing, tokens::secret);
    BOOST_TEST(secret_empty.has_value() && secret_empty.value().size() == 0);
    BOOST_TEST_EQ(codecs::encoded_size(formats::percent, std::vector<std::uint8_t>{}), 0U);
}

/** Review Focus 3, the decodes: an empty text gives an empty result in every form. */
void empty_text_in_every_decode() {
    auto const decoded = codecs::decode(formats::percent, std::string_view{});
    BOOST_TEST(decoded.has_value() && decoded.value().empty());
    auto const fixed_decoded = codecs::decode(formats::percent, codecs::text<0>{});
    BOOST_TEST(fixed_decoded.has_value() && fixed_decoded.value().size() == 0);
    auto const literal_decoded = codecs::decode(formats::percent, "");
    BOOST_TEST(literal_decoded.has_value() && literal_decoded.value().empty());
    auto const buffer_decoded =
        codecs::decode(formats::percent, std::string_view{}, std::span<std::uint8_t>{});
    BOOST_TEST(buffer_decoded.has_value() && buffer_decoded.value() == 0);
    auto const typed = codecs::decode<std::vector<std::uint8_t>>(formats::percent, std::string{});
    BOOST_TEST(typed.has_value() && typed.value().empty());
    auto const typed_array = codecs::decode<std::array<std::uint8_t, 0>>(formats::percent, "");
    BOOST_TEST(typed_array.has_value());
    auto const into_secret = codecs::decode(formats::percent, std::string_view{}, tokens::secret);
    BOOST_TEST(into_secret.has_value() && into_secret.value().empty());
    auto const size = percent_codec::decoded_size(formats::percent, std::string_view{});
    BOOST_TEST(size.has_value() && size.value() == 0);
    BOOST_TEST_EQ(codecs::max_decoded_size(formats::percent, std::string_view{}), 0U);
}

/** The forms of the core on percent: tokens, the typed decodes and the fixed results. */
void the_forms_of_the_core() {
    std::array<std::uint8_t, 4> const bytes{'a', ' ', 0xff, '/'};
    auto const fixed = codecs::encode(formats::percent, bytes);
    BOOST_TEST(fixed.has_value() && fixed.value().view() == "a%20%FF%2F");
    auto const fixed_back = codecs::decode(formats::percent, fixed.value());
    BOOST_TEST(fixed_back.has_value() && std::ranges::equal(fixed_back.value().view(), bytes));
    auto const typed = codecs::decode<std::array<std::uint8_t, 4>>(formats::percent, "a%20%FF%2F");
    BOOST_TEST(typed.has_value() && typed.value() == bytes);
    auto const too_short = codecs::decode<std::array<std::uint8_t, 4>>(formats::percent, "a%20");
    BOOST_TEST(!too_short.has_value() && too_short.error() == codecs::error::invalid_length);
    auto const secret = codecs::encode(formats::percent, bytes, tokens::secret);
    BOOST_TEST(secret.has_value());
    auto const appended = [&] {
        std::string text{"kept "};
        BOOST_TEST(codecs::encode(formats::percent, bytes, tokens::append_to(text)).has_value());
        return text;
    }();
    BOOST_TEST(appended == "kept a%20%FF%2F");
    // The text of an encode is what a decode reads, in a string or a view.
    std::string const text = "caf%C3%A9 au lait";
    auto const raw = codecs::decode(formats::percent, text);
    BOOST_TEST(raw.has_value() && test::text_of_bytes(raw.value()) == "caf\xc3\xa9 au lait");
    auto const raw_view = codecs::decode(formats::percent, "caf%C3%A9");
    BOOST_TEST(raw_view.has_value() && test::text_of_bytes(raw_view.value()) == "caf\xc3\xa9");
}

}  // namespace

int main() {
    boost_url_as_the_oracle();
    every_charset_of_boost_url();
    the_examples_of_boost_urls_documentation();
    the_refusals();
    a_short_buffer();
    every_byte_value_as_a_character();
    every_byte_round_trips();
    decoding_in_place();
    empty_input_in_every_encode();
    empty_text_in_every_decode();
    the_forms_of_the_core();
    return boost::report_errors();
}
