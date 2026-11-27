// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// base58, the format (D13, owner decisions 25 and 26, the spec's "Format: base58"): Bitcoin Core's
// base58_encode_decode.json, read at run time (ruling R8), its 20 pairs of at most 100 bytes
// through formats::base58 and all 21 through basic_base58<256, bitcoin_alphabet>, each public and
// secret (a secret type of the test's own of each length the file holds, through tokens::secret),
// and its 256-byte pair refused by formats::base58 (the spec's "Bitcoin Core's vectors"); the three
// named alphabets on one input, and an alphabet of the test's own, Bitcoin's reversed (the spec's
// "An alphabet of the program's own", its first half); each instance's bounds, the default's 100
// bytes and 137 characters and a larger instance's (the spec's "The default's bound and a larger
// instance"), with the decoded payload's bound (pre-flight F12); every byte value as a character at
// each place of a text, against a plain table, public and secret, with `char` signed (Review Focus
// 1); the bounds saturating at SIZE_MAX past each instance's bound (Review Focus 2); empty input in
// every form (Review Focus 3); the public and the secret conversions equal over random inputs. A
// text is never decoded into its own storage: the format's page says input and output must not
// overlap (Review Focus 4). basic_base58<16384, bitcoin_alphabet>'s sizes and buffer forms are
// checked at compile time alone: its scratch of 22375 bytes on the stack is too large for the
// WebAssembly lanes' stacks.

#include "support/base58_checksum.hpp"
#include "support/bitcoin_base58_vectors.hpp"
#include "support/samples.hpp"
#include "support/steps.hpp"

#include <webcpp/codecs.hpp>
#include <webcpp/codecs/base58.hpp>
#include <webcpp/secure/secret.hpp>

#include <boost/core/lightweight_test.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <random>
#include <span>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <vector>

namespace {

/** A secret type of the test's own: `N` bytes of a constant size, a byte input, as key32. */
template <std::size_t N>
class secret_key {
public:
    /** The size. */
    static constexpr std::size_t size() noexcept { return N; }

    /** The bytes. */
    // NOLINTNEXTLINE(google-explicit-constructor,hicpp-explicit-conversions,misc-explicit-constructor)
    operator std::span<std::uint8_t const, N>() const& noexcept { return held_bytes; }

    /** The bytes, written by the test. */
    std::array<std::uint8_t, N> held_bytes{};
};

}  // namespace

namespace webcpp::codecs::test {
namespace {

/** An alphabet of the test's own: Bitcoin's characters reversed. */
struct reversed_alphabet {
    /** The characters, digit 0 first. */
    static constexpr std::string_view characters =
        "zyxwvutsrqponmkjihgfedcbaZYXWVUTSRQPNMLKJHGFEDCBA987654321";
};

}  // namespace

}  // namespace webcpp::codecs::test

namespace webcpp::codecs {

/** secret_key is secret. */
template <std::size_t N>
struct is_secret<::secret_key<N>> : std::true_type {};

}  // namespace webcpp::codecs

namespace {

namespace codecs = webcpp::codecs;
namespace detail = webcpp::codecs::detail;
namespace formats = webcpp::codecs::formats;
namespace secure = webcpp::secure;
namespace test = webcpp::codecs::test;
namespace tokens = webcpp::codecs::tokens;

constexpr std::size_t size_maximum = std::numeric_limits<std::size_t>::max();

using base58_codec = codecs::codec<formats::base58_bitcoin_t>;
using base58_256_t = formats::basic_base58<256, formats::bitcoin_alphabet>;
using base58_1024_t = formats::basic_base58<1024, formats::bitcoin_alphabet>;
using base58_16384_t = formats::basic_base58<16384, formats::bitcoin_alphabet>;
using reversed_t = formats::basic_base58<100, test::reversed_alphabet>;

constexpr base58_256_t base58_256{};
constexpr base58_1024_t base58_1024{};
constexpr reversed_t base58_reversed{};

/** Bitcoin's characters, digit 0 first, for the test's plain tables. */
constexpr std::string_view bitcoin_characters =
    "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

// The format (owner decisions 25 and 26): a type over its bound, its alphabet and its checksum.
static_assert(codecs::format<formats::base58_bitcoin_t>);
static_assert(formats::base58_bitcoin_t::name == "base58");
static_assert(formats::base58_ripple_t::name == "base58");
static_assert(std::is_same_v<decltype(formats::base58), formats::base58_bitcoin_t const>);
static_assert(std::is_same_v<formats::base58_bitcoin_t,
                             formats::basic_base58<100, formats::bitcoin_alphabet>>);
static_assert(
    std::is_same_v<formats::base58_ripple_t, formats::basic_base58<100, formats::ripple_alphabet>>);
static_assert(
    std::is_same_v<formats::base58_flickr_t, formats::basic_base58<100, formats::flickr_alphabet>>);
static_assert(std::is_same_v<formats::base58_bitcoin_t::alphabet_type, formats::bitcoin_alphabet>);
static_assert(std::is_same_v<formats::base58_bitcoin_t::checksum_type, formats::no_checksum>);
static_assert(formats::base58_alphabet<formats::bitcoin_alphabet>);
static_assert(formats::base58_alphabet<test::reversed_alphabet>);
static_assert(!formats::base58_alphabet<int>);
static_assert(formats::base58_checksum<formats::no_checksum>);
static_assert(!formats::base58_checksum<int>);
static_assert(formats::bitcoin_alphabet::characters == bitcoin_characters);

// The bounds of each instance (owner decision 25, F12): maximum_characters derived from the payload
// and the checksum, the number of base-58 digits of 256^n - 1.
static_assert(formats::base58_bitcoin_t::maximum_bytes == 100);
static_assert(formats::base58_bitcoin_t::checksum_size == 0);
static_assert(formats::base58_bitcoin_t::maximum_characters == 137);
static_assert(formats::base58_ripple_t::maximum_characters == 137);
static_assert(formats::base58_flickr_t::maximum_characters == 137);
static_assert(base58_256_t::maximum_characters == 350);
static_assert(base58_1024_t::maximum_characters == 1399);
static_assert(base58_16384_t::maximum_characters == 22375);
static_assert(test::base58_with_checksum_t::maximum_bytes == 100);
static_assert(test::base58_with_checksum_t::checksum_size == 4);
static_assert(test::base58_with_checksum_t::maximum_characters == 143);
static_assert(detail::base58_encoded_length(0) == 0);
static_assert(detail::base58_encoded_length(1) == 2);
static_assert(detail::base58_encoded_length(104) == 143);
static_assert(detail::base58_encoded_length(256) == 350);
static_assert(detail::base58_length_is_exact(16384));
static_assert(detail::base58_length_is_exact(2'038'747));
static_assert(!detail::base58_length_is_exact(2'038'748));
static_assert(detail::base58_encoded_length(size_maximum) == size_maximum);
static_assert(detail::is_base58_alphabet(bitcoin_characters));
static_assert(!detail::is_base58_alphabet(bitcoin_characters.substr(1)));
static_assert(
    !detail::is_base58_alphabet("123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxy1"));

// Its codec: constant time only when secret (B24), with the secret overloads the core calls (R7).
static_assert(!base58_codec::constant_time);
static_assert(base58_codec::constant_time_when_secret);
static_assert(!codecs::codec<base58_16384_t>::constant_time);
static_assert(codecs::codec<base58_16384_t>::constant_time_when_secret);
static_assert(codecs::codec<test::base58_with_checksum_t>::constant_time_when_secret);
static_assert(!codecs::is_constant_time_v<decltype(codecs::encoder(formats::base58))>);
static_assert(detail::has_secret_encoded_size<formats::base58_bitcoin_t>);
static_assert(detail::has_secret_decoded_size<formats::base58_bitcoin_t>);
static_assert(detail::has_secret_encode<formats::base58_bitcoin_t>);
static_assert(detail::has_secret_decode<formats::base58_bitcoin_t>);
static_assert(detail::secret_overloads_match<formats::base58_bitcoin_t>);
static_assert(!detail::takes_configuration_fault<formats::base58_bitcoin_t>);

// The bounds saturate past each instance's (Review Focus 2): the core refuses an input past 100
// bytes and a text past 137 characters before it reads them; on a 32-bit std::size_t too.
static_assert(base58_codec::max_encoded_size(0) == 0);
static_assert(base58_codec::max_encoded_size(32) == 44);
static_assert(base58_codec::max_encoded_size(100) == 137);
static_assert(base58_codec::max_encoded_size(101) == size_maximum);
static_assert(base58_codec::max_encoded_size(size_maximum) == size_maximum);
static_assert(base58_codec::max_decoded_size(0) == 0);
static_assert(base58_codec::max_decoded_size(44) == 44);
static_assert(base58_codec::max_decoded_size(137) == 100);
static_assert(base58_codec::max_decoded_size(138) == size_maximum);
static_assert(base58_codec::max_decoded_size(size_maximum) == size_maximum);
static_assert(codecs::codec<test::base58_with_checksum_t>::max_encoded_size(0) == 6);
static_assert(codecs::codec<test::base58_with_checksum_t>::max_decoded_size(3) == 0);
static_assert(codecs::codec<test::base58_with_checksum_t>::max_decoded_size(143) == 100);
static_assert(codecs::codec<base58_1024_t>::max_encoded_size(1024) == 1399);
static_assert(codecs::codec<base58_1024_t>::max_encoded_size(1025) == size_maximum);
static_assert(codecs::detail::input_size_fault(formats::base58, 101) ==
              codecs::error::input_too_long);
static_assert(!codecs::detail::input_size_fault(formats::base58, 100).has_value());
static_assert(codecs::detail::text_size_fault(formats::base58, 138) ==
              codecs::error::input_too_long);
static_assert(!codecs::detail::text_size_fault(formats::base58, 137).has_value());
// The exact size is a constant expression, by Bitcoin Core's conversion.
static_assert(codecs::encoded_size(formats::base58, std::array<std::uint8_t, 1>{0x61}) == 2);
static_assert(codecs::encoded_size(formats::base58, std::array<std::uint8_t, 3>{0, 0, 1}) == 3);
static_assert(codecs::encoded_size(formats::base58, std::array<std::uint8_t, 0>{}) == 0);
static_assert(codecs::max_decoded_size(formats::base58, std::string_view{"2g"}) == 2);

// The default results (D9): in place for a size known at compile time, the heap otherwise.
static_assert(
    std::is_same_v<decltype(codecs::encode(formats::base58,
                                           std::declval<std::array<std::uint8_t, 32> const&>())),
                   codecs::result<codecs::text<44>>>);
static_assert(std::is_same_v<decltype(codecs::decode(formats::base58,
                                                     std::declval<codecs::text<44> const&>())),
                             codecs::result<codecs::bytes<44>>>);
static_assert(std::is_same_v<decltype(codecs::encode(formats::base58,
                                                     std::declval<std::vector<std::uint8_t>>())),
                             codecs::result<std::string>>);
static_assert(std::is_same_v<decltype(codecs::decode(formats::base58, std::string_view{})),
                             codecs::result<std::vector<std::uint8_t>>>);

// Every function of the codec allocates nothing and is noexcept, for every instance, its scratch in
// place (owner decision 25): basic_base58<16384>'s are checked here alone, never run.
using codec_16384 = codecs::codec<base58_16384_t>;
static_assert(noexcept(codec_16384::max_encoded_size(0)));
static_assert(noexcept(codec_16384::max_decoded_size(0)));
static_assert(noexcept(codec_16384::encoded_size(base58_16384_t{},
                                                 std::span<std::uint8_t const>{})));
static_assert(noexcept(codec_16384::decoded_size(base58_16384_t{}, std::string_view{})));
static_assert(noexcept(codec_16384::encode(base58_16384_t{}, std::span<std::uint8_t const>{},
                                           std::span<char>{})));
static_assert(noexcept(codec_16384::decode(base58_16384_t{}, std::string_view{},
                                           std::span<std::uint8_t>{})));
static_assert(noexcept(codecs::encode(base58_16384_t{}, std::span<std::uint8_t const>{},
                                      std::span<char>{})));
static_assert(noexcept(codecs::decode(base58_16384_t{}, std::string_view{},
                                      std::span<std::uint8_t>{})));
static_assert(noexcept(codecs::encoded_size(base58_16384_t{}, std::array<std::uint8_t, 2>{})));
static_assert(noexcept(codecs::encoded_size(base58_16384_t{}, std::declval<secret_key<2>>())));
static_assert(noexcept(codecs::encode(base58_16384_t{}, std::declval<secret_key<2>>(),
                                      std::span<char>{})));

/** Whether `decoded` holds `expected`. */
template <class Result>
bool decodes_to(Result const& decoded, std::span<std::uint8_t const> expected) {
    return decoded.has_value() && std::ranges::equal(test::bytes_in(decoded.value()), expected);
}

/** `count` bytes of `value`. */
std::vector<std::uint8_t> repeated_bytes(std::size_t count, std::uint8_t value) {
    std::vector<std::uint8_t> bytes(count, value);
    return bytes;
}

/**
 Checks one pair of the file through `format` publicly, in every form: the default result, the
 buffer form, a token, the exact sizes.
*/
template <class Format>
void expect_public_pair(Format const& format, test::bitcoin_base58_vector const& vector) {
    auto const encoded = codecs::encode(format, vector.bytes);
    BOOST_TEST(encoded.has_value() && encoded.value() == vector.text);
    BOOST_TEST_EQ(codecs::encoded_size(format, vector.bytes), vector.text.size());
    std::vector<char> buffer(vector.text.size() + 1, '~');
    auto const written = codecs::encode(format, vector.bytes, std::span{buffer});
    BOOST_TEST(written.has_value() && written.value() == vector.text.size());
    BOOST_TEST(std::string_view(buffer.data(), vector.text.size()) == vector.text);
    BOOST_TEST_EQ(buffer.back(), '~');
    BOOST_TEST(decodes_to(codecs::decode(format, vector.text), vector.bytes));
    std::vector<std::uint8_t> decoded(vector.bytes.size() + 1, 0x5a);
    auto const decoded_count = codecs::decode(format, vector.text, std::span{decoded});
    BOOST_TEST(decoded_count.has_value() && decoded_count.value() == vector.bytes.size());
    BOOST_TEST(std::ranges::equal(std::span{decoded}.first(vector.bytes.size()), vector.bytes));
    BOOST_TEST_EQ(decoded.back(), 0x5aU);
    // The typed form: the bytes as the type of the program's choice.
    auto const typed = codecs::decode<std::vector<std::uint8_t>>(format, vector.text);
    BOOST_TEST(typed.has_value() && std::ranges::equal(typed.value(), vector.bytes));
    std::vector<std::uint8_t> appended{0x01};
    BOOST_TEST(codecs::decode(format, vector.text, tokens::append_to(appended)).has_value());
    BOOST_TEST_EQ(appended.size(), vector.bytes.size() + 1);
    auto const size = codecs::codec<Format>::decoded_size(format, vector.text);
    BOOST_TEST(size.has_value() && size.value() == vector.bytes.size());
}

/** Checks one pair of the file through `format` as secret operations, from a secret_key<N>. */
template <class Format, std::size_t N>
void expect_secret_pair(Format const& format, secret_key<N> const& key,
                        test::bitcoin_base58_vector const& vector) {
    auto const encoded = codecs::encode(format, key, tokens::secret);
    BOOST_TEST(encoded.has_value() && test::text_of(encoded.value()) == vector.text);
    BOOST_TEST_EQ(codecs::encoded_size(format, key), vector.text.size());
    auto const decoded = codecs::decode(format, vector.text, tokens::secret);
    BOOST_TEST(decodes_to(decoded, vector.bytes));
    auto const secret_size =
        codecs::codec<Format>::decoded_size(detail::secret_tag{}, format, vector.text);
    BOOST_TEST(secret_size.has_value() && secret_size.value() == vector.bytes.size());
}

/**
 The pairs of `N` bytes, public and secret: through formats::base58 up to 100 bytes and refused
 past them, and through basic_base58<256> each. Returns the pairs checked.
*/
template <std::size_t N>
std::size_t check_pairs_of_length(std::vector<test::bitcoin_base58_vector> const& vectors) {
    std::size_t checked = 0;
    for (test::bitcoin_base58_vector const& vector : vectors) {
        if (vector.bytes.size() != N) {
            continue;
        }
        ++checked;
        secret_key<N> key;
        std::ranges::copy(vector.bytes, key.held_bytes.begin());
        expect_public_pair(base58_256, vector);
        expect_secret_pair(base58_256, key, vector);
        if constexpr (N <= 100) {
            expect_public_pair(formats::base58, vector);
            expect_secret_pair(formats::base58, key, vector);
        } else {
            BOOST_TEST(test::failed_with(codecs::encode(formats::base58, vector.bytes),
                                         codecs::error::input_too_long));
            BOOST_TEST(test::failed_with(codecs::encode(formats::base58, key, tokens::secret),
                                         codecs::error::input_too_long));
            BOOST_TEST_EQ(codecs::encoded_size(formats::base58, vector.bytes), size_maximum);
            BOOST_TEST(test::failed_with(codecs::decode(formats::base58, vector.text),
                                         codecs::error::input_too_long));
            BOOST_TEST(
                test::failed_with(codecs::decode(formats::base58, vector.text, tokens::secret),
                                  codecs::error::input_too_long));
        }
    }
    return checked;
}

/** The pairs of each length the file holds. */
template <std::size_t... N>
std::size_t check_pairs(std::vector<test::bitcoin_base58_vector> const& vectors,
                        std::index_sequence<N...> /*lengths*/) {
    return (check_pairs_of_length<N>(vectors) + ...);
}

/**
 The spec's "Bitcoin Core's vectors": the file's 21 pairs, of 0 to 256 bytes, each text and byte
 string the file's, through formats::base58 the 20 of at most 100 bytes and through
 basic_base58<256> all, public and secret; the 256-byte input, 0x00 to 0xff, and its 348-character
 text are input_too_long through formats::base58.
*/
void bitcoin_cores_vectors() {
    std::vector<test::bitcoin_base58_vector> const vectors = test::read_bitcoin_base58_vectors();
    BOOST_TEST_EQ(vectors.size(), 21U);
    std::size_t at_most_100 = 0;
    std::size_t largest = 0;
    for (test::bitcoin_base58_vector const& vector : vectors) {
        at_most_100 += vector.bytes.size() <= 100 ? 1 : 0;
        largest = std::max(largest, vector.bytes.size());
    }
    BOOST_TEST_EQ(at_most_100, 20U);
    BOOST_TEST_EQ(largest, 256U);
    std::size_t const checked =
        check_pairs(vectors, std::index_sequence<0, 1, 3, 4, 5, 9, 10, 20, 25, 40, 43, 98, 256>{});
    BOOST_TEST_EQ(checked, vectors.size());
    // The largest is the bytes 0x00 to 0xff.
    auto const all_bytes = std::ranges::find_if(
        vectors,
        [](test::bitcoin_base58_vector const& vector) { return vector.bytes.size() == 256; });
    if (BOOST_TEST(all_bytes != vectors.end())) {
        BOOST_TEST_EQ(all_bytes->text.size(), 348U);
        for (std::size_t index = 0; index < all_bytes->bytes.size(); ++index) {
            BOOST_TEST_EQ(static_cast<std::size_t>(all_bytes->bytes[index]), index);
        }
    }
}

/** The text of `bitcoin_text` with each character replaced by the character of its digit in `to`.
 */
std::string translated(std::string_view bitcoin_text, std::string_view to) {
    std::string text;
    for (char const character : bitcoin_text) {
        text += to[bitcoin_characters.find(character)];
    }
    return text;
}

/** The input the alphabets are compared on: two leading zero bytes, then bytes of every range. */
std::vector<std::uint8_t> alphabets_input() {
    return {
        0x00, 0x00, 0x01, 0x02, 0x03, 0xfe, 0xff, 0x7f, 0x80,
        0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x99,
    };
}

/**
 The three named alphabets on one input, and the spec's "An alphabet of the program's own", its
 first half: Ripple's, Flickr's and the test's reversed alphabet's texts are Bitcoin's with each
 character replaced by the character of the same digit, and each round trips.
*/
void the_alphabets() {
    std::vector<std::uint8_t> const input = alphabets_input();
    auto const bitcoin = codecs::encode(formats::base58_bitcoin, input);
    BOOST_TEST(bitcoin.has_value());
    BOOST_TEST(codecs::encode(formats::base58, input).value() == bitcoin.value());
    BOOST_TEST(bitcoin.value().starts_with("11"));
    auto const ripple = codecs::encode(formats::base58_ripple, input);
    BOOST_TEST(ripple.has_value() &&
               ripple.value() == translated(bitcoin.value(), formats::ripple_alphabet::characters));
    BOOST_TEST(ripple.value().starts_with("rr"));
    auto const flickr = codecs::encode(formats::base58_flickr, input);
    BOOST_TEST(flickr.has_value() &&
               flickr.value() == translated(bitcoin.value(), formats::flickr_alphabet::characters));
    auto const reversed = codecs::encode(base58_reversed, input);
    BOOST_TEST(reversed.has_value() &&
               reversed.value() ==
                   translated(bitcoin.value(), test::reversed_alphabet::characters));
    BOOST_TEST(reversed.value().starts_with("zz"));
    BOOST_TEST(decodes_to(codecs::decode(formats::base58_ripple, ripple.value()), input));
    BOOST_TEST(decodes_to(codecs::decode(formats::base58_flickr, flickr.value()), input));
    BOOST_TEST(decodes_to(codecs::decode(base58_reversed, reversed.value()), input));
    // The secret conversions read each alphabet too.
    secret_key<17> key;
    std::ranges::copy(input, key.held_bytes.begin());
    BOOST_TEST(test::text_of(codecs::encode(formats::base58_ripple, key).value()) ==
               ripple.value());
    BOOST_TEST(test::text_of(codecs::encode(base58_reversed, key).value()) == reversed.value());
    BOOST_TEST(
        decodes_to(codecs::decode(base58_reversed, reversed.value(), tokens::secret), input));
    BOOST_TEST(
        decodes_to(codecs::decode(formats::base58_flickr, flickr.value(), tokens::secret), input));
}

/**
 The alphabets' refusals: `0`, absent from Ripple's and from the test's reversed alphabet, is
 invalid_character in each, public and secret, and Bitcoin's text is no Ripple text of the input.
*/
void the_alphabets_refusals() {
    std::vector<std::uint8_t> const input = alphabets_input();
    auto const bitcoin = codecs::encode(formats::base58_bitcoin, input);
    for (std::string_view const zero : {"0", "z0", "10"}) {
        BOOST_TEST(test::failed_with(codecs::decode(base58_reversed, zero),
                                     codecs::error::invalid_character));
        BOOST_TEST(test::failed_with(codecs::decode(formats::base58_ripple, zero),
                                     codecs::error::invalid_character));
        BOOST_TEST(test::failed_with(codecs::decode(base58_reversed, zero, tokens::secret),
                                     codecs::error::invalid_character));
    }
    BOOST_TEST(!decodes_to(codecs::decode(formats::base58_ripple, bitcoin.value()), input));
}

/**
 The refusals of the spec's "Format: base58": `0`, `O`, `I` and `l`, which Bitcoin's alphabet
 leaves out, a space, a line feed and a NUL are invalid_character in every form, public and
 secret; a short buffer is output_too_small with nothing written; within the bounds, the
 character's fault wins over the decoded payload's length (B23).
*/
void the_refusals() {
    for (std::string_view const text : {
             std::string_view{"0"},
             std::string_view{"O"},
             std::string_view{"I"},
             std::string_view{"l"},
             std::string_view{"2g0"},
             std::string_view{"1O"},
             std::string_view{" 2g"},
             std::string_view{"2g\n"},
             std::string_view{"2\0g", 3},
         }) {
        BOOST_TEST(test::failed_with(codecs::decode(formats::base58, text),
                                     codecs::error::invalid_character));
        BOOST_TEST(test::failed_with(codecs::decode(formats::base58, text, tokens::secret),
                                     codecs::error::invalid_character));
        BOOST_TEST(test::failed_with(base58_codec::decoded_size(formats::base58, text),
                                     codecs::error::invalid_character));
    }
    // A short buffer: nothing is written.
    std::vector<std::uint8_t> const input{0x00, 0x61, 0x62};
    std::array<char, 8> buffer{};
    buffer.fill('~');
    BOOST_TEST(test::failed_with(codecs::encode(formats::base58, input, std::span{buffer}.first(3)),
                                 codecs::error::output_too_small));
    BOOST_TEST(
        test::failed_with(base58_codec::encode(formats::base58, input, std::span{buffer}.first(3)),
                          codecs::error::output_too_small));
    BOOST_TEST(std::ranges::all_of(buffer, [](char character) { return character == '~'; }));
    std::array<std::uint8_t, 4> bytes{};
    bytes.fill(0x5a);
    BOOST_TEST(test::failed_with(
        codecs::decode(formats::base58, std::string_view{"1a3gV"}, std::span{bytes}.first(3)),
        codecs::error::output_too_small));
    BOOST_TEST(test::failed_with(
        base58_codec::decode(formats::base58, std::string_view{"1a3gV"}, std::span{bytes}.first(3)),
        codecs::error::output_too_small));
    BOOST_TEST(test::failed_with(
        base58_codec::decode(detail::secret_tag{}, formats::base58, std::string_view{"1a3gV"},
                             std::span{bytes}.first(3)),
        codecs::error::output_too_small));
    BOOST_TEST(std::ranges::all_of(bytes, [](std::uint8_t byte) { return byte == 0x5a; }));
    // 137 characters whose payload would be 101 bytes, with a character outside the alphabet:
    // invalid_character, the lowest value.
    std::string with_fault(137, 'z');
    with_fault[70] = '0';
    BOOST_TEST(test::failed_with(codecs::decode(formats::base58, with_fault),
                                 codecs::error::invalid_character));
    BOOST_TEST(test::failed_with(codecs::decode(formats::base58, with_fault, tokens::secret),
                                 codecs::error::invalid_character));
    // A text past the bound is refused by its length before it is read: input_too_long, the only
    // fault reported.
    std::string past_bound(138, '2');
    past_bound[0] = '0';
    BOOST_TEST(test::failed_with(codecs::decode(formats::base58, past_bound),
                                 codecs::error::input_too_long));
    BOOST_TEST(test::failed_with(base58_codec::decoded_size(formats::base58, past_bound),
                                 codecs::error::input_too_long));
    // Every form gives the error, and a token is left as it was.
    std::vector<std::uint8_t> appended{0x5a};
    BOOST_TEST(
        test::failed_with(codecs::decode(formats::base58, "2gO", tokens::append_to(appended)),
                          codecs::error::invalid_character));
    BOOST_TEST(appended == std::vector<std::uint8_t>{0x5a});
    BOOST_TEST(test::failed_with(codecs::decode<codecs::bytes<4>>(formats::base58, "zl"),
                                 codecs::error::invalid_character));
}

/**
 Decodes the text `text` publicly and secretly, in the buffer form and through the size, and checks
 the verdict against `valid`, the plain table's; a valid text decodes alike in both and encodes
 back to itself.
*/
void expect_text_verdict(std::string_view text, bool valid) {
    std::array<std::uint8_t, 8> decoded{};
    decoded.fill(0x5a);
    auto const written = codecs::decode(formats::base58, text, std::span{decoded});
    auto const secret_written =
        base58_codec::decode(detail::secret_tag{}, formats::base58, text, std::span{decoded});
    auto const size = base58_codec::decoded_size(formats::base58, text);
    auto const secret_size =
        base58_codec::decoded_size(detail::secret_tag{}, formats::base58, text);
    if (!valid) {
        BOOST_TEST(test::failed_with(written, codecs::error::invalid_character));
        BOOST_TEST(test::failed_with(secret_written, codecs::error::invalid_character));
        BOOST_TEST(test::failed_with(size, codecs::error::invalid_character));
        BOOST_TEST(test::failed_with(secret_size, codecs::error::invalid_character));
        BOOST_TEST(std::ranges::all_of(decoded, [](std::uint8_t byte) { return byte == 0x5a; }));
        return;
    }
    BOOST_TEST(written.has_value() && secret_written.has_value() &&
               written.value() == secret_written.value());
    BOOST_TEST(size.has_value() && secret_size.has_value() && size.value() == written.value() &&
               secret_size.value() == written.value());
    if (written.has_value()) {
        auto const encoded =
            codecs::encode(formats::base58, std::span{decoded}.first(written.value()));
        BOOST_TEST(encoded.has_value() && encoded.value() == text);
    }
}

/**
 Review Focus 1: each of the 256 byte values as a character, `char` signed, at the first place, in
 a run of leading `1`s, after one, in the middle of a number and last: the verdict equals the
 plain table's (Bitcoin's characters), public and secret. NUL, 0x80 to 0xff, `0`, `O`, `I`, `l`
 and the characters one past each range of the alphabet (the slash, the colon, the at sign, the
 opening bracket, the backquote and the opening brace) are invalid_character.
*/
void every_byte_value_as_a_character() {
    for (unsigned value = 0; value < 256; ++value) {
        auto const character = static_cast<char>(static_cast<unsigned char>(value));
        bool const valid = bitcoin_characters.find(character) != std::string_view::npos;
        for (std::string text : {
                 std::string{"X"},
                 std::string{"11X"},
                 std::string{"1X1"},
                 std::string{"2gX2"},
                 std::string{"zX"},
                 std::string{"2gaX"},
             }) {
            text[text.find('X')] = character;
            expect_text_verdict(text, valid);
        }
    }
    // The table holds 58 characters and none of the four Bitcoin leaves out.
    std::size_t valid_count = 0;
    for (unsigned value = 0; value < 256; ++value) {
        valid_count +=
            bitcoin_characters.find(static_cast<char>(static_cast<unsigned char>(value))) !=
                    std::string_view::npos
                ? 1
                : 0;
    }
    BOOST_TEST_EQ(valid_count, 58U);
    for (char const left_out : {'0', 'O', 'I', 'l', '/', ':', '@', '[', '`', '{'}) {
        BOOST_TEST(bitcoin_characters.find(left_out) == std::string_view::npos);
    }
}

/**
 The default's bound (owner decision 25, F12): through formats::base58, 100 bytes of 0xff round
 trip in 137 characters, public and secret, and 100 `1`s are 100 zero bytes both ways.
*/
void the_default_bound() {
    std::vector<std::uint8_t> const hundred = repeated_bytes(100, 0xff);
    auto const hundred_text = codecs::encode(formats::base58, hundred);
    BOOST_TEST(hundred_text.has_value() && hundred_text.value().size() == 137);
    BOOST_TEST(decodes_to(codecs::decode(formats::base58, hundred_text.value()), hundred));
    BOOST_TEST(
        decodes_to(codecs::decode(formats::base58, hundred_text.value(), tokens::secret), hundred));
    secret_key<100> hundred_key;
    std::ranges::copy(hundred, hundred_key.held_bytes.begin());
    BOOST_TEST(test::text_of(codecs::encode(formats::base58, hundred_key).value()) ==
               hundred_text.value());

    // 100 `1`s decode to 100 zero bytes, and 100 zero bytes encode to them.
    std::string const hundred_ones(100, '1');
    BOOST_TEST(decodes_to(codecs::decode(formats::base58, hundred_ones), repeated_bytes(100, 0)));
    BOOST_TEST(codecs::encode(formats::base58, repeated_bytes(100, 0)).value() == hundred_ones);
}

/**
 The spec's "The default's bound and a larger instance", the default's half: through
 formats::base58, 101 bytes are input_too_long from encode, encoded_size and the buffer form, and
 138 characters, 137 `1`s (137 zero bytes) and 137 `z`s (101 bytes) from decode, public and secret.
*/
void past_the_default_bound() {
    std::vector<std::uint8_t> const past = repeated_bytes(101, 0xff);
    BOOST_TEST(
        test::failed_with(codecs::encode(formats::base58, past), codecs::error::input_too_long));
    BOOST_TEST_EQ(codecs::encoded_size(formats::base58, past), size_maximum);
    BOOST_TEST_EQ(base58_codec::encoded_size(formats::base58, past), size_maximum);
    BOOST_TEST_EQ(base58_codec::encoded_size(detail::secret_tag{}, formats::base58, past),
                  size_maximum);
    std::array<char, 200> buffer{};
    BOOST_TEST(test::failed_with(codecs::encode(formats::base58, past, std::span{buffer}),
                                 codecs::error::input_too_long));
    BOOST_TEST(test::failed_with(base58_codec::encode(formats::base58, past, std::span{buffer}),
                                 codecs::error::input_too_long));
    BOOST_TEST(test::failed_with(codecs::encode(formats::base58, past, tokens::return_string),
                                 codecs::error::input_too_long));
    secret_key<101> past_key;
    past_key.held_bytes.fill(0xff);
    BOOST_TEST(test::failed_with(codecs::encode(formats::base58, past_key, tokens::secret),
                                 codecs::error::input_too_long));
    BOOST_TEST_EQ(codecs::encoded_size(formats::base58, past_key), size_maximum);
    std::array<std::uint8_t, 200> bytes{};
    for (std::string const& text :
         {std::string(138, '2'), std::string(137, '1'), std::string(137, 'z')}) {
        BOOST_TEST(test::failed_with(codecs::decode(formats::base58, text),
                                     codecs::error::input_too_long));
        BOOST_TEST(test::failed_with(codecs::decode(formats::base58, text, std::span{bytes}),
                                     codecs::error::input_too_long));
        BOOST_TEST(test::failed_with(codecs::decode(formats::base58, text, tokens::secret),
                                     codecs::error::input_too_long));
        BOOST_TEST(test::failed_with(base58_codec::decoded_size(formats::base58, text),
                                     codecs::error::input_too_long));
    }
}

/**
 The spec's "The default's bound and a larger instance", the larger instance's half: through
 basic_base58<1024, bitcoin_alphabet>, the same 101 bytes round trip, 1024 bytes of 0xff round trip
 in 1399 characters, and 1025 bytes, 1400 characters, 1399 `1`s and 1399 `z`s (1025 bytes) are
 input_too_long, public and secret.
*/
void a_larger_instance() {
    std::vector<std::uint8_t> const past = repeated_bytes(101, 0xff);
    secret_key<101> past_key;
    past_key.held_bytes.fill(0xff);
    auto const past_text = codecs::encode(base58_1024, past);
    BOOST_TEST(past_text.has_value() && past_text.value().size() == 138);
    BOOST_TEST(decodes_to(codecs::decode(base58_1024, past_text.value()), past));
    BOOST_TEST(
        test::text_of(codecs::encode(base58_1024, past_key, tokens::secret).value()).size() == 138);
    std::vector<std::uint8_t> const most = repeated_bytes(1024, 0xff);
    auto const most_text = codecs::encode(base58_1024, most);
    BOOST_TEST(most_text.has_value() && most_text.value().size() == 1399);
    BOOST_TEST(decodes_to(codecs::decode(base58_1024, most_text.value()), most));
    BOOST_TEST(decodes_to(codecs::decode(base58_1024, most_text.value(), tokens::secret), most));
    BOOST_TEST(test::text_of(codecs::encode(base58_1024, most, tokens::secret).value()) ==
               most_text.value());
    std::vector<std::uint8_t> const too_many = repeated_bytes(1025, 0xff);
    BOOST_TEST(
        test::failed_with(codecs::encode(base58_1024, too_many), codecs::error::input_too_long));
    BOOST_TEST_EQ(codecs::encoded_size(base58_1024, too_many), size_maximum);
    for (std::string const& text :
         {std::string(1400, '2'), std::string(1399, '1'), std::string(1399, 'z')}) {
        BOOST_TEST(
            test::failed_with(codecs::decode(base58_1024, text), codecs::error::input_too_long));
        BOOST_TEST(test::failed_with(codecs::decode(base58_1024, text, tokens::secret),
                                     codecs::error::input_too_long));
    }
}

/**
 Review Focus 3: zero bytes encode to an empty text and an empty text decodes to zero bytes, in
 every form: the default results in place and on the heap, the buffer forms, the tokens, the
 secret operations and the sizes.
*/
void empty_input_in_every_form() {
    std::array<std::uint8_t, 0> const nothing{};
    auto const fixed = codecs::encode(formats::base58, nothing);
    static_assert(std::is_same_v<decltype(fixed), codecs::result<codecs::text<0>> const>);
    BOOST_TEST(fixed.has_value() && fixed.value().size() == 0);
    auto const heap = codecs::encode(formats::base58, std::vector<std::uint8_t>{});
    BOOST_TEST(heap.has_value() && heap.value().empty());
    auto const buffer_written =
        codecs::encode(formats::base58, std::span<std::uint8_t const>{}, std::span<char>{});
    BOOST_TEST(buffer_written.has_value() && buffer_written.value() == 0);
    std::string kept{"kept"};
    BOOST_TEST(codecs::encode(formats::base58, nothing, tokens::append_to(kept)).has_value());
    BOOST_TEST(kept == "kept");
    auto const secret_empty = codecs::encode(formats::base58, secret_key<0>{});
    BOOST_TEST(secret_empty.has_value() && secret_empty.value().size() == 0);
    BOOST_TEST_EQ(codecs::encoded_size(formats::base58, std::vector<std::uint8_t>{}), 0U);
    BOOST_TEST_EQ(codecs::encoded_size(formats::base58, secret_key<0>{}), 0U);
    auto const decoded = codecs::decode(formats::base58, std::string_view{});
    BOOST_TEST(decoded.has_value() && decoded.value().empty());
    auto const literal_decoded = codecs::decode(formats::base58, "");
    BOOST_TEST(literal_decoded.has_value() && literal_decoded.value().empty());
    auto const buffer_decoded =
        codecs::decode(formats::base58, std::string_view{}, std::span<std::uint8_t>{});
    BOOST_TEST(buffer_decoded.has_value() && buffer_decoded.value() == 0);
    auto const into_secret = codecs::decode(formats::base58, std::string_view{}, tokens::secret);
    BOOST_TEST(into_secret.has_value() && into_secret.value().empty());
    auto const typed_array = codecs::decode<std::array<std::uint8_t, 0>>(formats::base58, "");
    BOOST_TEST(typed_array.has_value());
    auto const size = base58_codec::decoded_size(formats::base58, std::string_view{});
    BOOST_TEST(size.has_value() && size.value() == 0);
    BOOST_TEST_EQ(codecs::max_decoded_size(formats::base58, std::string_view{}), 0U);
}

/**
 A secret decode into a typed result and the secret forms of the buffer: a Bitcoin address's 25
 bytes into secure::secret<25>, 24 refused as invalid_length; the secret encode into a buffer.
*/
void the_secret_forms() {
    std::string_view const address = "1NS17iag9jJgTHD1VXjvLCEnZuQ3rJDE9L";
    auto const key = codecs::decode<secure::secret<25>>(formats::base58, address);
    BOOST_TEST(key.has_value());
    if (key) {
        BOOST_TEST_EQ(key->bytes()[0], 0x00U);
        BOOST_TEST_EQ(key->bytes()[1], 0xebU);
        std::array<char, 40> buffer{};
        auto const written = codecs::encode(formats::base58, key.value(), std::span{buffer});
        BOOST_TEST(written.has_value() &&
                   std::string_view(buffer.data(), written.value()) == address);
        auto const text = codecs::encode(formats::base58, key.value());
        BOOST_TEST(text.has_value() && test::text_of(text.value()) == address);
    }
    BOOST_TEST(test::failed_with(codecs::decode<secure::secret<24>>(formats::base58, address),
                                 codecs::error::invalid_length));
}

/**
 The division of the secret encode by 58, a multiplication and a shift, equals the quotient for
 every value it is given, 0 to 58 * 256 - 1.
*/
void the_quotient_by_58() {
    std::size_t wrong = 0;
    for (std::uint32_t value = 0; value < 58U * 256U; ++value) {
        wrong += detail::base58_quotient(value) == value / 58U ? 0 : 1;
    }
    BOOST_TEST_EQ(wrong, 0U);
}

/**
 The public and the secret conversions agree: 1000 inputs of a fixed seed, of 0 to 100 bytes, each
 starting with 0 to 3 zero bytes, encode to the same text both ways, which decodes back to them
 both ways.
*/
void public_and_secret_agree() {
    // A fixed seed, so that every lane and every run sees the same inputs.
    // NOLINTNEXTLINE(bugprone-random-generator-seed,cert-msc32-c,cert-msc51-cpp)
    std::mt19937_64 generator{20261127};
    std::array<char, 137> public_text{};
    std::array<char, 137> secret_text{};
    std::array<std::uint8_t, 100> decoded{};
    std::size_t disagreements = 0;
    for (int round = 0; round < 1000; ++round) {
        auto const size = static_cast<std::size_t>(generator() % 101U);
        std::size_t const zeros = std::min(size, static_cast<std::size_t>(generator() % 4U));
        std::vector<std::uint8_t> input(size);
        for (std::size_t index = zeros; index < size; ++index) {
            input[index] = static_cast<std::uint8_t>(generator());
        }
        auto const written = base58_codec::encode(formats::base58, input, public_text);
        auto const secret_written =
            base58_codec::encode(detail::secret_tag{}, formats::base58, input, secret_text);
        std::size_t const exact = base58_codec::encoded_size(formats::base58, input);
        std::size_t const secret_exact =
            base58_codec::encoded_size(detail::secret_tag{}, formats::base58, input);
        bool agree = written.has_value() && secret_written.has_value() &&
                     written.value() == secret_written.value() && exact == written.value() &&
                     secret_exact == written.value() &&
                     std::ranges::equal(std::span{public_text}.first(written.value()),
                                        std::span{secret_text}.first(written.value()));
        if (agree) {
            std::string_view const text{public_text.data(), written.value()};
            auto const back = base58_codec::decode(formats::base58, text, decoded);
            agree = back.has_value() &&
                    std::ranges::equal(std::span{decoded}.first(back.value()), input);
            auto const secret_back =
                base58_codec::decode(detail::secret_tag{}, formats::base58, text, decoded);
            agree = agree && secret_back.has_value() &&
                    std::ranges::equal(std::span{decoded}.first(secret_back.value()), input);
        }
        disagreements += agree ? 0 : 1;
    }
    BOOST_TEST_EQ(disagreements, 0U);
}

}  // namespace

int main() {
    bitcoin_cores_vectors();
    the_alphabets();
    the_alphabets_refusals();
    the_refusals();
    every_byte_value_as_a_character();
    the_default_bound();
    past_the_default_bound();
    a_larger_instance();
    empty_input_in_every_form();
    the_secret_forms();
    the_quotient_by_58();
    public_and_secret_agree();
    return boost::report_errors();
}
