// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// hex, the format (D13, the spec's "Format: hex"): RFC 4648 section 10's base16 vectors, written in
// upper case by hex(letter_case::upper) and in lower case by default, each decoding back from
// either case and from mixed case; a short buffer refused with nothing written; a digest's hex in
// place, with no heap; a typed decode into a fixed array of exactly 32 bytes; a pmr string token
// over an arena; every byte value as a character at the first and the second place of a pair and
// as a lone last character, the verdict equal to a plain table's, with `char` signed (Review Focus
// 1); the bounds saturating at SIZE_MAX and an input of SIZE_MAX / 2 + 1 bytes refused (Review
// Focus 2); empty input in every form (Review Focus 3); a text decoded into its own storage (Review
// Focus 4). Boost.URL's token on hex is in tokens_boost_url_test, so that this program links no
// compiled library.

#include "support/counting.hpp"

#include "support/arena.hpp"

#include <webcpp/codecs.hpp>
#include <webcpp/codecs/hex.hpp>

#include <boost/core/lightweight_test.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <limits>
#include <memory_resource>
#include <optional>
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

using hex_codec = codecs::codec<formats::hex_t>;

constexpr std::size_t size_maximum = std::numeric_limits<std::size_t>::max();

// The format: a value whose call configures the case it writes (D2), lower case by default.
static_assert(codecs::format<formats::hex_t>);
static_assert(formats::hex_t::name == "hex");
static_assert(formats::hex.written_case == formats::letter_case::lower);
static_assert(formats::hex(formats::letter_case::upper).written_case ==
              formats::letter_case::upper);
static_assert(formats::hex(formats::letter_case::lower).written_case ==
              formats::letter_case::lower);
static_assert(static_cast<unsigned>(formats::letter_case::lower) == 1U);
static_assert(static_cast<unsigned>(formats::letter_case::upper) == 2U);
static_assert(std::is_same_v<std::underlying_type_t<formats::letter_case>, unsigned char>);

// Its codec: constant time; two characters a byte, saturated at SIZE_MAX, and a byte every two
// characters (Review Focus 2: on a 32-bit std::size_t too, the bound never wraps).
static_assert(hex_codec::constant_time);
static_assert(hex_codec::max_encoded_size(0) == 0);
static_assert(hex_codec::max_encoded_size(32) == 64);
static_assert(hex_codec::max_encoded_size(size_maximum) == size_maximum);
static_assert(hex_codec::max_encoded_size(size_maximum / 2) == size_maximum - 1);
static_assert(hex_codec::max_encoded_size((size_maximum / 2) + 1) == size_maximum);
static_assert(hex_codec::max_decoded_size(0) == 0);
static_assert(hex_codec::max_decoded_size(63) == 31);
static_assert(hex_codec::max_decoded_size(64) == 32);
static_assert(hex_codec::max_decoded_size(size_maximum) == size_maximum / 2);
// The core refuses an input whose bound saturates, SIZE_MAX / 2 + 1 bytes, before it reads it; a
// text's bound never saturates.
static_assert(codecs::detail::input_size_fault(formats::hex, (size_maximum / 2) + 1) ==
              codecs::error::input_too_long);
static_assert(codecs::detail::input_size_fault(formats::hex, size_maximum) ==
              codecs::error::input_too_long);
static_assert(!codecs::detail::input_size_fault(formats::hex, size_maximum / 2).has_value());
static_assert(!codecs::detail::text_size_fault(formats::hex, size_maximum).has_value());
// The sizes are constant expressions.
static_assert(codecs::encoded_size(formats::hex, std::array<std::uint8_t, 3>{}) == 6);
static_assert(codecs::encoded_size(formats::hex(formats::letter_case::upper),
                                   std::array<std::uint8_t, 0>{}) == 0);
static_assert(codecs::max_decoded_size(formats::hex, std::string_view{"abcde"}) == 2);
// hex has no configuration to be at fault.
static_assert(!codecs::detail::takes_configuration_fault<formats::hex_t>);
static_assert(!codecs::detail::configuration_fault_of(formats::hex).has_value());

// The default results (D9): in place for a size known at compile time, the heap otherwise.
static_assert(
    std::is_same_v<decltype(codecs::encode(formats::hex,
                                           std::declval<std::array<std::uint8_t, 32> const&>())),
                   codecs::result<codecs::text<64>>>);
static_assert(
    std::is_same_v<decltype(codecs::decode(formats::hex, std::declval<codecs::text<64> const&>())),
                   codecs::result<codecs::bytes<32>>>);
static_assert(std::is_same_v<decltype(codecs::encode(
                                 formats::hex, std::declval<std::vector<std::uint8_t> const&>())),
                             codecs::result<std::string>>);
static_assert(std::is_same_v<decltype(codecs::decode(formats::hex, std::string_view{})),
                             codecs::result<std::vector<std::uint8_t>>>);

// The arithmetic, as constant expressions: a nibble's character in either case, and a character's
// nibble and verdict.
static_assert(codecs::detail::hex_character(0, 'a') == '0');
static_assert(codecs::detail::hex_character(9, 'a') == '9');
static_assert(codecs::detail::hex_character(10, 'a') == 'a');
static_assert(codecs::detail::hex_character(15, 'A') == 'F');
static_assert(codecs::detail::hex_nibble('7').value == 7);
static_assert(codecs::detail::hex_nibble('7').invalid_mask == 0);
static_assert(codecs::detail::hex_nibble('c').value == 12);
static_assert(codecs::detail::hex_nibble('C').value == 12);
static_assert(codecs::detail::hex_nibble('g').invalid_mask == 0xff);
static_assert(codecs::detail::hex_nibble(static_cast<char>(0xc1)).invalid_mask == 0xff);

/** The upper-case digits, a plain table for the test's own reference encoder. */
constexpr std::string_view upper_digits = "0123456789ABCDEF";
/** The lower-case digits. */
constexpr std::string_view lower_digits = "0123456789abcdef";

/** The test's reference: the hex of `input`, by a plain table. */
std::string reference_hex(std::span<std::uint8_t const> input, formats::letter_case written) {
    std::string_view const digits =
        written == formats::letter_case::upper ? upper_digits : lower_digits;
    std::string text;
    for (std::uint8_t const input_byte : input) {
        text += digits[input_byte >> 4U];
        text += digits[input_byte & 15U];
    }
    return text;
}

/** The bytes of a text read as bytes. */
std::span<std::uint8_t const> bytes_of(std::string_view characters) {
    // A char is read through an unsigned char, which may alias any object.
    return {reinterpret_cast<std::uint8_t const*>(characters.data()), characters.size()};
}

/** `text` with every other letter's case changed: mixed case. */
std::string mixed_case(std::string_view text) {
    std::string mixed{text};
    for (std::size_t index = 0; index < mixed.size(); index += 2) {
        char const character = mixed[index];
        if (character >= 'a' && character <= 'f') {
            mixed[index] = static_cast<char>(character - 'a' + 'A');
        } else if (character >= 'A' && character <= 'F') {
            mixed[index] = static_cast<char>(character - 'A' + 'a');
        }
    }
    return mixed;
}

/** `text` in lower case. */
std::string lower_case(std::string_view text) {
    std::string lowered{text};
    for (char& character : lowered) {
        if (character >= 'A' && character <= 'F') {
            character = static_cast<char>(character - 'A' + 'a');
        }
    }
    return lowered;
}

/** A vector of RFC 4648 section 10: the input and its base16, in upper case. */
struct base16_vector {
    /** The input. */
    std::string_view input;
    /** Its base16. */
    std::string_view upper;
};

/** RFC 4648 section 10's base16 vectors. */
constexpr std::array<base16_vector, 7> rfc4648_base16{
    base16_vector{.input = "", .upper = ""},
    base16_vector{.input = "f", .upper = "66"},
    base16_vector{.input = "fo", .upper = "666F"},
    base16_vector{.input = "foo", .upper = "666F6F"},
    base16_vector{.input = "foob", .upper = "666F6F62"},
    base16_vector{.input = "fooba", .upper = "666F6F6261"},
    base16_vector{.input = "foobar", .upper = "666F6F626172"},
};

/** Whether `decoded` holds the bytes of `expected`. */
bool decodes_to(codecs::result<std::vector<std::uint8_t>> const& decoded,
                std::string_view expected) {
    return decoded.has_value() && std::ranges::equal(decoded.value(), bytes_of(expected));
}

/**
 The spec's "RFC 4648's base16": each input in upper case is the RFC's text, in lower case by
 default, and each text decodes back from upper, lower and mixed case.
*/
void rfc4648_base16_vectors() {
    for (base16_vector const& vector : rfc4648_base16) {
        auto const upper = codecs::encode(formats::hex(formats::letter_case::upper), vector.input);
        BOOST_TEST(upper.has_value() && upper.value() == vector.upper);
        std::string const lower = lower_case(vector.upper);
        auto const defaulted = codecs::encode(formats::hex, vector.input);
        BOOST_TEST(defaulted.has_value() && defaulted.value() == lower);
        auto const chosen_lower =
            codecs::encode(formats::hex(formats::letter_case::lower), vector.input);
        BOOST_TEST(chosen_lower.has_value() && chosen_lower.value() == lower);
        BOOST_TEST(decodes_to(codecs::decode(formats::hex, vector.upper), vector.input));
        BOOST_TEST(decodes_to(codecs::decode(formats::hex, lower), vector.input));
        BOOST_TEST(
            decodes_to(codecs::decode(formats::hex, mixed_case(vector.upper)), vector.input));
        // The case of the format is what it writes: either decodes any case.
        BOOST_TEST(decodes_to(codecs::decode(formats::hex(formats::letter_case::upper), lower),
                              vector.input));
        BOOST_TEST_EQ(codecs::encoded_size(formats::hex, vector.input), vector.upper.size());
        BOOST_TEST_EQ(codecs::max_decoded_size(formats::hex, vector.upper), vector.input.size());
    }
    // Mixed case within a pair, too.
    BOOST_TEST(
        decodes_to(codecs::decode(formats::hex, std::string_view{"DeAdbEeF"}), "\xde\xad\xbe\xef"));
    BOOST_TEST(decodes_to(codecs::decode(formats::hex, std::string_view{"0123456789abcdefABCDEF"}),
                          "\x01\x23\x45\x67\x89\xab\xcd\xef\xab\xcd\xef"));
}

/** 32 bytes, 0x00 to 0xf8 by steps of 8, then turned so that every digit appears. */
std::array<std::uint8_t, 32> digest_bytes() {
    std::array<std::uint8_t, 32> digest{};
    for (std::size_t index = 0; index < digest.size(); ++index) {
        digest[index] = static_cast<std::uint8_t>((index * 8U) ^ (index >> 1U));
    }
    return digest;
}

/** The spec's "A short buffer": 32 bytes in 63 characters are refused, the buffer unchanged. */
void a_short_buffer() {
    std::array<std::uint8_t, 32> const digest = digest_bytes();
    std::array<char, 64> buffer{};
    buffer.fill('x');
    auto const refused = codecs::encode(formats::hex, digest, std::span{buffer}.first(63));
    BOOST_TEST(!refused.has_value() && refused.error() == codecs::error::output_too_small);
    BOOST_TEST(std::ranges::all_of(buffer, [](char character) { return character == 'x'; }));
    auto const written = codecs::encode(formats::hex, digest, std::span{buffer});
    BOOST_TEST(written.has_value() && written.value() == 64);
    BOOST_TEST(std::string_view(buffer.data(), buffer.size()) ==
               reference_hex(digest, formats::letter_case::lower));

    // A decode into a short buffer likewise, after the text is found valid.
    std::array<std::uint8_t, 4> bytes{};
    bytes.fill(0x5a);
    auto const short_decode =
        codecs::decode(formats::hex, std::string_view{"a1b2c3"}, std::span{bytes}.first(2));
    BOOST_TEST(!short_decode.has_value() &&
               short_decode.error() == codecs::error::output_too_small);
    // The text's data error comes first (B23).
    auto const invalid_first =
        codecs::decode(formats::hex, std::string_view{"a1b2cx"}, std::span{bytes}.first(2));
    BOOST_TEST(!invalid_first.has_value() &&
               invalid_first.error() == codecs::error::invalid_character);
    BOOST_TEST(std::ranges::all_of(bytes, [](std::uint8_t byte) { return byte == 0x5a; }));
}

/** Runs `body` and checks that the counting operator new saw nothing of it. */
template <class Body>
void expect_no_allocation(char const* what, Body body) {
    std::size_t const before = test::allocations();
    body();
    std::size_t const allocated = test::allocations() - before;
    if (allocated != 0) {
        std::printf("allocated: %s\n", what);
    }
    BOOST_TEST_EQ(allocated, 0U);
}

/**
 The spec's "A digest's hex with no heap": a std::array of 32 bytes encodes to text<64> and decodes
 back to bytes<32>, equal to the digest, with nothing allocated; upper case likewise.
*/
void a_digests_hex_with_no_heap() {
    std::array<std::uint8_t, 32> const digest = digest_bytes();
    bool volatile verdict = false;
    expect_no_allocation("a digest's hex", [&] {
        codecs::result<codecs::text<64>> const encoded = codecs::encode(formats::hex, digest);
        codecs::result<codecs::bytes<32>> const decoded =
            codecs::decode(formats::hex, encoded.value());
        auto const upper = codecs::encode(formats::hex(formats::letter_case::upper), digest);
        auto const upper_decoded = codecs::decode(formats::hex, upper.value());
        verdict = encoded.has_value() && decoded.has_value() &&
                  std::ranges::equal(decoded.value().view(), digest) && upper.has_value() &&
                  upper_decoded.has_value() &&
                  std::ranges::equal(upper_decoded.value().view(), digest);
    });
    BOOST_TEST(verdict);
    auto const encoded = codecs::encode(formats::hex, digest);
    BOOST_TEST(encoded.value().view() == reference_hex(digest, formats::letter_case::lower));
    auto const upper = codecs::encode(formats::hex(formats::letter_case::upper), digest);
    BOOST_TEST(upper.value().view() == reference_hex(digest, formats::letter_case::upper));
}

/**
 The spec's "A key from hex into a fixed array": 64 digits give the 32 bytes, 62 give
 invalid_length; with nothing allocated.
*/
void a_key_from_hex_into_a_fixed_array() {
    std::array<std::uint8_t, 32> const digest = digest_bytes();
    std::string const text = reference_hex(digest, formats::letter_case::lower);
    std::string_view const short_text = std::string_view{text}.substr(0, 62);
    bool volatile verdict = false;
    expect_no_allocation("decode<std::array<std::uint8_t, 32>>", [&] {
        auto const key = codecs::decode<std::array<std::uint8_t, 32>>(formats::hex, text);
        auto const short_key =
            codecs::decode<std::array<std::uint8_t, 32>>(formats::hex, short_text);
        verdict = key.has_value() && key.value() == digest && !short_key.has_value() &&
                  short_key.error() == codecs::error::invalid_length;
    });
    BOOST_TEST(verdict);
}

/**
 The spec's "A pmr string token": 32 bytes in hex appended to a std::pmr::string over an arena and
 returned as a std::pmr::string from the arena's allocator; both are the hex, the arena records
 every allocation and the global operator new counts none.
*/
void a_pmr_string_token() {
    std::array<std::uint8_t, 32> const digest = digest_bytes();
    std::string const expected = reference_hex(digest, formats::letter_case::lower);
    test::recording_resource arena;
    std::pmr::string appended{&arena};
    std::optional<codecs::result<std::pmr::string>> returned;
    expect_no_allocation("hex into pmr string tokens", [&] {
        auto const appended_result =
            codecs::encode(formats::hex, digest, tokens::append_to(appended));
        BOOST_TEST(appended_result.has_value());
        returned.emplace(
            codecs::encode(formats::hex, digest,
                           tokens::return_string(std::pmr::polymorphic_allocator<char>{&arena})));
    });
    static_assert(
        std::is_same_v<decltype(codecs::encode(
                           formats::hex, digest,
                           tokens::return_string(std::pmr::polymorphic_allocator<char>{&arena}))),
                       codecs::result<std::pmr::string>>);
    BOOST_TEST(std::string_view{appended} == expected);
    BOOST_TEST(returned.has_value() && returned->has_value() &&
               std::string_view{returned->value()} == expected);
    BOOST_TEST(arena.owns(appended.data()));
    BOOST_TEST(returned->has_value() && arena.owns(returned->value().data()));
    BOOST_TEST(returned->value().get_allocator().resource() == &arena);
    BOOST_TEST_EQ(arena.allocation_count(), 2U);
}

/** The nibble of each byte value as a character, by a plain table: -1 for no hex digit. */
std::array<int, 256> plain_table() {
    std::array<int, 256> table{};
    table.fill(-1);
    for (std::size_t digit = 0; digit < 16; ++digit) {
        table[static_cast<unsigned char>(lower_digits[digit])] = static_cast<int>(digit);
        table[static_cast<unsigned char>(upper_digits[digit])] = static_cast<int>(digit);
    }
    return table;
}

/**
 Decodes the pair `first` and `second` into one byte and checks the verdict against `expected`, the
 plain table's: the byte `expected_byte`, or invalid_character with nothing written.
*/
void expect_pair_verdict(char first, char second, bool expected_valid, unsigned expected_byte) {
    std::array<char, 2> const text{first, second};
    std::string_view const view{text.data(), text.size()};
    std::array<std::uint8_t, 1> decoded{0x5a};
    auto const written = codecs::decode(formats::hex, view, std::span{decoded});
    auto const size = hex_codec::decoded_size(formats::hex, view);
    if (!expected_valid) {
        BOOST_TEST(!written.has_value() && written.error() == codecs::error::invalid_character);
        BOOST_TEST(!size.has_value() && size.error() == codecs::error::invalid_character);
        BOOST_TEST_EQ(decoded[0], 0x5aU);
        return;
    }
    BOOST_TEST(written.has_value() && written.value() == 1);
    BOOST_TEST(size.has_value() && size.value() == 1);
    BOOST_TEST_EQ(decoded[0], expected_byte);
}

/**
 Review Focus 1: each of the 256 byte values as a character, `char` signed, at the first and the
 second place of a pair, and as the lone last character of a text of an odd length: the verdict and
 the byte equal a plain table's. NUL, 0x80 to 0xff and the characters one past each range (the
 slash, the colon, the at sign, `G`, the backquote and `g`) are invalid_character; a lone valid
 digit is invalid_length, and a lone invalid one invalid_character, the lowest value (B23).
*/
void every_byte_value_as_a_character() {
    std::array<int, 256> const table = plain_table();
    for (unsigned value = 0; value < 256; ++value) {
        int const expected = table[value];
        bool const valid = expected >= 0;
        auto const nibble = static_cast<unsigned>(valid ? expected : 0);
        auto const character = static_cast<char>(static_cast<unsigned char>(value));
        expect_pair_verdict(character, '0', valid, nibble << 4U);
        expect_pair_verdict('0', character, valid, nibble);
        std::array<char, 3> const odd{'a', 'B', character};
        auto const odd_size =
            hex_codec::decoded_size(formats::hex, std::string_view{odd.data(), odd.size()});
        BOOST_TEST(!odd_size.has_value() &&
                   odd_size.error() ==
                       (valid ? codecs::error::invalid_length : codecs::error::invalid_character));
    }
}

/**
 The spec's "Format: hex" refusals: an odd length is invalid_length, any other character
 invalid_character, and the lowest value wins when both are found (B23); "abc" and a line
 feed is invalid_character.
*/
void the_refusals() {
    BOOST_TEST(codecs::decode(formats::hex, std::string_view{"abc\n"}).error() ==
               codecs::error::invalid_character);
    BOOST_TEST(codecs::decode(formats::hex, std::string_view{"abc"}).error() ==
               codecs::error::invalid_length);
    BOOST_TEST(codecs::decode(formats::hex, std::string_view{"ab\n"}).error() ==
               codecs::error::invalid_character);
    BOOST_TEST(codecs::decode(formats::hex, std::string_view{"0x12"}).error() ==
               codecs::error::invalid_character);
    BOOST_TEST(codecs::decode(formats::hex, std::string_view{" 12"}).error() ==
               codecs::error::invalid_character);
    // A NUL inside a text is a character, as the view holds it.
    BOOST_TEST(codecs::decode(formats::hex, std::string_view{"1\0", 2}).error() ==
               codecs::error::invalid_character);
    // Every form gives the error, and a token is left as it was.
    std::vector<std::uint8_t> appended{0x5a};
    BOOST_TEST(codecs::decode(formats::hex, "abc", tokens::append_to(appended)).error() ==
               codecs::error::invalid_length);
    BOOST_TEST(appended == std::vector<std::uint8_t>{0x5a});
    BOOST_TEST(codecs::decode<codecs::bytes<4>>(formats::hex, "zz").error() ==
               codecs::error::invalid_character);
}

/**
 Review Focus 4: a text decoded into its own storage gives the right bytes, byte `i` written after
 characters `2i` and `2i + 1` are read; an invalid one leaves the storage as it was.
*/
void decoding_in_place() {
    std::string_view const text = "00ff7F80DeadBEEF0123456789abcdef";
    std::array<char, 32> buffer{};
    std::ranges::copy(text, buffer.begin());
    // The bytes are written over the characters, through an unsigned char, which may alias them.
    std::span<std::uint8_t> const bytes{reinterpret_cast<std::uint8_t*>(buffer.data()),
                                        buffer.size()};
    auto const written =
        codecs::decode(formats::hex, std::string_view{buffer.data(), buffer.size()}, bytes);
    BOOST_TEST(written.has_value() && written.value() == 16);
    std::array<std::uint8_t, 16> const expected{
        0x00, 0xff, 0x7f, 0x80, 0xde, 0xad, 0xbe, 0xef,
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
    };
    BOOST_TEST(std::ranges::equal(bytes.first(16), expected));
    // The characters past the bytes are untouched.
    BOOST_TEST(std::string_view(buffer.data() + 16, 16) == text.substr(16));

    // The codec's own decode, likewise.
    std::ranges::copy(text, buffer.begin());
    auto const codec_written =
        hex_codec::decode(formats::hex, std::string_view{buffer.data(), buffer.size()}, bytes);
    BOOST_TEST(codec_written.has_value() && codec_written.value() == 16);
    BOOST_TEST(std::ranges::equal(bytes.first(16), expected));

    // An invalid last character: nothing is written.
    std::ranges::copy(text, buffer.begin());
    buffer.back() = 'g';
    auto const refused =
        codecs::decode(formats::hex, std::string_view{buffer.data(), buffer.size()}, bytes);
    BOOST_TEST(!refused.has_value() && refused.error() == codecs::error::invalid_character);
    BOOST_TEST(std::string_view(buffer.data(), 31) == text.substr(0, 31));
}

/**
 Review Focus 3, the encodes: empty input in every form gives an empty result: the default results
 in place and on the heap, the buffer form (0 written), the tokens and the size.
*/
void empty_input_in_every_encode() {
    std::array<std::uint8_t, 0> const nothing{};
    auto const fixed = codecs::encode(formats::hex, nothing);
    static_assert(std::is_same_v<decltype(fixed), codecs::result<codecs::text<0>> const>);
    BOOST_TEST(fixed.has_value() && fixed.value().view().empty());
    auto const heap = codecs::encode(formats::hex, std::vector<std::uint8_t>{});
    BOOST_TEST(heap.has_value() && heap.value().empty());
    auto const upper = codecs::encode(formats::hex(formats::letter_case::upper), std::string{});
    BOOST_TEST(upper.has_value() && upper.value().empty());
    auto const buffer_written =
        codecs::encode(formats::hex, std::span<std::uint8_t const>{}, std::span<char>{});
    BOOST_TEST(buffer_written.has_value() && buffer_written.value() == 0);
    auto const returned = codecs::encode(formats::hex, nothing, tokens::return_string);
    BOOST_TEST(returned.has_value() && returned.value().empty());
    std::string kept{"kept"};
    BOOST_TEST(codecs::encode(formats::hex, nothing, tokens::append_to(kept)).has_value());
    BOOST_TEST(kept == "kept");
    BOOST_TEST_EQ(codecs::encoded_size(formats::hex, std::vector<std::uint8_t>{}), 0U);
}

/** Review Focus 3, the decodes: an empty text gives an empty result in every form. */
void empty_text_in_every_decode() {
    auto const decoded = codecs::decode(formats::hex, std::string_view{});
    BOOST_TEST(decoded.has_value() && decoded.value().empty());
    auto const fixed_decoded = codecs::decode(formats::hex, codecs::text<0>{});
    BOOST_TEST(fixed_decoded.has_value() && fixed_decoded.value().view().empty());
    auto const literal_decoded = codecs::decode(formats::hex, "");
    BOOST_TEST(literal_decoded.has_value() && literal_decoded.value().empty());
    auto const buffer_decoded =
        codecs::decode(formats::hex, std::string_view{}, std::span<std::uint8_t>{});
    BOOST_TEST(buffer_decoded.has_value() && buffer_decoded.value() == 0);
    auto const typed = codecs::decode<std::vector<std::uint8_t>>(formats::hex, std::string{});
    BOOST_TEST(typed.has_value() && typed.value().empty());
    auto const typed_array = codecs::decode<std::array<std::uint8_t, 0>>(formats::hex, "");
    BOOST_TEST(typed_array.has_value());
    auto const into_secret = codecs::decode(formats::hex, std::string_view{}, tokens::secret);
    BOOST_TEST(into_secret.has_value() && into_secret.value().view().empty());
    auto const size = hex_codec::decoded_size(formats::hex, std::string_view{});
    BOOST_TEST(size.has_value() && size.value() == 0);
    BOOST_TEST_EQ(codecs::max_decoded_size(formats::hex, std::string_view{}), 0U);
}

/** Every byte value at every place: 256 bytes, then each turned, round trip in either case. */
void every_byte_round_trips() {
    std::vector<std::uint8_t> all_bytes(256);
    for (std::size_t index = 0; index < all_bytes.size(); ++index) {
        all_bytes[index] = static_cast<std::uint8_t>(index);
    }
    for (formats::letter_case const written :
         {formats::letter_case::lower, formats::letter_case::upper}) {
        auto const text = codecs::encode(formats::hex(written), all_bytes);
        BOOST_TEST(text.has_value() && text.value() == reference_hex(all_bytes, written));
        auto const back = codecs::decode(formats::hex, text.value());
        BOOST_TEST(back.has_value() && back.value() == all_bytes);
    }
}

}  // namespace

int main() {
    rfc4648_base16_vectors();
    a_short_buffer();
    a_digests_hex_with_no_heap();
    a_key_from_hex_into_a_fixed_array();
    a_pmr_string_token();
    every_byte_value_as_a_character();
    the_refusals();
    decoding_in_place();
    empty_input_in_every_encode();
    empty_text_in_every_decode();
    every_byte_round_trips();
    return boost::report_errors();
}
