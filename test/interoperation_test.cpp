// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// A format registered outside codecs (the spec's "Interoperation: a library registers its formats"
// and its scenario "A base58 checksum of hash's kind", and "A checksum as the third parameter"):
// support/base58_checksum.hpp, a header of the tests' own as hash's would be, declares a 4-byte
// checksum, rotate_xor_checksum, and the format base58_with_checksum, basic_base58<100,
// bitcoin_alphabet, rotate_xor_checksum>, the form of hash::formats::base58_with_checksum (what
// Bitcoin calls Base58Check), with no change to codecs. Its text is basic_base58<104>'s encoding of
// the payload followed by its checksum, and decodes back to the payload alone; an empty payload
// encodes its checksum alone; a changed character is checksum_mismatch, a text of fewer than four
// bytes invalid_length, and the bounds input_too_long; a secure::secret<32> payload is encoded and
// decoded through tokens::secret as secret operations, secure's seam recording the guard of codecs'
// in each, and a changed character is checksum_mismatch in the secret decode too. The concept
// refuses a checksum whose compute is not noexcept and one with no size. One translation unit
// (pre-flight F13): a program that does not include the header does not see the name, which the
// message case base58_with_checksum_unseen checks.

#include "support/timing_seam.hpp"

#include "support/base58_checksum.hpp"

#include <webcpp/codecs.hpp>
#include <webcpp/codecs/base58.hpp>
#include <webcpp/secure/secret.hpp>

#include <boost/core/lightweight_test.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <type_traits>
#include <vector>

namespace {

namespace codecs = webcpp::codecs;
namespace formats = webcpp::codecs::formats;
namespace secure = webcpp::secure;
namespace test = webcpp::codecs::test;
namespace tokens = webcpp::codecs::tokens;

/** A checksum whose compute may throw: not a base58 checksum. */
struct throwing_checksum {
    /** The checksum's bytes. */
    static constexpr std::size_t size = 4;

    /** Writes nothing, and may throw. */
    static void compute(std::span<std::uint8_t const> /*payload*/,
                        std::span<std::uint8_t, size> /*out*/) {}
};

/** A checksum with no size: not a base58 checksum. */
struct sizeless_checksum {
    /** Writes nothing. */
    static void compute(std::span<std::uint8_t const> /*payload*/,
                        std::span<std::uint8_t, 4> /*out*/) noexcept {}
};

/** A checksum whose size is no std::size_t: not a base58 checksum. */
struct int_sized_checksum {
    /** The checksum's bytes, of the wrong type. */
    static constexpr int size = 4;

    /** Writes nothing. */
    static void compute(std::span<std::uint8_t const> /*payload*/,
                        std::span<std::uint8_t, 4> /*out*/) noexcept {}
};

static_assert(formats::base58_checksum<test::rotate_xor_checksum>);
static_assert(formats::base58_checksum<formats::no_checksum>);
static_assert(!formats::base58_checksum<throwing_checksum>);
static_assert(!formats::base58_checksum<sizeless_checksum>);
static_assert(!formats::base58_checksum<int_sized_checksum>);
static_assert(codecs::format<test::base58_with_checksum_t>);
static_assert(test::base58_with_checksum_t::name == "base58");
static_assert(test::base58_with_checksum_t::maximum_characters == 143);

using base58_104_t = formats::basic_base58<104, formats::bitcoin_alphabet>;

/** `payload` followed by its checksum. */
std::vector<std::uint8_t> with_checksum(std::span<std::uint8_t const> payload) {
    std::array<std::uint8_t, 4> checksum{};
    test::rotate_xor_checksum::compute(payload, checksum);
    std::vector<std::uint8_t> bytes(payload.begin(), payload.end());
    bytes.insert(bytes.end(), checksum.begin(), checksum.end());
    return bytes;
}

/** The text of a result that holds characters. */
template <class Text>
std::string_view text_of(Text const& held_text) {
    return {held_text.data(), held_text.size()};
}

/** The bytes of a result that holds bytes. */
template <class Bytes>
std::span<std::uint8_t const> bytes_in(Bytes const& held_bytes) {
    return {held_bytes.data(), held_bytes.size()};
}

/** Whether `actual` failed with `expected`. */
template <class Result>
bool failed_with(Result const& actual, codecs::error expected) {
    return !actual.has_value() && actual.error() == expected;
}

/** `text` with its character at `index` replaced by another of Bitcoin's alphabet. */
std::string changed_at(std::string_view text, std::size_t index) {
    std::string changed{text};
    changed[index] = changed[index] == '2' ? '3' : '2';
    return changed;
}

/** Forgets the guards entered so far. */
void reset_guards() {
    test::timing_entries = 0;
    test::timing_all_entries = 0;
    test::timing_first_entry = nullptr;
}

/**
 The spec's "A checksum as the third parameter", public: each payload's text is basic_base58<104>'s
 encoding of the payload and its checksum, decoding back to the payload alone, in every form; an
 empty payload encodes its checksum alone and decodes back to nothing; a changed character is
 checksum_mismatch; "2g", one byte, is invalid_length.
*/
void a_checksum_as_the_third_parameter() {
    std::vector<std::vector<std::uint8_t>> const payloads{
        {},
        {0x00},
        {0x00, 0x00, 0x61},
        {0x80, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d},
        std::vector<std::uint8_t>(100, 0xff),
    };
    for (std::vector<std::uint8_t> const& payload : payloads) {
        auto const encoded = codecs::encode(test::base58_with_checksum, payload);
        auto const plain = codecs::encode(base58_104_t{}, with_checksum(payload));
        BOOST_TEST(encoded.has_value() && plain.has_value() && encoded.value() == plain.value());
        BOOST_TEST_EQ(codecs::encoded_size(test::base58_with_checksum, payload),
                      plain.value().size());
        auto const decoded = codecs::decode(test::base58_with_checksum, encoded.value());
        BOOST_TEST(decoded.has_value() && decoded.value() == payload);
        std::vector<std::uint8_t> buffer(payload.size() + 4, 0x5a);
        auto const written =
            codecs::decode(test::base58_with_checksum, encoded.value(), std::span{buffer});
        BOOST_TEST(written.has_value() && written.value() == payload.size());
        BOOST_TEST(std::ranges::all_of(std::span{buffer}.subspan(payload.size()),
                                       [](std::uint8_t byte) { return byte == 0x5a; }));
        auto const size = codecs::codec<test::base58_with_checksum_t>::decoded_size(
            test::base58_with_checksum, encoded.value());
        BOOST_TEST(size.has_value() && size.value() == payload.size());
        // A changed last character, the number's lowest digit: the bytes keep their count and the
        // checksum no longer matches.
        std::string const changed = changed_at(encoded.value(), encoded.value().size() - 1);
        BOOST_TEST(failed_with(codecs::decode(test::base58_with_checksum, changed),
                               codecs::error::checksum_mismatch));
    }
    // An empty payload is its checksum alone, of a zero state: four zero bytes, "1111".
    BOOST_TEST(codecs::encode(test::base58_with_checksum, std::vector<std::uint8_t>{}).value() ==
               "1111");
    BOOST_TEST(failed_with(codecs::decode(test::base58_with_checksum, std::string_view{"2g"}),
                           codecs::error::invalid_length));
    BOOST_TEST(failed_with(codecs::decode(test::base58_with_checksum, std::string_view{"111"}),
                           codecs::error::invalid_length));
    // A character outside the alphabet wins over the length (B23).
    BOOST_TEST(failed_with(codecs::decode(test::base58_with_checksum, std::string_view{"2l"}),
                           codecs::error::invalid_character));
}

/**
 The bounds of base58_with_checksum: 101 bytes, 144 characters and 143 `z`s, 105 bytes whose
 payload would be 101, are input_too_long; 100 bytes round trip in at most 143 characters.
*/
void the_bounds_with_a_checksum() {
    std::vector<std::uint8_t> const past(101, 0x01);
    BOOST_TEST(failed_with(codecs::encode(test::base58_with_checksum, past),
                           codecs::error::input_too_long));
    BOOST_TEST(failed_with(codecs::decode(test::base58_with_checksum, std::string(144, '2')),
                           codecs::error::input_too_long));
    BOOST_TEST(failed_with(codecs::decode(test::base58_with_checksum, std::string(143, 'z')),
                           codecs::error::input_too_long));
    BOOST_TEST(failed_with(
        codecs::decode(test::base58_with_checksum, std::string(143, 'z'), tokens::secret),
        codecs::error::input_too_long));
    std::vector<std::uint8_t> const most(100, 0xff);
    auto const encoded = codecs::encode(test::base58_with_checksum, most);
    BOOST_TEST(encoded.has_value() && encoded.value().size() <= 143);
    BOOST_TEST(codecs::decode(test::base58_with_checksum, encoded.value()).value() == most);
}

/**
 The spec's "A checksum as the third parameter", secret, and "A base58 checksum of hash's kind": a
 secure::secret<32> payload encodes and decodes through tokens::secret as secret operations, each
 entering one guard of codecs' (the checksum compared inside it), as secure's seam records it, to
 the public operation's text and bytes; a changed character is checksum_mismatch in the secret
 decode; a public operation enters none of codecs'.
*/
void a_secret_payload_with_a_checksum() {
    secure::secret<32> key;
    std::span<std::uint8_t, 32> const writable = key.writable();
    for (std::size_t index = 0; index < writable.size(); ++index) {
        writable[index] = static_cast<std::uint8_t>((index * 29U) + 3U);
    }
    std::vector<std::uint8_t> const payload(key.bytes().begin(), key.bytes().end());
    std::string const expected = codecs::encode(test::base58_with_checksum, payload).value();

    reset_guards();
    auto const encoded = codecs::encode(test::base58_with_checksum, key, tokens::secret);
    BOOST_TEST_EQ(test::timing_entries, 1U);
    BOOST_TEST(encoded.has_value() && text_of(encoded.value()) == expected);

    reset_guards();
    auto const decoded = codecs::decode(test::base58_with_checksum, expected, tokens::secret);
    BOOST_TEST_EQ(test::timing_entries, 1U);
    // The comparison's own guard, secure's, nests inside codecs'.
    BOOST_TEST_GE(test::timing_all_entries, 2U);
    BOOST_TEST(decoded.has_value() && std::ranges::equal(bytes_in(decoded.value()), payload));

    reset_guards();
    auto const typed = codecs::decode<secure::secret<32>>(test::base58_with_checksum, expected);
    BOOST_TEST_EQ(test::timing_entries, 1U);
    BOOST_TEST(typed.has_value() && std::ranges::equal(typed->bytes(), payload));

    reset_guards();
    std::string const changed = changed_at(expected, 7);
    BOOST_TEST(failed_with(codecs::decode(test::base58_with_checksum, changed, tokens::secret),
                           codecs::error::checksum_mismatch));
    BOOST_TEST_EQ(test::timing_entries, 1U);

    // A public operation holds no guard of codecs'.
    reset_guards();
    BOOST_TEST(codecs::decode(test::base58_with_checksum, expected).has_value());
    BOOST_TEST_EQ(test::timing_entries, 0U);
    reset_guards();
    BOOST_TEST(codecs::encode(test::base58_with_checksum, payload).has_value());
    BOOST_TEST_EQ(test::timing_entries, 0U);
}

/**
 The format of the tests' own works with every operation as codecs' own do: the default results in
 place for a size known at compile time, the typed decode into a fixed array, and over, the text of
 the text.
*/
void every_operation_works() {
    std::array<std::uint8_t, 20> const hash{};
    auto const fixed = codecs::encode(test::base58_with_checksum, hash);
    static_assert(std::is_same_v<decltype(fixed), codecs::result<codecs::text<33>> const>);
    BOOST_TEST(fixed.has_value());
    auto const back = codecs::decode<std::array<std::uint8_t, 20>>(test::base58_with_checksum,
                                                                   fixed.value().view());
    BOOST_TEST(back.has_value() && back.value() == hash);
    auto const chain = codecs::over{test::base58_with_checksum, test::base58_with_checksum};
    std::vector<std::uint8_t> const payload{0x01, 0x02, 0x03};
    auto const twice = codecs::encode(chain, payload);
    std::string const inner = codecs::encode(test::base58_with_checksum, payload).value();
    BOOST_TEST(twice.has_value() &&
               twice.value() == codecs::encode(test::base58_with_checksum, inner).value());
    auto const untwice = codecs::decode(chain, twice.value());
    BOOST_TEST(untwice.has_value() && untwice.value() == payload);
}

}  // namespace

int main() {
    a_checksum_as_the_third_parameter();
    the_bounds_with_a_checksum();
    a_secret_payload_with_a_checksum();
    every_operation_works();
    return boost::report_errors();
}
