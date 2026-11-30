// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// bech32 and bech32m, the formats (D13, owner decision 27, the spec's "Format: bech32 and
// bech32m"): BIP-173's and BIP-350's lists, every valid string decoded and encoded back to its
// small letters, or refused with invalid_padding when its data do not regroup into bytes, in
// bytes mode and in words mode, every invalid string refused with the error the table of
// bech32_vectors.hpp maps it to, through the buffer, token, default and typed forms (the parts
// among them); the spec's scenarios "A Nostr public key", "Segwit addresses in words mode", "A
// version as a byte is another text", "A Lightning invoice through a larger instance" (one-shot;
// its stream is bech32_stream_test's) and "A configuration fault wins" (one-shot); the word
// helpers; every error of the format, one input each, and inputs of two faults giving the lowest
// value (B23); every byte value as a character at every place of a text against the plain
// reference of support/bech32_reference.hpp, `char` signed (Review Focus 1), and texts near the
// valid ones; the bounds saturating at SIZE_MAX (Review Focus 2); empty input in every form
// (Review Focus 3: the text of no data is the part, `1` and the checksum; an empty text has no
// part). Input and output must not overlap (Review Focus 4 does not apply). One implementation
// serves both variants and both data modes: every check runs through more than one of them.

#include "support/counting.hpp"

#include "bech32_vectors.hpp"
#include "support/bech32_reference.hpp"
#include "support/samples.hpp"

#include <webcpp/codecs.hpp>
#include <webcpp/codecs/bech32.hpp>
#include <webcpp/codecs/hex.hpp>
#include <webcpp/secure/secret.hpp>

#include <boost/core/lightweight_test.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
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

using bech32_codec = codecs::codec<formats::bech32_t>;
using bech32_words_t =
    formats::basic_bech32<formats::bech32_variant::bech32, 90, formats::bech32_words>;
using lightning_t = formats::basic_bech32<formats::bech32_variant::bech32, 2048>;

constexpr std::size_t size_maximum = std::numeric_limits<std::size_t>::max();

// The formats: templates over the variant, the maximum length and the data (owner decision 27),
// whose call holds a human-readable part and whose words() changes the data mode alone.
static_assert(codecs::format<formats::bech32_t> && codecs::format<formats::bech32m_t>);
static_assert(codecs::format<bech32_words_t> && codecs::format<lightning_t>);
static_assert(
    std::is_same_v<formats::bech32_t, formats::basic_bech32<formats::bech32_variant::bech32>>);
static_assert(
    std::is_same_v<formats::bech32m_t, formats::basic_bech32<formats::bech32_variant::bech32m, 90,
                                                             formats::bech32_bytes>>);
static_assert(formats::bech32_t::name == "bech32" && formats::bech32m_t::name == "bech32m");
static_assert(formats::bech32_t::maximum_length == 90 && lightning_t::maximum_length == 2048);
static_assert(std::is_same_v<formats::bech32_t::data_type, formats::bech32_bytes>);
static_assert(std::is_same_v<decltype(formats::bech32.words()), bech32_words_t>);
static_assert(
    std::is_same_v<decltype(formats::bech32m("bc").words())::data_type, formats::bech32_words>);
static_assert(std::is_same_v<formats::bech32_t::parts_type,
                             formats::bech32_parts<formats::bech32_bytes, 90>>);
static_assert(static_cast<unsigned>(formats::bech32_variant::bech32) == 1U);
static_assert(static_cast<unsigned>(formats::bech32_variant::bech32m) == 2U);
static_assert(std::is_same_v<std::underlying_type_t<formats::bech32_variant>, unsigned char>);
static_assert(formats::bech32.human_readable_part().empty());
static_assert(formats::bech32("bc").human_readable_part() == "bc");
static_assert(formats::bech32("BC").words().human_readable_part() == "BC");
// The part is held in place: the format outlives the string it was configured from.
static_assert(std::is_trivially_copyable_v<formats::bech32_t>);
// The parts hold a text of 83 and the data of the maximum length's longest data, in place.
static_assert(decltype(formats::bech32_t::parts_type{}.human_readable_part)::capacity() == 83);
static_assert(decltype(formats::bech32_t::parts_type{}.data)::capacity() == 51);
static_assert(decltype(bech32_words_t::parts_type{}.data)::capacity() == 82);
static_assert(decltype(lightning_t::parts_type{}.data)::capacity() == 1275);
static_assert(detail::bech32_data_capacity<formats::bech32_bytes>(7) == 0);
static_assert(detail::bech32_data_capacity<formats::bech32_words>(8) == 0);

// Their codec: constant time, one template for every instance, with a configuration to check.
static_assert(bech32_codec::constant_time && codecs::codec<lightning_t>::constant_time);
static_assert(codecs::detail::takes_configuration_fault<formats::bech32_t>);
static_assert(codecs::detail::has_configuration_fault<bech32_words_t>);
static_assert(!codecs::detail::configuration_fault_of(formats::bech32).has_value());
static_assert(!codecs::detail::configuration_fault_of(formats::bech32("bc")).has_value());
static_assert(codecs::detail::configuration_fault_of(formats::bech32("a b")) ==
              codecs::error::invalid_prefix);
static_assert(codecs::detail::configuration_fault_of(formats::bech32m(std::string_view{"\x7f"})) ==
              codecs::error::invalid_prefix);
static_assert(detail::bech32_final_constant(formats::bech32_variant::bech32) == 1U);
static_assert(detail::bech32_final_constant(formats::bech32_variant::bech32m) == 0x2bc830a3U);

// The spec's "A Nostr public key", as constant expressions: 32 bytes are 52 characters, with
// "npub", the separator and the checksum 63.
constexpr std::array<std::uint8_t, 32> nostr_key{};
static_assert(codecs::encoded_size(formats::bech32("npub"), nostr_key) == 63);
// No part, nothing to encode: 0, which every encode refuses with invalid_prefix.
static_assert(codecs::encoded_size(formats::bech32, nostr_key) == 0);
// A part of 84 characters is a fault of the configuration: 0 (B23).
constexpr std::array<char, 84> part_84_characters = [] {
    std::array<char, 84> characters{};
    characters.fill('a');
    return characters;
}();
constexpr std::string_view part_84{part_84_characters.data(), part_84_characters.size()};
static_assert(codecs::encoded_size(formats::bech32(part_84), nostr_key) == 0);
static_assert(codecs::detail::configuration_fault_of(formats::bech32(part_84)) ==
              codecs::error::invalid_prefix);
static_assert(!codecs::detail::configuration_fault_of(formats::bech32(part_84.substr(1))));

// Review Focus 2: the bounds come from the maximum length. A text of data no one-character part's
// text fits in is SIZE_MAX, which the core refuses before it reads the input: 51 bytes are 82
// characters (90 with the shortest part), 52 are 84 (92). Any other is at most the maximum.
static_assert(bech32_codec::max_encoded_size(0) == 90);
static_assert(bech32_codec::max_encoded_size(32) == 90);
static_assert(bech32_codec::max_encoded_size(51) == 90);
static_assert(bech32_codec::max_encoded_size(52) == size_maximum);
static_assert(codecs::codec<bech32_words_t>::max_encoded_size(82) == 90);
static_assert(codecs::codec<bech32_words_t>::max_encoded_size(83) == size_maximum);
static_assert(bech32_codec::max_encoded_size((size_maximum / 8) + 1) == size_maximum);
static_assert(bech32_codec::max_encoded_size(size_maximum) == size_maximum);
static_assert(codecs::codec<bech32_words_t>::max_encoded_size(size_maximum) == size_maximum);
static_assert(codecs::codec<lightning_t>::max_encoded_size(32) == 142);
static_assert(detail::bech32_data_characters((size_maximum / 8) + 1, false) == size_maximum);
static_assert(detail::bech32_text_size(size_maximum, 1, true) == size_maximum);
static_assert(!codecs::detail::input_size_fault(formats::bech32, 51).has_value());
static_assert(codecs::detail::input_size_fault(formats::bech32, 52) ==
              codecs::error::input_too_long);
static_assert(codecs::detail::input_size_fault(formats::bech32m, size_maximum) ==
              codecs::error::input_too_long);
// A text past the maximum is SIZE_MAX, refused before it is read; below the shortest text, 0.
static_assert(bech32_codec::max_decoded_size(0) == 0);
static_assert(bech32_codec::max_decoded_size(8) == 0);
static_assert(bech32_codec::max_decoded_size(45) == 23);
static_assert(bech32_codec::max_decoded_size(90) == 51);
static_assert(bech32_codec::max_decoded_size(91) == size_maximum);
static_assert(bech32_codec::max_decoded_size(size_maximum) == size_maximum);
static_assert(codecs::codec<bech32_words_t>::max_decoded_size(90) == 82);
static_assert(codecs::codec<lightning_t>::max_decoded_size(2048) == 1275);
static_assert(!codecs::detail::text_size_fault(formats::bech32, 90).has_value());
static_assert(codecs::detail::text_size_fault(formats::bech32, 91) ==
              codecs::error::input_too_long);
static_assert(codecs::max_decoded_size(formats::bech32, "a12uel5l") == 0);

// The default results (D9): in place for a size known at compile time, the heap otherwise.
static_assert(std::is_same_v<decltype(codecs::encode(formats::bech32("npub"), nostr_key)),
                             codecs::result<codecs::text<90>>>);
static_assert(std::is_same_v<decltype(codecs::decode(formats::bech32,
                                                     std::declval<codecs::text<90> const&>())),
                             codecs::result<codecs::bytes<51>>>);
static_assert(
    std::is_same_v<decltype(codecs::encode(formats::bech32,
                                           std::declval<std::vector<std::uint8_t> const&>())),
                   codecs::result<std::string>>);
static_assert(std::is_same_v<decltype(codecs::decode(formats::bech32, std::string_view{})),
                             codecs::result<std::vector<std::uint8_t>>>);
static_assert(std::is_same_v<decltype(codecs::decode<formats::bech32_t::parts_type>(
                                 formats::bech32, std::string_view{})),
                             codecs::result<formats::bech32_t::parts_type>>);
static_assert(codecs::decodable<formats::bech32_t::parts_type, formats::bech32_t>);
static_assert(codecs::decodable<bech32_words_t::parts_type, bech32_words_t>);
// The parts of one instance are not another's.
static_assert(!codecs::decodable<formats::bech32_t::parts_type, bech32_words_t>);
static_assert(!codecs::encodable<formats::bech32_t::parts_type, formats::bech32_t>);

// The arithmetic, as constant expressions: a value's character and a character's value.
static_assert(detail::bech32_character(0) == 'q' && detail::bech32_character(31) == 'l');
static_assert(detail::bech32_value('q').value == 0 && detail::bech32_value('L').value == 31);
static_assert(detail::bech32_value('b').invalid_mask != 0);
static_assert(detail::bech32_value('1').invalid_mask != 0);
static_assert(detail::bech32_value(static_cast<char>(0xd1)).invalid_mask != 0);

/** The bytes of a text of hex digits. */
std::vector<std::uint8_t> from_hex(std::string_view digits) {
    return codecs::decode(formats::hex, digits).value();
}

/** The human-readable part of a text: what is before its last `1`. */
std::string_view part_of(std::string_view text) {
    return text.substr(0, text.rfind('1'));
}

/** Whether `Format` is in words mode. */
template <class Format>
constexpr bool is_words = std::is_same_v<typename Format::data_type, formats::bech32_words>;

/** Whether `Format` is bech32m. */
template <class Format>
constexpr bool is_bech32m = Format::name == "bech32m";

/**
 Checks that `format` refuses `text` with `expected` in every form of decode, writing nothing, and
 that the plain reference agrees.
*/
template <class Format>
void expect_refusal(Format const& format, std::string_view text, codecs::error expected) {
    auto const defaulted = codecs::decode(format, text);
    BOOST_TEST(!defaulted.has_value() && defaulted.error() == expected);
    auto const size = codecs::codec<Format>::decoded_size(format, text);
    BOOST_TEST(!size.has_value() && size.error() == expected);
    std::array<std::uint8_t, 96> buffer{};
    buffer.fill(0x5a);
    auto const written = codecs::decode(format, text, std::span{buffer});
    BOOST_TEST(!written.has_value() && written.error() == expected);
    auto const codec_written = codecs::codec<Format>::decode(format, text, std::span{buffer});
    BOOST_TEST(!codec_written.has_value() && codec_written.error() == expected);
    BOOST_TEST(std::ranges::all_of(buffer, [](std::uint8_t byte) { return byte == 0x5a; }));
    std::vector<std::uint8_t> appended{0x5a};
    auto const token = codecs::decode(format, text, tokens::append_to(appended));
    BOOST_TEST(!token.has_value() && token.error() == expected);
    BOOST_TEST(appended == std::vector<std::uint8_t>{0x5a});
    auto const typed = codecs::decode<std::vector<std::uint8_t>>(format, text);
    BOOST_TEST(!typed.has_value() && typed.error() == expected);
    auto const parts = codecs::decode<typename Format::parts_type>(format, text);
    BOOST_TEST(!parts.has_value() && parts.error() == expected);
    auto const reference =
        test::reference_bech32_decode(text, format.human_readable_part(), is_bech32m<Format>,
                                      is_words<Format>, Format::maximum_length);
    if (!BOOST_TEST(reference.fault == std::optional{expected})) {
        std::printf("refused text: %.*s\n", static_cast<int>(text.size()), text.data());
    }
}

/** Checks that `format` decodes `text` to `reference`'s data in the buffer and default forms. */
template <class Format>
void expect_buffer_decodes(Format const& format, std::string_view text,
                           test::bech32_reference_reading const& reference) {
    auto const defaulted = codecs::decode(format, text);
    BOOST_TEST(defaulted.has_value() && defaulted.value() == reference.data);
    auto const size = codecs::codec<Format>::decoded_size(format, text);
    BOOST_TEST(size.has_value() && size.value() == reference.data.size());
    std::array<std::uint8_t, 96> buffer{};
    buffer.fill(0x5a);
    auto const written = codecs::decode(format, text, std::span{buffer});
    BOOST_TEST(written.has_value() && written.value() == reference.data.size());
    BOOST_TEST(std::ranges::equal(std::span{buffer}.first(reference.data.size()), reference.data));
    BOOST_TEST(std::ranges::all_of(std::span{buffer}.subspan(reference.data.size()),
                                   [](std::uint8_t byte) { return byte == 0x5a; }));
    if (!reference.data.empty()) {
        auto const short_buffer =
            codecs::decode(format, text, std::span{buffer}.first(reference.data.size() - 1));
        BOOST_TEST(!short_buffer.has_value() &&
                   short_buffer.error() == codecs::error::output_too_small);
    }
}

/**
 Checks that `format` decodes `text` in every form to the reference's data and part, and that the
 data encode back, under the part read, to the text in small letters.
*/
template <class Format>
void expect_decodes_back(Format const& format, std::string_view text) {
    auto const reference =
        test::reference_bech32_decode(text, format.human_readable_part(), is_bech32m<Format>,
                                      is_words<Format>, Format::maximum_length);
    BOOST_TEST(!reference.fault.has_value());
    expect_buffer_decodes(format, text, reference);
    std::vector<std::uint8_t> appended{0x5a};
    BOOST_TEST(codecs::decode(format, text, tokens::append_to(appended)).has_value());
    BOOST_TEST_EQ(appended.size(), reference.data.size() + 1);
    auto const parts = codecs::decode<typename Format::parts_type>(format, text);
    BOOST_TEST(parts.has_value() && parts->human_readable_part.view() == reference.part &&
               std::ranges::equal(parts->data.view(), reference.data));
    // The data encode back to the small letters, under the part read (pre-flight F8).
    auto const configured = format(parts->human_readable_part.view());
    auto const encoded = codecs::encode(configured, reference.data);
    BOOST_TEST(encoded.has_value() && encoded.value() == test::ascii_lower(text));
    BOOST_TEST_EQ(codecs::encoded_size(configured, reference.data), text.size());
    auto const returned = codecs::encode(configured, reference.data, tokens::return_string);
    BOOST_TEST(returned.has_value() && returned.value() == test::ascii_lower(text));
    auto const fixed = codecs::encode(configured, reference.data, tokens::fixed<90>{});
    BOOST_TEST(fixed.has_value() && fixed.value().view() == test::ascii_lower(text));
    BOOST_TEST(test::reference_bech32_encode(reference.part, reference.data, is_bech32m<Format>,
                                             is_words<Format>) == test::ascii_lower(text));
    // The format of the part read decodes the text too, and another part is refused.
    BOOST_TEST(codecs::decode(configured, text).has_value());
    if (reference.part != "other") {
        BOOST_TEST(codecs::decode(format("other"), text).error() == codecs::error::invalid_prefix);
    }
}

/**
 One valid string of a BIP's list in its variant `format`: over bytes it decodes back, or is
 refused with the table's error; over words it decodes back; in the other variant it fails the
 checksum, unless a lower fault comes first, as the reference says.
*/
template <class Format, class Other>
void expect_valid_string(Format const& format, Other const& other,
                         test::valid_string const& entry) {
    if (entry.bytes_fault) {
        expect_refusal(format, entry.text, *entry.bytes_fault);
    } else {
        expect_decodes_back(format, entry.text);
    }
    expect_decodes_back(format.words(), entry.text);
    // No string is valid in both variants (BIP-350).
    auto const in_other = codecs::decode(other.words(), entry.text);
    BOOST_TEST(!in_other.has_value() && in_other.error() == codecs::error::checksum_mismatch);
    auto const other_reference =
        test::reference_bech32_decode(entry.text, "", is_bech32m<Other>, false);
    BOOST_TEST(other_reference.fault.has_value());
    expect_refusal(other, entry.text, other_reference.fault.value());
}

/**
 The spec's "BIP-173's and BIP-350's lists": every valid string passes the checksum and case
 checks, decodes and encodes back to its small letters, or is invalid_padding over bytes (BIP-350's
 82 `l`); every invalid one is refused with the error the table maps it to, in both data modes.
*/
void bip_lists() {
    for (test::valid_string const& entry : test::bip173_valid_strings) {
        expect_valid_string(formats::bech32, formats::bech32m, entry);
    }
    for (test::valid_string const& entry : test::bip350_valid_strings) {
        expect_valid_string(formats::bech32m, formats::bech32, entry);
    }
    for (test::invalid_string const& entry : test::bip173_invalid_strings) {
        expect_refusal(formats::bech32, entry.text, entry.bytes_error);
        expect_refusal(formats::bech32.words(), entry.text, entry.words_error);
    }
    for (test::invalid_string const& entry : test::bip350_invalid_strings) {
        expect_refusal(formats::bech32m, entry.text, entry.bytes_error);
        expect_refusal(formats::bech32m.words(), entry.text, entry.words_error);
    }
    // A valid string in a format of its part, and of another: either case of the part.
    expect_decodes_back(formats::bech32("abcdef"), "abcdef1qpzry9x8gf2tvdw0s3jn54khce6mua7lmqqqxw");
    expect_decodes_back(formats::bech32("ABCDEF"), "abcdef1qpzry9x8gf2tvdw0s3jn54khce6mua7lmqqqxw");
    expect_decodes_back(formats::bech32m("a"), "A1LQFN3A");
    expect_refusal(formats::bech32("abcde"), "abcdef1qpzry9x8gf2tvdw0s3jn54khce6mua7lmqqqxw",
                   codecs::error::invalid_prefix);
    expect_refusal(formats::bech32("abcdeg"), "abcdef1qpzry9x8gf2tvdw0s3jn54khce6mua7lmqqqxw",
                   codecs::error::invalid_prefix);
}

/**
 The spec's "A Nostr public key": 32 bytes encoded with bech32("npub") are a text of 63
 characters that starts with "npub1" and decodes back with the same format, in every form.
*/
void a_nostr_public_key() {
    std::array<std::uint8_t, 32> const key = test::digest_bytes();
    auto const npub = codecs::encode(formats::bech32("npub"), key);
    BOOST_TEST(npub.has_value() && npub->size() == 63 && npub->view().starts_with("npub1"));
    BOOST_TEST(npub->view() == test::reference_bech32_encode("npub", key, false, false));
    auto const back = codecs::decode(formats::bech32("npub"), npub.value());
    BOOST_TEST(back.has_value() && std::ranges::equal(back->view(), key));
    auto const typed =
        codecs::decode<std::array<std::uint8_t, 32>>(formats::bech32("npub"), npub->view());
    BOOST_TEST(typed.has_value() && typed.value() == key);
    auto const secret_key =
        codecs::decode<webcpp::secure::secret<32>>(formats::bech32("npub"), npub->view());
    BOOST_TEST(secret_key.has_value() && std::ranges::equal(secret_key->bytes(), key));
    auto const short_array =
        codecs::decode<std::array<std::uint8_t, 31>>(formats::bech32("npub"), npub->view());
    BOOST_TEST(!short_array.has_value() && short_array.error() == codecs::error::invalid_length);
    auto const into_bytes = codecs::decode<codecs::bytes<51>>(formats::bech32, npub->view());
    BOOST_TEST(into_bytes.has_value() && std::ranges::equal(into_bytes->view(), key));
    auto const too_small = codecs::decode<codecs::bytes<31>>(formats::bech32, npub->view());
    BOOST_TEST(!too_small.has_value() && too_small.error() == codecs::error::output_too_small);
    // A buffer encode: the exact size, and one less refused with nothing written.
    std::array<char, 64> buffer{};
    buffer.fill('~');
    auto const short_buffer =
        codecs::encode(formats::bech32("npub"), key, std::span{buffer}.first(62));
    BOOST_TEST(!short_buffer.has_value() &&
               short_buffer.error() == codecs::error::output_too_small);
    BOOST_TEST(std::ranges::all_of(buffer, [](char character) { return character == '~'; }));
    auto const written = codecs::encode(formats::bech32("npub"), key, std::span{buffer});
    BOOST_TEST(written.has_value() && written.value() == 63 && buffer[63] == '~');
    BOOST_TEST(std::string_view(buffer.data(), 63) == npub->view());
    // A secret input is a secret operation: its result is a secret_text.
    webcpp::secure::secret<32> secret_input;
    std::ranges::copy(key, secret_input.writable().begin());
    auto const secret_text = codecs::encode(formats::bech32("npub"), secret_input);
    static_assert(
        std::is_same_v<decltype(secret_text), codecs::result<codecs::secret_text<90>> const>);
    BOOST_TEST(secret_text.has_value() && secret_text->view() == npub->view());
}

/**
 The typed decode into the parts with no human-readable part in the format accepts any and gives
 the part and the data, in place, with no allocation counted (R12).
*/
void the_parts_with_no_allocation() {
    std::array<std::uint8_t, 32> const key = test::digest_bytes();
    auto const encoded = codecs::encode(formats::bech32("npub"), key);
    std::string const text{encoded.value().view()};
    bool volatile verdict = false;
    test::expect_no_allocation("decode<parts_type>(formats::bech32, text)", [&] {
        auto const parts = codecs::decode<formats::bech32_t::parts_type>(
            formats::bech32, std::string_view{text.data(), 63});
        auto const words = codecs::decode<bech32_words_t::parts_type>(
            formats::bech32.words(), std::string_view{text.data(), 63});
        verdict = parts.has_value() && parts->human_readable_part.view() == "npub" &&
                  std::ranges::equal(parts->data.view(), key) && words.has_value() &&
                  words->data.size() == 52;
    });
    BOOST_TEST(verdict);
    // Upper case: the part comes in small letters.
    auto const raised = codecs::decode<formats::bech32_t::parts_type>(
        formats::bech32, test::ascii_upper(std::string_view{text.data(), 63}));
    BOOST_TEST(raised.has_value() && raised->human_readable_part.view() == "npub");
    // Two parts compare by content.
    auto const again = codecs::decode<formats::bech32_t::parts_type>(
        formats::bech32, std::string_view{text.data(), 63});
    BOOST_TEST(raised.value() == again.value());
}

/** The version word of a scriptPubKey: `OP_0` is 0, `OP_1` to `OP_16` (0x51 to 0x60) 1 to 16. */
std::uint8_t version_of(std::span<std::uint8_t const> script) {
    return script[0] == 0 ? std::uint8_t{0} : static_cast<std::uint8_t>(script[0] - 0x50U);
}

/**
 One segwit address in words mode, in the variant `format`: the version word and the program's
 words give the address in small letters, and its decode gives the words back, the program through
 bytes_from_words.
*/
template <class Format>
void expect_segwit_address(Format const& format, test::segwit_address const& entry) {
    std::vector<std::uint8_t> const script = from_hex(entry.script);
    std::span<std::uint8_t const> const program = std::span{script}.subspan(2);
    BOOST_TEST_EQ(program.size(), script[1]);
    std::vector<std::uint8_t> words{version_of(script)};
    formats::append_words_from_bytes(words, program);
    std::string const prefix = test::ascii_lower(part_of(entry.address));
    auto const in_words = format(prefix).words();
    auto const encoded = codecs::encode(in_words, words);
    BOOST_TEST(encoded.has_value() && encoded.value() == test::ascii_lower(entry.address));
    auto const decoded = codecs::decode(in_words, entry.address);
    BOOST_TEST(decoded.has_value() && decoded.value() == words);
    std::array<std::uint8_t, 40> program_bytes{};
    auto const regrouped =
        formats::bytes_from_words(std::span{decoded.value()}.subspan(1), std::span{program_bytes});
    BOOST_TEST(regrouped.has_value() && regrouped.value() == program.size());
    BOOST_TEST(std::ranges::equal(std::span{program_bytes}.first(program.size()), program));
}

/**
 The spec's "Segwit addresses in words mode": each valid address of BIP-173 of version 0 with
 bech32, each of BIP-350 with bech32 for version 0 and bech32m above; BIP-173's addresses of
 version 1 and above, written before BIP-350, with bech32 too, since codecs applies none of
 segwit's rules; and a word of 32 refused on encode with invalid_character, nothing written.
*/
void segwit_addresses_in_words_mode() {
    for (test::segwit_address const& entry : test::bip173_segwit_addresses) {
        expect_segwit_address(formats::bech32, entry);
    }
    for (test::segwit_address const& entry : test::bip350_segwit_addresses) {
        if (from_hex(entry.script)[0] == 0) {
            expect_segwit_address(formats::bech32, entry);
        } else {
            expect_segwit_address(formats::bech32m, entry);
        }
    }
    std::vector<std::uint8_t> const bad_words{0, 1, 2, 32, 4};
    std::array<char, 32> buffer{};
    buffer.fill('~');
    auto const refused =
        codecs::encode(formats::bech32("bc").words(), bad_words, std::span{buffer});
    BOOST_TEST(!refused.has_value() && refused.error() == codecs::error::invalid_character);
    BOOST_TEST(std::ranges::all_of(buffer, [](char character) { return character == '~'; }));
    auto const defaulted = codecs::encode(formats::bech32m("bc").words(), bad_words);
    BOOST_TEST(!defaulted.has_value() && defaulted.error() == codecs::error::invalid_character);
    std::vector<std::uint8_t> const top_word{255};
    BOOST_TEST(codecs::encode(formats::bech32("bc").words(), top_word).error() ==
               codecs::error::invalid_character);
    // A word of 31 is the last valid one.
    std::vector<std::uint8_t> const last_word{31};
    BOOST_TEST(codecs::encode(formats::bech32("bc").words(), last_word).has_value());
}

/**
 The spec's "A version as a byte is another text": BIP-350's Taproot address from its program in
 words mode, the word 1 then the program's words, and a different text from the byte 0x01 then the
 program in bytes mode, which decodes back to those 33 bytes and not to the words.
*/
void a_version_as_a_byte_is_another_text() {
    std::string_view const address =
        "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0";
    std::vector<std::uint8_t> const program =
        from_hex("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798");
    std::vector<std::uint8_t> words{1};
    formats::append_words_from_bytes(words, program);
    auto const in_words = codecs::encode(formats::bech32m("bc").words(), words);
    BOOST_TEST(in_words.has_value() && in_words.value() == address);
    std::vector<std::uint8_t> version_byte{0x01};
    version_byte.insert(version_byte.end(), program.begin(), program.end());
    auto const in_bytes = codecs::encode(formats::bech32m("bc"), version_byte);
    BOOST_TEST(in_bytes.has_value() && in_bytes.value() != address);
    BOOST_TEST(in_bytes.value() == test::reference_bech32_encode("bc", version_byte, true, false));
    auto const bytes_back = codecs::decode(formats::bech32m("bc"), in_bytes.value());
    BOOST_TEST(bytes_back.has_value() && bytes_back.value() == version_byte);
    // The address in bytes mode: its 53 words of five bits regroup into 33 bytes that are not the
    // version byte and the program.
    auto const address_bytes = codecs::decode(formats::bech32m("bc"), address);
    BOOST_TEST(address_bytes.has_value() && address_bytes->size() == 33 &&
               address_bytes.value() != version_byte);
}

/**
 The word helpers: append_words_from_bytes is BIP-173's convertbits from 8 to 5 with zero padding;
 bytes_from_words regroups 8 words into 5 bytes, 2 words (2 padding bits, zero) into 1, refuses 3
 words (7 padding bits) and a non-zero padding bit with invalid_padding, a value of 32 with
 invalid_character (the lowest), and an output one byte short with output_too_small, writing
 nothing on an error.
*/
void the_word_helpers() {
    std::vector<std::uint8_t> words;
    std::array<std::uint8_t, 5> const five{0xff, 0x00, 0xa5, 0x5a, 0x01};
    formats::append_words_from_bytes(words, five);
    BOOST_TEST_EQ(words.size(), 8U);
    std::array<std::uint8_t, 5> back{};
    auto const regrouped = formats::bytes_from_words(words, back);
    BOOST_TEST(regrouped.has_value() && regrouped.value() == 5 && back == five);
    std::vector<std::uint8_t> one_byte;
    formats::append_words_from_bytes(one_byte, std::array<std::uint8_t, 1>{0xa7});
    BOOST_TEST((one_byte == std::vector<std::uint8_t>{20, 28}));
    std::array<std::uint8_t, 4> output{};
    output.fill(0x5a);
    auto const from_two = formats::bytes_from_words(one_byte, output);
    BOOST_TEST(from_two.has_value() && from_two.value() == 1 && output[0] == 0xa7 &&
               output[1] == 0x5a);
    auto const untouched = [&] {
        return std::ranges::all_of(output, [](std::uint8_t byte) { return byte == 0x5a; });
    };
    output.fill(0x5a);
    std::array<std::uint8_t, 3> const three_words{1, 2, 0};
    BOOST_TEST(formats::bytes_from_words(three_words, output).error() ==
               codecs::error::invalid_padding);
    std::array<std::uint8_t, 2> const set_padding{20, 29};
    BOOST_TEST(formats::bytes_from_words(set_padding, output).error() ==
               codecs::error::invalid_padding);
    std::array<std::uint8_t, 2> const value_of_32{20, 32};
    BOOST_TEST(formats::bytes_from_words(value_of_32, output).error() ==
               codecs::error::invalid_character);
    // Two faults: the value above 31 comes first.
    std::array<std::uint8_t, 3> const both{32, 2, 1};
    BOOST_TEST(formats::bytes_from_words(both, output).error() == codecs::error::invalid_character);
    BOOST_TEST(formats::bytes_from_words(words, std::span{output}).error() ==
               codecs::error::output_too_small);
    BOOST_TEST(untouched());
    auto const nothing = formats::bytes_from_words({}, std::span<std::uint8_t>{});
    BOOST_TEST(nothing.has_value() && nothing.value() == 0);
    std::vector<std::uint8_t> none;
    formats::append_words_from_bytes(none, std::span<std::uint8_t const>{});
    BOOST_TEST(none.empty());
    // Every length from 0 to 40 bytes goes there and back.
    for (std::size_t size = 0; size <= 40; ++size) {
        std::vector<std::uint8_t> const bytes = test::random_bytes(size);
        std::vector<std::uint8_t> grouped;
        formats::append_words_from_bytes(grouped, bytes);
        BOOST_TEST_EQ(grouped.size(), ((size * 8) + 4) / 5);
        std::vector<std::uint8_t> regrouped_bytes(size);
        auto const count = formats::bytes_from_words(grouped, regrouped_bytes);
        BOOST_TEST(count.has_value() && count.value() == size && regrouped_bytes == bytes);
    }
}

/**
 The spec's "A Lightning invoice through a larger instance", one-shot: BOLT 11's first example
 invoice, 304 characters, decoded by basic_bech32<bech32, 2048>("lnbc").words() to its words, the
 first seven reading the example's timestamp, and by formats::bech32("lnbc").words(), whose 90
 characters it passes, refused with input_too_long in every form.
*/
void a_lightning_invoice_through_a_larger_instance() {
    std::string_view const invoice = test::bolt11_donation_invoice;
    BOOST_TEST_EQ(invoice.size(), 304U);
    auto const lightning = lightning_t{}("lnbc").words();
    auto const words = codecs::decode(lightning, invoice);
    BOOST_TEST(words.has_value() && words->size() == 304 - 5 - 6);
    unsigned long long timestamp = 0;
    for (std::size_t index = 0; index < 7 && words.has_value(); ++index) {
        timestamp = (timestamp * 32) + words.value()[index];
    }
    BOOST_TEST_EQ(timestamp, test::bolt11_donation_timestamp);
    auto const parts = codecs::decode<decltype(lightning)::parts_type>(lightning, invoice);
    BOOST_TEST(parts.has_value() && parts->human_readable_part.view() == "lnbc" &&
               std::ranges::equal(parts->data.view(), words.value()));
    // Encoded back from its words, it is the invoice.
    auto const encoded = codecs::encode(lightning, words.value());
    BOOST_TEST(encoded.has_value() && encoded.value() == invoice);
    // The 90 characters of formats::bech32: input_too_long, before the text is read.
    expect_refusal(formats::bech32("lnbc").words(), invoice, codecs::error::input_too_long);
    expect_refusal(formats::bech32.words(), invoice, codecs::error::input_too_long);
    BOOST_TEST(codecs::encode(formats::bech32("lnbc").words(), words.value()).error() ==
               codecs::error::input_too_long);
}

/**
 Every error of the format, one input each, and inputs of two faults giving the lowest value
 (B23): the data's characters, the data's length, the padding, the checksum, the part (none,
 empty, too long, out of range, another than the format's), mixed case, a text past the maximum.
*/
void every_error_and_the_lowest() {
    constexpr auto character = codecs::error::invalid_character;
    constexpr auto length = codecs::error::invalid_length;
    constexpr auto padding = codecs::error::invalid_padding;
    constexpr auto checksum = codecs::error::checksum_mismatch;
    constexpr auto prefix = codecs::error::invalid_prefix;
    constexpr auto mixed = codecs::error::mixed_case;
    expect_refusal(formats::bech32, "a1b2uel5l", character);
    expect_refusal(formats::bech32, "a1i2uel5l", character);
    expect_refusal(formats::bech32, "a1o2uel5l", character);
    expect_refusal(formats::bech32, "a12uel5", length);
    expect_refusal(formats::bech32, "a1", length);
    // An empty part and no data: the length, the lower value, wins.
    expect_refusal(formats::bech32, "1", length);
    expect_refusal(formats::bech32, "", prefix);
    expect_refusal(formats::bech32, "a12uel5m", checksum);
    expect_refusal(formats::bech32, "b12uel5l", checksum);
    expect_refusal(formats::bech32, "A12uel5l", mixed);
    expect_refusal(formats::bech32, "a12UEL5L", mixed);
    expect_refusal(formats::bech32("b"), "a12uel5l", prefix);
    expect_refusal(formats::bech32("aa"), "a12uel5l", prefix);
    expect_refusal(formats::bech32, std::string(91, 'q'), codecs::error::input_too_long);
    // Over bytes: one word is 5 bits, no byte and more than 4 padding bits; two words are a byte
    // and 2 padding bits, which must be zero. The texts are made with valid checksums.
    std::array<std::uint8_t, 1> const one_word{3};
    std::string const one = test::reference_bech32_encode("a", one_word, false, true);
    expect_refusal(formats::bech32, one, padding);
    expect_decodes_back(formats::bech32.words(), one);
    std::array<std::uint8_t, 2> const set_bit{20, 29};
    std::string const set = test::reference_bech32_encode("a", set_bit, false, true);
    expect_refusal(formats::bech32, set, padding);
    expect_decodes_back(formats::bech32.words(), set);
    // Two faults and more: the lowest value.
    expect_refusal(formats::bech32, "a1b", character);
    expect_refusal(formats::bech32, "A1b2UEL5L", character);
    expect_refusal(formats::bech32("x"), "A12uel5m", checksum);
    expect_refusal(formats::bech32("x"), "A12uel5l", prefix);
    expect_refusal(formats::bech32, "A12uel5", length);
    expect_refusal(formats::bech32, "1qzzfhee", padding);
    expect_refusal(formats::bech32.words(), "1qzzfhee", prefix);
    std::string const set_and_mixed = test::ascii_upper(set.substr(0, 3)) + set.substr(3);
    expect_refusal(formats::bech32, set_and_mixed, padding);
    std::string set_and_checksum = set;
    set_and_checksum.back() = set_and_checksum.back() == 'q' ? 'p' : 'q';
    expect_refusal(formats::bech32, set_and_checksum, padding);
    expect_refusal(formats::bech32.words(), set_and_checksum, checksum);
    // A part of 83 characters is the longest; 84 cannot be one, whatever the text's length.
    std::string const part_83(83, 'a');
    std::string const longest = test::reference_bech32_encode(part_83, {}, false, false);
    BOOST_TEST_EQ(longest.size(), 90U);
    expect_decodes_back(formats::bech32, longest);
    std::string const text_of_84 = test::reference_bech32_encode(part_84, {}, false, false);
    expect_refusal(lightning_t{}, text_of_84, prefix);
}

/**
 The spec's "A configuration fault wins", one-shot: a text with an invalid character and a bad
 checksum, decoded with formats::bech32 configured with a part of 84 characters, is invalid_prefix
 in every form, before any data; so is a part with a character outside 33 to 126. Encoding with no
 part is invalid_prefix too, and its size 0.
*/
void a_configuration_fault_wins() {
    auto const overflowed = formats::bech32(part_84);
    BOOST_TEST(overflowed.human_readable_part().empty());
    for (std::string_view const text : {"x1b4n0q5v", "a12uel5m", "a12uel5l", ""}) {
        BOOST_TEST(codecs::decode(overflowed, text).error() == codecs::error::invalid_prefix);
        std::array<std::uint8_t, 8> buffer{};
        BOOST_TEST(codecs::decode(overflowed, text, std::span{buffer}).error() ==
                   codecs::error::invalid_prefix);
        BOOST_TEST(codecs::decode<formats::bech32_t::parts_type>(overflowed, text).error() ==
                   codecs::error::invalid_prefix);
        BOOST_TEST(codecs::decode(formats::bech32m("a\x7f"), text).error() ==
                   codecs::error::invalid_prefix);
        BOOST_TEST(
            codecs::decode(formats::bech32(std::string_view{"\0", 1}).words(), text).error() ==
            codecs::error::invalid_prefix);
    }
    std::string const too_long(200, 'q');
    BOOST_TEST(codecs::decode(overflowed, too_long).error() == codecs::error::invalid_prefix);
    std::array<std::uint8_t, 4> const bytes{1, 2, 3, 4};
    BOOST_TEST(codecs::encode(overflowed, bytes).error() == codecs::error::invalid_prefix);
    BOOST_TEST(codecs::encode(formats::bech32, bytes).error() == codecs::error::invalid_prefix);
    BOOST_TEST(codecs::encode(formats::bech32m.words(), std::vector<std::uint8_t>{}).error() ==
               codecs::error::invalid_prefix);
    std::array<char, 32> buffer{};
    BOOST_TEST(codecs::encode(formats::bech32, bytes, std::span{buffer}).error() ==
               codecs::error::invalid_prefix);
    BOOST_TEST_EQ(codecs::encoded_size(formats::bech32, bytes), 0U);
    BOOST_TEST_EQ(codecs::encoded_size(overflowed, bytes), 0U);
    // A text past the maximum through a buffer: input_too_long, nothing written.
    std::array<std::uint8_t, 60> const long_input{};
    BOOST_TEST(codecs::encode(formats::bech32("bc"), long_input).error() ==
               codecs::error::input_too_long);
    std::array<std::uint8_t, 51> const fits_short_part{};
    BOOST_TEST(codecs::encode(formats::bech32("a"), fits_short_part).has_value());
    // 51 bytes are 82 characters: 90 with "a", 91 with "ab"; the fixed default result of 90 is
    // not too small, the text too long.
    BOOST_TEST(codecs::encode(formats::bech32("ab"), fits_short_part).error() ==
               codecs::error::input_too_long);
    // Refused for its size: SIZE_MAX, the one rule of every size.
    BOOST_TEST_EQ(codecs::encoded_size(formats::bech32("ab"), fits_short_part),
                  std::numeric_limits<std::size_t>::max());
    std::array<char, 100> wide{};
    wide.fill('~');
    BOOST_TEST(codecs::encode(formats::bech32("ab"), fits_short_part, std::span{wide}).error() ==
               codecs::error::input_too_long);
    BOOST_TEST(std::ranges::all_of(wide, [](char c) { return c == '~'; }));
}

/** The plain reading of `text`, compared with the library's in a configuration. */
template <class Format>
void expect_the_reference_reading(Format const& format, std::string_view text) {
    auto const reference =
        test::reference_bech32_decode(text, format.human_readable_part(), is_bech32m<Format>,
                                      is_words<Format>, Format::maximum_length);
    auto const size = codecs::codec<Format>::decoded_size(format, text);
    std::array<std::uint8_t, 96> buffer{};
    auto const written = codecs::decode(format, text, std::span{buffer});
    if (reference.fault) {
        BOOST_TEST(!size.has_value() && size.error() == *reference.fault);
        BOOST_TEST(!written.has_value() && written.error() == *reference.fault);
        return;
    }
    BOOST_TEST(size.has_value() && size.value() == reference.data.size());
    BOOST_TEST(written.has_value() && written.value() == reference.data.size());
    BOOST_TEST(std::ranges::equal(std::span{buffer}.first(reference.data.size()), reference.data));
}

/** Runs @ref expect_the_reference_reading in each variant and data mode, and with a part. */
void expect_the_reference_reading_everywhere(std::string_view text) {
    expect_the_reference_reading(formats::bech32, text);
    expect_the_reference_reading(formats::bech32.words(), text);
    expect_the_reference_reading(formats::bech32m, text);
    expect_the_reference_reading(formats::bech32("abcdef"), text);
}

/**
 Review Focus 1: each of the 256 byte values as a character, `char` signed, at every place of a
 text: in its human-readable part (where a `1` moves the separator), at the separator, in its data
 and in its checksum, and appended; the verdict and the data equal the plain reference's in each
 variant and mode. NUL, 0x80 to 0xff, the characters one past each range (`/`, `:`, `\@`, `[`,
 the backquote, `{`) and the excluded `1`, `b`, `i` and `o` are among them.
*/
void every_byte_value_as_a_character() {
    for (std::string_view const base : {
             "a12uel5l",
             "abcdef1qpzry9x8gf2tvdw0s3jn54khce6mua7lmqqqxw",
             "?1ezyfcl",
             "abcdef1l7aum6echk45nj3s0wdvt2fg8x9yrzpqzd3ryx",
         }) {
        for (std::size_t place = 0; place <= base.size(); ++place) {
            for (unsigned value = 0; value < 256; ++value) {
                auto const replacement = static_cast<char>(static_cast<unsigned char>(value));
                std::string text{base};
                if (place == base.size()) {
                    text.push_back(replacement);
                } else {
                    text[place] = replacement;
                }
                expect_the_reference_reading_everywhere(text);
            }
        }
    }
    // The arithmetic alone: every byte against the plain table, either case.
    for (unsigned value = 0; value < 256; ++value) {
        auto const character = static_cast<char>(static_cast<unsigned char>(value));
        std::size_t const at = test::bech32_characters.find(test::ascii_lower({&character, 1})[0]);
        detail::bech32_reading const reading = detail::bech32_value(character);
        bool const in_alphabet = at != std::string_view::npos && value != 0;
        BOOST_TEST_EQ(reading.invalid_mask == 0, in_alphabet);
        BOOST_TEST_EQ(reading.value, in_alphabet ? static_cast<std::uint32_t>(at) : 0U);
    }
    for (std::uint32_t value = 0; value < 32; ++value) {
        BOOST_TEST_EQ(detail::bech32_character(value), test::bech32_characters[value]);
    }
}

/**
 Texts near the valid ones, against the plain reference in every configuration: the texts of
 random parts and data in both variants and modes, with up to three characters replaced by any
 byte, a character of the alphabet, a `1` or a case change, and cut or lengthened.
*/
void texts_near_the_valid_ones() {
    // NOLINTNEXTLINE(bugprone-random-generator-seed,cert-msc32-c,cert-msc51-cpp): a fixed seed
    std::mt19937_64 generator{20261127};
    for (int iteration = 0; iteration < 3000; ++iteration) {
        std::string part;
        for (std::size_t size = 1 + (generator() % 6); size > 0; --size) {
            part.push_back(static_cast<char>(33 + (generator() % 94)));
        }
        bool const words = (generator() & 1U) != 0;
        bool const bech32m = (generator() & 1U) != 0;
        std::vector<std::uint8_t> data(generator() % 40);
        for (std::uint8_t& element : data) {
            element = static_cast<std::uint8_t>(generator() & (words ? 31U : 255U));
        }
        std::string text = test::reference_bech32_encode(part, data, bech32m, words);
        if (generator() % 3 == 0) {
            text = test::ascii_upper(text);
        }
        for (std::size_t edits = generator() % 4; edits > 0 && !text.empty(); --edits) {
            std::size_t const at = generator() % text.size();
            switch (generator() % 4) {
                case 0: text[at] = static_cast<char>(generator()); break;
                case 1: text[at] = test::bech32_characters[generator() % 32]; break;
                case 2: text[at] = '1'; break;
                default:
                    text[at] = static_cast<char>(static_cast<unsigned char>(text[at]) ^ 0x20U);
                    break;
            }
        }
        if (generator() % 6 == 0 && !text.empty()) {
            text.resize(text.size() - 1 - (generator() % std::min<std::size_t>(3, text.size())));
        } else if (generator() % 8 == 0) {
            text.append(1 + (generator() % 3), 'q');
        }
        expect_the_reference_reading_everywhere(text);
    }
}

/**
 Review Focus 3, the encodes: no data give the human-readable part, `1` and the checksum, in
 every form, in both variants and modes; the decodes: that text gives no data, and an empty text,
 which has no part, is invalid_prefix in every form.
*/
void empty_input_in_every_form() {
    std::array<std::uint8_t, 0> const nothing{};
    std::string const empty_text = test::reference_bech32_encode("bc", {}, false, false);
    BOOST_TEST_EQ(empty_text.size(), 9U);
    auto const fixed = codecs::encode(formats::bech32("bc"), nothing);
    BOOST_TEST(fixed.has_value() && fixed->view() == empty_text);
    auto const heap = codecs::encode(formats::bech32("bc"), std::vector<std::uint8_t>{});
    BOOST_TEST(heap.has_value() && heap.value() == empty_text);
    auto const words = codecs::encode(formats::bech32("bc").words(), std::string{});
    BOOST_TEST(words.has_value() && words.value() == empty_text);
    auto const in_m = codecs::encode(formats::bech32m("bc"), std::string{});
    BOOST_TEST(in_m.has_value() &&
               in_m.value() == test::reference_bech32_encode("bc", {}, true, false));
    std::array<char, 9> buffer{};
    auto const buffer_written = codecs::encode(formats::bech32("bc"), nothing, std::span{buffer});
    BOOST_TEST(buffer_written.has_value() && buffer_written.value() == 9 &&
               std::string_view(buffer.data(), 9) == empty_text);
    BOOST_TEST(codecs::encode(formats::bech32("bc"), nothing, std::span<char>{}).error() ==
               codecs::error::output_too_small);
    auto const returned = codecs::encode(formats::bech32("bc"), nothing, tokens::return_string);
    BOOST_TEST(returned.has_value() && returned.value() == empty_text);
    auto const secret_empty = codecs::encode(formats::bech32("bc"), nothing, tokens::secret);
    BOOST_TEST(secret_empty.has_value() && secret_empty->view() == empty_text);
    BOOST_TEST_EQ(codecs::encoded_size(formats::bech32("bc"), nothing), 9U);

    auto const decoded = codecs::decode(formats::bech32("bc"), empty_text);
    BOOST_TEST(decoded.has_value() && decoded->empty());
    auto const buffer_decoded =
        codecs::decode(formats::bech32, empty_text, std::span<std::uint8_t>{});
    BOOST_TEST(buffer_decoded.has_value() && buffer_decoded.value() == 0);
    auto const parts = codecs::decode<formats::bech32_t::parts_type>(formats::bech32, empty_text);
    BOOST_TEST(parts.has_value() && parts->human_readable_part.view() == "bc" &&
               parts->data.size() == 0);
    auto const typed_array =
        codecs::decode<std::array<std::uint8_t, 0>>(formats::bech32, empty_text);
    BOOST_TEST(typed_array.has_value());
    expect_refusal(formats::bech32, "", codecs::error::invalid_prefix);
    expect_refusal(formats::bech32m.words(), "", codecs::error::invalid_prefix);
    BOOST_TEST(codecs::decode(formats::bech32, codecs::text<0>{}).error() ==
               codecs::error::invalid_prefix);
    BOOST_TEST_EQ(codecs::max_decoded_size(formats::bech32, std::string_view{}), 0U);
}

/** A run-time instance of another maximum: bech32m of 20 characters, the bounds of its own. */
void another_maximum_length() {
    using short_t = formats::basic_bech32<formats::bech32_variant::bech32m, 20>;
    static_assert(codecs::codec<short_t>::max_encoded_size(7) == 20);
    static_assert(codecs::codec<short_t>::max_encoded_size(8) == size_maximum);
    std::array<std::uint8_t, 7> const seven{1, 2, 3, 4, 5, 6, 7};
    auto const text = codecs::encode(short_t{}("a"), seven);
    BOOST_TEST(text.has_value() && text->size() == 20);
    BOOST_TEST(codecs::encode(short_t{}("ab"), seven).error() == codecs::error::input_too_long);
    auto const back = codecs::decode(short_t{}, text.value());
    BOOST_TEST(back.has_value() && std::ranges::equal(back->view(), seven));
    std::string const longer = test::reference_bech32_encode("abc", seven, true, false);
    BOOST_TEST(codecs::decode(short_t{}, longer).error() == codecs::error::input_too_long);
    BOOST_TEST(codecs::decode(formats::bech32m, longer).has_value());
}

/**
 bech32_parts is public: a secret payload, a Nostr nsec, goes to a secret type with the
 human-readable part in the format, or through the secret stream decoder, which gives the part it
 read.
*/
void a_secret_key_into_a_secret_type() {
    std::array<std::uint8_t, 32> key{};
    for (std::size_t index = 0; index < key.size(); ++index) {
        key[index] = static_cast<std::uint8_t>((index * 37U) + 5U);
    }
    auto const nsec = codecs::encode(formats::bech32("nsec"), key);
    BOOST_TEST(nsec.has_value());
    auto const secret =
        codecs::decode<codecs::secret_bytes<32>>(formats::bech32("nsec"), nsec->view());
    BOOST_TEST(secret.has_value() && std::ranges::equal(secret->view(), key));
    BOOST_TEST(
        codecs::decode<codecs::secret_bytes<32>>(formats::bech32("npub"), nsec->view()).error() ==
        codecs::error::invalid_prefix);
    auto decoder = codecs::decoder(formats::bech32, codecs::secret_operation);
    auto const characters = nsec->view();
    BOOST_TEST(decoder.send(std::span{characters.data(), characters.size()}).has_value());
    BOOST_TEST(decoder.flush().has_value());
    std::array<std::uint8_t, 32> received{};
    auto const step = decoder.receive(received);
    BOOST_TEST(step.has_value() && step->count == 32);
    BOOST_TEST(received == key);
    BOOST_TEST(decoder.human_readable_part() == "nsec");
}

}  // namespace

int main() {
    bip_lists();
    a_secret_key_into_a_secret_type();
    a_nostr_public_key();
    the_parts_with_no_allocation();
    segwit_addresses_in_words_mode();
    a_version_as_a_byte_is_another_text();
    the_word_helpers();
    a_lightning_invoice_through_a_larger_instance();
    every_error_and_the_lowest();
    a_configuration_fault_wins();
    every_byte_value_as_a_character();
    texts_near_the_valid_ones();
    empty_input_in_every_form();
    another_maximum_length();
    return boost::report_errors();
}
