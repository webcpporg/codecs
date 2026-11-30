// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The armor, RFC 7468's strict textual encoding (D13, the spec's "Format: armor (RFC 7468)"):
// RFC 7468's examples and OpenSSL's PEM files of test/data/armor/, read at run time on every lane
// (support/armor_files.hpp), each decoded with the format configured with its label and with none,
// to its DER, through the buffer, token, default and typed forms (its parts among them), and
// encoded back to its text byte for byte; the spec's scenario "RFC 7468's examples and the wrong
// label"; lines ended by a carriage return and a line feed, and no final line ending; every error
// of the format, one input each (explanatory text before the BEGIN line and after the END line, an
// RFC 1421 header, a space in a line, a 65-character line, a short line before the last, an END
// label under another BEGIN label among them), and inputs of two faults giving the format's order
// (the boundaries, the lines, then base64's lowest value, B23); a configuration fault first; every
// byte value as a character at every place of a text against the plain reference of
// support/armor_reference.hpp, `char` signed (Review Focus 1); random armors against the
// reference; empty input in every form (Review Focus 3: the armor of no bytes is the two boundary
// lines); the bounds saturating at SIZE_MAX (Review Focus 2); over{armor("PUBLIC KEY"), hex}.
// Input and output must not overlap (Review Focus 4 does not apply).

#include "support/counting.hpp"

#include "support/armor_files.hpp"
#include "support/armor_reference.hpp"
#include "support/samples.hpp"

#include <webcpp/codecs.hpp>
#include <webcpp/codecs/armor.hpp>
#include <webcpp/codecs/hex.hpp>
#include <webcpp/secure/secret.hpp>

#include <boost/core/lightweight_test.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <limits>
#include <optional>
#include <random>
#include <span>
#include <string>
#include <string_view>
#include <type_traits>
#include <vector>

namespace {

namespace codecs = webcpp::codecs;
namespace detail = webcpp::codecs::detail;
namespace formats = webcpp::codecs::formats;
namespace test = webcpp::codecs::test;
namespace tokens = webcpp::codecs::tokens;

using armor_codec = codecs::codec<formats::armor_t>;

constexpr std::size_t size_maximum = std::numeric_limits<std::size_t>::max();

// The format: a label held in place, configured by a call; with none it decodes any.
static_assert(codecs::format<formats::armor_t>);
static_assert(formats::armor_t::name == "armor");
static_assert(std::is_trivially_copyable_v<formats::armor_t>);
static_assert(formats::armor.label().empty());
static_assert(formats::armor("PUBLIC KEY").label() == "PUBLIC KEY");
static_assert(std::is_same_v<decltype(formats::armor("X")), formats::armor_t>);

// Its codec: constant time, with a configuration to check (B23): a label over 64 characters or
// outside RFC 7468's grammar.
static_assert(armor_codec::constant_time);
static_assert(codecs::detail::has_configuration_fault<formats::armor_t>);
static_assert(!codecs::detail::configuration_fault_of(formats::armor).has_value());
static_assert(!codecs::detail::configuration_fault_of(formats::armor("PUBLIC KEY")).has_value());
static_assert(!codecs::detail::configuration_fault_of(formats::armor("X.509 A-B C")).has_value());
constexpr std::array<char, 65> label_65_characters = [] {
    std::array<char, 65> characters{};
    characters.fill('A');
    return characters;
}();
constexpr std::string_view label_65{label_65_characters.data(), label_65_characters.size()};
static_assert(!codecs::detail::configuration_fault_of(formats::armor(label_65.substr(1))));
static_assert(codecs::detail::configuration_fault_of(formats::armor(label_65)) ==
              codecs::error::invalid_prefix);
// An overflowed label holds nothing: its accessor is empty, and the fault is the configuration's.
static_assert(formats::armor(label_65).label().empty());
static_assert(codecs::detail::configuration_fault_of(formats::armor("A--B")) ==
              codecs::error::invalid_prefix);
static_assert(codecs::detail::configuration_fault_of(formats::armor("A  B")) ==
              codecs::error::invalid_prefix);
static_assert(codecs::detail::configuration_fault_of(formats::armor(" A")) ==
              codecs::error::invalid_prefix);
static_assert(codecs::detail::configuration_fault_of(formats::armor("A-")) ==
              codecs::error::invalid_prefix);
static_assert(codecs::detail::configuration_fault_of(formats::armor("A\tB")) ==
              codecs::error::invalid_prefix);
static_assert(codecs::detail::configuration_fault_of(formats::armor(std::string_view{"\x7f"})) ==
              codecs::error::invalid_prefix);
static_assert(detail::armor_label_is_valid("A") && detail::armor_label_is_valid("A-B C!~"));
static_assert(!detail::armor_label_is_valid("") && !detail::armor_label_is_valid("-A") &&
              !detail::armor_label_is_valid("A -B"));

// The sizes: "-----BEGIN PUBLIC KEY-----\n" is 27 characters, "-----END PUBLIC KEY-----\n" 25,
// and the 124 symbols of 91 bytes two lines, each with its line feed.
constexpr std::array<std::uint8_t, 91> spki_size_bytes{};
static_assert(codecs::encoded_size(formats::armor("PUBLIC KEY"), std::span<std::uint8_t const>{}) ==
              52);
static_assert(codecs::encoded_size(formats::armor("PUBLIC KEY"), spki_size_bytes) == 178);
// No label, nothing to encode: 0, which every encode refuses with invalid_prefix; a configuration
// fault is 0 too (B23).
static_assert(codecs::encoded_size(formats::armor, spki_size_bytes) == 0);
static_assert(codecs::encoded_size(formats::armor(label_65), spki_size_bytes) == 0);
// The bound counts the longest label: 160 characters of boundaries.
static_assert(armor_codec::max_encoded_size(0) == 160);
static_assert(armor_codec::max_encoded_size(1) == 165);
static_assert(armor_codec::max_encoded_size(48) == 225);
static_assert(armor_codec::max_encoded_size(49) == 230);
static_assert(armor_codec::max_encoded_size(91) == 286);

// Review Focus 2: the bound saturates at SIZE_MAX where base64's does, and past it where the line
// feeds and the boundaries no longer fit, near SIZE_MAX / 65 * 48 bytes (65 characters a line of 48
// bytes); the core then refuses the input before reading it.
/** The most bytes whose armor's bound fits in `std::size_t`, by bisection. */
constexpr std::size_t largest_bounded_input() {
    std::size_t low = 0;
    std::size_t high = size_maximum;
    while (high - low > 1) {
        std::size_t const middle = low + ((high - low) / 2);
        if (armor_codec::max_encoded_size(middle) == size_maximum) {
            high = middle;
        } else {
            low = middle;
        }
    }
    return low;
}

constexpr std::size_t bounded = largest_bounded_input();
static_assert(armor_codec::max_encoded_size(bounded) < size_maximum);
static_assert(armor_codec::max_encoded_size(bounded + 1) == size_maximum);
static_assert(armor_codec::max_encoded_size(size_maximum) == size_maximum);
static_assert(bounded > (size_maximum / 65 * 48) - 1024 &&
              bounded < (size_maximum / 65 * 48) + 1024);
static_assert(armor_codec::max_encoded_size(bounded) > size_maximum - 256);
static_assert(!codecs::detail::input_size_fault(formats::armor("A"), bounded).has_value());
static_assert(codecs::detail::input_size_fault(formats::armor("A"), bounded + 1) ==
              codecs::error::input_too_long);
static_assert(armor_codec::max_decoded_size(0) == 0);
static_assert(armor_codec::max_decoded_size(52) == 39);
static_assert(armor_codec::max_decoded_size(size_maximum) == (size_maximum / 4 * 3) + 2);

// The default results (D9): in place for a size known at compile time, the heap otherwise; the
// parts decode only.
static_assert(
    std::is_same_v<decltype(codecs::encode(formats::armor("A"), std::array<std::uint8_t, 48>{})),
                   codecs::result<codecs::text<225>>>);
static_assert(std::is_same_v<decltype(codecs::decode(formats::armor,
                                                     std::declval<codecs::text<225> const&>())),
                             codecs::result<codecs::bytes<168>>>);
static_assert(std::is_same_v<decltype(codecs::decode(formats::armor, std::string_view{})),
                             codecs::result<std::vector<std::uint8_t>>>);
static_assert(std::is_same_v<decltype(codecs::decode<formats::armor_parts>(formats::armor,
                                                                           std::string_view{})),
                             codecs::result<formats::armor_parts>>);
static_assert(codecs::decodable<formats::armor_parts, formats::armor_t>);
static_assert(!codecs::encodable<formats::armor_parts, formats::armor_t>);
static_assert(decltype(formats::armor_parts{}.label)::capacity() == 64);

/** `text` with every line feed after a carriage return. */
std::string with_carriage_returns(std::string_view text) {
    std::string lines;
    for (char const character : text) {
        if (character == '\n') {
            lines += '\r';
        }
        lines += character;
    }
    return lines;
}

/** `text` with `inserted` at `place`. */
std::string inserted_at(std::string_view text, std::size_t place, std::string_view inserted) {
    std::string changed{text};
    changed.insert(place, inserted);
    return changed;
}

/**
 Checks that `format` refuses `text` with `expected` in every form of decode, writing nothing, and,
 unless `configured_fault`, that the plain reference agrees.
*/
void expect_refusal(formats::armor_t const& format, std::string_view text, codecs::error expected,
                    bool configured_fault = false) {
    auto const defaulted = codecs::decode(format, text);
    BOOST_TEST(!defaulted.has_value() && defaulted.error() == expected);
    if (!configured_fault) {
        auto const size = armor_codec::decoded_size(format, text);
        BOOST_TEST(!size.has_value() && size.error() == expected);
        std::array<std::uint8_t, 128> codec_buffer{};
        auto const codec_written = armor_codec::decode(format, text, std::span{codec_buffer});
        BOOST_TEST(!codec_written.has_value() && codec_written.error() == expected);
    }
    std::array<std::uint8_t, 128> buffer{};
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
    auto const parts = codecs::decode<formats::armor_parts>(format, text);
    BOOST_TEST(!parts.has_value() && parts.error() == expected);
    if (!configured_fault) {
        auto const reference = test::reference_armor_decode(text, format.label());
        if (!BOOST_TEST(reference.fault == std::optional{expected})) {
            std::printf("refused text: [%.*s]\n", static_cast<int>(text.size()), text.data());
        }
    }
}

/**
 Checks that `format` decodes `text` to `expected` in the buffer, token, default and typed forms,
 its parts giving `label`, and that the reference agrees.
*/
void expect_decodes(formats::armor_t const& format, std::string_view text,
                    std::span<std::uint8_t const> expected, std::string_view label) {
    auto const defaulted = codecs::decode(format, text);
    if (!BOOST_TEST(defaulted.has_value() && std::ranges::equal(defaulted.value(), expected))) {
        std::printf("not decoded: [%.*s]\n", static_cast<int>(text.size()), text.data());
        return;
    }
    auto const size = armor_codec::decoded_size(format, text);
    BOOST_TEST(size.has_value() && size.value() == expected.size());
    BOOST_TEST(codecs::max_decoded_size(format, text) >= expected.size());
    std::vector<std::uint8_t> buffer(expected.size() + 1, 0x5a);
    auto const written = codecs::decode(format, text, std::span{buffer});
    BOOST_TEST(written.has_value() && written.value() == expected.size());
    BOOST_TEST(std::ranges::equal(std::span{buffer}.first(expected.size()), expected));
    BOOST_TEST_EQ(buffer.back(), 0x5a);
    if (!expected.empty()) {
        auto const short_buffer =
            codecs::decode(format, text, std::span{buffer}.first(expected.size() - 1));
        BOOST_TEST(!short_buffer.has_value() &&
                   short_buffer.error() == codecs::error::output_too_small);
    }
    std::vector<std::uint8_t> appended{0x5a};
    BOOST_TEST(codecs::decode(format, text, tokens::append_to(appended)).has_value());
    BOOST_TEST_EQ(appended.size(), expected.size() + 1);
    auto const typed = codecs::decode<std::string>(format, text);
    BOOST_TEST(typed.has_value() && typed->size() == expected.size());
    auto const parts = codecs::decode<formats::armor_parts>(format, text);
    BOOST_TEST(parts.has_value() && parts->label.view() == label &&
               std::ranges::equal(parts->data, expected));
    auto const reference = test::reference_armor_decode(text, format.label());
    BOOST_TEST(!reference.fault.has_value() && reference.label == label &&
               std::ranges::equal(reference.bytes, expected));
}

/**
 Checks that `bytes` encode under `label` to `text` in every form of encode, and that the
 reference writes the same text.
*/
void expect_encodes(std::string_view label, std::span<std::uint8_t const> bytes,
                    std::string_view text) {
    auto const format = formats::armor(label);
    auto const encoded =
        codecs::encode(format, std::vector<std::uint8_t>(bytes.begin(), bytes.end()));
    BOOST_TEST(encoded.has_value() && encoded.value() == text);
    BOOST_TEST_EQ(codecs::encoded_size(format, bytes), text.size());
    std::vector<char> buffer(text.size() + 1, '~');
    auto const written = codecs::encode(format, bytes, std::span{buffer});
    BOOST_TEST(written.has_value() && written.value() == text.size());
    BOOST_TEST(std::string_view(buffer.data(), text.size()) == text && buffer.back() == '~');
    auto const short_buffer =
        codecs::encode(format, bytes, std::span{buffer}.first(text.size() - 1));
    BOOST_TEST(!short_buffer.has_value() &&
               short_buffer.error() == codecs::error::output_too_small);
    auto const returned = codecs::encode(format, bytes, tokens::return_string);
    BOOST_TEST(returned.has_value() && returned.value() == text);
    std::string appended{"x"};
    BOOST_TEST(codecs::encode(format, bytes, tokens::append_to(appended)).has_value());
    BOOST_TEST(appended == "x" + std::string{text});
    BOOST_TEST(test::reference_armor_encode(label, bytes) == text);
}

/**
 The vector of the file called `name`; the process stops with a failure when there is none, so a
 renamed file is not a silent pass.
*/
test::armor_vector const& named_vector(std::vector<test::armor_vector> const& vectors,
                                       std::string_view name) {
    auto const found = std::ranges::find_if(
        vectors, [&](test::armor_vector const& vector) { return vector.file.name == name; });
    if (found == vectors.end()) {
        std::printf("no armor vector named %.*s\n", static_cast<int>(name.size()), name.data());
        std::abort();
    }
    return *found;
}

/**
 The spec's "RFC 7468's examples and the wrong label", and "OpenSSL's PEM" on OpenSSL's files:
 every file of test/data/armor/ decodes, with the format of its label and with none, to its DER in
 every form and encodes back to its text, byte for byte; the certificate with armor("PUBLIC KEY")
 is invalid_prefix, and Figure 7, explanatory text before the BEGIN line, is refused.
*/
void rfc7468_examples_and_openssl_files() {
    std::vector<test::armor_vector> const vectors = test::read_armor_vectors();
    BOOST_TEST_EQ(vectors.size(), test::armor_files.size());
    for (test::armor_vector const& vector : vectors) {
        expect_decodes(formats::armor(vector.file.label), vector.text, vector.der,
                       vector.file.label);
        expect_decodes(formats::armor, vector.text, vector.der, vector.file.label);
        expect_encodes(vector.file.label, vector.der, vector.text);
        if (vector.file.label != "PUBLIC KEY") {
            expect_refusal(formats::armor("PUBLIC KEY"), vector.text,
                           codecs::error::invalid_prefix);
        }
        // A secret result and a typed decode into a secure type of the DER's size.
        auto const secret = codecs::decode(formats::armor, vector.text, tokens::secret);
        BOOST_TEST(secret.has_value() && std::ranges::equal(secret->view(), vector.der));
    }
    // OpenSSL's x509 writes Figure 6 again, byte for byte, and its P-256 key is 91 bytes, 178
    // characters.
    test::armor_vector const& certificate = named_vector(vectors, "rfc7468-figure-06-certificate");
    test::armor_vector const& openssl_certificate =
        named_vector(vectors, "openssl-x509-certificate");
    test::armor_vector const& openssl_key = named_vector(vectors, "openssl-p256-spki");
    BOOST_TEST(certificate.text == openssl_certificate.text);
    BOOST_TEST_EQ(openssl_key.der.size(), 91U);
    BOOST_TEST_EQ(openssl_key.text.size(), 178U);
    auto const key =
        codecs::decode<webcpp::secure::secret<91>>(formats::armor("PUBLIC KEY"), openssl_key.text);
    BOOST_TEST(key.has_value() && std::ranges::equal(key->bytes(), openssl_key.der));
    // The spec's scenario: the certificate example with armor("PUBLIC KEY").
    expect_refusal(formats::armor("PUBLIC KEY"), certificate.text, codecs::error::invalid_prefix);
    auto const explanatory =
        test::read_armor_data(std::string{test::armor_explanatory_file} + ".pem");
    BOOST_TEST(explanatory.has_value());
    if (explanatory) {
        BOOST_TEST(explanatory->starts_with("Subject: CN=Atlantis\n"));
        expect_refusal(formats::armor, *explanatory, codecs::error::invalid_prefix);
        expect_refusal(formats::armor("CERTIFICATE"), *explanatory, codecs::error::invalid_prefix);
        // From its BEGIN line on, it is a strict certificate.
        std::size_t const begin = explanatory->find("-----BEGIN");
        auto const strict = codecs::decode(formats::armor("CERTIFICATE"),
                                           std::string_view{*explanatory}.substr(begin));
        BOOST_TEST(strict.has_value());
    }
}

/**
 Lines ended by a carriage return and a line feed, each or some, and no final line ending, with or
 without a carriage return before it: the same bytes (B26).
*/
void the_line_endings() {
    std::vector<std::uint8_t> const bytes = test::random_bytes(100);
    std::string const text = test::reference_armor_encode("PUBLIC KEY", bytes);
    std::string const crlf = with_carriage_returns(text);
    auto const format = formats::armor("PUBLIC KEY");
    expect_decodes(format, crlf, bytes, "PUBLIC KEY");
    expect_decodes(format, std::string_view{text}.substr(0, text.size() - 1), bytes, "PUBLIC KEY");
    expect_decodes(format, std::string_view{crlf}.substr(0, crlf.size() - 2), bytes, "PUBLIC KEY");
    // A carriage return on the BEGIN line, on one line of the payload, on the END line alone.
    std::size_t const first_line = text.find('\n');
    expect_decodes(format, inserted_at(text, first_line, "\r"), bytes, "PUBLIC KEY");
    expect_decodes(format, inserted_at(text, first_line + 65, "\r"), bytes, "PUBLIC KEY");
    expect_decodes(format, inserted_at(text, text.size() - 1, "\r"), bytes, "PUBLIC KEY");
    // The last line of the payload ended by a carriage return and a line feed, the others not.
    std::size_t const end_line = text.rfind("-----END");
    expect_decodes(format, inserted_at(text, end_line - 1, "\r"), bytes, "PUBLIC KEY");
    // A carriage return with no line feed after it is no line ending.
    expect_refusal(format, std::string_view{crlf}.substr(0, crlf.size() - 1),
                   codecs::error::invalid_prefix);
}

/**
 Every error of the format, one input each, and inputs of two faults: the boundaries' first, then
 the lines', then base64's lowest value (B23); a configuration fault before them all.
*/
void every_error_and_the_order() {
    constexpr auto prefix = codecs::error::invalid_prefix;
    constexpr auto length = codecs::error::invalid_length;
    constexpr auto character = codecs::error::invalid_character;
    constexpr auto padding = codecs::error::invalid_padding;
    std::vector<std::uint8_t> const bytes = test::random_bytes(100);
    std::string const text = test::reference_armor_encode("PUBLIC KEY", bytes);
    auto const format = formats::armor("PUBLIC KEY");
    std::size_t const payload = text.find('\n') + 1;
    std::size_t const end_line = text.rfind("-----END");
    // The boundaries.
    expect_refusal(format, "", prefix);
    expect_refusal(formats::armor, "", prefix);
    expect_refusal(format, text.substr(0, payload), prefix);
    expect_refusal(format, text.substr(0, payload - 1), prefix);
    expect_refusal(format, text.substr(0, end_line), prefix);
    expect_refusal(format, text.substr(payload), prefix);
    expect_refusal(format, "-----BEGIN PUBLIC KEY----\n" + text.substr(payload), prefix);
    expect_refusal(format, "-----begin PUBLIC KEY-----\n" + text.substr(payload), prefix);
    expect_refusal(format, "-----BEGIN  PUBLIC KEY-----\n" + text.substr(payload), prefix);
    expect_refusal(format, "-----BEGIN PUBLIC KEY----- \n" + text.substr(payload), prefix);
    expect_refusal(formats::armor("PRIVATE KEY"), text, prefix);
    // The spec's END label under another BEGIN label.
    expect_refusal(format, text.substr(0, end_line) + "-----END PRIVATE KEY-----\n", prefix);
    expect_refusal(formats::armor, text.substr(0, end_line) + "-----END PRIVATE KEY-----\n",
                   prefix);
    expect_refusal(format, text.substr(0, end_line) + "-----END PUBLIC KEY----\n", prefix);
    expect_refusal(format, text.substr(0, end_line) + "-----END PUBLIC KEY-----X\n", prefix);
    // Labels outside the grammar, or empty, in the text of a format with none.
    std::string const no_label = test::reference_armor_encode("", bytes);
    expect_refusal(formats::armor, no_label, prefix);
    expect_refusal(formats::armor, test::reference_armor_encode("A--B", bytes), prefix);
    expect_refusal(formats::armor, test::reference_armor_encode(" A", bytes), prefix);
    expect_refusal(formats::armor, test::reference_armor_encode(label_65, bytes), prefix);
    expect_decodes(formats::armor, test::reference_armor_encode(label_65.substr(1), bytes), bytes,
                   label_65.substr(1));
    // Explanatory text before the BEGIN line and after the END line; lines after the END line.
    expect_refusal(format, "Subject: CN=Atlantis\n" + text, prefix);
    expect_refusal(format, text + "Subject: CN=Atlantis\n", prefix);
    expect_refusal(format, text + "\n", prefix);
    expect_refusal(format, text + " ", prefix);
    // Two armors: the first's END and the second's BEGIN line are short lines of the payload.
    expect_refusal(format, text + text, length);
    // The lines: 65 characters, a short line before the last, an empty line, an RFC 1421 header,
    // a space added to a line, the last line of 65.
    std::string const long_text =
        test::reference_armor_encode("PUBLIC KEY", test::random_bytes(200));
    std::size_t const long_payload = long_text.find('\n') + 1;
    expect_refusal(format, inserted_at(long_text, long_payload + 10, "A"), length);
    expect_refusal(format, inserted_at(long_text, long_payload + 64, "AAAA"), length);
    expect_refusal(format, inserted_at(long_text, long_payload + 10, "\n"), length);
    expect_refusal(format, inserted_at(long_text, long_payload + 10, "\r\n"), length);
    expect_refusal(format, inserted_at(long_text, long_payload + 65, "\n"), length);
    expect_refusal(format, inserted_at(long_text, long_payload, "\n"), length);
    expect_refusal(format, inserted_at(text, end_line, "\n"), length);
    expect_refusal(format, inserted_at(text, end_line - 1, "A"), length);
    expect_refusal(
        format,
        inserted_at(text, payload, "Proc-Type: 4,ENCRYPTED\nDEK-Info: DES-EDE3-CBC,F8B1C1E5\n\n"),
        length);
    expect_refusal(format, inserted_at(long_text, long_payload + 30, " "), length);
    expect_refusal(format, inserted_at(long_text, long_payload + 30, "\t"), length);
    // A line feed after a carriage return among the symbols: a line of 63, then the line ending.
    std::string short_crlf = long_text;
    short_crlf[long_payload + 63] = '\r';
    expect_refusal(format, short_crlf, length);
    // A space, a tab or a carriage return in place of a symbol: base64's invalid_character.
    for (char const replacement : {' ', '\t', '\r', '*', '-', ':', '\0', static_cast<char>(0xc1)}) {
        std::string replaced = long_text;
        replaced[long_payload + 30] = replacement;
        expect_refusal(format, replaced, character);
    }
    // base64's own: a count of symbols that is no multiple of 4, `=` out of place, trailing bits.
    auto const one_line = [](std::string_view symbols) {
        return "-----BEGIN A-----\n" + std::string{symbols} + "\n-----END A-----\n";
    };
    expect_refusal(formats::armor("A"), one_line("Zm9vY"), length);
    expect_refusal(formats::armor("A"), one_line("Zm9"), length);
    expect_refusal(formats::armor("A"), one_line("Zh=="), padding);
    expect_refusal(formats::armor("A"), one_line("Zg==Zg=="), padding);
    expect_decodes(formats::armor("A"), one_line("Zm9vYmFy"), test::bytes_of("foobar"), "A");
    // Two faults: the boundaries before the lines, the lines before base64, base64's lowest.
    std::string bad_symbol = long_text;
    bad_symbol[long_payload + 5] = '*';
    expect_refusal(formats::armor("PRIVATE KEY"), inserted_at(long_text, long_payload + 10, "A"),
                   prefix);
    expect_refusal(format, inserted_at(bad_symbol, long_payload + 64, "A"), length);
    expect_refusal(format, "Subject: x\n" + bad_symbol, prefix);
    expect_refusal(formats::armor("A"), one_line("Zh=*"), character);
    expect_refusal(formats::armor("A"), one_line("Zh="), length);
    expect_refusal(formats::armor("A"), one_line("Zg==Zh="), length);
    // A configuration fault before them all (B23), in every form.
    expect_refusal(formats::armor(label_65), bad_symbol, prefix, true);
    expect_refusal(formats::armor("A--B"), "", prefix, true);
    expect_refusal(formats::armor("A--B"), test::reference_armor_encode("A--B", bytes), prefix,
                   true);
}

/**
 Encode refuses a format with no label and a configuration fault with invalid_prefix, in every
 form, writing nothing; its size is 0.
*/
void encode_with_no_label() {
    std::vector<std::uint8_t> const bytes = test::random_bytes(10);
    for (formats::armor_t const& format :
         {formats::armor, formats::armor(label_65), formats::armor("A--B")}) {
        auto const defaulted = codecs::encode(format, bytes);
        BOOST_TEST(!defaulted.has_value() && defaulted.error() == codecs::error::invalid_prefix);
        std::array<char, 256> buffer{};
        buffer.fill('~');
        auto const written = codecs::encode(format, bytes, std::span{buffer});
        BOOST_TEST(!written.has_value() && written.error() == codecs::error::invalid_prefix);
        BOOST_TEST(std::ranges::all_of(buffer, [](char character) { return character == '~'; }));
        std::string appended{"x"};
        auto const token = codecs::encode(format, bytes, tokens::append_to(appended));
        BOOST_TEST(!token.has_value() && token.error() == codecs::error::invalid_prefix);
        BOOST_TEST(appended == "x");
        auto const fixed = codecs::encode(format, std::array<std::uint8_t, 3>{1, 2, 3});
        BOOST_TEST(!fixed.has_value() && fixed.error() == codecs::error::invalid_prefix);
        BOOST_TEST_EQ(codecs::encoded_size(format, bytes), 0U);
    }
    std::array<char, 256> buffer{};
    auto const codec_written = armor_codec::encode(formats::armor, bytes, std::span{buffer});
    BOOST_TEST(!codec_written.has_value() &&
               codec_written.error() == codecs::error::invalid_prefix);
}

/**
 Checks the reading of `text` by `format` against the plain reference: the same fault, or the same
 bytes, through decode and decoded_size.
*/
void expect_the_reference_reading(formats::armor_t const& format, std::string_view text) {
    test::armor_reference_reading const reference =
        test::reference_armor_decode(text, format.label());
    auto const size = armor_codec::decoded_size(format, text);
    std::vector<std::uint8_t> buffer(codecs::max_decoded_size(format, text));
    auto const written = codecs::decode(format, text, std::span{buffer});
    if (reference.fault) {
        bool const same = !size.has_value() && size.error() == *reference.fault &&
                          !written.has_value() && written.error() == *reference.fault;
        if (!BOOST_TEST(same)) {
            std::printf("reference %d: [%.*s]\n", static_cast<int>(*reference.fault),
                        static_cast<int>(text.size()), text.data());
        }
        return;
    }
    BOOST_TEST(size.has_value() && size.value() == reference.bytes.size());
    BOOST_TEST(written.has_value() && written.value() == reference.bytes.size());
    BOOST_TEST(
        std::ranges::equal(std::span{buffer}.first(reference.bytes.size()), reference.bytes));
}

/**
 Review Focus 1: each of the 256 byte values as a character, `char` signed, at each place of a
 text and inserted there, with no label in the format and with its own: the verdict and the bytes
 equal the plain reference's. NUL, 0x80 to 0xff, the characters one past each range (the slash,
 the colon, the at sign, `[`, the backquote, `{`), `=`, `-`, the space, the carriage return and the
 line feed are among them. The places are every one of a text of two lines, its padding written
 and not, and of a text of no bytes.
*/
void every_byte_value_as_a_character() {
    std::vector<std::uint8_t> const bytes = test::random_bytes(52);
    for (std::string const& base : {
             test::reference_armor_encode("A B", bytes),
             test::reference_armor_encode("A B", std::span{bytes}.first(49)),
             test::reference_armor_encode("A B", {}),
         }) {
        for (std::size_t place = 0; place <= base.size(); ++place) {
            for (unsigned value = 0; value < 256; ++value) {
                auto const character = static_cast<char>(static_cast<unsigned char>(value));
                std::string replaced = base;
                if (place == base.size()) {
                    replaced.push_back(character);
                } else {
                    replaced[place] = character;
                }
                expect_the_reference_reading(formats::armor, replaced);
                // Every value at every place for the format with no label; one in eight inserted,
                // and for the format with its label.
                if (value % 8 == place % 8) {
                    expect_the_reference_reading(formats::armor("A B"), replaced);
                    expect_the_reference_reading(formats::armor,
                                                 inserted_at(base, place, {&character, 1}));
                }
            }
        }
    }
}

/**
 Random armors against the reference: the bytes of 0 to 300 bytes under a label of the grammar,
 encoded and decoded back in every form, and texts near them (characters replaced, inserted or
 removed, line endings changed) read as the reference reads them.
*/
void random_armors() {
    // NOLINTNEXTLINE(bugprone-random-generator-seed,cert-msc32-c,cert-msc51-cpp): a fixed seed
    std::mt19937_64 generator{20261129};
    constexpr std::array<std::string_view, 5> labels{"PUBLIC KEY", "X509 CRL", "A", "a-b c", "!~"};
    constexpr std::string_view pool = "\n\r -=A/+aZ9:*";
    for (int iteration = 0; iteration < 600; ++iteration) {
        std::vector<std::uint8_t> bytes(generator() % 301);
        for (std::uint8_t& byte : bytes) {
            byte = static_cast<std::uint8_t>(generator());
        }
        std::string_view const label = labels[generator() % labels.size()];
        std::string const text = test::reference_armor_encode(label, bytes);
        if (iteration % 8 == 0) {
            expect_encodes(label, bytes, text);
            expect_decodes(formats::armor(label), text, bytes, label);
        }
        expect_decodes(formats::armor, text, bytes, label);
        std::string near = iteration % 2 == 0 ? text : with_carriage_returns(text);
        for (std::size_t change = generator() % 4; change > 0; --change) {
            std::size_t const place = generator() % (near.size() + 1);
            char const character = pool[generator() % pool.size()];
            switch (generator() % 3) {
                case 0: near.insert(place, 1, character); break;
                case 1:
                    if (place < near.size()) {
                        near.erase(place, 1);
                    }
                    break;
                default:
                    if (place < near.size()) {
                        near[place] = character;
                    }
                    break;
            }
        }
        expect_the_reference_reading(formats::armor, near);
        expect_the_reference_reading(formats::armor(label), near);
    }
}

/**
 Review Focus 3: the armor of no bytes is the two boundary lines, in every form of encode; an empty
 text is invalid_prefix in every form of decode; the two boundary lines decode to no bytes.
*/
void empty_input_in_every_form() {
    std::string_view const empty_armor = "-----BEGIN A B-----\n-----END A B-----\n";
    expect_encodes("A B", {}, empty_armor);
    std::array<std::uint8_t, 0> const nothing{};
    auto const fixed = codecs::encode(formats::armor("A B"), nothing);
    static_assert(std::is_same_v<decltype(fixed), codecs::result<codecs::text<160>> const>);
    BOOST_TEST(fixed.has_value() && fixed->view() == empty_armor);
    auto const secret = codecs::encode(formats::armor("A B"), nothing, tokens::secret);
    BOOST_TEST(secret.has_value() && secret->view() == empty_armor);
    expect_decodes(formats::armor("A B"), empty_armor, {}, "A B");
    expect_decodes(formats::armor, empty_armor, {}, "A B");
    expect_decodes(formats::armor, with_carriage_returns(empty_armor), {}, "A B");
    expect_decodes(formats::armor, empty_armor.substr(0, empty_armor.size() - 1), {}, "A B");
    auto const fixed_back = codecs::decode(formats::armor, fixed.value());
    BOOST_TEST(fixed_back.has_value() && fixed_back->size() == 0);
    auto const into_array =
        codecs::decode<std::array<std::uint8_t, 0>>(formats::armor, empty_armor);
    BOOST_TEST(into_array.has_value());
    expect_refusal(formats::armor, "", codecs::error::invalid_prefix);
    expect_refusal(formats::armor("A B"), "", codecs::error::invalid_prefix);
    auto const empty_buffer =
        codecs::decode(formats::armor, std::string_view{}, std::span<std::uint8_t>{});
    BOOST_TEST(!empty_buffer.has_value() && empty_buffer.error() == codecs::error::invalid_prefix);
    BOOST_TEST_EQ(codecs::max_decoded_size(formats::armor, std::string_view{}), 0U);
}

/** The forms of the armor that hold their results in place allocate nothing. */
void the_fixed_forms_allocate_nothing() {
    std::array<std::uint8_t, 32> const digest = test::digest_bytes();
    auto const encoded = codecs::encode(formats::armor("PUBLIC KEY"), digest);
    bool volatile verdict = false;
    test::expect_no_allocation("the armor's fixed forms", [&] {
        auto const text = codecs::encode(formats::armor("PUBLIC KEY"), digest);
        auto const back = codecs::decode(formats::armor, text.value());
        auto const into_array =
            codecs::decode<std::array<std::uint8_t, 32>>(formats::armor, encoded.value().view());
        std::size_t const back_size = back.has_value() ? back->size() : 0;
        verdict = back_size == 32 && into_array.has_value() && into_array.value() == digest;
    });
    BOOST_TEST(verdict);
}

/** The armor composes: over{armor("PUBLIC KEY"), hex} armors hex's text, and decodes back. */
void over_the_armor() {
    std::vector<std::uint8_t> const bytes = test::random_bytes(40);
    auto const chain = codecs::over{formats::armor("PUBLIC KEY"), formats::hex};
    auto const text = codecs::encode(chain, bytes);
    std::string const hex_text = codecs::encode(formats::hex, bytes).value();
    BOOST_TEST(text.has_value() && text.value() == test::reference_armor_encode(
                                                       "PUBLIC KEY", test::bytes_of(hex_text)));
    auto const back = codecs::decode(chain, text.value());
    BOOST_TEST(back.has_value() && back.value() == bytes);
    auto const refused =
        codecs::decode(codecs::over{formats::armor("PRIVATE KEY"), formats::hex}, text.value());
    BOOST_TEST(!refused.has_value() && refused.error() == codecs::error::invalid_prefix);
    auto const unlabelled = codecs::encode(codecs::over{formats::armor, formats::hex}, bytes);
    BOOST_TEST(!unlabelled.has_value() && unlabelled.error() == codecs::error::invalid_prefix);
}

}  // namespace

/**
 armor_parts is public: a PRIVATE KEY payload goes to a secret type with the label in the format,
 and the format gives its label back.
*/
void a_private_key_into_a_secret_type() {
    std::vector<std::uint8_t> const key{0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03};
    auto const format = formats::armor("PRIVATE KEY");
    BOOST_TEST(format.label() == "PRIVATE KEY");
    auto const text = codecs::encode(format, key);
    BOOST_TEST(text.has_value());
    auto const secret = codecs::decode<codecs::secret_byte_vector>(format, text.value());
    BOOST_TEST(secret.has_value() && std::ranges::equal(secret->view(), key));
    BOOST_TEST(
        codecs::decode<codecs::secret_byte_vector>(formats::armor("PUBLIC KEY"), text.value())
            .error() == codecs::error::invalid_prefix);
}

int main() {
    rfc7468_examples_and_openssl_files();
    a_private_key_into_a_secret_type();
    the_line_endings();
    every_error_and_the_order();
    encode_with_no_label();
    every_byte_value_as_a_character();
    random_armors();
    empty_input_in_every_form();
    the_fixed_forms_allocate_nothing();
    over_the_armor();
    return boost::report_errors();
}
