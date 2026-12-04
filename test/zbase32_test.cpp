// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// z-base-32, the format (the change zbase32's "Format: zbase32", design D1 to D3, R1 to R10):
// pkarr's key with its bytes, pkarr's other keys and the document's byte examples (vectors of
// zbase32_vectors.hpp), through the buffer, token, default and typed forms; pkarr's refused keys
// with codecs' errors; every error of the format, one input each, among them the spec's canonical
// decode (upper case, `=`, a length of 51, a trailing bit set), and two faults giving the lowest
// value (B23); every byte value as a character at every place of a group against a plain reference,
// `char` signed, and 5000 texts near the valid ones; the arithmetic of the alphabet against its
// table; a text decoded into its own storage; empty input in every form; the exact sizes and the
// default results' types, a 32-byte key in text<52> and back in bytes<32>, and the bounds
// saturating. The implementation is base32's (base32_codec.hpp), over z-base-32's alphabet.

#include "support/counting.hpp"

#include "support/decode_checks.hpp"
#include "support/samples.hpp"
#include "support/zbase32_reference.hpp"
#include "zbase32_vectors.hpp"

#include <webcpp/codecs.hpp>
#include <webcpp/codecs/zbase32.hpp>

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

using zbase32_codec = codecs::codec<formats::zbase32_t>;

constexpr std::size_t size_maximum = std::numeric_limits<std::size_t>::max();

// The format: a value with no option (R7).
static_assert(codecs::format<formats::zbase32_t>);
static_assert(formats::zbase32_t::name == "zbase32");
static_assert(std::is_empty_v<formats::zbase32_t>);
static_assert(!std::is_invocable_v<formats::zbase32_t const&, formats::padding>);
static_assert(!detail::takes_configuration_fault<formats::zbase32_t>);
static_assert(!detail::configuration_fault_of(formats::zbase32).has_value());

// Its codec: constant time (R6), base32's implementation over its alphabet (D1), which has no
// padding (D3).
static_assert(zbase32_codec::constant_time);
static_assert(std::is_base_of_v<detail::base32_codec<detail::zbase32_alphabet, formats::zbase32_t>,
                                zbase32_codec>);
static_assert(!detail::zbase32_alphabet::has_padding);
static_assert(!detail::base32_padded<detail::zbase32_alphabet>(formats::zbase32));

// The exact sizes (R8): ceil(8n / 5) characters, floor(5m / 8) bytes.
static_assert(zbase32_codec::max_encoded_size(0) == 0);
static_assert(zbase32_codec::max_encoded_size(1) == 2);
static_assert(zbase32_codec::max_encoded_size(2) == 4);
static_assert(zbase32_codec::max_encoded_size(3) == 5);
static_assert(zbase32_codec::max_encoded_size(4) == 7);
static_assert(zbase32_codec::max_encoded_size(5) == 8);
static_assert(zbase32_codec::max_encoded_size(6) == 10);
static_assert(zbase32_codec::max_encoded_size(32) == 52);
static_assert(zbase32_codec::max_decoded_size(0) == 0);
static_assert(zbase32_codec::max_decoded_size(1) == 0);
static_assert(zbase32_codec::max_decoded_size(2) == 1);
static_assert(zbase32_codec::max_decoded_size(7) == 4);
static_assert(zbase32_codec::max_decoded_size(8) == 5);
static_assert(zbase32_codec::max_decoded_size(52) == 32);
static_assert(codecs::encoded_size(formats::zbase32, std::array<std::uint8_t, 32>{}) == 52);
static_assert(codecs::max_decoded_size(formats::zbase32, "6n9hq") == 3);

// The bound is exact, so it reaches SIZE_MAX, the size sentinel, at 5 * (SIZE_MAX / 8) + 4 bytes
// (SIZE_MAX is 8k + 7, the text of 5k + 4 bytes); the core refuses that input and every longer one.
constexpr std::size_t longest_input = (5 * (size_maximum / 8)) + 3;
static_assert(zbase32_codec::max_encoded_size(longest_input) == (8 * (size_maximum / 8)) + 5);
static_assert(zbase32_codec::max_encoded_size(longest_input + 1) == size_maximum);
static_assert(zbase32_codec::max_encoded_size(longest_input + 2) == size_maximum);
static_assert(zbase32_codec::max_encoded_size(size_maximum) == size_maximum);
static_assert(!detail::input_size_fault(formats::zbase32, longest_input).has_value());
static_assert(detail::input_size_fault(formats::zbase32, longest_input + 1) ==
              codecs::error::input_too_long);
static_assert(zbase32_codec::max_decoded_size(size_maximum) == (size_maximum / 8 * 5) + 4);
static_assert(!detail::text_size_fault(formats::zbase32, size_maximum).has_value());

// The default results (R8): a pkarr key's 32 bytes in text<52>, and text<52> back in bytes<32>.
static_assert(
    std::is_same_v<decltype(codecs::encode(formats::zbase32,
                                           std::declval<std::array<std::uint8_t, 32> const&>())),
                   codecs::result<codecs::text<52>>>);
static_assert(std::is_same_v<decltype(codecs::decode(formats::zbase32,
                                                     std::declval<codecs::text<52> const&>())),
                             codecs::result<codecs::bytes<32>>>);
static_assert(
    std::is_same_v<decltype(codecs::encode(formats::zbase32,
                                           std::declval<std::vector<std::uint8_t> const&>())),
                   codecs::result<std::string>>);
static_assert(std::is_same_v<decltype(codecs::decode(formats::zbase32, std::string_view{})),
                             codecs::result<std::vector<std::uint8_t>>>);

// The alphabet, as constant expressions: a value's symbol, a symbol's value and its verdict.
static_assert(detail::zbase32_alphabet::symbol_of(0) == 'y');
static_assert(detail::zbase32_alphabet::symbol_of(1) == 'b');
static_assert(detail::zbase32_alphabet::symbol_of(16) == 'o');
static_assert(detail::zbase32_alphabet::symbol_of(31) == '9');
// A value above 31 gives `\0`, as base32's arithmetic does.
static_assert(detail::zbase32_alphabet::symbol_of(32) == 0);

/** The value of `symbol` in z-base-32's alphabet as the library reads it, and whether it is none.
 */
constexpr std::pair<unsigned, bool> read_symbol(char symbol) {
    std::uint8_t mask = 0;
    unsigned const value =
        detail::zbase32_alphabet::five_bits_of(static_cast<std::uint8_t>(symbol), mask);
    return {value, mask != 0};
}

static_assert(read_symbol('y') == std::pair{0U, false});
static_assert(read_symbol('o') == std::pair{16U, false});
static_assert(read_symbol('9') == std::pair{31U, false});
static_assert(read_symbol('Y') == std::pair{0U, true});
static_assert(read_symbol('=') == std::pair{0U, true});
static_assert(read_symbol('0').second && read_symbol('2').second && read_symbol('l').second);
static_assert(read_symbol('v').second && read_symbol(static_cast<char>(0xf9)).second);
static_assert(read_symbol('\0').second);

/** The bytes of `hex_digits`, two lower-case hex digits a byte. */
std::vector<std::uint8_t> bytes_of_hex(std::string_view hex_digits) {
    auto const digit = [](char character) {
        return static_cast<unsigned>(character <= '9' ? character - '0' : character - 'a' + 10);
    };
    std::vector<std::uint8_t> bytes;
    for (std::size_t index = 0; index + 1 < hex_digits.size(); index += 2) {
        bytes.push_back(static_cast<std::uint8_t>((digit(hex_digits[index]) << 4U) |
                                                  digit(hex_digits[index + 1])));
    }
    return bytes;
}

/**
 One vector's encode through every form: the default form, the buffer form (the characters past the
 text unchanged, a short buffer refused), the tokens and the size.
*/
void expect_encodes(std::vector<std::uint8_t> const& bytes, std::string_view text) {
    // The reference agrees with the source.
    BOOST_TEST(test::reference_zbase32_encode(bytes) == text);
    auto const defaulted = codecs::encode(formats::zbase32, bytes);
    BOOST_TEST(defaulted.has_value() && defaulted.value() == text);
    BOOST_TEST_EQ(codecs::encoded_size(formats::zbase32, bytes), text.size());
    std::array<char, 64> buffer{};
    buffer.fill('x');
    auto const written = codecs::encode(formats::zbase32, bytes, std::span{buffer});
    BOOST_TEST(written.has_value() && written.value() == text.size());
    BOOST_TEST(std::string_view(buffer.data(), text.size()) == text);
    BOOST_TEST(std::all_of(buffer.begin() + static_cast<std::ptrdiff_t>(text.size()), buffer.end(),
                           [](char character) { return character == 'x'; }));
    if (!text.empty()) {
        auto const short_buffer =
            codecs::encode(formats::zbase32, bytes, std::span{buffer}.first(text.size() - 1));
        BOOST_TEST(!short_buffer.has_value() &&
                   short_buffer.error() == codecs::error::output_too_small);
    }
    auto const returned = codecs::encode(formats::zbase32, bytes, tokens::return_string);
    BOOST_TEST(returned.has_value() && returned.value() == text);
    std::string appended{"<"};
    BOOST_TEST(codecs::encode(formats::zbase32, bytes, tokens::append_to(appended)).has_value());
    BOOST_TEST(appended == "<" + std::string{text});
    auto const fixed = codecs::encode(formats::zbase32, bytes, tokens::fixed<64>{});
    BOOST_TEST(fixed.has_value() && fixed.value().view() == text);
}

/** One vector's decode through the default, typed, token and buffer forms and the codec's own. */
void expect_decodes(std::vector<std::uint8_t> const& bytes, std::string_view text) {
    auto const decoded = codecs::decode(formats::zbase32, text);
    BOOST_TEST(decoded.has_value() && decoded.value() == bytes);
    auto const typed = codecs::decode<std::vector<std::uint8_t>>(formats::zbase32, text);
    BOOST_TEST(typed.has_value() && typed.value() == bytes);
    auto const fixed_bytes = codecs::decode(formats::zbase32, text, tokens::fixed<40>{});
    BOOST_TEST(fixed_bytes.has_value() && std::ranges::equal(fixed_bytes.value().view(), bytes));
    std::vector<std::uint8_t> appended_bytes{0x5a};
    BOOST_TEST(
        codecs::decode(formats::zbase32, text, tokens::append_to(appended_bytes)).has_value());
    BOOST_TEST_EQ(appended_bytes.size(), bytes.size() + 1);
    auto const size = zbase32_codec::decoded_size(formats::zbase32, text);
    BOOST_TEST(size.has_value() && size.value() == bytes.size());
    test::expect_tail_unchanged<40>(
        [&](std::span<std::uint8_t> output) {
            return codecs::decode(formats::zbase32, text, output);
        },
        bytes);
    test::expect_tail_unchanged<40>(
        [&](std::span<std::uint8_t> output) {
            return zbase32_codec::decode(formats::zbase32, text, output);
        },
        bytes);
}

/** One vector through every form, both directions. */
void expect_vector(std::vector<std::uint8_t> const& bytes, std::string_view text) {
    expect_encodes(bytes, text);
    expect_decodes(bytes, text);
}

/**
 The spec's "pkarr's key": its 32 bytes encode into its text, of type text<52>, and the text
 decodes back, into bytes<32>, an array of 32 bytes and a secret; pkarr's other keys decode to 32
 bytes and encode back to themselves; the document's byte examples (R1).
*/
void pkarr_and_the_document() {
    std::vector<std::uint8_t> const key_bytes = bytes_of_hex(test::pkarr_key.bytes_hex);
    BOOST_TEST_EQ(key_bytes.size(), 32U);
    expect_vector(key_bytes, test::pkarr_key.text);
    std::array<std::uint8_t, 32> key{};
    std::ranges::copy(key_bytes, key.begin());
    auto const encoded = codecs::encode(formats::zbase32, key);
    BOOST_TEST(encoded.has_value() && encoded.value().view() == test::pkarr_key.text);
    auto const back = codecs::decode(formats::zbase32, encoded.value());
    BOOST_TEST(back.has_value() && std::ranges::equal(back.value().view(), key));
    auto const as_array =
        codecs::decode<std::array<std::uint8_t, 32>>(formats::zbase32, test::pkarr_key.text);
    BOOST_TEST(as_array.has_value() && as_array.value() == key);
    auto const as_secret = codecs::decode(formats::zbase32, test::pkarr_key.text, tokens::secret);
    BOOST_TEST(as_secret.has_value() && std::ranges::equal(as_secret.value().view(), key));

    for (std::string_view const text : test::pkarr_keys) {
        auto const decoded = codecs::decode<std::array<std::uint8_t, 32>>(formats::zbase32, text);
        BOOST_TEST(decoded.has_value());
        if (decoded) {
            auto const again = codecs::encode(formats::zbase32, decoded.value());
            BOOST_TEST(again.has_value() && again.value().view() == text);
            BOOST_TEST(test::reference_zbase32_decode(text).bytes ==
                       std::vector<std::uint8_t>(decoded.value().begin(), decoded.value().end()));
        }
    }

    for (test::zbase32_vector const& vector : test::zbase32_document_vectors) {
        expect_vector(bytes_of_hex(vector.bytes_hex), vector.text);
    }
}

/** Checks that z-base-32 refuses `text` with `expected` in every form, writing nothing. */
void expect_refusal(std::string_view text, codecs::error expected) {
    auto const defaulted = codecs::decode(formats::zbase32, text);
    BOOST_TEST(!defaulted.has_value() && defaulted.error() == expected);
    auto const size = zbase32_codec::decoded_size(formats::zbase32, text);
    BOOST_TEST(!size.has_value() && size.error() == expected);
    std::array<std::uint8_t, 64> buffer{};
    buffer.fill(0x5a);
    auto const written = codecs::decode(formats::zbase32, text, std::span{buffer});
    BOOST_TEST(!written.has_value() && written.error() == expected);
    BOOST_TEST(std::ranges::all_of(buffer, [](std::uint8_t byte) { return byte == 0x5a; }));
    std::vector<std::uint8_t> appended{0x5a};
    auto const token = codecs::decode(formats::zbase32, text, tokens::append_to(appended));
    BOOST_TEST(!token.has_value() && token.error() == expected);
    BOOST_TEST(appended == std::vector<std::uint8_t>{0x5a});
    auto const typed = codecs::decode<std::vector<std::uint8_t>>(formats::zbase32, text);
    BOOST_TEST(!typed.has_value() && typed.error() == expected);
    BOOST_TEST(test::reference_zbase32_decode(text).fault == std::optional{expected});
}

/** pkarr's refused keys, with what codecs reports for each as a text of z-base-32. */
void pkarr_refused_keys() {
    for (test::pkarr_refused_key const& key : test::pkarr_refused_keys) {
        if (key.error) {
            expect_refusal(key.text, *key.error);
        } else {
            auto const decoded = codecs::decode(formats::zbase32, key.text);
            BOOST_TEST(decoded.has_value() && decoded.value().size() == key.byte_count);
        }
    }
}

/**
 Every error of the format, one input each (R2 to R5, R9): the spec's "Canonical decode" on pkarr's
 key, then each class of character that is no symbol, each remainder of no byte count, non-zero
 bits at the end of each length of the last group, and two faults.
*/
void every_error() {
    constexpr auto character = codecs::error::invalid_character;
    constexpr auto length = codecs::error::invalid_length;
    constexpr auto padding = codecs::error::invalid_padding;
    std::string const key{test::pkarr_key.text};
    // The spec's scenario: upper case, `=` appended, 51 characters, a trailing bit set.
    std::string upper = key;
    std::ranges::transform(upper, upper.begin(), [](char symbol) {
        return symbol >= 'a' && symbol <= 'z' ? static_cast<char>(symbol - 'a' + 'A') : symbol;
    });
    expect_refusal(upper, character);
    expect_refusal(key + "=", character);
    expect_refusal(std::string_view{key}.substr(0, 51), length);
    std::string trailing = key;
    trailing.back() = 't';
    expect_refusal(trailing, padding);
    // One upper-case letter alone, wherever it is (R2).
    expect_refusal("Ybndrfg8", character);
    expect_refusal("ybndrfgE", character);
    // `=` is no symbol (R3), wherever it is: no padding is valid.
    expect_refusal("yy======", character);
    expect_refusal("6n9hq===", character);
    expect_refusal("=", character);
    expect_refusal("yy=", character);
    // The characters of RFC 4648's alphabets that z-base-32 lacks, and the others.
    for (char const odd : std::string_view{"02lvABZ*-_ \n\r\t/:@[`{"}) {
        expect_refusal(std::string{"ybndrfg"} + odd, character);
    }
    expect_refusal(std::string_view{"ybndrfg\0", 8}, character);
    expect_refusal("ybndrfg\x80", character);
    expect_refusal("ybndrfg\xc1", character);
    expect_refusal("ybndrfg\xff", character);
    // The remainders that have no byte count: 1, 3 and 6 (R4).
    expect_refusal("y", length);
    expect_refusal("yyy", length);
    expect_refusal("yyyyyy", length);
    expect_refusal("yyyyyyyyy", length);
    expect_refusal("yyyyyyyyyyy", length);
    expect_refusal("yyyyyyyyyyyyyy", length);
    // Non-zero bits at the end (R5): one byte ends in 2 bits, two in 4, three in 1, four in 3.
    expect_refusal("yb", padding);
    expect_refusal("yyyb", padding);
    expect_refusal("yyyyb", padding);
    expect_refusal("yyyyyyb", padding);
    expect_refusal("yyyyyyyyyb", padding);
    // Two faults give the lowest value (B23, R9).
    expect_refusal("yb=", character);
    expect_refusal("Yb", character);
    expect_refusal("ybY", character);
    expect_refusal("ybb", length);
    // The valid texts of the same shapes.
    for (std::string_view const valid : {
             "yy",
             "yyyy",
             "yyyyy",
             "yyyyyyy",
             "yyyyyyyy",
             "ya",
             "yyyo",
             "yyyyo",
             "yyyyyye",
             "yyyyyyyyya",
         }) {
        BOOST_TEST(codecs::decode(formats::zbase32, valid).has_value());
    }
}

/**
 The plain reading of `text`, compared with the library's decode and decoded_size: the same bytes,
 or the same error.
*/
void expect_the_reference_reading(std::string_view text) {
    test::zbase32_reading const reference = test::reference_zbase32_decode(text);
    auto const size = zbase32_codec::decoded_size(formats::zbase32, text);
    std::array<std::uint8_t, 64> buffer{};
    std::span<std::uint8_t> const output = std::span{buffer}.first(
        std::min<std::size_t>(buffer.size(), codecs::max_decoded_size(formats::zbase32, text)));
    auto const written = codecs::decode(formats::zbase32, text, output);
    if (reference.fault) {
        BOOST_TEST(!size.has_value() && size.error() == *reference.fault);
        BOOST_TEST(!written.has_value() && written.error() == *reference.fault);
        return;
    }
    BOOST_TEST(size.has_value() && size.value() == reference.bytes.size());
    BOOST_TEST(written.has_value() && written.value() == reference.bytes.size());
    BOOST_TEST(std::ranges::equal(output.first(reference.bytes.size()), reference.bytes));
}

/**
 Each of the 256 byte values as a character, `char` signed, at each place of a text: the eight of a
 group, in the first group and in the last, and as the lone last character of a text of every
 remainder; the verdict and the bytes equal the plain reference's. Then the alphabet alone: every
 byte against the table, and every value's symbol.
*/
void every_byte_value_as_a_character() {
    for (std::string_view const base : {
             "ybndrfg8ejkmcpqx",
             "ybndrfg8",
             "6n9hq",
             "4t7ye",
             "yy",
             "yyyy",
             "yyyyyyy",
             "999999999",
             "ot1uwisza345h769",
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
                expect_the_reference_reading(replaced);
            }
        }
    }
    for (unsigned value = 0; value < 256; ++value) {
        auto const character = static_cast<char>(static_cast<unsigned char>(value));
        std::size_t const at = test::zbase32_symbols.find(character);
        auto const [five_bits, invalid] = read_symbol(character);
        BOOST_TEST_EQ(invalid, at == std::string_view::npos);
        BOOST_TEST_EQ(five_bits, at == std::string_view::npos ? 0U : static_cast<unsigned>(at));
    }
    for (unsigned value = 0; value < 32; ++value) {
        BOOST_TEST_EQ(static_cast<char>(
                          detail::zbase32_alphabet::symbol_of(static_cast<std::uint8_t>(value))),
                      test::zbase32_symbols[value]);
    }
}

/**
 Texts near the valid ones, against the plain reference: the z-base-32 of random bytes, from 0 to
 40, with up to three characters replaced by a symbol, a symbol in upper case, `=`, a character of
 RFC 4648's alphabets or any byte, and cut or lengthened by up to two characters.
*/
void texts_near_the_valid_ones() {
    // NOLINTNEXTLINE(bugprone-random-generator-seed,cert-msc32-c,cert-msc51-cpp): a fixed seed
    std::mt19937_64 generator{20261204};
    constexpr std::string_view odd_characters = "=0l2vYBO \n*\x7f\x80\xc1\xff-_AZ";
    for (int iteration = 0; iteration < 5000; ++iteration) {
        std::size_t const size = generator() % 41;
        std::vector<std::uint8_t> bytes(size);
        for (std::uint8_t& byte : bytes) {
            byte = static_cast<std::uint8_t>(generator());
        }
        std::string text = test::reference_zbase32_encode(bytes);
        for (std::size_t edits = generator() % 4; edits > 0 && !text.empty(); --edits) {
            std::size_t const at = generator() % text.size();
            std::size_t const kind = generator() % 3;
            if (kind == 0) {
                text[at] = odd_characters[generator() % odd_characters.size()];
            } else if (kind == 1) {
                text[at] = test::zbase32_symbols[generator() % 32];
            } else {
                text[at] = static_cast<char>(generator());
            }
        }
        if (generator() % 4 == 0 && !text.empty()) {
            text.resize(text.size() - (generator() % std::min<std::size_t>(3, text.size() + 1)));
        } else if (generator() % 8 == 0) {
            text.append(generator() % 3, 'y');
        }
        expect_the_reference_reading(text);
    }
}

/** A text decoded into its own storage, each length of the last group (D1: base32's property). */
void decoding_in_place() {
    for (std::size_t const size :
         {0U, 1U, 2U, 3U, 4U, 5U, 6U, 7U, 8U, 9U, 10U, 31U, 32U, 33U, 100U}) {
        std::vector<std::uint8_t> const bytes = test::random_bytes(size);
        test::expect_in_place(formats::zbase32, test::reference_zbase32_encode(bytes), bytes);
    }
}

/** Empty input in every encode and every decode gives an empty result. */
void empty_input_in_every_form() {
    std::array<std::uint8_t, 0> const nothing{};
    auto const fixed = codecs::encode(formats::zbase32, nothing);
    static_assert(std::is_same_v<decltype(fixed), codecs::result<codecs::text<0>> const>);
    BOOST_TEST(fixed.has_value() && fixed.value().size() == 0);
    auto const heap = codecs::encode(formats::zbase32, std::vector<std::uint8_t>{});
    BOOST_TEST(heap.has_value() && heap.value().empty());
    auto const buffer_written =
        codecs::encode(formats::zbase32, std::span<std::uint8_t const>{}, std::span<char>{});
    BOOST_TEST(buffer_written.has_value() && buffer_written.value() == 0);
    auto const secret_empty = codecs::encode(formats::zbase32, nothing, tokens::secret);
    BOOST_TEST(secret_empty.has_value() && secret_empty.value().size() == 0);
    test::expect_empty_text_decodes(formats::zbase32);
}

/**
 The typed decodes of a key: into an array of exactly 32 bytes (invalid_length otherwise), into
 bytes<N> (output_too_small below 32), with no heap.
*/
void the_typed_decodes() {
    std::array<std::uint8_t, 32> const digest = test::digest_bytes();
    auto const text = codecs::encode(formats::zbase32, digest);
    BOOST_TEST(text.has_value() && text.value().size() == 52);
    bool volatile verdict = false;
    test::expect_no_allocation("typed decodes into fixed arrays", [&] {
        auto const key =
            codecs::decode<std::array<std::uint8_t, 32>>(formats::zbase32, text.value());
        auto const short_key =
            codecs::decode<std::array<std::uint8_t, 31>>(formats::zbase32, text.value());
        auto const fixed = codecs::decode<codecs::bytes<32>>(formats::zbase32, text.value());
        auto const too_small = codecs::decode<codecs::bytes<31>>(formats::zbase32, text.value());
        verdict = key.has_value() && key.value() == digest && !short_key.has_value() &&
                  short_key.error() == codecs::error::invalid_length && fixed.has_value() &&
                  fixed.value().size() == 32 && !too_small.has_value() &&
                  too_small.error() == codecs::error::output_too_small;
    });
    BOOST_TEST(verdict);
    auto const as_string = codecs::decode<std::string>(formats::zbase32, text.value());
    BOOST_TEST(as_string.has_value() && as_string.value().size() == 32);
}

}  // namespace

int main() {
    pkarr_and_the_document();
    pkarr_refused_keys();
    every_error();
    every_byte_value_as_a_character();
    texts_near_the_valid_ones();
    decoding_in_place();
    empty_input_in_every_form();
    the_typed_decodes();
    return boost::report_errors();
}
