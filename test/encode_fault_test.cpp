// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// A codec's encode_fault (D3): an encode the format refuses is refused before any token is
// prepared or any result made, in every form, the spec's "prepare ... after every check of the
// input has passed". Boost.URL's assign_to and append_to strings and codecs' tokens are untouched
// for each refusal of bech32 and the armor, a program's own token is never prepared, a chain
// refuses for its inner link (and its outer link on an intermediate in place), and the error does
// not depend on the input's size. The one rule of every size: SIZE_MAX for an input refused for
// its size, 0 for one refused for a fault of the configuration or of the encode. This program
// links Boost.URL's compiled library, as percent's does.

#include "support/be16.hpp"
#include "support/letters.hpp"

#include <webcpp/codecs.hpp>
#include <webcpp/codecs/armor.hpp>
#include <webcpp/codecs/base58.hpp>
#include <webcpp/codecs/bech32.hpp>
#include <webcpp/codecs/hex.hpp>

#include <boost/core/lightweight_test.hpp>
#include <boost/url/grammar/string_token.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace {

namespace codecs = webcpp::codecs;
namespace formats = webcpp::codecs::formats;
namespace test = webcpp::codecs::test;
namespace tokens = webcpp::codecs::tokens;
namespace url_token = boost::urls::string_token;

constexpr std::size_t size_maximum = std::numeric_limits<std::size_t>::max();

}  // namespace

namespace {

/**
 The type of the format picky: letters, with an encode that refuses every input when `refuses`
 (invalid_prefix) and a byte 0xff (invalid_character), and a bound that saturates past four bytes,
 so that the core's order of the encode's fault and the size's is seen with a small input.
*/
struct picky_t {
    /** The format's name. */
    static constexpr std::string_view name = "picky";
    /** Whether the format refuses every encode, as bech32 with no human-readable part does. */
    bool refuses = false;
};

/** The format picky, which refuses a byte 0xff alone. */
constexpr picky_t picky{};

/** The format picky that refuses every encode. */
constexpr picky_t refusing_picky{.refuses = true};

}  // namespace

namespace webcpp::codecs {

/** The codec of picky: letters' functions, an encode_fault, an early saturating bound. */
template <>
struct codec<picky_t> {
    /** letters' timing. */
    static constexpr bool constant_time = codec<test::letters_t>::constant_time;

    /** Two characters a byte up to four bytes, else `SIZE_MAX`. */
    static constexpr std::size_t max_encoded_size(std::size_t input_size) noexcept {
        return input_size > 4 ? size_maximum : 2 * input_size;
    }

    /** letters' bound. */
    static constexpr std::size_t max_decoded_size(std::size_t text_size) noexcept {
        return codec<test::letters_t>::max_decoded_size(text_size);
    }

    /** The format's refusal, else a byte 0xff. */
    static constexpr std::optional<error> encode_fault(
        picky_t const& format_value, std::span<std::uint8_t const> input_bytes) noexcept {
        if (format_value.refuses) {
            return error::invalid_prefix;
        }
        for (std::uint8_t const byte : input_bytes) {
            if (byte == 0xff) {
                return error::invalid_character;
            }
        }
        return std::nullopt;
    }

    /** letters' size. */
    static constexpr std::size_t encoded_size(picky_t const& /*format_value*/,
                                              std::span<std::uint8_t const> input_bytes) noexcept {
        return codec<test::letters_t>::encoded_size(test::letters, input_bytes);
    }

    /** letters' size of the bytes. */
    static result<std::size_t> decoded_size(picky_t const& /*format_value*/,
                                            std::string_view text_characters) noexcept {
        return codec<test::letters_t>::decoded_size(test::letters, text_characters);
    }

    /** letters' encode, which a refused input never reaches. */
    static result<std::size_t> encode(picky_t const& /*format_value*/,
                                      std::span<std::uint8_t const> input_bytes,
                                      std::span<char> output_characters) noexcept {
        return codec<test::letters_t>::encode(test::letters, input_bytes, output_characters);
    }

    /** letters' decode. */
    static result<std::size_t> decode(picky_t const& /*format_value*/,
                                      std::string_view text_characters,
                                      std::span<std::uint8_t> output_bytes) noexcept {
        return codec<test::letters_t>::decode(test::letters, text_characters, output_bytes);
    }
};

}  // namespace webcpp::codecs

static_assert(codecs::detail::has_encode_fault<picky_t>);
static_assert(!codecs::codec<picky_t>::constant_time);
static_assert(codecs::detail::has_encode_fault<formats::bech32_t>);
static_assert(codecs::detail::has_encode_fault<formats::armor_t>);
static_assert(!codecs::detail::has_encode_fault<formats::hex_t>);
// The hook is a constant expression where the format and the input are, bech32's words included.
static_assert(codecs::codec<formats::bech32_t>::encode_fault(formats::bech32,
                                                             std::span<std::uint8_t const>{}) ==
              codecs::error::invalid_prefix);
static_assert(!codecs::codec<decltype(formats::bech32("a").words())>::encode_fault(
                   formats::bech32("a").words(), std::array<std::uint8_t, 2>{1, 31})
                   .has_value());
static_assert(codecs::codec<decltype(formats::bech32("a").words())>::encode_fault(
                  formats::bech32("a").words(), std::array<std::uint8_t, 2>{1, 32}) ==
              codecs::error::invalid_character);
// The one rule of every size, as constant expressions.
static_assert(codecs::encoded_size(formats::bech32, std::array<std::uint8_t, 3>{}) == 0);
static_assert(codecs::encoded_size(formats::bech32("bc"), std::array<std::uint8_t, 60>{}) ==
              size_maximum);
static_assert(codecs::encoded_size(formats::bech32("bc").words(),
                                   std::array<std::uint8_t, 1>{32}) == 0);
static_assert(codecs::encoded_size(formats::armor, std::array<std::uint8_t, 3>{}) == 0);
static_assert(codecs::encoded_size(refusing_picky, std::array<std::uint8_t, 9>{}) == 0);
static_assert(codecs::encoded_size(picky, std::array<std::uint8_t, 9>{}) == size_maximum);
static_assert(codecs::encoded_size(formats::base58, std::array<std::uint8_t, 101>{}) ==
              size_maximum);
static_assert(codecs::codec<formats::bech32_t>::encoded_size(formats::bech32("bc"),
                                                             std::array<std::uint8_t, 60>{}) ==
              size_maximum);
static_assert(codecs::codec<formats::bech32_t>::encoded_size(formats::bech32,
                                                             std::array<std::uint8_t, 1>{}) == 0);

namespace {

/** A text token of the test's own that counts its calls of `prepare`. */
struct counting_token {
    /** What the token gives. */
    using result_type = std::string;

    /** Makes room for `size` characters, and counts. */
    char* prepare(std::size_t size) {
        ++prepare_calls;
        text.resize(size);
        return text.data();
    }

    /** The text. */
    [[nodiscard]] result_type result() const { return text; }

    /** The calls of `prepare`. */
    int prepare_calls = 0;
    /** The characters. */
    std::string text;
};

/** An input of `size` zero bytes. */
std::vector<std::uint8_t> zeros(std::size_t size) {
    std::vector<std::uint8_t> bytes(size);
    return bytes;
}

/**
 Encodes `input` in `format` through every form, and checks each reports `expected` with nothing
 prepared, made or written: a program's own token, Boost.URL's three tokens, codecs' tokens, the
 buffer form, the default result and both sizes.
*/
template <class Format, class Input>
void expect_refused_everywhere(Format const& format, Input const& input, codecs::error expected,
                               std::size_t expected_size) {
    counting_token own;
    auto const through_own = codecs::encode(format, input, own);
    BOOST_TEST(!through_own.has_value() && through_own.error() == expected);
    BOOST_TEST_EQ(own.prepare_calls, 0);

    std::string url_appended = "kept";
    auto const url_append = codecs::encode(format, input, url_token::append_to(url_appended));
    BOOST_TEST(!url_append.has_value() && url_append.error() == expected);
    BOOST_TEST_EQ(url_appended, "kept");
    std::string url_assigned = "kept";
    auto const url_assign = codecs::encode(format, input, url_token::assign_to(url_assigned));
    BOOST_TEST(!url_assign.has_value() && url_assign.error() == expected);
    BOOST_TEST_EQ(url_assigned, "kept");
    auto const url_returned = codecs::encode(format, input, url_token::return_string{});
    BOOST_TEST(!url_returned.has_value() && url_returned.error() == expected);

    std::string appended = "kept";
    auto const codecs_append = codecs::encode(format, input, tokens::append_to(appended));
    BOOST_TEST(!codecs_append.has_value() && codecs_append.error() == expected);
    BOOST_TEST_EQ(appended, "kept");
    std::string assigned = "kept";
    auto const codecs_assign = codecs::encode(format, input, tokens::assign_to(assigned));
    BOOST_TEST(!codecs_assign.has_value() && codecs_assign.error() == expected);
    BOOST_TEST_EQ(assigned, "kept");
    BOOST_TEST(codecs::encode(format, input, tokens::return_string).error() == expected);
    BOOST_TEST(codecs::encode(format, input, tokens::secret).error() == expected);
    BOOST_TEST(codecs::encode(format, input).error() == expected);

    std::array<char, 300> buffer{};
    buffer.fill('~');
    BOOST_TEST(codecs::encode(format, input, std::span{buffer}).error() == expected);
    BOOST_TEST(std::ranges::all_of(buffer, [](char character) { return character == '~'; }));

    BOOST_TEST_EQ(codecs::encoded_size(format, input), expected_size);
}

void bech32_refusals_prepare_nothing() {
    // No human-readable part: invalid_prefix whatever the input's size, also past the size whose
    // bound saturates (52 bytes and more).
    for (std::size_t const size : {0U, 10U, 51U, 52U, 100U, 1000U}) {
        expect_refused_everywhere(formats::bech32, zeros(size), codecs::error::invalid_prefix, 0);
        expect_refused_everywhere(formats::bech32m.words(), zeros(size),
                                  codecs::error::invalid_prefix, 0);
    }
    // A text past the maximum: input_too_long, before a word is read.
    expect_refused_everywhere(formats::bech32("ab"), zeros(51), codecs::error::input_too_long,
                              size_maximum);
    expect_refused_everywhere(formats::bech32("bc"), zeros(60), codecs::error::input_too_long,
                              size_maximum);
    std::vector<std::uint8_t> const long_words(90, 32);
    expect_refused_everywhere(formats::bech32("bc").words(), long_words,
                              codecs::error::input_too_long, size_maximum);
    // A word above 31, anywhere: invalid_character, and in a secret operation too.
    for (std::size_t position = 0; position < 4; ++position) {
        std::vector<std::uint8_t> words{1, 2, 3, 4};
        words[position] = 32;
        expect_refused_everywhere(formats::bech32("bc").words(), words,
                                  codecs::error::invalid_character, 0);
    }
    std::array<std::uint8_t, 3> const high_word{0, 0xff, 0};
    expect_refused_everywhere(formats::bech32m("tb").words(), high_word,
                              codecs::error::invalid_character, 0);
}

void armor_refusals_prepare_nothing() {
    for (std::size_t const size : {0U, 3U, 1000U, 100000U}) {
        expect_refused_everywhere(formats::armor, zeros(size), codecs::error::invalid_prefix, 0);
    }
}

void the_core_order_is_the_formats() {
    // The encode's fault wins over the size's, whatever the input's size: picky refuses with
    // invalid_prefix both inside its bound and past it.
    expect_refused_everywhere(refusing_picky, zeros(2), codecs::error::invalid_prefix, 0);
    expect_refused_everywhere(refusing_picky, zeros(5), codecs::error::invalid_prefix, 0);
    // A fault of the data the encode alone checks, before the size: invalid_character.
    std::array<std::uint8_t, 6> const high{0, 0, 0xff, 0, 0, 0};
    expect_refused_everywhere(picky, high, codecs::error::invalid_character, 0);
    // Without one, the size's: input_too_long and SIZE_MAX.
    expect_refused_everywhere(picky, zeros(5), codecs::error::input_too_long, size_maximum);
    // A configuration's fault comes first: an overflowed bech32 part before the missing part's.
    std::string const overflowed_part(84, 'a');
    expect_refused_everywhere(formats::bech32(overflowed_part), zeros(100),
                              codecs::error::invalid_prefix, 0);
    expect_refused_everywhere(formats::armor("BAD\x01LABEL"), zeros(3),
                              codecs::error::invalid_prefix, 0);
    // An accepted input still converts through every token.
    counting_token own;
    BOOST_TEST(codecs::encode(picky, zeros(2), own).has_value());
    BOOST_TEST_EQ(own.prepare_calls, 1);
    BOOST_TEST_EQ(own.text, "aaaa");
}

void a_chain_refuses_for_its_links() {
    // The inner link's fault, through a heap intermediate and one in place.
    expect_refused_everywhere(codecs::over{formats::hex, formats::bech32}, zeros(10),
                              codecs::error::invalid_prefix, 0);
    expect_refused_everywhere(codecs::over{formats::hex, formats::bech32},
                              std::array<std::uint8_t, 10>{}, codecs::error::invalid_prefix, 0);
    expect_refused_everywhere(codecs::over{formats::hex, formats::armor}, zeros(10),
                              codecs::error::invalid_prefix, 0);
    expect_refused_everywhere(codecs::over{formats::base58, formats::armor},
                              std::array<std::uint8_t, 4>{}, codecs::error::invalid_prefix, 0);
    expect_refused_everywhere(codecs::over{formats::hex, formats::bech32("bc").words()},
                              std::vector<std::uint8_t>{1, 40}, codecs::error::invalid_character,
                              0);
    // The outer link's fault on an intermediate in place: no human-readable part, and a hex
    // character above 31 as a word.
    expect_refused_everywhere(codecs::over{formats::bech32, formats::hex},
                              std::array<std::uint8_t, 4>{}, codecs::error::invalid_prefix, 0);
    expect_refused_everywhere(codecs::over{formats::armor, formats::hex},
                              std::array<std::uint8_t, 4>{}, codecs::error::invalid_prefix, 0);
    expect_refused_everywhere(codecs::over{formats::bech32("a").words(), formats::hex},
                              std::array<std::uint8_t, 4>{}, codecs::error::invalid_character, 0);
    // A chain of a value in place: the outer link's fault on the value's bytes.
    expect_refused_everywhere(codecs::over{formats::bech32, test::be16}, test::number{0x1234},
                              codecs::error::invalid_prefix, 0);
    expect_refused_everywhere(codecs::over{formats::bech32("a").words(), test::be16},
                              test::number{0x1234}, codecs::error::invalid_character, 0);
    // A chain of chains asks its inner chain in turn.
    expect_refused_everywhere(
        codecs::over{formats::hex, codecs::over{formats::bech32, formats::hex}},
        std::array<std::uint8_t, 2>{}, codecs::error::invalid_prefix, 0);
}

void a_heap_intermediate_puts_codecs_tokens_back() {
    // With a heap intermediate the outer link's fault of the intermediate is found by its encode,
    // after prepare (over.hpp): codecs' and Boost.URL's appending tokens are put back, assign_to
    // converts into its scratch, and a program's own token is left as prepare made it.
    auto const chain = codecs::over{formats::bech32, formats::hex};
    std::vector<std::uint8_t> const input{1, 2, 3};
    std::string appended = "kept";
    BOOST_TEST(codecs::encode(chain, input, tokens::append_to(appended)).error() ==
               codecs::error::invalid_prefix);
    BOOST_TEST_EQ(appended, "kept");
    std::string assigned = "kept";
    BOOST_TEST(codecs::encode(chain, input, tokens::assign_to(assigned)).error() ==
               codecs::error::invalid_prefix);
    BOOST_TEST_EQ(assigned, "kept");
    std::array<char, 64> buffer{};
    buffer.fill('~');
    BOOST_TEST(codecs::encode(chain, input, std::span{buffer}).error() ==
               codecs::error::invalid_prefix);
    BOOST_TEST(std::ranges::all_of(buffer, [](char character) { return character == '~'; }));
    BOOST_TEST_EQ(codecs::encoded_size(chain, input), 0U);
}

void a_link_refusing_the_intermediate_for_size_is_input_too_long() {
    // The outer link refuses the intermediate for its length (a 10-character part and 48 bytes of
    // hexadecimal, within the chain's bound): the size is the sentinel, which the core reads back
    // as input_too_long before any capacity check, prepare or allocation, in every form.
    auto const chain = codecs::over{formats::bech32("abcdefghij"), formats::hex};
    std::vector<std::uint8_t> const input = zeros(24);
    BOOST_TEST_EQ(codecs::encoded_size(chain, input), size_maximum);
    std::array<char, 200> buffer{};
    buffer.fill('~');
    BOOST_TEST(codecs::encode(chain, input, std::span{buffer}).error() ==
               codecs::error::input_too_long);
    BOOST_TEST(std::ranges::all_of(buffer, [](char character) { return character == '~'; }));
    std::string appended = "kept";
    BOOST_TEST(codecs::encode(chain, input, tokens::append_to(appended)).error() ==
               codecs::error::input_too_long);
    BOOST_TEST_EQ(appended, "kept");
    BOOST_TEST(codecs::encode(chain, input).error() == codecs::error::input_too_long);
    // A value inner link: the part leaves no room for the two bytes of a number.
    auto const value_chain = codecs::over{formats::bech32(std::string(83, 'a')), test::be16};
    test::number const value{0x1234};
    BOOST_TEST_EQ(codecs::encoded_size(value_chain, value), size_maximum);
    BOOST_TEST(codecs::encode(value_chain, value, tokens::append_to(appended)).error() ==
               codecs::error::input_too_long);
    BOOST_TEST_EQ(appended, "kept");
    BOOST_TEST(codecs::encode(value_chain, value).error() == codecs::error::input_too_long);
    BOOST_TEST(codecs::encode(value_chain, value, std::span{buffer}).error() ==
               codecs::error::input_too_long);
}

void transformers_keep_the_rule() {
    // A one-shot transformer: transform refuses, output_size keeps the one rule of every size.
    std::vector<std::uint8_t> const few = zeros(3);
    std::vector<std::uint8_t> const many = zeros(101);
    std::array<char, 300> buffer{};
    auto const no_part = codecs::encoder(formats::bech32);
    BOOST_TEST_EQ(no_part.output_size(many), 0U);
    BOOST_TEST(no_part.transform(many, buffer).error() == codecs::error::invalid_prefix);
    auto const too_long = codecs::encoder(formats::bech32("bc"));
    BOOST_TEST_EQ(too_long.output_size(many), size_maximum);
    BOOST_TEST(too_long.transform(many, buffer).error() == codecs::error::input_too_long);
    BOOST_TEST_EQ(
        codecs::encoder(formats::bech32("bc").words()).output_size(std::vector<std::uint8_t>{40}),
        0U);
    BOOST_TEST_EQ(codecs::encoder(formats::armor).output_size(few), 0U);
    BOOST_TEST_EQ(codecs::encoder(formats::armor("BAD\x01")).output_size(few), 0U);
    BOOST_TEST_EQ(codecs::encoder(formats::base58).output_size(many), size_maximum);
    BOOST_TEST_EQ(codecs::encoder(picky).output_size(zeros(5)), size_maximum);
    BOOST_TEST_EQ(codecs::encoder(refusing_picky).output_size(zeros(5)), 0U);
    BOOST_TEST_EQ(codecs::encoder(formats::hex).output_size(few), 6U);
    auto const secret_refusing = codecs::encoder(formats::bech32, codecs::secret_operation);
    BOOST_TEST_EQ(secret_refusing.output_size(few), 0U);
    BOOST_TEST(secret_refusing.transform(few, buffer).error() == codecs::error::invalid_prefix);
    // buffered reads output_size: the same errors at flush.
    auto whole = codecs::buffered(codecs::encoder(formats::bech32("bc")));
    BOOST_TEST(whole.send(many).has_value());
    BOOST_TEST(whole.flush().error() == codecs::error::input_too_long);
    auto unnamed = codecs::buffered(codecs::encoder(formats::bech32));
    BOOST_TEST(unnamed.flush().error() == codecs::error::invalid_prefix);
}

}  // namespace

int main() {
    bech32_refusals_prepare_nothing();
    armor_refusals_prepare_nothing();
    the_core_order_is_the_formats();
    a_chain_refuses_for_its_links();
    a_heap_intermediate_puts_codecs_tokens_back();
    a_link_refusing_the_intermediate_for_size_is_input_too_long();
    transformers_keep_the_rule();
    return boost::report_errors();
}
