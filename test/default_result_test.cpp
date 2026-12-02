// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The default result (D9): encode and decode without a token return the fixed result when the
// size is known at compile time, the heap one otherwise, and a typed value gives a fixed result
// when its value codec states a bound.

#include "support/armor_labels.hpp"
#include "support/be16.hpp"
#include "support/letters.hpp"
#include "support/saturating.hpp"
#include "support/shrinking.hpp"

#include <webcpp/codecs.hpp>
#include <webcpp/codecs/armor.hpp>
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
namespace test = webcpp::codecs::test;

template <class Expected, class Actual>
constexpr bool returns = std::is_same_v<Expected, Actual>;

// NOLINTBEGIN(modernize-avoid-c-arrays): the kind of input under test
using byte_array_32 = std::array<std::uint8_t, 32>;
using byte_c_array_32 = std::uint8_t[32];
// NOLINTEND(modernize-avoid-c-arrays)

// Encode of bytes of static size N: text<max_encoded_size(N)>.
static_assert(
    returns<codecs::result<codecs::text<64>>,
            decltype(codecs::encode(test::letters, std::declval<byte_array_32 const&>()))>);
static_assert(returns<codecs::result<codecs::text<64>>,
                      decltype(codecs::encode(test::letters,
                                              std::declval<std::span<std::uint8_t const, 32>>()))>);
static_assert(returns<codecs::result<codecs::text<64>>,
                      decltype(codecs::encode(test::letters, std::declval<byte_c_array_32&>()))>);
// secure's secret is secret (D10): the same bound, in D9's secret column.
static_assert(returns<codecs::result<codecs::secret_text<64>>,
                      decltype(codecs::encode(test::letters,
                                              std::declval<webcpp::secure::secret<32> const&>()))>);
static_assert(
    returns<codecs::result<codecs::text<64>>,
            decltype(codecs::encode(test::letters, std::declval<codecs::bytes<32> const&>()))>);
static_assert(
    returns<codecs::result<codecs::text<16>>,
            decltype(codecs::encode(test::letters, std::declval<codecs::text<8> const&>()))>);
// Anything else: the heap.
static_assert(returns<codecs::result<std::string>,
                      decltype(codecs::encode(test::letters,
                                              std::declval<std::vector<std::uint8_t> const&>()))>);
static_assert(returns<codecs::result<std::string>,
                      decltype(codecs::encode(test::letters,
                                              std::declval<std::span<std::uint8_t const>>()))>);
static_assert(returns<codecs::result<std::string>,
                      decltype(codecs::encode(test::letters, std::declval<std::string_view>()))>);
// A string literal is read as a std::string_view, its size not static (B5).
static_assert(returns<codecs::result<std::string>, decltype(codecs::encode(test::letters, "ab"))>);

// Decode of a text of static size N: bytes<max_decoded_size(N)>; otherwise the heap.
static_assert(
    returns<codecs::result<codecs::bytes<32>>,
            decltype(codecs::decode(test::letters, std::declval<codecs::text<64> const&>()))>);
static_assert(
    returns<codecs::result<codecs::bytes<2>>,
            decltype(codecs::decode(test::letters, std::declval<std::array<char, 4>>()))>);
static_assert(returns<codecs::result<std::vector<std::uint8_t>>,
                      decltype(codecs::decode(test::letters, std::declval<std::string const&>()))>);
static_assert(returns<codecs::result<std::vector<std::uint8_t>>,
                      decltype(codecs::decode(test::letters, std::declval<std::string_view>()))>);
static_assert(returns<codecs::result<std::vector<std::uint8_t>>,
                      decltype(codecs::decode(test::letters, "abpp"))>);

// An empty input of static size: text<0>; a bound that saturates is not a size held in place.
static_assert(returns<codecs::result<codecs::text<0>>,
                      decltype(codecs::encode(
                          test::letters, std::declval<std::array<std::uint8_t, 0> const&>()))>);
static_assert(returns<codecs::result<std::string>,
                      decltype(codecs::encode(
                          test::saturating, std::declval<std::array<std::uint8_t, 5> const&>()))>);
static_assert(returns<codecs::result<std::vector<std::uint8_t>>,
                      decltype(codecs::decode(test::saturating,
                                              std::declval<std::array<char, 9> const&>()))>);

// The armor (D11): armor_t's bound counts a label of 64 characters, basic_armor<L>'s is exactly its
// label's, in the public and the secret column alike; decode's bound is the same for both.
namespace formats = codecs::formats;
using public_key_armor = formats::basic_armor<test::public_key_label>;
static_assert(
    returns<codecs::result<codecs::text<286>>,
            decltype(codecs::encode(formats::armor("PUBLIC KEY"),
                                    std::declval<std::array<std::uint8_t, 91> const&>()))>);
static_assert(
    returns<codecs::result<codecs::text<178>>,
            decltype(codecs::encode(public_key_armor{},
                                    std::declval<std::array<std::uint8_t, 91> const&>()))>);
static_assert(returns<codecs::result<codecs::secret_text<97>>,
                      decltype(codecs::encode(public_key_armor{},
                                              std::declval<webcpp::secure::secret<32> const&>()))>);
static_assert(
    returns<codecs::result<codecs::text<52>>,
            decltype(codecs::encode(public_key_armor{},
                                    std::declval<std::array<std::uint8_t, 0> const&>()))>);
static_assert(returns<codecs::result<codecs::bytes<133>>,
                      decltype(codecs::decode(public_key_armor{},
                                              std::declval<codecs::text<178> const&>()))>);
static_assert(
    returns<codecs::result<codecs::bytes<133>>,
            decltype(codecs::decode(formats::armor, std::declval<codecs::text<178> const&>()))>);
static_assert(returns<codecs::result<std::string>,
                      decltype(codecs::encode(public_key_armor{},
                                              std::declval<std::vector<std::uint8_t> const&>()))>);
static_assert(returns<codecs::result<std::vector<std::uint8_t>>,
                      decltype(codecs::decode(public_key_armor{}, std::string_view{}))>);

// A typed value whose value codec states a bound: bytes<2>.
static_assert(returns<codecs::result<codecs::bytes<2>>,
                      decltype(codecs::encode(test::be16, std::declval<test::number const&>()))>);

void encodes_to_a_fixed_text() {
    byte_array_32 input_bytes{};
    input_bytes[0] = 0x01;
    input_bytes[31] = 0xff;
    auto const array_text = codecs::encode(test::letters, input_bytes);
    BOOST_TEST(array_text.has_value());
    BOOST_TEST_EQ(array_text.value().size(), 64U);
    std::string_view const array_view = array_text.value().view();
    BOOST_TEST(array_view.starts_with("ab"));
    BOOST_TEST(array_view.ends_with("pp"));
    auto const span_text =
        codecs::encode(test::letters, std::span<std::uint8_t const, 32>{input_bytes});
    BOOST_TEST(span_text.has_value());
    BOOST_TEST(span_text.value() == array_text.value());
    byte_c_array_32 c_array_bytes{};
    c_array_bytes[0] = 0x01;
    c_array_bytes[31] = 0xff;
    auto const c_array_text = codecs::encode(test::letters, c_array_bytes);
    BOOST_TEST(c_array_text.has_value());
    BOOST_TEST(c_array_text.value() == array_text.value());
}

void encodes_to_the_heap() {
    std::vector<std::uint8_t> const heap_bytes{0x01, 0xff};
    auto const heap_text = codecs::encode(test::letters, heap_bytes);
    BOOST_TEST(heap_text.has_value());
    BOOST_TEST(heap_text.value() == "abpp");
    auto const literal_text = codecs::encode(test::letters, "ab");
    BOOST_TEST(literal_text.has_value());
    BOOST_TEST_EQ(literal_text.value().size(), 4U);
    auto const empty_text = codecs::encode(test::letters, std::vector<std::uint8_t>{});
    BOOST_TEST(empty_text.has_value());
    BOOST_TEST(empty_text.value().empty());
}

void encodes_a_typed_value() {
    auto const encoded = codecs::encode(test::be16, test::number{0x1234});
    BOOST_TEST(encoded.has_value());
    BOOST_TEST_EQ(encoded.value().size(), 2U);
    BOOST_TEST_EQ(encoded.value().data()[0], 0x12);
    BOOST_TEST_EQ(encoded.value().data()[1], 0x34);
}

void a_fixed_text_round_trips_with_no_heap() {
    byte_array_32 input_bytes{};
    for (std::size_t index = 0; index < input_bytes.size(); ++index) {
        input_bytes[index] = static_cast<std::uint8_t>(index * 7U);
    }
    auto const encoded = codecs::encode(test::letters, input_bytes);
    BOOST_TEST(encoded.has_value());
    auto const decoded = codecs::decode(test::letters, encoded.value());
    BOOST_TEST(decoded.has_value());
    BOOST_TEST_EQ(decoded.value().size(), 32U);
    BOOST_TEST(std::ranges::equal(decoded.value().view(), input_bytes));
    // A view of the fixed text is a text of run-time size: the heap.
    auto const from_view = codecs::decode(test::letters, encoded.value().view());
    BOOST_TEST(from_view.has_value());
    BOOST_TEST(std::ranges::equal(from_view.value(), input_bytes));
}

void decodes_to_the_heap() {
    auto const decoded = codecs::decode(test::letters, std::string{"abpp"});
    BOOST_TEST(decoded.has_value());
    std::vector<std::uint8_t> const expected{0x01, 0xff};
    BOOST_TEST(decoded.value() == expected);
    auto const from_literal = codecs::decode(test::letters, "abpp");
    BOOST_TEST(from_literal.has_value());
    BOOST_TEST(from_literal.value() == expected);
}

void empty_inputs_give_empty_results() {
    auto const empty_fixed_text = codecs::encode(test::letters, std::array<std::uint8_t, 0>{});
    BOOST_TEST(empty_fixed_text.has_value());
    BOOST_TEST_EQ(empty_fixed_text.value().size(), 0U);
    std::string_view const empty_view = empty_fixed_text.value().view();
    BOOST_TEST(empty_view.empty());
    auto const empty_heap_bytes = codecs::decode(test::letters, "");
    BOOST_TEST(empty_heap_bytes.has_value());
    BOOST_TEST(empty_heap_bytes.value().empty());
    auto const empty_string_bytes = codecs::decode(test::letters, std::string{});
    BOOST_TEST(empty_string_bytes.has_value());
    BOOST_TEST(empty_string_bytes.value().empty());
}

void an_input_whose_bound_saturates_is_too_long() {
    // The format's bound saturates past 4 bytes and 8 characters; its functions, which write `!`
    // and report checksum_mismatch, are never reached.
    auto const heap_input = codecs::encode(
        test::saturating, std::vector<std::uint8_t>(test::saturating_t::most_bytes + 1));
    BOOST_TEST(!heap_input.has_value());
    BOOST_TEST(heap_input.error() == codecs::error::input_too_long);
    auto const static_input = codecs::encode(
        test::saturating, std::array<std::uint8_t, test::saturating_t::most_bytes + 1>{});
    BOOST_TEST(!static_input.has_value());
    BOOST_TEST(static_input.error() == codecs::error::input_too_long);
    std::string const long_string(test::saturating_t::most_characters + 1, 'a');
    auto const heap_text = codecs::decode(test::saturating, long_string);
    BOOST_TEST(!heap_text.has_value());
    BOOST_TEST(heap_text.error() == codecs::error::input_too_long);
    auto const static_text = codecs::decode(
        test::saturating, std::array<char, test::saturating_t::most_characters + 1>{});
    BOOST_TEST(!static_text.has_value());
    BOOST_TEST(static_text.error() == codecs::error::input_too_long);
    // Up to the bound the format's own functions run.
    auto const at_bound =
        codecs::encode(test::saturating, std::vector<std::uint8_t>(test::saturating_t::most_bytes));
    BOOST_TEST(at_bound.error() == codecs::error::checksum_mismatch);
}

void a_heap_result_holds_what_was_written() {
    // shrinking asks for one element more than it writes: every result holds the written count,
    // the fixed ones and the heap ones.
    std::vector<std::uint8_t> const heap_bytes{0x01, 0xff};
    auto const heap_text = codecs::encode(test::shrinking, heap_bytes);
    BOOST_TEST(heap_text.has_value());
    BOOST_TEST_EQ(heap_text.value().size(), 4U);
    BOOST_TEST(heap_text.value() == "abpp");
    auto const fixed_text =
        codecs::encode(test::shrinking, std::array<std::uint8_t, 2>{0x01, 0xff});
    BOOST_TEST(fixed_text.has_value());
    BOOST_TEST_EQ(fixed_text.value().size(), 4U);
    BOOST_TEST(fixed_text.value().view() == "abpp");
    auto const heap_decoded = codecs::decode(test::shrinking, std::string{"abpp"});
    BOOST_TEST(heap_decoded.has_value());
    BOOST_TEST((heap_decoded.value() == heap_bytes));
    auto const fixed_decoded = codecs::decode(test::shrinking, codecs::text<4>{});
    BOOST_TEST(fixed_decoded.has_value());
    BOOST_TEST_EQ(fixed_decoded.value().size(), 0U);
}

void the_errors_reach_the_caller() {
    auto const odd = codecs::decode(test::letters, std::string{"abp"});
    BOOST_TEST(!odd.has_value());
    BOOST_TEST(odd.error() == codecs::error::invalid_length);
    auto const foreign = codecs::decode(test::letters, std::string{"abq"});
    BOOST_TEST(!foreign.has_value());
    BOOST_TEST(foreign.error() == codecs::error::invalid_character);
    // An empty fixed text decodes to no bytes.
    auto const empty_fixed = codecs::decode(test::letters, codecs::text<4>{});
    BOOST_TEST(empty_fixed.has_value());
    BOOST_TEST_EQ(empty_fixed.value().size(), 0U);
}

}  // namespace

int main() {
    encodes_to_a_fixed_text();
    encodes_to_the_heap();
    encodes_a_typed_value();
    a_fixed_text_round_trips_with_no_heap();
    decodes_to_the_heap();
    empty_inputs_give_empty_results();
    an_input_whose_bound_saturates_is_too_long();
    a_heap_result_holds_what_was_written();
    the_errors_reach_the_caller();
    return boost::report_errors();
}
