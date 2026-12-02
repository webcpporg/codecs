// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// over (D11): a format of two links, on the tests' own formats and, for the spec's scenario "Hex
// over base64", on hex and base64. Its name, its deduction with and without an allocator, a chain
// of codecs and a chain of a value codec, the default results it gives (in place when the input's
// type states its size), its bounds and the refusals that follow from them, the order of the
// errors, nesting, constant time, and the secret chain: the links' secret overloads run (ruling R7)
// and the intermediate, in place and on the heap, is wiped, as secure's wipe seam records it, also
// for a chain of a value codec made secret by its token alone.
// The decode of a value under the inner value codec's decode bound (design D2, D3): from a text of
// a dynamic size the intermediate is in place when the bound is at most 4096 bytes (no heap, the
// decode noexcept), and from the chain's allocator of exactly the written size above it; an
// intermediate past the bound is input_too_long before it is made (no allocation, no wipe, the
// value codec not called), after the outer link's own error; the error is the direct decode's on
// every path; a value codec with no decode bound, and the outer level of a chain of chains (R8),
// keep the heap.

#include "support/wipe_recorder.hpp"

#include "support/counting.hpp"

#include "support/allocators.hpp"
#include "support/arena.hpp"
#include "support/be16.hpp"
#include "support/bounded_records.hpp"
#include "support/letters.hpp"
#include "support/saturating.hpp"
#include "support/secret_tokens.hpp"
#include "support/tagged_letters.hpp"

#include <webcpp/codecs.hpp>
#include <webcpp/codecs/armor.hpp>
#include <webcpp/codecs/base64.hpp>
#include <webcpp/codecs/hex.hpp>
#include <webcpp/secure/secret.hpp>

#include <boost/core/lightweight_test.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <memory>
#include <memory_resource>
#include <span>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <vector>

namespace over_test {
namespace {

namespace codecs = webcpp::codecs;
namespace formats = webcpp::codecs::formats;
namespace secure = webcpp::secure;
namespace test = webcpp::codecs::test;
namespace tokens = webcpp::codecs::tokens;

/** A format of letters that says it is constant time. */
struct steady_t {
    /** The format's name. */
    static constexpr std::string_view name = "steady";
};

/** A value of a value codec of bytes that is secret: sixteen bits. */
struct sealed_number {
    /** The bits. */
    std::uint16_t value;

    /** Equal when the bits are. */
    bool operator==(sealed_number const&) const = default;
};

/** The format of `sealed_number`: two bytes, big endian, by a value codec that is secret. */
struct seal_t {
    /** The format's name. */
    static constexpr std::string_view name = "seal";
};

}  // namespace
}  // namespace over_test

namespace webcpp::codecs {

/** steady is letters (whole_letters' codec, of no configuration), and constant time. */
template <>
struct codec<over_test::steady_t> : codec<test::whole_letters_t> {
    /** The format is constant time. */
    static constexpr bool constant_time = true;
};

/** A sealed number is secret. */
template <>
struct is_secret<over_test::sealed_number> : std::true_type {};

/** The value codec of seal: two bytes, a bound, and secret. */
template <>
struct value_codec<over_test::seal_t, over_test::sealed_number> {
    /** Bytes. */
    static constexpr output_kind output = output_kind::bytes;
    /** Two bytes, always. */
    static constexpr std::size_t max_encoded_size = 2;
    /** The value is secret. */
    static constexpr bool secret = true;

    /** Two bytes. */
    static std::size_t encoded_size(over_test::seal_t const& /*format*/,
                                    over_test::sealed_number const& /*held_value*/) noexcept {
        return 2;
    }

    /** Writes the high byte then the low byte. */
    static result<std::size_t> encode(over_test::seal_t const& /*format*/,
                                      over_test::sealed_number const& held_value,
                                      std::span<std::uint8_t> output_bytes) noexcept {
        return test::write_be16(held_value.value, output_bytes);
    }

    /** Reads two bytes. */
    static result<over_test::sealed_number> decode(
        over_test::seal_t const& /*format*/, std::span<std::uint8_t const> input_bytes) noexcept {
        if (input_bytes.size() != 2) {
            return error::invalid_length;
        }
        return over_test::sealed_number{test::read_be16(input_bytes)};
    }
};

}  // namespace webcpp::codecs

namespace over_test {
namespace {

/** 16 bytes, the spec's scenario's input. */
std::array<std::uint8_t, 16> bytes_16() {
    std::array<std::uint8_t, 16> held_bytes{};
    for (std::size_t index = 0; index < held_bytes.size(); ++index) {
        held_bytes[index] = static_cast<std::uint8_t>((index * 17U) + 3U);
    }
    return held_bytes;
}

// The name, joined in a static array, and the format's own requirements.
constexpr auto letters_over_letters = codecs::over{test::letters, test::letters};
static_assert(codecs::format<std::remove_cv_t<decltype(letters_over_letters)>>);
static_assert(std::remove_cv_t<decltype(letters_over_letters)>::name == "letters over letters");
static_assert(codecs::over<test::letters_t, test::be16_t>::name == "letters over be16");
static_assert(codecs::over<test::letters_t, codecs::over<test::letters_t, test::be16_t>>::name ==
              "letters over letters over be16");

// Deduction from values, with and without an allocator; the default allocator is std::allocator's.
static_assert(
    std::is_same_v<std::remove_cv_t<decltype(letters_over_letters)>,
                   codecs::over<test::letters_t, test::letters_t, std::allocator<std::uint8_t>>>);
static_assert(
    std::is_same_v<decltype(codecs::over{test::letters, test::be16,
                                         std::pmr::polymorphic_allocator<std::uint8_t>{}}),
                   codecs::over<test::letters_t, test::be16_t,
                                std::pmr::polymorphic_allocator<std::uint8_t>>>);
static_assert(std::is_same_v<decltype(codecs::over{test::letters, test::be16}),
                             codecs::over<test::letters_t, test::be16_t>>);

// What `over` converts: a chain of two codecs converts bytes, and a chain with a value codec its
// values; an outer link with no codec converts nothing.
static_assert(
    codecs::encodable<std::vector<std::uint8_t>, std::remove_cv_t<decltype(letters_over_letters)>>);
static_assert(
    codecs::decodable<std::vector<std::uint8_t>, std::remove_cv_t<decltype(letters_over_letters)>>);
static_assert(codecs::encodable<test::number, codecs::over<test::letters_t, test::be16_t>>);
static_assert(codecs::decodable<test::number, codecs::over<test::letters_t, test::be16_t>>);
static_assert(
    !codecs::encodable<std::vector<std::uint8_t>, codecs::over<test::letters_t, test::be16_t>>);
static_assert(!codecs::encodable<test::number, codecs::over<test::letters_t, test::letters_t>>);
static_assert(
    !codecs::encodable<std::vector<std::uint8_t>, codecs::over<test::be16_t, test::letters_t>>);

void a_chain_of_codecs() {
    auto const input = bytes_16();
    // The spec's scenario on the tests' formats: 16 bytes, 64 characters, in place.
    auto const encoded = codecs::encode(letters_over_letters, input);
    static_assert(std::is_same_v<decltype(encoded), codecs::result<codecs::text<64>> const>);
    BOOST_TEST(encoded.has_value());
    BOOST_TEST(encoded.value().view() == test::letters_of_letters(input));
    BOOST_TEST_EQ(encoded.value().size(), 64U);
    auto const decoded = codecs::decode(letters_over_letters, encoded.value());
    static_assert(std::is_same_v<decltype(decoded), codecs::result<codecs::bytes<16>> const>);
    BOOST_TEST(decoded.has_value());
    BOOST_TEST(std::ranges::equal(decoded.value().view(), input));
    // The exact sizes.
    BOOST_TEST_EQ(codecs::encoded_size(letters_over_letters, input), 64U);
    BOOST_TEST_EQ(codecs::max_decoded_size(letters_over_letters, encoded.value()), 16U);
    // A size known at run time gives the heap results.
    std::vector<std::uint8_t> const bytes_vector(input.begin(), input.end());
    auto const heap_encoded = codecs::encode(letters_over_letters, bytes_vector);
    static_assert(std::is_same_v<decltype(heap_encoded), codecs::result<std::string> const>);
    BOOST_TEST(heap_encoded.value() == test::letters_of_letters(input));
    auto const heap_decoded = codecs::decode(letters_over_letters, heap_encoded.value());
    static_assert(
        std::is_same_v<decltype(heap_decoded), codecs::result<std::vector<std::uint8_t>> const>);
    BOOST_TEST((heap_decoded.value() == bytes_vector));
    // The typed decodes and the tokens.
    auto const as_array =
        codecs::decode<std::array<std::uint8_t, 16>>(letters_over_letters, encoded.value());
    BOOST_TEST(as_array.value() == input);
    BOOST_TEST(codecs::decode<std::string>(letters_over_letters, heap_encoded.value()).value() ==
               std::string(input.begin(), input.end()));
    BOOST_TEST(codecs::encode(letters_over_letters, bytes_vector, tokens::return_string).value() ==
               test::letters_of_letters(input));
    BOOST_TEST_EQ(codecs::encode(letters_over_letters, input, tokens::fixed<64>{}).value().size(),
                  64U);
    // Empty, in every form.
    BOOST_TEST(codecs::encode(letters_over_letters, std::vector<std::uint8_t>{}).value().empty());
    BOOST_TEST(codecs::decode(letters_over_letters, std::string_view{}).value().empty());
    BOOST_TEST_EQ(
        codecs::encode(letters_over_letters, std::array<std::uint8_t, 0>{}).value().size(), 0U);
}

/**
 The spec's "Hex over base64": 16 bytes encoded with `over{formats::hex, formats::base64}` and
 decoded back give the hex of the base64 text and the bytes, and nothing is allocated, the
 intermediate being in place; base64url and the padding omitted likewise, and the heap form
 allocates (the bound of a run-time input is not known).
*/
void hex_over_base64() {
    namespace formats = webcpp::codecs::formats;
    auto const input = bytes_16();
    codecs::over const chain{formats::hex, formats::base64};
    auto const base64_result = codecs::encode(formats::base64, input);
    std::string const base64_text{base64_result.value().view()};
    std::string const expected = codecs::encode(formats::hex, base64_text).value();
    BOOST_TEST_EQ(base64_text.size(), 24U);
    BOOST_TEST_EQ(expected.size(), 48U);
    bool volatile verdict = false;
    test::expect_no_allocation("hex over base64", [&] {
        auto const encoded = codecs::encode(chain, input);
        static_assert(std::is_same_v<decltype(encoded), codecs::result<codecs::text<48>> const>);
        auto const decoded = codecs::decode(chain, encoded.value());
        verdict = encoded.has_value() && encoded.value().view() == expected &&
                  decoded.has_value() && std::ranges::equal(decoded.value().view(), input);
    });
    BOOST_TEST(verdict);
    BOOST_TEST_EQ(codecs::encoded_size(chain, input), 48U);
    // The padding omitted, in base64url's default: 22 characters, 44 hex digits.
    codecs::over const url_chain{formats::hex, formats::base64url};
    auto const url_encoded = codecs::encode(url_chain, input);
    BOOST_TEST(url_encoded.has_value() && url_encoded.value().size() == 44);
    auto const url_decoded = codecs::decode(url_chain, url_encoded.value());
    BOOST_TEST(url_decoded.has_value() && std::ranges::equal(url_decoded.value().view(), input));
    auto const url_text_result = codecs::encode(formats::base64url, input);
    std::string const url_text{url_text_result.value().view()};
    BOOST_TEST(url_encoded.value().view() == codecs::encode(formats::hex, url_text).value());
    // A run-time input is on the heap, and base64 over hex reads the hex back.
    std::vector<std::uint8_t> const bytes_vector(input.begin(), input.end());
    auto const heap_encoded = codecs::encode(chain, bytes_vector);
    BOOST_TEST(heap_encoded.has_value() && heap_encoded.value() == expected);
    auto const heap_decoded = codecs::decode(chain, heap_encoded.value());
    BOOST_TEST(heap_decoded.has_value() && heap_decoded.value() == bytes_vector);
    // The errors of either link: the outer's invalid_character, then the inner's.
    BOOST_TEST(codecs::decode(chain, std::string_view{"zz"}).error() ==
               codecs::error::invalid_character);
    std::string const inner_fault = codecs::encode(formats::hex, std::string_view{"Zh=="}).value();
    BOOST_TEST(codecs::decode(chain, inner_fault).error() == codecs::error::invalid_padding);
}

void the_buffer_forms() {
    auto const input = bytes_16();
    std::array<char, 80> text_buffer{};
    auto const written = codecs::encode(letters_over_letters, input, std::span<char>{text_buffer});
    BOOST_TEST(written.has_value());
    BOOST_TEST_EQ(written.value(), 64U);
    BOOST_TEST((std::string_view{text_buffer.data(), 64} == test::letters_of_letters(input)));
    // A buffer too short is refused, nothing is written.
    std::array<char, 63> short_buffer{};
    BOOST_TEST(codecs::encode(letters_over_letters, input, std::span<char>{short_buffer}).error() ==
               codecs::error::output_too_small);
    BOOST_TEST(std::ranges::all_of(short_buffer, [](char byte_value) { return byte_value == 0; }));
    // The decode, into the text's own storage: the bytes come out right.
    std::array<std::uint8_t, 64> in_place{};
    std::ranges::copy(std::string_view{text_buffer.data(), 64}, in_place.begin());
    auto const text_in_buffer =
        std::string_view{reinterpret_cast<char const*>(in_place.data()), 64};
    auto const decoded =
        codecs::decode(letters_over_letters, text_in_buffer, std::span<std::uint8_t>{in_place});
    BOOST_TEST(decoded.has_value());
    BOOST_TEST_EQ(decoded.value(), 16U);
    BOOST_TEST(std::equal(input.begin(), input.end(), in_place.begin()));
    std::array<std::uint8_t, 15> short_bytes{};
    BOOST_TEST(codecs::decode(letters_over_letters, test::letters_of_letters(input),
                              std::span<std::uint8_t>{short_bytes})
                   .error() == codecs::error::output_too_small);
}

void the_errors_and_their_order() {
    // The outer link reads the text first: its error is the chain's.
    BOOST_TEST(codecs::decode(letters_over_letters, "abcz").error() ==
               codecs::error::invalid_character);
    BOOST_TEST(codecs::decode(letters_over_letters, "abc").error() ==
               codecs::error::invalid_length);
    // The inner link reads what the outer link gave: here "ab" is 0x01 and "cd" is 0x23.
    constexpr auto be16_over_letters = codecs::over{test::letters, test::be16};
    BOOST_TEST(codecs::decode<test::number>(be16_over_letters, "bcde").value() ==
               test::number{0x1234});
    BOOST_TEST(codecs::decode<test::number>(be16_over_letters, "bcdebf").error() ==
               codecs::error::invalid_length);
    // The outer link's character error first.
    BOOST_TEST(codecs::decode<test::number>(be16_over_letters, "bcdebz").error() ==
               codecs::error::invalid_character);
    // An odd count of letters in the inner text: the outer link decodes "abc" and the inner link
    // finds it odd.
    BOOST_TEST(
        codecs::decode(letters_over_letters, test::letters_of(std::string_view{"abc"})).error() ==
        codecs::error::invalid_length);
    // A character outside the inner link's alphabet: the outer link decodes the text to "aq", and
    // the inner link finds 'q', past 'p'.
    std::string const invalid_inner =
        codecs::encode(test::letters, std::string_view{"aq"}, tokens::return_string).value();
    BOOST_TEST(codecs::decode(letters_over_letters, invalid_inner).error() ==
               codecs::error::invalid_character);
    // An inner link whose encode fails after its size is known: its error reaches the caller, from
    // the buffer form and the default one, and the exact size is a bound that finds it.
    constexpr auto failing_over = codecs::over{test::letters, test::be16};
    BOOST_TEST(codecs::encode(failing_over, test::failing_number{1}).error() ==
               codecs::error::checksum_mismatch);
    BOOST_TEST(codecs::encode(failing_over, test::bounded_failing_number{1}).error() ==
               codecs::error::checksum_mismatch);
    std::array<char, 8> buffer{};
    BOOST_TEST(
        codecs::encode(failing_over, test::failing_number{1}, std::span<char>{buffer}).error() ==
        codecs::error::checksum_mismatch);
}

void a_chain_with_a_value_codec() {
    constexpr auto be16_over_letters = codecs::over{test::letters, test::be16};
    // The spec's value: number{0x1234} is the bytes 0x12 0x34, the letters "bcde".
    auto const encoded = codecs::encode(be16_over_letters, test::number{0x1234});
    static_assert(std::is_same_v<decltype(encoded), codecs::result<codecs::text<4>> const>);
    BOOST_TEST(encoded.value().view() == "bcde");
    auto const decoded = codecs::decode<test::number>(be16_over_letters, encoded.value());
    BOOST_TEST(decoded.has_value());
    BOOST_TEST(decoded.value() == test::number{0x1234});
    BOOST_TEST(codecs::decode<test::number>(be16_over_letters, std::string{"bcde"}).value() ==
               test::number{0x1234});
    // The value codec's buffer form.
    std::array<char, 8> buffer{};
    BOOST_TEST_EQ(
        codecs::encode(be16_over_letters, test::number{0x1234}, std::span<char>{buffer}).value(),
        4U);
    BOOST_TEST((std::string_view{buffer.data(), 4} == "bcde"));
    BOOST_TEST(
        codecs::encode(be16_over_letters, test::number{0x1234}, std::span<char>{buffer.data(), 3})
            .error() == codecs::error::output_too_small);
    BOOST_TEST_EQ(codecs::encoded_size(be16_over_letters, test::number{0x1234}), 4U);
    // A value codec of text with no stated bound: the intermediate is on the heap, the result a
    // string, which is what encoding the digits through letters gives.
    auto const heap_encoded = codecs::encode(be16_over_letters, test::hex_number{0x1234});
    static_assert(std::is_same_v<decltype(heap_encoded), codecs::result<std::string> const>);
    BOOST_TEST(
        heap_encoded.value() ==
        codecs::encode(test::letters, std::string_view{"1234"}, tokens::return_string).value());
    BOOST_TEST(codecs::decode<test::hex_number>(be16_over_letters, heap_encoded.value()).value() ==
               test::hex_number{0x1234});
    // A chain of three links: the value codec under two codecs.
    constexpr auto twice = codecs::over{test::letters, be16_over_letters};
    auto const nested = codecs::encode(twice, test::number{0x1234});
    static_assert(std::is_same_v<decltype(nested), codecs::result<codecs::text<8>> const>);
    BOOST_TEST(
        nested.value().view() ==
        codecs::encode(test::letters, std::string_view{"bcde"}, tokens::return_string).value());
    BOOST_TEST(codecs::decode<test::number>(twice, nested.value()).value() == test::number{0x1234});
}

void the_bounds_and_the_refusals() {
    using chain_codec = codecs::codec<std::remove_cv_t<decltype(letters_over_letters)>>;
    static_assert(chain_codec::max_encoded_size(16) == 64);
    static_assert(chain_codec::max_decoded_size(64) == 16);
    static_assert(chain_codec::max_encoded_size(0) == 0);
    // The bound saturates when the inner link's does, and when the outer link's does.
    constexpr std::size_t most = std::numeric_limits<std::size_t>::max();
    static_assert(chain_codec::max_encoded_size((most / 4) + 1) == most);
    static_assert(chain_codec::max_encoded_size(most) == most);
    using inner_saturating = codecs::codec<codecs::over<test::letters_t, test::saturating_t>>;
    static_assert(inner_saturating::max_encoded_size(test::saturating_t::most_bytes) == 16);
    static_assert(inner_saturating::max_encoded_size(test::saturating_t::most_bytes + 1) == most);
    using outer_saturating = codecs::codec<codecs::over<test::saturating_t, test::letters_t>>;
    static_assert(outer_saturating::max_encoded_size(2) == 8);
    static_assert(outer_saturating::max_encoded_size(3) == most);
    static_assert(outer_saturating::max_decoded_size(test::saturating_t::most_characters) == 2);
    static_assert(outer_saturating::max_decoded_size(test::saturating_t::most_characters + 1) ==
                  most);
    // An input whose bound saturates is refused before any link reads it, in every form: the
    // saturating format's functions report checksum_mismatch if they ever run.
    constexpr auto inner_chain = codecs::over{test::letters, test::saturating};
    constexpr auto outer_chain = codecs::over{test::saturating, test::letters};
    std::vector<std::uint8_t> const long_bytes(test::saturating_t::most_bytes + 1);
    std::array<std::uint8_t, test::saturating_t::most_bytes + 1> const long_array{};
    BOOST_TEST(codecs::encode(inner_chain, long_bytes).error() == codecs::error::input_too_long);
    BOOST_TEST(codecs::encode(inner_chain, long_array).error() == codecs::error::input_too_long);
    std::array<char, 64> buffer{};
    BOOST_TEST(codecs::encode(inner_chain, long_array, std::span<char>{buffer}).error() ==
               codecs::error::input_too_long);
    std::vector<std::uint8_t> const three_bytes(3);
    BOOST_TEST(codecs::encode(outer_chain, three_bytes).error() == codecs::error::input_too_long);
    std::string const long_text(test::saturating_t::most_characters + 1, 'a');
    BOOST_TEST(codecs::decode(outer_chain, long_text).error() == codecs::error::input_too_long);
    BOOST_TEST_EQ(codecs::encoded_size(inner_chain, long_bytes), most);
}

void a_chain_of_chains() {
    constexpr auto three = codecs::over{test::letters, codecs::over{test::letters, test::letters}};
    static_assert(std::remove_cv_t<decltype(three)>::name == "letters over letters over letters");
    auto const input = bytes_16();
    auto const encoded = codecs::encode(three, input);
    static_assert(std::is_same_v<decltype(encoded), codecs::result<codecs::text<128>> const>);
    BOOST_TEST(encoded.value().view() ==
               test::letters_of(std::string_view{test::letters_of_letters(input)}));
    auto const decoded = codecs::decode(three, encoded.value());
    BOOST_TEST(std::ranges::equal(decoded.value().view(), input));
    // The heap, through three links.
    std::vector<std::uint8_t> const bytes_vector(input.begin(), input.end());
    auto const heap_encoded = codecs::encode(three, bytes_vector);
    BOOST_TEST(heap_encoded.value() == std::string{encoded.value().view()});
    BOOST_TEST((codecs::decode<std::vector<std::uint8_t>>(three, heap_encoded.value()).value() ==
                bytes_vector));
}

void constant_time_follows_the_links() {
    using plain_chain = codecs::codec<codecs::over<test::letters_t, test::letters_t>>;
    using mixed_chain = codecs::codec<codecs::over<steady_t, test::letters_t>>;
    using steady_chain = codecs::codec<codecs::over<steady_t, steady_t>>;
    static_assert(!plain_chain::constant_time);
    static_assert(!mixed_chain::constant_time);
    static_assert(!codecs::codec<codecs::over<test::letters_t, steady_t>>::constant_time);
    static_assert(steady_chain::constant_time);
}

/** 32 secret bytes. */
secure::secret<32> make_key() {
    secure::secret<32> made;
    for (std::size_t index = 0; index < 32; ++index) {
        made.writable()[index] = static_cast<std::uint8_t>(index * 8U);
    }
    return made;
}

void a_secret_chain_wipes_its_intermediate() {
    constexpr auto chain = codecs::over{test::letters, test::letters};
    auto const key = make_key();
    auto const public_input = bytes_16();
    std::string const expected = test::letters_of_letters(key.bytes());
    // A secret input: a secret result of the bound, in place, and the intermediate (the 64 letters
    // of the inner link) wiped.
    test::clear_wipes();
    auto const encoded = codecs::encode(chain, key);
    static_assert(
        std::is_same_v<decltype(encoded), codecs::result<codecs::secret_text<128>> const>);
    BOOST_TEST(encoded.value().view() == expected);
    BOOST_TEST(test::wiped_of_size(64));
    // A public input wipes nothing.
    test::clear_wipes();
    BOOST_TEST(codecs::encode(chain, public_input).has_value());
    BOOST_TEST_EQ(test::wipes.count, 0U);
    // The decode into a secret type: the intermediate of the outer link (the inner letters, 64
    // bytes) is wiped.
    test::clear_wipes();
    auto const decoded = codecs::decode<codecs::secret_bytes<32>>(chain, expected);
    BOOST_TEST(decoded.has_value());
    BOOST_TEST(std::ranges::equal(decoded.value().view(), key.bytes()));
    BOOST_TEST(test::wiped_of_size(64));
    // And through a secret token, with the text of a size known at compile time.
    test::clear_wipes();
    auto const public_text = codecs::encode(chain, public_input);
    BOOST_TEST(public_text.has_value());
    auto const through_token = codecs::decode(chain, public_text.value(), tokens::secret);
    static_assert(
        std::is_same_v<decltype(through_token), codecs::result<codecs::secret_bytes<16>> const>);
    BOOST_TEST(std::ranges::equal(through_token.value().view(), public_input));
    // The 64 letters decode to 32 bytes between the links.
    BOOST_TEST(test::wiped_of_size(32));
    // The buffer form of a secret input.
    std::array<char, 128> buffer{};
    test::clear_wipes();
    BOOST_TEST(codecs::encode(chain, key, std::span<char>{buffer}).has_value());
    BOOST_TEST((std::string_view{buffer.data(), 128} == expected));
    BOOST_TEST(test::wiped_of_size(64));
}

void a_secret_chain_on_the_heap_wipes_too() {
    constexpr auto chain = codecs::over{test::letters, test::letters};
    std::vector<std::uint8_t> const input(40, 0x5a);
    std::string const expected = test::letters_of_letters(input);
    test::clear_wipes();
    auto const encoded = codecs::encode(chain, input, tokens::secret);
    static_assert(std::is_same_v<decltype(encoded), codecs::result<codecs::secret_string> const>);
    BOOST_TEST(encoded.value().view() == expected);
    // The intermediate, 80 letters on the heap, was wiped before the allocator got it back.
    BOOST_TEST(test::wiped_of_size(80));
    test::clear_wipes();
    auto const decoded = codecs::decode<codecs::secret_byte_vector>(chain, expected);
    BOOST_TEST(decoded.has_value());
    BOOST_TEST_EQ(decoded.value().size(), 40U);
    BOOST_TEST(test::wiped_of_size(80));
    // A public operation on the heap wipes nothing.
    test::clear_wipes();
    BOOST_TEST(codecs::encode(chain, input).has_value());
    BOOST_TEST_EQ(test::wipes.count, 0U);
}

void a_secret_value_makes_the_chain_secret() {
    constexpr auto chain = codecs::over{test::letters, seal_t{}};
    static_assert(codecs::value_codec<std::remove_cv_t<decltype(chain)>, sealed_number>::secret);
    test::clear_wipes();
    auto const encoded = codecs::encode(chain, sealed_number{0x1234});
    static_assert(std::is_same_v<decltype(encoded), codecs::result<codecs::secret_text<4>> const>);
    BOOST_TEST(encoded.value().view() == "bcde");
    // The two bytes of the value codec, between the links, wiped.
    BOOST_TEST(test::wiped_of_size(2));
    test::clear_wipes();
    auto const decoded = codecs::decode<sealed_number>(chain, std::string_view{"bcde"});
    BOOST_TEST(decoded.value() == sealed_number{0x1234});
    BOOST_TEST(test::wiped_of_size(2));
}

void the_links_secret_overloads_run_in_a_secret_chain() {
    // R7 through the chain: a public operation runs no secret overload of either link, a secret
    // one runs the secret overloads of both, in the order the chain calls them.
    constexpr auto chain = codecs::over{test::tagged_letters, test::tagged_letters};
    auto const public_input = bytes_16();
    test::tagged_calls.reset();
    auto const public_text = codecs::encode(chain, public_input);
    BOOST_TEST(public_text.has_value());
    BOOST_TEST_EQ(test::tagged_calls.total(), 0U);
    test::tagged_calls.reset();
    BOOST_TEST(codecs::decode(chain, public_text.value()).has_value());
    BOOST_TEST_EQ(test::tagged_calls.total(), 0U);
    // The encode: the probe of the encode's faults runs the inner link's size and encode into the
    // intermediate in place, to ask the outer link about its bytes; the exact size runs the inner
    // link's size and encode and the outer link's size; the encode runs the inner link's size and
    // encode and the outer link's encode.
    auto const key = make_key();
    test::tagged_calls.reset();
    auto const secret_text = codecs::encode(chain, key);
    BOOST_TEST(secret_text.has_value());
    BOOST_TEST_EQ(test::tagged_calls.encoded_size, 4U);
    BOOST_TEST_EQ(test::tagged_calls.encode, 4U);
    BOOST_TEST_EQ(test::tagged_calls.decoded_size, 0U);
    BOOST_TEST_EQ(test::tagged_calls.decode, 0U);
    BOOST_TEST(secret_text.value().view() == test::letters_of_letters(key.bytes()));
    // The decode into a secret type: the exact size runs the outer link's size and decode and the
    // inner link's size; the decode runs the outer link's size and decode and the inner link's
    // decode.
    test::tagged_calls.reset();
    auto const secret_bytes =
        codecs::decode<codecs::secret_bytes<32>>(chain, secret_text.value().view());
    BOOST_TEST(secret_bytes.has_value());
    BOOST_TEST_EQ(test::tagged_calls.decoded_size, 3U);
    BOOST_TEST_EQ(test::tagged_calls.decode, 3U);
    BOOST_TEST_EQ(test::tagged_calls.encoded_size, 0U);
    BOOST_TEST_EQ(test::tagged_calls.encode, 0U);
    // A link of one kind and a link of the other: only the one with the overloads counts.
    constexpr auto mixed = codecs::over{test::letters, test::tagged_letters};
    test::tagged_calls.reset();
    BOOST_TEST(codecs::encode(mixed, key).has_value());
    BOOST_TEST_EQ(test::tagged_calls.encoded_size, 3U);
    BOOST_TEST_EQ(test::tagged_calls.encode, 3U);
    // The buffer forms and the tokens are secret as the default form is.
    std::array<char, 128> buffer{};
    test::tagged_calls.reset();
    BOOST_TEST(codecs::encode(chain, key, std::span<char>{buffer}).has_value());
    BOOST_TEST_EQ(test::tagged_calls.total(), 8U);
    test::tagged_calls.reset();
    BOOST_TEST(codecs::encode(chain, public_input, tokens::secret).has_value());
    BOOST_TEST_EQ(test::tagged_calls.total(), 8U);
}

void a_secret_token_makes_a_value_chain_secret() {
    // A public value through a secret token: the core calls the chain's value codec's overloads
    // that take secret_tag, which wipe the intermediate and run the outer link's secret arithmetic.
    constexpr auto chain = codecs::over{test::letters, test::be16};
    test::clear_wipes();
    auto const encoded = codecs::encode(chain, test::number{0x1234}, tokens::secret);
    static_assert(std::is_same_v<decltype(encoded), codecs::result<codecs::secret_text<4>> const>);
    BOOST_TEST(encoded.value().view() == "bcde");
    // The two bytes of be16, in place between the links, wiped.
    BOOST_TEST(test::wiped_of_size(2));
    // The same value in a public operation wipes nothing.
    test::clear_wipes();
    BOOST_TEST(codecs::encode(chain, test::number{0x1234}).has_value());
    BOOST_TEST_EQ(test::wipes.count, 0U);
    // A value codec of text with no stated bound: the four digits on the heap, wiped before the
    // allocator gets them back.
    test::clear_wipes();
    auto const heap_encoded = codecs::encode(chain, test::hex_number{0x1234}, tokens::secret);
    static_assert(
        std::is_same_v<decltype(heap_encoded), codecs::result<codecs::secret_string> const>);
    BOOST_TEST(heap_encoded.value().view() == test::letters_of(std::string_view{"1234"}));
    BOOST_TEST(test::wiped_of_size(4));
    // tagged_letters as the outer link: a public operation runs none of its secret overloads, the
    // secret token its encoded_size once (the exact size) and its encode once.
    constexpr auto tagged_chain = codecs::over{test::tagged_letters, test::be16};
    test::tagged_calls.reset();
    BOOST_TEST(codecs::encode(tagged_chain, test::number{0x1234}).has_value());
    BOOST_TEST(
        codecs::encode(tagged_chain, test::number{0x1234}, tokens::return_string).has_value());
    BOOST_TEST_EQ(test::tagged_calls.total(), 0U);
    auto const tagged = codecs::encode(tagged_chain, test::number{0x1234}, tokens::secret);
    BOOST_TEST(tagged.value().view() == "bcde");
    BOOST_TEST_EQ(test::tagged_calls.encoded_size, 1U);
    BOOST_TEST_EQ(test::tagged_calls.encode, 1U);
    BOOST_TEST_EQ(test::tagged_calls.total(), 2U);
    // A token of a program's own whose secret is true does the same, its result its own.
    test::clear_wipes();
    test::tagged_calls.reset();
    auto const own = codecs::encode(tagged_chain, test::number{0x1234}, test::secret_text_token{});
    static_assert(std::is_same_v<decltype(own), codecs::result<std::string> const>);
    BOOST_TEST(own.value() == "bcde");
    BOOST_TEST(test::wiped_of_size(2));
    BOOST_TEST_EQ(test::tagged_calls.encoded_size, 1U);
    BOOST_TEST_EQ(test::tagged_calls.encode, 1U);
    BOOST_TEST_EQ(test::tagged_calls.total(), 2U);
    // And on the heap, through the program's token.
    test::clear_wipes();
    test::tagged_calls.reset();
    test::secret_text_token text_token;
    BOOST_TEST(codecs::encode(tagged_chain, test::hex_number{0x1234}, text_token).value() ==
               test::letters_of(std::string_view{"1234"}));
    BOOST_TEST(test::wiped_of_size(4));
    BOOST_TEST_EQ(test::tagged_calls.total(), 2U);
}

void a_secret_value_chain_runs_the_outer_links_secret_decode() {
    // A typed decode is secret by its value: the outer link's secret decoded_size and decode run,
    // once for the chain's own decode.
    constexpr auto chain = codecs::over{test::tagged_letters, seal_t{}};
    test::tagged_calls.reset();
    test::clear_wipes();
    auto const decoded = codecs::decode<sealed_number>(chain, std::string_view{"bcde"});
    BOOST_TEST(decoded.value() == sealed_number{0x1234});
    BOOST_TEST_EQ(test::tagged_calls.decoded_size, 1U);
    BOOST_TEST_EQ(test::tagged_calls.decode, 1U);
    BOOST_TEST_EQ(test::tagged_calls.total(), 2U);
    BOOST_TEST(test::wiped_of_size(2));
}

/** The hex of `input_bytes`, made before a test's window. */
std::string hex_of(std::span<std::uint8_t const> input_bytes) {
    return codecs::encode(formats::hex, input_bytes, tokens::return_string).value();
}

/** The armor of `input_bytes` under the label RECORD, made before a test's window. */
std::string armor_of(std::span<std::uint8_t const> input_bytes) {
    return codecs::encode(formats::armor("RECORD"), input_bytes, tokens::return_string).value();
}

/** `text` with each line feed a carriage return and a line feed. */
std::string with_crlf(std::string_view text) {
    std::string lines;
    for (char const character : text) {
        if (character == '\n') {
            lines.push_back('\r');
        }
        lines.push_back(character);
    }
    return lines;
}

/** `text` without its final line feed. */
std::string without_final_line_feed(std::string_view text) {
    BOOST_TEST(text.ends_with('\n'));
    return std::string{text.substr(0, text.size() - 1)};
}

/** The armor `text` whose last base64 symbol (the one before the padding) is `*`. */
std::string with_bad_last_symbol(std::string_view text) {
    std::string spoiled{text};
    std::size_t position = spoiled.find("\n-----END");
    BOOST_TEST(position != std::string::npos);
    do {
        --position;
    } while (spoiled[position] == '=');
    spoiled[position] = '*';
    return spoiled;
}

/** The bytes<32> that holds `input_bytes`, made through hex's decode. */
codecs::bytes<32> held_in_bytes_32(std::span<std::uint8_t const> input_bytes) {
    std::string const digits = hex_of(input_bytes);
    return codecs::decode<codecs::bytes<32>>(formats::hex, std::string_view{digits}).value();
}

/** The two chains of the decode bound's tests: over hex and over the armor RECORD. */
auto hex_chain() noexcept {
    return codecs::over{formats::hex, test::bounded};
}

/** The chain over the armor RECORD. */
auto armor_chain() noexcept {
    return codecs::over{formats::armor("RECORD"), test::bounded};
}

/** Decodes `text` through `chain` to the example record with no allocation and one call. */
template <class Chain, class Text>
void decodes_the_example_with_no_heap(char const* what, Chain const& chain, Text const& text) {
    test::decode_calls<test::short_record> = 0;
    test::expect_no_allocation(what, [&] {
        auto const decoded = codecs::decode<test::short_record>(chain, text);
        BOOST_TEST(decoded.has_value() &&
                   decoded.value().held_bytes == test::record_example_content);
    });
    BOOST_TEST_EQ(test::decode_calls<test::short_record>, 1U);
}

void a_value_from_a_run_time_text_has_no_heap() {
    // The spec's scenario: a run-time text decodes in place, under the value codec's bound of 16.
    static_assert(noexcept(codecs::decode<test::short_record>(hex_chain(), std::string_view{})));
    static_assert(noexcept(codecs::decode<test::short_record>(armor_chain(), std::string_view{})));
    static_assert(noexcept(codecs::decode<test::short_record>(hex_chain(), std::string{})));
    auto const hex_link = hex_chain();
    auto const armor_link = armor_chain();
    for (std::span<std::uint8_t const> const form : {
             std::span<std::uint8_t const>{test::record_version_1_example},
             std::span<std::uint8_t const>{test::record_version_2_example},
         }) {
        std::string const hex_text = hex_of(form);
        std::string const armor_text = armor_of(form);
        std::string const crlf_text = with_crlf(armor_text);
        std::string const unterminated_text = without_final_line_feed(armor_text);
        decodes_the_example_with_no_heap("hex, a string view", hex_link,
                                         std::string_view{hex_text});
        decodes_the_example_with_no_heap("hex, a string", hex_link, hex_text);
        decodes_the_example_with_no_heap("armor, a string view", armor_link,
                                         std::string_view{armor_text});
        decodes_the_example_with_no_heap("armor, a string", armor_link, armor_text);
        decodes_the_example_with_no_heap("armor, CRLF lines", armor_link,
                                         std::string_view{crlf_text});
        decodes_the_example_with_no_heap("armor, no final line feed", armor_link,
                                         std::string_view{unterminated_text});
    }
}

/** Refuses `text` through `chain` with `expected`, allocating nothing, the value codec uncalled. */
template <class Value, class Chain>
void refused_with_no_call(char const* what, Chain const& chain, std::string_view text,
                          codecs::error expected) {
    test::decode_calls<Value> = 0;
    test::expect_no_allocation(what, [&] {
        auto const refused = codecs::decode<Value>(chain, text);
        BOOST_TEST(!refused.has_value() && refused.error() == expected);
    });
    BOOST_TEST_EQ(test::decode_calls<Value>, 0U);
}

void a_payload_past_the_bound_is_refused_before_the_intermediate() {
    std::string const hex_text = hex_of(test::record_past_bound_example);
    std::string const armor_text = armor_of(test::record_past_bound_example);
    BOOST_TEST_EQ(hex_text.size(), 34U);
    refused_with_no_call<test::short_record>("hex, 17 bytes", hex_chain(), hex_text,
                                             codecs::error::input_too_long);
    refused_with_no_call<test::short_record>("armor, 17 bytes", armor_chain(), armor_text,
                                             codecs::error::input_too_long);
    // No byte: the value codec's own invalid_length, the value codec called.
    std::string const empty_armor = armor_of({});
    test::decode_calls<test::short_record> = 0;
    auto const hex_empty = codecs::decode<test::short_record>(hex_chain(), std::string_view{});
    BOOST_TEST(!hex_empty.has_value() && hex_empty.error() == codecs::error::invalid_length);
    auto const armor_empty =
        codecs::decode<test::short_record>(armor_chain(), std::string_view{empty_armor});
    BOOST_TEST(!armor_empty.has_value() && armor_empty.error() == codecs::error::invalid_length);
    BOOST_TEST_EQ(test::decode_calls<test::short_record>, 2U);
}

void the_outer_link_errs_first() {
    // Past the bound, the outer link's data error, found by its decoded_size, is the chain's.
    std::string const hex_text = hex_of(test::record_past_bound_example);
    refused_with_no_call<test::short_record>("hex, a last g", hex_chain(), hex_text + "g",
                                             codecs::error::invalid_character);
    refused_with_no_call<test::short_record>("hex, 35 digits", hex_chain(), hex_text + "0",
                                             codecs::error::invalid_length);
    std::string const spoiled = with_bad_last_symbol(armor_of(test::record_past_bound_example));
    refused_with_no_call<test::short_record>("armor, a last *", armor_chain(), spoiled,
                                             codecs::error::invalid_character);
}

void a_chain_at_fault_refuses_first() {
    // preflight F20: a link's configuration fault is the chain's, before any data, any bound.
    auto const at_fault = codecs::over{formats::armor("bad label!"), test::bounded};
    std::string const valid_text = armor_of(test::record_version_1_example);
    std::string const long_text = armor_of(test::record_past_bound_example);
    refused_with_no_call<test::short_record>("a bad label, 12 bytes", at_fault, valid_text,
                                             codecs::error::invalid_prefix);
    refused_with_no_call<test::short_record>("a bad label, 17 bytes", at_fault, long_text,
                                             codecs::error::invalid_prefix);
}

void a_static_text_takes_the_smaller_bound() {
    auto const hex_link = hex_chain();
    // The outer link's bound (12, 32) against the value codec's (16): the smaller is held.
    static_assert(
        codecs::detail::over_value_middle_bound<formats::hex_t, test::bounded_t, test::short_record,
                                                codecs::detail::bounded_text<24>>() == 12);
    static_assert(
        codecs::detail::over_value_middle_bound<formats::hex_t, test::bounded_t, test::short_record,
                                                codecs::detail::bounded_text<64>>() == 16);
    static_assert(codecs::detail::over_value_middle_bound<formats::hex_t, test::bounded_t,
                                                          test::short_record, std::string_view>() ==
                  16);
    static_assert(noexcept(codecs::decode<test::short_record>(hex_link, codecs::text<24>{})));
    static_assert(noexcept(codecs::decode<test::short_record>(hex_link, codecs::text<64>{})));
    auto const short_text = codecs::encode(formats::hex, test::record_version_1_example);
    static_assert(std::is_same_v<decltype(short_text), codecs::result<codecs::text<24>> const>);
    auto const wide_text =
        codecs::encode(formats::hex, held_in_bytes_32(test::record_version_1_example));
    static_assert(std::is_same_v<decltype(wide_text), codecs::result<codecs::text<64>> const>);
    auto const long_text =
        codecs::encode(formats::hex, held_in_bytes_32(test::record_past_bound_example));
    BOOST_TEST_EQ(long_text.value().size(), 34U);
    decodes_the_example_with_no_heap("hex, text<24>", hex_link, short_text.value());
    decodes_the_example_with_no_heap("hex, text<64>", hex_link, wide_text.value());
    test::decode_calls<test::short_record> = 0;
    test::expect_no_allocation("hex, text<64> of 34 digits", [&] {
        auto const refused = codecs::decode<test::short_record>(hex_link, long_text.value());
        BOOST_TEST(!refused.has_value() && refused.error() == codecs::error::input_too_long);
    });
    BOOST_TEST_EQ(test::decode_calls<test::short_record>, 0U);
    // The armor's bound on a text of N characters is base64's, 3 N / 4: below 16 for a text<20>,
    // which no armor of a record fits, and above it for every armor's text<N> (one of 12 bytes is
    // already some 50 characters), which the value codec's bound then holds in place.
    auto const armor_link = armor_chain();
    static_assert(codecs::detail::over_value_middle_bound<formats::armor_t, test::bounded_t,
                                                          test::short_record,
                                                          codecs::detail::bounded_text<20>>() ==
                  15);
    auto const armor_short_text =
        codecs::encode(formats::armor("RECORD"), test::record_version_1_example);
    auto const armor_wide_text =
        codecs::encode(formats::armor("RECORD"), held_in_bytes_32(test::record_version_2_example));
    using armor_short_view = std::remove_cvref_t<decltype(armor_short_text.value())>;
    using armor_wide_view = std::remove_cvref_t<decltype(armor_wide_text.value())>;
    static_assert(codecs::detail::over_value_middle_bound<formats::armor_t, test::bounded_t,
                                                          test::short_record, armor_short_view>() ==
                  16);
    static_assert(codecs::detail::over_value_middle_bound<formats::armor_t, test::bounded_t,
                                                          test::short_record, armor_wide_view>() ==
                  16);
    static_assert(noexcept(codecs::decode<test::short_record>(armor_link, armor_short_view{})));
    static_assert(noexcept(codecs::decode<test::short_record>(armor_link, armor_wide_view{})));
    decodes_the_example_with_no_heap("armor, the text of 12 bytes", armor_link,
                                     armor_short_text.value());
    decodes_the_example_with_no_heap("armor, the text of a bytes<32> of 16", armor_link,
                                     armor_wide_text.value());
}

/**
 Whether the wipes since the last `clear_wipes` are one of the intermediate, of `intermediate_size`
 bytes, and else only of the record's own `secure::secret<8>` (the value codec's local record and
 the result's moved-from one), so that no stray wipe of another size passes.
*/
bool wiped_the_intermediate_once(std::size_t intermediate_size) {
    constexpr std::size_t record_size = test::record_example_content.size();
    return test::wipes_of_size(intermediate_size) == 1 &&
           test::wipes.count == 1 + test::wipes_of_size(record_size);
}

/** Decodes `text` into a `Value` through the hex chain and reports what it wiped. */
template <class Value>
codecs::result<Value> decoded_with_wipes(std::string_view text) {
    test::clear_wipes();
    return codecs::decode<Value>(hex_chain(), text);
}

void a_secret_intermediate_is_wiped_on_every_path() {
    // Valid: the intermediate, of the form's size, wiped once.
    std::string const version_2_text = hex_of(test::record_version_2_example);
    auto const from_version_2 = decoded_with_wipes<test::sealed_record>(version_2_text);
    BOOST_TEST(from_version_2.has_value() &&
               std::ranges::equal(from_version_2.value().held_bytes.bytes(),
                                  test::record_example_content));
    BOOST_TEST(wiped_the_intermediate_once(test::record_version_2_size));
    std::string const version_1_text = hex_of(test::record_version_1_example);
    auto const from_version_1 = decoded_with_wipes<test::sealed_record>(version_1_text);
    BOOST_TEST(from_version_1.has_value());
    BOOST_TEST(wiped_the_intermediate_once(test::record_version_1_size));
    // Refused by the value codec: the written intermediate wiped all the same.
    std::array<std::uint8_t, test::record_version_1_size> wrong_prefix =
        test::record_version_1_example;
    wrong_prefix[0] = 0x31;
    auto const refused = decoded_with_wipes<test::sealed_record>(hex_of(wrong_prefix));
    BOOST_TEST(!refused.has_value() && refused.error() == codecs::error::invalid_prefix);
    BOOST_TEST(wiped_the_intermediate_once(test::record_version_1_size));
    // Refused by the outer link's decoded_size, and past the bound: no intermediate, no wipe.
    std::string bad_digit = version_2_text;
    bad_digit.back() = 'g';
    auto const outer_refused = decoded_with_wipes<test::sealed_record>(bad_digit);
    BOOST_TEST(!outer_refused.has_value() &&
               outer_refused.error() == codecs::error::invalid_character);
    BOOST_TEST_EQ(test::wipes.count, 0U);
    auto const past =
        decoded_with_wipes<test::sealed_record>(hex_of(test::record_past_bound_example));
    BOOST_TEST(!past.has_value() && past.error() == codecs::error::input_too_long);
    BOOST_TEST_EQ(test::wipes.count, 0U);
    // A public value wipes nothing.
    auto const public_record = decoded_with_wipes<test::short_record>(version_2_text);
    BOOST_TEST(public_record.has_value());
    BOOST_TEST_EQ(test::wipes.count, 0U);
}

void a_text_value_from_a_run_time_text_has_no_heap() {
    // A value codec of text (short_text, both bounds 20): the intermediate is text, in place under
    // the decode bound from a run-time text, and the decode noexcept.
    static_assert(noexcept(codecs::decode<test::short_text>(hex_chain(), std::string_view{})));
    constexpr std::string_view letters{"TwentyLettersOfTexts"};
    static_assert(letters.size() == test::short_text_bound);
    std::string const hex_text =
        codecs::encode(formats::hex, letters, tokens::return_string).value();
    auto const hex_link = hex_chain();
    test::decode_calls<test::short_text> = 0;
    test::expect_no_allocation("a short text, a string view", [&] {
        auto const decoded = codecs::decode<test::short_text>(hex_link, std::string_view{hex_text});
        BOOST_TEST(decoded.has_value() && decoded.value().view() == letters);
    });
    BOOST_TEST_EQ(test::decode_calls<test::short_text>, 1U);
    // 21 letters: past the bound, refused before the intermediate, the value codec uncalled.
    std::string const long_letters = std::string{letters} + "x";
    std::string const long_text =
        codecs::encode(formats::hex, std::string_view{long_letters}, tokens::return_string).value();
    refused_with_no_call<test::short_text>("a short text, 21 letters", hex_link, long_text,
                                           codecs::error::input_too_long);
}

void a_bound_above_the_cap_takes_the_allocator() {
    // owner decision 30: 4097 bytes from the allocator, exactly; 4096 in place; 4098 refused first.
    test::recording_resource arena;
    auto const chain = codecs::over{formats::hex, test::bounded,
                                    std::pmr::polymorphic_allocator<std::uint8_t>{&arena}};
    static_assert(!noexcept(codecs::decode<test::wide_record>(chain, std::string_view{})));
    static_assert(noexcept(codecs::decode<test::edge_record>(chain, std::string_view{})));
    std::string const at_bound = hex_of(std::vector<std::uint8_t>(test::wide_record_bound, 0x5a));
    std::string const past = hex_of(std::vector<std::uint8_t>(test::wide_record_bound + 1, 0x5a));
    std::string const at_edge = hex_of(std::vector<std::uint8_t>(test::edge_record_bound, 0x5a));
    auto const decoded = codecs::decode<test::wide_record>(chain, at_bound);
    BOOST_TEST(decoded.has_value() && decoded.value().count == test::wide_record_bound);
    BOOST_TEST_EQ(arena.allocation_count(), 1U);
    BOOST_TEST(arena.allocation_count() == 1 &&
               arena.allocation(0).size == test::wide_record_bound);
    test::decode_calls<test::wide_record> = 0;
    auto const refused = codecs::decode<test::wide_record>(chain, past);
    BOOST_TEST(!refused.has_value() && refused.error() == codecs::error::input_too_long);
    BOOST_TEST_EQ(test::decode_calls<test::wide_record>, 0U);
    BOOST_TEST_EQ(arena.allocation_count(), 1U);
    test::expect_no_allocation("an edge record", [&] {
        auto const edge = codecs::decode<test::edge_record>(chain, at_edge);
        BOOST_TEST(edge.has_value() && edge.value().count == test::edge_record_bound);
    });
    BOOST_TEST_EQ(arena.allocation_count(), 1U);
    // Secret: the heap intermediate wiped before the allocator gets it back, refusal included.
    test::wipe_checking_allocator<std::uint8_t> const checking;
    auto const sealed_chain = codecs::over{formats::hex, test::bounded, checking};
    test::wipe_state const& state = *checking.state();
    test::clear_wipes();
    auto const sealed = codecs::decode<test::sealed_wide_record>(sealed_chain, at_bound);
    BOOST_TEST(sealed.has_value() && sealed.value().count == test::wide_record_bound);
    BOOST_TEST_EQ(state.allocations, 1U);
    BOOST_TEST_EQ(test::wipes_of_size(test::wide_record_bound), 1U);
    std::vector<std::uint8_t> refused_bytes(test::wide_record_bound, 0x5a);
    refused_bytes.front() = test::wide_record_refused_byte;
    std::string const refused_text = hex_of(refused_bytes);
    test::clear_wipes();
    auto const sealed_refused =
        codecs::decode<test::sealed_wide_record>(sealed_chain, refused_text);
    BOOST_TEST(!sealed_refused.has_value() &&
               sealed_refused.error() == codecs::error::invalid_prefix);
    BOOST_TEST_EQ(state.allocations, 2U);
    BOOST_TEST_EQ(test::wipes_of_size(test::wide_record_bound), 1U);
    BOOST_TEST_EQ(state.deallocations, 2U);
    BOOST_TEST_EQ(state.wiped_deallocations, 2U);
    test::clear_wipes();
    auto const sealed_past = codecs::decode<test::sealed_wide_record>(sealed_chain, past);
    BOOST_TEST(!sealed_past.has_value() && sealed_past.error() == codecs::error::input_too_long);
    BOOST_TEST_EQ(state.allocations, 2U);
    BOOST_TEST_EQ(test::wipes.count, 0U);
}

/** The direct decode's error of `input_bytes` and the chains', from every text, agree. */
template <class Value>
void one_error_for(std::span<std::uint8_t const> input_bytes) {
    auto const direct = codecs::decode<Value>(test::bounded, input_bytes);
    BOOST_TEST(!direct.has_value() && direct.error() == codecs::error::input_too_long);
    if (direct.has_value()) {
        return;
    }
    std::string const hex_text = hex_of(input_bytes);
    std::string const armor_text = armor_of(input_bytes);
    codecs::bytes<32> const held = held_in_bytes_32(input_bytes);
    auto const hex_fixed = codecs::encode(formats::hex, held);
    auto const armor_fixed = codecs::encode(formats::armor("RECORD"), held);
    test::decode_calls<Value> = 0;
    for (auto const& chained : {
             codecs::decode<Value>(hex_chain(), std::string_view{hex_text}),
             codecs::decode<Value>(armor_chain(), std::string_view{armor_text}),
             codecs::decode<Value>(hex_chain(), hex_fixed.value()),
             codecs::decode<Value>(armor_chain(), armor_fixed.value()),
         }) {
        BOOST_TEST(!chained.has_value() && chained.error() == direct.error());
    }
    BOOST_TEST_EQ(test::decode_calls<Value>, 0U);
}

void one_error_whatever_the_path() {
    one_error_for<test::short_record>(test::record_past_bound_example);
    one_error_for<test::sealed_record>(test::record_past_bound_example);
    // A bound below the largest valid input refuses it on every path.
    one_error_for<test::tight_record>(test::record_version_2_example);
}

void a_value_codec_with_no_decode_bound_is_unchanged() {
    // The spec's scenario: be16 states no decode bound, so a run-time text takes the heap.
    test::recording_resource arena;
    auto const chain = codecs::over{formats::hex, test::be16,
                                    std::pmr::polymorphic_allocator<std::uint8_t>{&arena}};
    static_assert(!noexcept(codecs::decode<test::number>(chain, std::string_view{})));
    auto const decoded = codecs::decode<test::number>(chain, std::string_view{"a1b2"});
    BOOST_TEST(decoded.has_value() && decoded.value() == test::number{0xa1b2});
    BOOST_TEST_EQ(arena.allocation_count(), 1U);
    BOOST_TEST(arena.allocation_count() == 1 && arena.allocation(0).size == 2);
}

void a_chain_of_chains_holds_the_inner_level_in_place() {
    // R8: the outer chain's own value codec states no decode bound, so its intermediate (the armor
    // text) comes from its allocator; the inner level's is in place under the record's bound.
    using inner_chain = codecs::over<formats::armor_t, test::bounded_t>;
    static_assert(!codecs::detail::has_decode_input_bound<
                  codecs::value_codec<inner_chain, test::short_record>>);
    test::recording_resource arena;
    auto const chain = codecs::over{formats::hex, armor_chain(),
                                    std::pmr::polymorphic_allocator<std::uint8_t>{&arena}};
    std::string const armor_text = armor_of(test::record_version_2_example);
    std::string const text =
        codecs::encode(formats::hex, std::string_view{armor_text}, tokens::return_string).value();
    test::decode_calls<test::short_record> = 0;
    test::expect_no_allocation("a chain of chains, from the global heap", [&] {
        auto const decoded = codecs::decode<test::short_record>(chain, std::string_view{text});
        BOOST_TEST(decoded.has_value() &&
                   decoded.value().held_bytes == test::record_example_content);
    });
    BOOST_TEST_EQ(test::decode_calls<test::short_record>, 1U);
    BOOST_TEST_EQ(arena.allocation_count(), 1U);
    BOOST_TEST(arena.allocation_count() == 1 && arena.allocation(0).size == armor_text.size());
}

}  // namespace
}  // namespace over_test

int main() {
    over_test::a_chain_of_codecs();
    over_test::hex_over_base64();
    over_test::the_buffer_forms();
    over_test::the_errors_and_their_order();
    over_test::a_chain_with_a_value_codec();
    over_test::the_bounds_and_the_refusals();
    over_test::a_chain_of_chains();
    over_test::constant_time_follows_the_links();
    over_test::a_secret_chain_wipes_its_intermediate();
    over_test::a_secret_chain_on_the_heap_wipes_too();
    over_test::a_secret_value_makes_the_chain_secret();
    over_test::the_links_secret_overloads_run_in_a_secret_chain();
    over_test::a_secret_token_makes_a_value_chain_secret();
    over_test::a_secret_value_chain_runs_the_outer_links_secret_decode();
    over_test::a_value_from_a_run_time_text_has_no_heap();
    over_test::a_payload_past_the_bound_is_refused_before_the_intermediate();
    over_test::the_outer_link_errs_first();
    over_test::a_chain_at_fault_refuses_first();
    over_test::a_static_text_takes_the_smaller_bound();
    over_test::a_secret_intermediate_is_wiped_on_every_path();
    over_test::a_text_value_from_a_run_time_text_has_no_heap();
    over_test::a_bound_above_the_cap_takes_the_allocator();
    over_test::one_error_whatever_the_path();
    over_test::a_value_codec_with_no_decode_bound_is_unchanged();
    over_test::a_chain_of_chains_holds_the_inner_level_in_place();
    return boost::report_errors();
}
