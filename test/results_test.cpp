// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The fixed results: text<N> and bytes<N> hold their elements in place with a size, compare by
// content, read as a view on an lvalue only (B8), and are zero past their size.

#include "support/letters.hpp"

#include <webcpp/codecs.hpp>

#include <boost/core/lightweight_test.hpp>

#include <algorithm>
#include <array>
#include <concepts>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>
#include <type_traits>
#include <utility>

namespace {

namespace codecs = webcpp::codecs;
namespace test = webcpp::codecs::test;

// The view of an lvalue converts; the view of an rvalue does not (B8). A requires-expression is
// only a check when it is dependent, so the probes are concepts.
template <class Fixed>
concept views_as_text = requires { std::string_view{std::declval<Fixed>()}; };
template <class Fixed>
concept views_as_bytes = requires { std::span<std::uint8_t const>{std::declval<Fixed>()}; };
template <class Fixed>
concept has_view = requires { std::declval<Fixed>().view(); };

static_assert(views_as_text<codecs::text<8> const&>);
static_assert(!views_as_text<codecs::text<8>>);
static_assert(has_view<codecs::text<8> const&>);
static_assert(!has_view<codecs::text<8>>);
static_assert(views_as_bytes<codecs::bytes<4> const&>);
static_assert(!views_as_bytes<codecs::bytes<4>>);
static_assert(has_view<codecs::bytes<4> const&>);
static_assert(!has_view<codecs::bytes<4>>);
static_assert(std::convertible_to<codecs::text<8> const&, std::string_view>);
static_assert(!std::convertible_to<codecs::text<8>, std::string_view>);
static_assert(std::convertible_to<codecs::bytes<4> const&, std::span<std::uint8_t const>>);
static_assert(!std::convertible_to<codecs::bytes<4>, std::span<std::uint8_t const>>);

// Regular, and the capacity is the template argument.
static_assert(std::regular<codecs::text<8>>);
static_assert(std::regular<codecs::bytes<4>>);
static_assert(std::is_nothrow_default_constructible_v<codecs::text<8>>);
static_assert(std::is_trivially_copyable_v<codecs::text<8>>);
static_assert(std::is_trivially_copyable_v<codecs::bytes<4>>);
static_assert(codecs::text<8>::capacity() == 8);
static_assert(codecs::bytes<4>::capacity() == 4);
static_assert(noexcept(codecs::text<8>{}.size()));
static_assert(noexcept(std::declval<codecs::text<8> const&>().view()));

// Both are inputs of a known size, their capacity (D7).
static_assert(codecs::static_input_size_v<codecs::text<8>> == 8);
static_assert(codecs::static_input_size_v<codecs::bytes<4> const&> == 4);
static_assert(codecs::detail::byte_input<codecs::text<8>>);
static_assert(codecs::detail::byte_input<codecs::bytes<4>>);
static_assert(codecs::detail::text_input<codecs::text<8>>);
static_assert(!codecs::detail::text_input<codecs::bytes<4>>);

// The members are constexpr.
constexpr codecs::text<8> empty_text{};
static_assert(empty_text.size() == 0);
static_assert(empty_text.view().empty());
static_assert(empty_text == codecs::text<8>{});
constexpr codecs::bytes<4> empty_bytes{};
static_assert(empty_bytes.size() == 0);
static_assert(empty_bytes.view().empty());
static_assert(empty_bytes == codecs::bytes<4>{});

/** The text<8> of the four bytes 0x01 0xff 0x00 0x7a in letters: the default result of encode. */
codecs::text<8> letters_text(std::array<std::uint8_t, 4> const& input_bytes) {
    auto const encoded = codecs::encode(test::letters, input_bytes);
    BOOST_TEST(encoded.has_value());
    return encoded.value();
}

void text_holds_eight_letters() {
    codecs::text<8> const first_text = letters_text({0x01, 0xff, 0x00, 0x7a});
    BOOST_TEST_EQ(first_text.size(), 8U);
    BOOST_TEST_EQ(first_text.capacity(), 8U);
    BOOST_TEST(first_text.view() == "abppaahk");
    BOOST_TEST(std::string_view{first_text} == "abppaahk");
    BOOST_TEST(std::string_view(first_text.data(), first_text.size()) == "abppaahk");
    codecs::text<8> const same_text = letters_text({0x01, 0xff, 0x00, 0x7a});
    codecs::text<8> const other_text = letters_text({0x01, 0xff, 0x00, 0x7b});
    BOOST_TEST(first_text == same_text);
    BOOST_TEST(!(first_text != same_text));
    BOOST_TEST(first_text != other_text);
    // A copy is equal, and the copy is regular.
    codecs::text<8> copied_text = first_text;
    BOOST_TEST(copied_text == first_text);
    copied_text = other_text;
    BOOST_TEST(copied_text == other_text);
}

void default_text_is_zero() {
    codecs::text<8> const empty_value{};
    BOOST_TEST_EQ(empty_value.size(), 0U);
    BOOST_TEST_EQ(empty_value.capacity(), 8U);
    BOOST_TEST(empty_value.view().empty());
    BOOST_TEST(std::ranges::all_of(std::span<char const, 8>{empty_value.data(), 8},
                                   [](char held_character) { return held_character == '\0'; }));
}

void text_past_its_size_is_zero() {
    // A text written short keeps the characters past its size zero.
    codecs::text<8> narrow_text{};
    codecs::detail::fixed_access::writable(narrow_text)[0] = 'a';
    codecs::detail::fixed_access::resize(narrow_text, 1);
    BOOST_TEST(narrow_text.view() == "a");
    BOOST_TEST_EQ(narrow_text.data()[1], '\0');
    BOOST_TEST_EQ(narrow_text.data()[7], '\0');
    BOOST_TEST(narrow_text != codecs::text<8>{});
}

void bytes_hold_four_bytes() {
    codecs::bytes<4> const first_bytes =
        codecs::decode(test::letters, letters_text({1, 2, 3, 4})).value();
    BOOST_TEST_EQ(first_bytes.size(), 4U);
    BOOST_TEST_EQ(first_bytes.capacity(), 4U);
    constexpr std::array<std::uint8_t, 4> expected{1, 2, 3, 4};
    BOOST_TEST(std::ranges::equal(first_bytes.view(), expected));
    BOOST_TEST(std::ranges::equal(std::span<std::uint8_t const>{first_bytes}, expected));
    codecs::bytes<4> const same_bytes =
        codecs::decode(test::letters, letters_text({1, 2, 3, 4})).value();
    codecs::bytes<4> const other_bytes =
        codecs::decode(test::letters, letters_text({1, 2, 3, 5})).value();
    BOOST_TEST(first_bytes == same_bytes);
    BOOST_TEST(first_bytes != other_bytes);
}

void default_bytes_are_zero() {
    codecs::bytes<4> const empty_value{};
    BOOST_TEST_EQ(empty_value.size(), 0U);
    BOOST_TEST(empty_value.view().empty());
    BOOST_TEST(std::ranges::all_of(std::span<std::uint8_t const, 4>{empty_value.data(), 4},
                                   [](std::uint8_t held_byte) { return held_byte == 0; }));
}

// Equal sizes with different contents past the size cannot occur: a smaller decode of the same
// capacity differs by size.
void equality_reads_the_size() {
    auto const short_bytes = codecs::decode<codecs::bytes<4>>(test::letters, "abab");
    auto const long_bytes = codecs::decode<codecs::bytes<4>>(test::letters, "ababab");
    BOOST_TEST(short_bytes.has_value());
    BOOST_TEST(long_bytes.has_value());
    BOOST_TEST_EQ(short_bytes.value().size(), 2U);
    BOOST_TEST_EQ(long_bytes.value().size(), 3U);
    BOOST_TEST(short_bytes.value() != long_bytes.value());
}

}  // namespace

int main() {
    text_holds_eight_letters();
    default_text_is_zero();
    text_past_its_size_is_zero();
    bytes_hold_four_bytes();
    default_bytes_are_zero();
    equality_reads_the_size();
    return boost::report_errors();
}
