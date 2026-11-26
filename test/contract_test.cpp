// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The format contract's concepts: what a format is, which inputs are bytes and which texts, the
// sizes known at compile time (D7, B5), and which pairs encode and decode (D5); then the bytes
// and the text the core reads from each kind of input.

#include "support/letters.hpp"

#include <webcpp/codecs.hpp>
#include <webcpp/secure/secret.hpp>

#include <boost/core/lightweight_test.hpp>

#include <array>
#include <chrono>
#include <concepts>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace {

namespace codecs = webcpp::codecs;
namespace test = webcpp::codecs::test;

// A format: copyable, with a name that converts to std::string_view.
static_assert(codecs::format<test::letters_t>);
static_assert(!codecs::format<int>);

/** A type with a name but no copy: not a format. */
struct not_copyable_t {
    static constexpr std::string_view name = "not_copyable";
    not_copyable_t() = default;
    not_copyable_t(not_copyable_t const&) = delete;
    not_copyable_t& operator=(not_copyable_t const&) = delete;
    not_copyable_t(not_copyable_t&&) = delete;
    not_copyable_t& operator=(not_copyable_t&&) = delete;
    ~not_copyable_t() = default;
};

// It has a name: only the copy is missing.
static_assert(std::convertible_to<decltype(not_copyable_t::name), std::string_view>);
static_assert(!codecs::format<not_copyable_t>);

/** A format no header specializes `codec` for. */
struct unregistered_t {
    static constexpr std::string_view name = "unregistered";
};

static_assert(codecs::format<unregistered_t>);

// The sizes known at compile time: a static extent, an array of bytes, secure's secret.
static_assert(codecs::static_input_size_v<std::array<std::uint8_t, 32>> == 32);
// NOLINTNEXTLINE(modernize-avoid-c-arrays): the kind of input under test
static_assert(codecs::static_input_size_v<std::uint8_t[32]> == 32);
static_assert(codecs::static_input_size_v<std::span<std::byte const, 32>> == 32);
static_assert(codecs::static_input_size_v<webcpp::secure::secret<32>> == 32);
static_assert(codecs::static_input_size_v<std::array<char, 5> const&> == 5);
// Run-time sizes, and a string literal, read as a std::string_view (B5).
static_assert(codecs::static_input_size_v<std::vector<std::uint8_t>> == std::dynamic_extent);
static_assert(codecs::static_input_size_v<std::string_view> == std::dynamic_extent);
static_assert(codecs::static_input_size_v<decltype("abc")> == std::dynamic_extent);
static_assert(codecs::static_input_size_v<std::span<std::uint8_t const>> == std::dynamic_extent);

// Byte inputs and text inputs (D7).
static_assert(codecs::detail::byte_input<std::vector<std::uint8_t>>);
static_assert(codecs::detail::byte_input<std::array<std::byte, 4>>);
// NOLINTNEXTLINE(modernize-avoid-c-arrays): the kind of input under test
static_assert(codecs::detail::byte_input<unsigned char[3]>);
static_assert(codecs::detail::byte_input<std::string>);
static_assert(codecs::detail::byte_input<webcpp::secure::secret<16>>);
static_assert(!codecs::detail::byte_input<int>);
static_assert(!codecs::detail::byte_input<std::vector<int>>);
static_assert(codecs::detail::text_input<std::string_view>);
static_assert(codecs::detail::text_input<std::string>);
// NOLINTNEXTLINE(modernize-avoid-c-arrays): the kind of input under test
static_assert(codecs::detail::text_input<char[4]>);
static_assert(!codecs::detail::text_input<std::vector<std::uint8_t>>);
// A contiguous sized range of char is a text too (D7).
static_assert(codecs::detail::text_input<std::vector<char>>);
static_assert(codecs::detail::text_input<std::array<char, 4>>);
static_assert(codecs::detail::text_input<std::span<char const>>);
static_assert(codecs::detail::text_input<std::span<char const, 2> const&>);
static_assert(!codecs::detail::text_input<std::array<std::byte, 4>>);
static_assert(!codecs::detail::text_input<std::span<std::uint8_t const>>);

// The pairs that encode and decode (D5).
static_assert(codecs::encodable<std::vector<std::uint8_t>, test::letters_t>);
static_assert(codecs::encodable<std::array<std::byte, 4>, test::letters_t>);
static_assert(codecs::encodable<webcpp::secure::secret<32>, test::letters_t>);
static_assert(!codecs::encodable<int, test::letters_t>);
static_assert(!codecs::encodable<std::vector<std::uint8_t>, unregistered_t>);
static_assert(!codecs::encodable<std::vector<std::uint8_t>, int>);
static_assert(codecs::decodable<std::vector<std::uint8_t>, test::letters_t>);
static_assert(codecs::decodable<std::string, test::letters_t>);
static_assert(codecs::decodable<std::array<std::uint8_t, 2>, test::letters_t>);
static_assert(!codecs::decodable<std::chrono::seconds, test::letters_t>);
static_assert(!codecs::decodable<std::vector<int>, test::letters_t>);
static_assert(!codecs::decodable<std::vector<std::uint8_t>, unregistered_t>);
static_assert(codecs::detail::has_codec<test::letters_t>);
static_assert(!codecs::detail::has_codec<unregistered_t>);

/** Whether a span views the bytes `expected`. */
bool views(std::span<std::uint8_t const> viewed, std::string_view expected) {
    return std::string_view{reinterpret_cast<char const*>(viewed.data()), viewed.size()} ==
           expected;
}

/** The bytes the core reads from each kind of byte input. */
void input_bytes_of_each_input() {
    std::array<std::uint8_t, 3> const array_input{'x', 'y', 'z'};
    BOOST_TEST(views(codecs::detail::input_bytes(array_input), "xyz"));
    std::array<std::byte, 2> const byte_input{std::byte{'o'}, std::byte{'k'}};
    BOOST_TEST(views(codecs::detail::input_bytes(byte_input), "ok"));
    std::vector<std::uint8_t> const vector_input{'a', 'b'};
    BOOST_TEST(views(codecs::detail::input_bytes(vector_input), "ab"));
    std::string const string_input{"a\0b", 3};
    BOOST_TEST(views(codecs::detail::input_bytes(string_input), std::string_view{"a\0b", 3}));
    // A string literal is read as a std::string_view: its terminating zero is not a byte (B5).
    BOOST_TEST_EQ(codecs::detail::input_bytes("abc").size(), 3U);
    BOOST_TEST(views(codecs::detail::input_bytes("abc"), "abc"));
    // An array of char that holds no zero is read whole, never past its end.
    // NOLINTNEXTLINE(modernize-avoid-c-arrays): the kind of input under test
    char const unterminated[] = {'w', 'x', 'y', 'z'};
    BOOST_TEST(views(codecs::detail::input_bytes(unterminated), "wxyz"));
    webcpp::secure::secret<2> held;
    held.writable()[0] = 's';
    held.writable()[1] = 'k';
    BOOST_TEST(views(codecs::detail::input_bytes(held), "sk"));
}

/** The text the core reads from each kind of text input. */
void text_view_of_each_input() {
    BOOST_TEST_EQ(codecs::detail::text_view("abcd"), "abcd");
    BOOST_TEST_EQ(codecs::detail::text_view(std::string{"ab"}), "ab");
    BOOST_TEST_EQ(codecs::detail::text_view(std::string_view{"a\0b", 3}).size(), 3U);
    // A range of char that is no array is read whole, a zero included.
    std::vector<char> const heap_text{'a', '\0', 'b'};
    BOOST_TEST_EQ(codecs::detail::text_view(heap_text), (std::string_view{"a\0b", 3}));
    std::array<char, 2> const array_text{'c', 'd'};
    BOOST_TEST_EQ(codecs::detail::text_view(array_text), "cd");
    BOOST_TEST_EQ(codecs::detail::text_view(std::span<char const>{array_text}), "cd");
}

}  // namespace

int main() {
    input_bytes_of_each_input();
    text_view_of_each_input();
    return boost::report_errors();
}
