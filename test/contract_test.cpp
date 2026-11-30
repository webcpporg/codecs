// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The format contract's concepts: what a format is, which inputs are bytes and which texts, the
// sizes known at compile time (D7, B5), and which pairs encode and decode (D5); then the bytes
// and the text the core reads from each kind of input; then a program's own format whose codec is
// written with D3's exact parameter types, which gets an input whose type states its size as a
// view that converts to them, in every form, its noexcept carried to the operation.

#include "support/be16.hpp"
#include "support/letters.hpp"

#include <webcpp/codecs.hpp>
#include <webcpp/secure/secret.hpp>

#include <boost/core/lightweight_test.hpp>

#include <array>
#include <chrono>
#include <concepts>
#include <cstddef>
#include <cstdint>
#include <ranges>
#include <span>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <vector>

namespace contract_formats {
namespace {

/** A program's own format, whose codec's functions take D3's exact parameter types. */
struct exact_t {
    /** The format's name. */
    static constexpr std::string_view name = "exact";
};

/** The same format, whose encode is not declared noexcept: the operations follow it. */
struct loose_t {
    /** The format's name. */
    static constexpr std::string_view name = "loose";
};

}  // namespace
}  // namespace contract_formats

namespace webcpp::codecs {

/** letters' arithmetic, behind functions of D3's exact parameter types, none a template. */
template <>
struct codec<contract_formats::exact_t> {
    /** letters branches on its data. */
    static constexpr bool constant_time = false;

    /** Two letters a byte. */
    static constexpr std::size_t max_encoded_size(std::size_t input_size) noexcept {
        return codec<test::letters_t>::max_encoded_size(input_size);
    }

    /** A byte for two letters. */
    static constexpr std::size_t max_decoded_size(std::size_t text_size) noexcept {
        return codec<test::letters_t>::max_decoded_size(text_size);
    }

    /** The letters of `input_bytes`. */
    static std::size_t encoded_size(contract_formats::exact_t const& /*format*/,
                                    std::span<std::uint8_t const> input_bytes) noexcept {
        return codec<test::letters_t>::encoded_size(test::letters, input_bytes);
    }

    /** The bytes of `text_characters`. */
    static result<std::size_t> decoded_size(contract_formats::exact_t const& /*format*/,
                                            std::string_view text_characters) noexcept {
        return codec<test::letters_t>::decoded_size(test::letters, text_characters);
    }

    /** Writes the letters of `input_bytes`. */
    static result<std::size_t> encode(contract_formats::exact_t const& /*format*/,
                                      std::span<std::uint8_t const> input_bytes,
                                      std::span<char> output_characters) noexcept {
        return codec<test::letters_t>::encode(test::letters, input_bytes, output_characters);
    }

    /** Writes the bytes of `text_characters`. */
    static result<std::size_t> decode(contract_formats::exact_t const& /*format*/,
                                      std::string_view text_characters,
                                      std::span<std::uint8_t> output_bytes) noexcept {
        return codec<test::letters_t>::decode(test::letters, text_characters, output_bytes);
    }
};

/** exact's codec, with an encode that is not declared noexcept. */
template <>
struct codec<contract_formats::loose_t> : codec<contract_formats::exact_t> {
    /** The letters of `input_bytes`. */
    static std::size_t encoded_size(contract_formats::loose_t const& /*format*/,
                                    std::span<std::uint8_t const> input_bytes) noexcept {
        return codec<contract_formats::exact_t>::encoded_size(contract_formats::exact_t{},
                                                              input_bytes);
    }

    /** The bytes of `text_characters`. */
    static result<std::size_t> decoded_size(contract_formats::loose_t const& /*format*/,
                                            std::string_view text_characters) noexcept {
        return codec<contract_formats::exact_t>::decoded_size(contract_formats::exact_t{},
                                                              text_characters);
    }

    /** Writes the letters of `input_bytes`, declared as one that may throw. */
    // NOLINTNEXTLINE(bugprone-exception-escape): the missing noexcept is the case under test
    static result<std::size_t> encode(contract_formats::loose_t const& /*format*/,
                                      std::span<std::uint8_t const> input_bytes,
                                      std::span<char> output_characters) {
        return codec<contract_formats::exact_t>::encode(contract_formats::exact_t{}, input_bytes,
                                                        output_characters);
    }

    /** Writes the bytes of `text_characters`. */
    static result<std::size_t> decode(contract_formats::loose_t const& /*format*/,
                                      std::string_view text_characters,
                                      std::span<std::uint8_t> output_bytes) noexcept {
        return codec<contract_formats::exact_t>::decode(contract_formats::exact_t{},
                                                        text_characters, output_bytes);
    }
};

}  // namespace webcpp::codecs

namespace {

namespace codecs = webcpp::codecs;
namespace test = webcpp::codecs::test;
using contract_formats::exact_t;
using contract_formats::loose_t;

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

// The views the core gives a codec for an input whose type states its size: no ranges, and
// converted to D3's types implicitly and noexcept.
static_assert(
    std::is_nothrow_convertible_v<codecs::detail::bounded_bytes<2>, std::span<std::uint8_t const>>);
static_assert(std::is_nothrow_convertible_v<codecs::detail::bounded_text<4>, std::string_view>);
static_assert(!std::ranges::range<codecs::detail::bounded_bytes<2>>);
static_assert(!std::ranges::range<codecs::detail::bounded_text<4>>);

// The codec states its constant time as D3's does, and the loose one inherits it.
static_assert(!codecs::codec<exact_t>::constant_time);
static_assert(!codecs::codec<loose_t>::constant_time);

// The forms that allocate nothing are noexcept for a format of D3's exact types, with an input of
// a static size, as for one of a dynamic size.
static_assert(noexcept(codecs::encode(exact_t{}, std::array<std::uint8_t, 2>{})));
static_assert(noexcept(codecs::encode(exact_t{}, std::array<std::uint8_t, 2>{},
                                      std::span<char>{})));
static_assert(noexcept(codecs::encoded_size(exact_t{}, std::array<std::uint8_t, 2>{})));
static_assert(noexcept(codecs::encode(exact_t{}, std::array<std::uint8_t, 2>{},
                                      codecs::tokens::fixed<4>{})));
static_assert(noexcept(codecs::encode(exact_t{}, std::array<std::uint8_t, 2>{},
                                      codecs::tokens::secret)));
static_assert(noexcept(codecs::decode(exact_t{}, codecs::text<4>{})));
static_assert(noexcept(codecs::decode(exact_t{}, codecs::text<4>{}, std::span<std::uint8_t>{})));
static_assert(noexcept(codecs::decode(exact_t{}, codecs::text<4>{}, codecs::tokens::fixed<2>{})));
static_assert(noexcept(codecs::decode(exact_t{}, codecs::text<4>{}, codecs::tokens::secret)));
static_assert(noexcept(codecs::decode<std::array<std::uint8_t, 2>>(exact_t{}, codecs::text<4>{})));
static_assert(noexcept(codecs::encode(exact_t{}, std::span<std::uint8_t const>{},
                                      std::span<char>{})));
// A value codec of D3's exact types, be16's, read from an input of a static size.
static_assert(noexcept(codecs::decode<test::number>(test::be16, std::array<std::uint8_t, 2>{})));
// A codec whose encode may throw makes the forms that call it not noexcept, with either view.
static_assert(!noexcept(codecs::encode(loose_t{}, std::array<std::uint8_t, 2>{})));
static_assert(!noexcept(codecs::encode(loose_t{}, std::array<std::uint8_t, 2>{},
                                       std::span<char>{})));
static_assert(!noexcept(codecs::encode(loose_t{}, std::span<std::uint8_t const>{},
                                       std::span<char>{})));
static_assert(noexcept(codecs::decode(loose_t{}, codecs::text<4>{})));

/** A format of D3's exact types converts an input whose type states its size in every form. */
void a_codec_of_exact_types_takes_the_bounded_views() {
    std::array<std::uint8_t, 2> const input{0x12, 0x34};
    // The buffer form.
    std::array<char, 4> text_buffer{};
    BOOST_TEST_EQ(codecs::encode(exact_t{}, input, std::span<char>{text_buffer}).value(), 4U);
    BOOST_TEST((std::string_view{text_buffer.data(), text_buffer.size()} == "bcde"));
    // The default form, a text<4>, and the size.
    auto const encoded = codecs::encode(exact_t{}, input);
    static_assert(std::is_same_v<decltype(encoded), codecs::result<codecs::text<4>> const>);
    BOOST_TEST(encoded.value().view() == "bcde");
    BOOST_TEST_EQ(codecs::encoded_size(exact_t{}, input), 4U);
    // The tokens.
    auto const fixed_text = codecs::encode(exact_t{}, input, codecs::tokens::fixed<4>{});
    BOOST_TEST(fixed_text.value().view() == "bcde");
    auto const secret_text = codecs::encode(exact_t{}, input, codecs::tokens::secret);
    BOOST_TEST(secret_text.value().view() == "bcde");
    BOOST_TEST(codecs::encode(exact_t{}, input, codecs::tokens::return_string).value() == "bcde");
    // The decodes of the text<4>: the default form, the buffer form, a token, the typed form.
    codecs::text<4> const text_value = encoded.value();
    auto const decoded = codecs::decode(exact_t{}, text_value);
    BOOST_TEST(std::ranges::equal(decoded.value().view(), input));
    std::array<std::uint8_t, 2> byte_buffer{};
    BOOST_TEST_EQ(
        codecs::decode(exact_t{}, text_value, std::span<std::uint8_t>{byte_buffer}).value(), 2U);
    BOOST_TEST(byte_buffer == input);
    auto const fixed_bytes = codecs::decode(exact_t{}, text_value, codecs::tokens::fixed<2>{});
    BOOST_TEST(std::ranges::equal(fixed_bytes.value().view(), input));
    auto const secret_bytes = codecs::decode(exact_t{}, text_value, codecs::tokens::secret);
    BOOST_TEST(std::ranges::equal(secret_bytes.value().view(), input));
    BOOST_TEST(
        (codecs::decode<std::array<std::uint8_t, 2>>(exact_t{}, text_value).value() == input));
    // A value codec of D3's exact types, from an array of a static size.
    BOOST_TEST(codecs::decode<test::number>(test::be16, input).value() == test::number{0x1234});
    // The codec whose encode may throw converts as well.
    auto const loose_text = codecs::encode(loose_t{}, input);
    BOOST_TEST(loose_text.value().view() == "bcde");
}

}  // namespace

int main() {
    input_bytes_of_each_input();
    text_view_of_each_input();
    a_codec_of_exact_types_takes_the_bounded_views();
    return boost::report_errors();
}
