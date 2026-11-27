// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// Secret operations (D10): an operation is secret by the value's is_secret, the value codec's
// secret, the token's secret or the requested type of a typed decode, and then returns D9's secret
// column, runs the secret_tag overloads of a format's codec or value codec where it has them
// (ruling R7), and wipes every temporary of the core, as secure's wipe seam
// (support/wipe_recorder.hpp) records it. The fixed secret forms allocate nothing, as
// support/counting.hpp's operator new sees. The spec's scenarios
// "A secret type encodes to a wiped text", "secure's secret is secret" and "A secret result type
// is secret", on the format letters, and the first two and "Decode follows the requested type" on
// hex. A token of the program's own whose secret is true makes the operation secret and keeps its
// result type; every token the core makes (return_string's, fixed<N>'s, and append_to's and
// assign_to's in a secret operation) wipes what it wrote and does not give, on a failure and in
// the tail a shrink cuts.

#include "support/wipe_recorder.hpp"

#include "support/counting.hpp"

#include "support/be16.hpp"
#include "support/letters.hpp"
#include "support/secret_tokens.hpp"
#include "support/shrinking.hpp"
#include "support/tagged_letters.hpp"

#include <webcpp/codecs.hpp>
#include <webcpp/codecs/hex.hpp>
#include <webcpp/secure/secret.hpp>

#include <boost/core/lightweight_test.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <memory>
#include <memory_resource>
#include <span>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <vector>

namespace codecs = webcpp::codecs;
namespace formats = webcpp::codecs::formats;
namespace secure = webcpp::secure;
namespace test = webcpp::codecs::test;
namespace tokens = webcpp::codecs::tokens;

namespace secret_operation {
namespace {

/** A secret type of the test's own: 32 bytes of a constant size, a byte input. */
class key32 {
public:
    /** The size. */
    static constexpr std::size_t size() noexcept { return 32; }

    /** The bytes. */
    // NOLINTNEXTLINE(google-explicit-constructor,hicpp-explicit-conversions,misc-explicit-constructor)
    operator std::span<std::uint8_t const, 32>() const& noexcept { return held_bytes; }

    /** The bytes, written by the test. */
    std::array<std::uint8_t, 32> held_bytes{};
};

/** A library's fixed secret type whose move does not wipe: a typed decode's target. */
struct plain_key {
    /** The bytes. */
    std::array<std::uint8_t, 32> held_bytes{};
};

/** A secret run of bytes of a size known at run time, a contiguous range. */
struct secret_run {
    /** The bytes. */
    std::vector<std::uint8_t> held_bytes;

    /** The first byte. */
    [[nodiscard]] std::uint8_t const* begin() const noexcept { return held_bytes.data(); }

    /** Past the last byte. */
    [[nodiscard]] std::uint8_t const* end() const noexcept {
        return held_bytes.data() + held_bytes.size();
    }
};

/** A value of a secret value codec of bytes, with a stated bound: sixteen bits. */
struct secret_number {
    /** The bits. */
    std::uint16_t value;

    /** Equal when the bits are. */
    bool operator==(secret_number const&) const = default;
};

/** A secret value whose value codec writes its bytes and then fails, with no stated bound. */
struct secret_failing_number {
    /** The bits. */
    std::uint16_t value;
};

/** A secret_failing_number whose value codec states its bound: its scratch is in place. */
struct bounded_secret_failing_number {
    /** The bits. */
    std::uint16_t value;
};

/** A secret value whose value codec of text writes its characters and then fails. */
struct secret_failing_word {
    /** The characters. */
    std::string characters;
};

/** A value of a secret value codec of text with no stated bound. */
struct secret_word {
    /** The characters. */
    std::string characters;
};

/** The format of the secret value codecs. */
struct secret_values_t {
    /** The format's name. */
    static constexpr std::string_view name = "secret values";
};

/** The format of the secret value codecs. */
inline constexpr secret_values_t secret_values{};

/** The secret value codec that fails after writing: two bytes, then checksum_mismatch. */
template <class Failing, bool Bounded>
struct failing_value_codec {
    /** Bytes. */
    static constexpr codecs::output_kind output = codecs::output_kind::bytes;
    /** The value is secret. */
    static constexpr bool secret = true;

    /** Two bytes. */
    static std::size_t encoded_size(secret_values_t const& /*format*/,
                                    Failing const& /*held_value*/) noexcept {
        return 2;
    }

    /** Writes the two bytes, then reports checksum_mismatch. */
    static codecs::result<std::size_t> encode(secret_values_t const& /*format*/,
                                              Failing const& held_value,
                                              std::span<std::uint8_t> output_bytes) noexcept {
        output_bytes[0] = static_cast<std::uint8_t>(held_value.value >> 8U);
        output_bytes[1] = static_cast<std::uint8_t>(held_value.value & 0xffU);
        return codecs::error::checksum_mismatch;
    }
};

/** The calls of the tagged value codec's overloads that take `detail::secret_tag` first. */
struct tagged_value_counts {
    /** The calls of `encoded_size`. */
    std::size_t encoded_size = 0;
    /** The calls of `encode`. */
    std::size_t encode = 0;
    /** The calls of `decode`. */
    std::size_t decode = 0;

    /** Every call. */
    [[nodiscard]] std::size_t total() const noexcept { return encoded_size + encode + decode; }
};

/** The calls of the tagged value codec's secret overloads. */
// NOLINTNEXTLINE(cppcoreguidelines-avoid-non-const-global-variables): the test's record
tagged_value_counts tagged_value_calls;

/** A public value of the tagged value codec: sixteen bits. */
struct tagged_number {
    /** The bits. */
    std::uint16_t value;

    /** Equal when the bits are. */
    bool operator==(tagged_number const&) const = default;
};

/** A value of the tagged value codec that is secret (`is_secret`): sixteen bits. */
struct tagged_secret_number {
    /** The bits. */
    std::uint16_t value;

    /** Equal when the bits are. */
    bool operator==(tagged_secret_number const&) const = default;
};

/** A value whose value codec's secret decode takes parameters the core does not give. */
struct misread_number {
    /** The bits. */
    std::uint16_t value;
};

/** The format of the tagged value codec. */
struct tagged_values_t {
    /** The format's name. */
    static constexpr std::string_view name = "tagged values";
};

/** The format of the tagged value codec. */
inline constexpr tagged_values_t tagged_values{};

/**
 A value codec of bytes whose arithmetic differs when the operation is secret (ruling R7): two
 bytes, big endian, and the overloads that take `detail::secret_tag` first, which count their calls
 and then convert as the others do.
*/
template <class Number>
struct tagged_value_codec {
    /** Bytes. */
    static constexpr codecs::output_kind output = codecs::output_kind::bytes;
    /** Two bytes, always. */
    static constexpr std::size_t max_encoded_size = 2;

    /** Two bytes. */
    static std::size_t encoded_size(tagged_values_t const& /*format*/,
                                    Number const& /*held_value*/) noexcept {
        return 2;
    }

    /** Writes the high byte then the low byte. */
    static codecs::result<std::size_t> encode(tagged_values_t const& /*format*/,
                                              Number const& held_value,
                                              std::span<std::uint8_t> output_bytes) noexcept {
        output_bytes[0] = static_cast<std::uint8_t>(held_value.value >> 8U);
        output_bytes[1] = static_cast<std::uint8_t>(held_value.value & 0xffU);
        return std::size_t{2};
    }

    /** Reads two bytes, big endian. */
    static codecs::result<Number> decode(tagged_values_t const& /*format*/,
                                         std::span<std::uint8_t const> input_bytes) noexcept {
        if (input_bytes.size() != 2) {
            return codecs::error::invalid_length;
        }
        unsigned const bits = (static_cast<unsigned>(input_bytes[0]) << 8U) | input_bytes[1];
        return Number{static_cast<std::uint16_t>(bits)};
    }

    /** The secret operation's `encoded_size`: counted, then the public one. */
    static std::size_t encoded_size(codecs::detail::secret_tag /*secret*/,
                                    tagged_values_t const& format_value,
                                    Number const& held_value) noexcept {
        ++tagged_value_calls.encoded_size;
        return encoded_size(format_value, held_value);
    }

    /** The secret operation's `encode`: counted, then the public one. */
    static codecs::result<std::size_t> encode(codecs::detail::secret_tag /*secret*/,
                                              tagged_values_t const& format_value,
                                              Number const& held_value,
                                              std::span<std::uint8_t> output_bytes) noexcept {
        ++tagged_value_calls.encode;
        return encode(format_value, held_value, output_bytes);
    }

    /** The secret operation's `decode`: counted, then the public one. */
    static codecs::result<Number> decode(codecs::detail::secret_tag /*secret*/,
                                         tagged_values_t const& format_value,
                                         std::span<std::uint8_t const> input_bytes) noexcept {
        ++tagged_value_calls.decode;
        return decode(format_value, input_bytes);
    }
};

}  // namespace
}  // namespace secret_operation

namespace webcpp::codecs {

/** The tagged value codec of a public number. */
template <>
struct value_codec<secret_operation::tagged_values_t, secret_operation::tagged_number>
    : secret_operation::tagged_value_codec<secret_operation::tagged_number> {};

/** The tagged value codec of a secret number. */
template <>
struct value_codec<secret_operation::tagged_values_t, secret_operation::tagged_secret_number>
    : secret_operation::tagged_value_codec<secret_operation::tagged_secret_number> {};

/** A value codec whose secret decode reads mutable bytes, which the core's view does not convert
 to. */
template <>
struct value_codec<secret_operation::tagged_values_t, secret_operation::misread_number> {
    /** Bytes. */
    static constexpr output_kind output = output_kind::bytes;

    /** Reads nothing. */
    static result<secret_operation::misread_number> decode(
        secret_operation::tagged_values_t const& /*format*/,
        std::span<std::uint8_t const> /*input_bytes*/) noexcept {
        return error::invalid_length;
    }

    /** The secret decode, of mutable bytes. */
    static result<secret_operation::misread_number> decode(
        detail::secret_tag /*secret*/, secret_operation::tagged_values_t const& /*format*/,
        std::span<std::uint8_t> /*input_bytes*/) noexcept {
        return error::invalid_length;
    }
};

/** tagged_secret_number is secret. */
template <>
struct is_secret<secret_operation::tagged_secret_number> : std::true_type {};

/** key32 is secret. */
template <>
struct is_secret<secret_operation::key32> : std::true_type {};

/** plain_key is secret. */
template <>
struct is_secret<secret_operation::plain_key> : std::true_type {};

/** plain_key is a decode's target of exactly 32 bytes. */
template <>
struct fixed_byte_storage<secret_operation::plain_key> {
    /** The size. */
    static constexpr std::size_t size = 32;

    /** The bytes a decode fills. */
    static std::span<std::uint8_t, size> writable(
        secret_operation::plain_key& target_key) noexcept {
        return target_key.held_bytes;
    }
};

/** secret_run is secret. */
template <>
struct is_secret<secret_operation::secret_run> : std::true_type {};

/** The secret value codec of bytes: two bytes, big endian. */
template <>
struct value_codec<secret_operation::secret_values_t, secret_operation::secret_number> {
    /** Bytes. */
    static constexpr output_kind output = output_kind::bytes;
    /** The value is secret. */
    static constexpr bool secret = true;
    /** Two bytes, always. */
    static constexpr std::size_t max_encoded_size = 2;

    /** Two bytes. */
    static std::size_t encoded_size(
        secret_operation::secret_values_t const& /*format*/,
        secret_operation::secret_number const& /*held_value*/) noexcept {
        return 2;
    }

    /** Writes the high byte then the low byte. */
    static result<std::size_t> encode(secret_operation::secret_values_t const& /*format*/,
                                      secret_operation::secret_number const& held_value,
                                      std::span<std::uint8_t> output_bytes) noexcept {
        output_bytes[0] = static_cast<std::uint8_t>(held_value.value >> 8U);
        output_bytes[1] = static_cast<std::uint8_t>(held_value.value & 0xffU);
        return std::size_t{2};
    }

    /** Reads two bytes, big endian. */
    static result<secret_operation::secret_number> decode(
        secret_operation::secret_values_t const& /*format*/,
        std::span<std::uint8_t const> input_bytes) noexcept {
        if (input_bytes.size() != 2) {
            return error::invalid_length;
        }
        unsigned const bits = (static_cast<unsigned>(input_bytes[0]) << 8U) | input_bytes[1];
        return secret_operation::secret_number{static_cast<std::uint16_t>(bits)};
    }
};

/** The failing secret value codec with no stated bound. */
template <>
struct value_codec<secret_operation::secret_values_t, secret_operation::secret_failing_number>
    : secret_operation::failing_value_codec<secret_operation::secret_failing_number, false> {};

/** The failing secret value codec with a stated bound. */
template <>
struct value_codec<secret_operation::secret_values_t,
                   secret_operation::bounded_secret_failing_number>
    : secret_operation::failing_value_codec<secret_operation::bounded_secret_failing_number, true> {
    /** Two bytes, always. */
    static constexpr std::size_t max_encoded_size = 2;
};

/** The secret value codec of text: the characters as they are. */
template <>
struct value_codec<secret_operation::secret_values_t, secret_operation::secret_word> {
    /** Text. */
    static constexpr output_kind output = output_kind::text;
    /** The value is secret. */
    static constexpr bool secret = true;

    /** The characters. */
    static std::size_t encoded_size(secret_operation::secret_values_t const& /*format*/,
                                    secret_operation::secret_word const& held_value) noexcept {
        return held_value.characters.size();
    }

    /** Writes the characters. */
    static result<std::size_t> encode(secret_operation::secret_values_t const& /*format*/,
                                      secret_operation::secret_word const& held_value,
                                      std::span<char> output_characters) noexcept {
        std::ranges::copy(held_value.characters, output_characters.begin());
        return held_value.characters.size();
    }
};

/** The secret value codec of text that fails after writing: the characters, then
 checksum_mismatch. */
template <>
struct value_codec<secret_operation::secret_values_t, secret_operation::secret_failing_word> {
    /** Text. */
    static constexpr output_kind output = output_kind::text;
    /** The value is secret. */
    static constexpr bool secret = true;

    /** The characters. */
    static std::size_t encoded_size(
        secret_operation::secret_values_t const& /*format*/,
        secret_operation::secret_failing_word const& held_value) noexcept {
        return held_value.characters.size();
    }

    /** Writes the characters, then reports checksum_mismatch. */
    static result<std::size_t> encode(secret_operation::secret_values_t const& /*format*/,
                                      secret_operation::secret_failing_word const& held_value,
                                      std::span<char> output_characters) noexcept {
        std::ranges::copy(held_value.characters, output_characters.begin());
        return error::checksum_mismatch;
    }
};

}  // namespace webcpp::codecs

namespace secret_operation {
namespace {

using codecs::detail::secret_operation_v;

// is_secret: false by default, true for secure's secret and the secret results, read through
// std::remove_cvref_t.
static_assert(!codecs::is_secret_v<std::array<std::uint8_t, 32>>);
static_assert(!codecs::is_secret_v<codecs::text<64>>);
static_assert(codecs::is_secret_v<secure::secret<32>>);
static_assert(codecs::is_secret_v<secure::secret<32> const&>);
static_assert(codecs::is_secret_v<codecs::secret_text<64>>);
static_assert(codecs::is_secret_v<codecs::secret_bytes<32>>);
static_assert(codecs::is_secret_v<codecs::secret_string>);
static_assert(codecs::is_secret_v<codecs::pmr::secret_byte_vector>);
static_assert(codecs::is_secret_v<key32 const>);

// The operation is secret by the value, the value codec, the token or the requested type (D10).
static_assert(
    !secret_operation_v<test::letters_t, std::array<std::uint8_t, 32>, tokens::automatic>);
static_assert(secret_operation_v<test::letters_t, key32, tokens::automatic>);
static_assert(secret_operation_v<test::letters_t, secure::secret<32> const&, tokens::automatic>);
static_assert(secret_operation_v<secret_values_t, secret_number, tokens::automatic>);
static_assert(
    secret_operation_v<test::letters_t, std::vector<std::uint8_t>, tokens::secret_t<> const&>);
static_assert(secret_operation_v<test::letters_t, codecs::secret_bytes<32>, tokens::automatic>);
static_assert(
    !secret_operation_v<test::letters_t, std::vector<std::uint8_t>, tokens::return_string_t<>>);

// A token of the program's own whose secret is true makes the operation secret, its result the
// token's own.
static_assert(secret_operation_v<test::tagged_letters_t, std::array<std::uint8_t, 32>,
                                 test::secret_text_token&>);
static_assert(secret_operation_v<test::tagged_letters_t, codecs::detail::decoded_bytes,
                                 test::secret_byte_token&>);
static_assert(std::is_same_v<decltype(codecs::encode(test::tagged_letters,
                                                     std::declval<std::array<std::uint8_t, 32>>(),
                                                     std::declval<test::secret_text_token&>())),
                             codecs::result<std::string>>);
static_assert(std::is_same_v<decltype(codecs::decode(test::tagged_letters, std::string_view{},
                                                     std::declval<test::secret_byte_token&>())),
                             codecs::result<std::vector<std::uint8_t>>>);

// tokens::secret: a tag of both directions, also callable with an allocator, that it keeps.
static_assert(tokens::secret_t<>::secret);
static_assert(std::is_same_v<decltype(tokens::secret), tokens::secret_t<> const>);
static_assert(
    std::is_same_v<decltype(tokens::secret(std::pmr::polymorphic_allocator<std::uint8_t>{})),
                   tokens::secret_t<std::pmr::polymorphic_allocator<std::uint8_t>>>);

// D9's secret column.
static_assert(std::is_same_v<decltype(codecs::encode(test::letters, std::declval<key32>())),
                             codecs::result<codecs::secret_text<64>>>);
static_assert(
    std::is_same_v<decltype(codecs::encode(test::letters, std::declval<secure::secret<32>>())),
                   codecs::result<codecs::secret_text<64>>>);
static_assert(std::is_same_v<decltype(codecs::encode(secret_values, secret_number{})),
                             codecs::result<codecs::secret_bytes<2>>>);
static_assert(std::is_same_v<decltype(codecs::encode(secret_values, std::declval<secret_word>())),
                             codecs::result<codecs::secret_string>>);
static_assert(std::is_same_v<decltype(codecs::encode(test::letters, std::declval<secret_run>())),
                             codecs::result<codecs::secret_string>>);
static_assert(
    std::is_same_v<decltype(codecs::encode(test::letters, std::declval<std::vector<std::uint8_t>>(),
                                           tokens::secret)),
                   codecs::result<codecs::secret_string>>);
static_assert(std::is_same_v<decltype(codecs::encode(test::letters,
                                                     std::declval<std::array<std::uint8_t, 32>>(),
                                                     tokens::secret)),
                             codecs::result<codecs::secret_text<64>>>);
// A static bound gives the fixed form and ignores the allocator.
static_assert(std::is_same_v<
              decltype(codecs::encode(test::letters, std::declval<std::array<std::uint8_t, 32>>(),
                                      tokens::secret(std::pmr::polymorphic_allocator<char>{}))),
              codecs::result<codecs::secret_text<64>>>);
static_assert(std::is_same_v<decltype(codecs::encode(
                                 test::letters, std::declval<std::vector<std::uint8_t>>(),
                                 tokens::secret(std::pmr::polymorphic_allocator<std::uint8_t>{}))),
                             codecs::result<codecs::pmr::secret_string>>);
static_assert(
    std::is_same_v<decltype(codecs::decode(test::letters, std::string_view{}, tokens::secret)),
                   codecs::result<codecs::secret_byte_vector>>);
static_assert(std::is_same_v<decltype(codecs::decode(
                                 test::letters, std::declval<codecs::text<64>>(), tokens::secret)),
                             codecs::result<codecs::secret_bytes<32>>>);
static_assert(std::is_same_v<
              decltype(codecs::decode(test::letters, std::string_view{},
                                      tokens::secret(std::pmr::polymorphic_allocator<char>{}))),
              codecs::result<codecs::pmr::secret_byte_vector>>);
// A typed decode into a secret type, and the value codec's own type.
static_assert(std::is_same_v<decltype(codecs::decode<secure::secret<32>>(test::letters, "ab")),
                             codecs::result<secure::secret<32>>>);
static_assert(codecs::decodable<secure::secret<32>, test::letters_t>);
static_assert(codecs::decodable<codecs::secret_bytes<32>, test::letters_t>);
static_assert(codecs::decodable<codecs::secret_byte_vector, test::letters_t>);
static_assert(codecs::decodable<codecs::pmr::secret_string, test::letters_t>);
static_assert(codecs::decodable<plain_key, test::letters_t>);
// The text of a secret encoding is no text input: its view is passed by name.
static_assert(!codecs::detail::text_input<codecs::secret_text<64>>);

/** The 32 bytes the tests encode, 0x00 to 0xff by steps of 8 (every letter appears). */
std::array<std::uint8_t, 32> key_bytes() {
    std::array<std::uint8_t, 32> held_bytes{};
    for (std::size_t index = 0; index < held_bytes.size(); ++index) {
        held_bytes[index] = static_cast<std::uint8_t>(index * 8U);
    }
    return held_bytes;
}

/** The letters of `key_bytes()`. */
std::string key_text() {
    return codecs::encode(test::letters, key_bytes(), tokens::return_string).value();
}

/** A key32 of `key_bytes()`. */
key32 make_key32() {
    key32 made;
    made.held_bytes = key_bytes();
    return made;
}

/** A secure::secret<32> of `key_bytes()`. */
secure::secret<32> make_secret() {
    secure::secret<32> made;
    std::ranges::copy(key_bytes(), made.writable().begin());
    return made;
}

/** Whether a wipe of `size` bytes, all zero, was recorded somewhere other than `kept`. */
bool wiped_elsewhere(void const* kept, std::size_t size) {
    for (std::size_t index = 0; index < test::wipes.count && index < test::wipes.entries.size();
         ++index) {
        test::wipe_entry const& entry = test::wipes.entries[index];
        if (entry.address != kept && entry.size == size && entry.zero) {
            return true;
        }
    }
    return false;
}

/** Whether a wipe of `size` bytes, all zero, was recorded. */
bool wiped_of_size(std::size_t size) {
    return wiped_elsewhere(nullptr, size);
}

void a_secret_type_encodes_to_a_wiped_text() {
    key32 const key = make_key32();
    void const* storage = nullptr;
    {
        auto const encoded = codecs::encode(test::letters, key);
        BOOST_TEST(encoded.has_value());
        BOOST_TEST(encoded.value().view() == key_text());
        storage = encoded.value().data();
        test::clear_wipes();
    }
    // After its destruction its storage read zero through the seam.
    BOOST_TEST(test::wiped(storage, 64));
}

void secures_secret_is_secret() {
    secure::secret<32> const key = make_secret();
    auto const encoded = codecs::encode(test::letters, key);
    BOOST_TEST(encoded.value().view() == key_text());
    // The decode into secure's secret: no heap, its temporary wiped.
    test::clear_wipes();
    auto const decoded = codecs::decode<secure::secret<32>>(test::letters, encoded.value().view());
    BOOST_TEST(decoded.has_value());
    auto const& decoded_secret = decoded.value();
    BOOST_TEST(std::ranges::equal(decoded_secret.bytes(), key_bytes()));
    BOOST_TEST(wiped_elsewhere(decoded_secret.bytes().data(), 32));
    // The errors reach the caller.
    BOOST_TEST(codecs::decode<secure::secret<32>>(test::letters, "abq").error() ==
               codecs::error::invalid_character);
    BOOST_TEST(codecs::decode<secure::secret<32>>(test::letters, "abab").error() ==
               codecs::error::invalid_length);
}

void a_libraries_secret_type_has_its_temporary_wiped() {
    // plain_key's move copies its bytes and wipes nothing: the core's scope guard wipes the
    // temporary it decoded into.
    std::string const text_value = key_text();
    test::clear_wipes();
    auto const decoded = codecs::decode<plain_key>(test::letters, text_value);
    BOOST_TEST(decoded.has_value());
    BOOST_TEST(decoded.value().held_bytes == key_bytes());
    BOOST_TEST(wiped_elsewhere(decoded.value().held_bytes.data(), 32));
    // Also when the decode fails after the temporary is made.
    test::clear_wipes();
    BOOST_TEST(codecs::decode<plain_key>(test::letters, "abab").error() ==
               codecs::error::invalid_length);
    BOOST_TEST(wiped_of_size(32));
}

void a_secret_result_type_is_secret() {
    std::string const text_value = key_text();
    test::tagged_calls.reset();
    test::clear_wipes();
    auto const decoded = codecs::decode<codecs::secret_bytes<32>>(test::tagged_letters, text_value);
    BOOST_TEST(decoded.has_value());
    BOOST_TEST(std::ranges::equal(decoded.value().view(), key_bytes()));
    // A secret operation: the format's secret arithmetic ran, and the temporary was wiped.
    BOOST_TEST_EQ(test::tagged_calls.decoded_size, 1U);
    BOOST_TEST_EQ(test::tagged_calls.decode, 1U);
    BOOST_TEST(wiped_elsewhere(decoded.value().data(), 32));
    // Up to N bytes, as bytes<N>.
    auto const too_small = codecs::decode<codecs::secret_bytes<4>>(test::letters, text_value);
    BOOST_TEST(too_small.error() == codecs::error::output_too_small);
    auto const heap = codecs::decode<codecs::secret_byte_vector>(test::letters, text_value);
    BOOST_TEST(std::ranges::equal(heap.value().view(), key_bytes()));
    auto const characters = codecs::decode<codecs::secret_string>(test::letters, "gbgc");
    BOOST_TEST(characters.value().view() == "ab");
}

void the_secret_token_both_ways() {
    std::string const text_value = key_text();
    // A text of a size known at run time: the heap.
    auto const decoded = codecs::decode(test::letters, text_value, tokens::secret);
    BOOST_TEST(std::ranges::equal(decoded.value().view(), key_bytes()));
    // A text<64>: the fixed form.
    auto const fixed_text = codecs::encode(test::letters, key_bytes());
    auto const fixed_decoded = codecs::decode(test::letters, fixed_text.value(), tokens::secret);
    BOOST_TEST(std::ranges::equal(fixed_decoded.value().view(), key_bytes()));
    // An encode of public bytes through the token.
    std::array<std::uint8_t, 32> const held_bytes = key_bytes();
    std::vector<std::uint8_t> const heap_input(held_bytes.begin(), held_bytes.end());
    auto const encoded = codecs::encode(test::letters, heap_input, tokens::secret);
    BOOST_TEST(encoded.value().view() == text_value);
    auto const fixed_encoded = codecs::encode(test::letters, key_bytes(), tokens::secret);
    BOOST_TEST(fixed_encoded.value().view() == text_value);
    // The errors reach the caller, the token untouched.
    BOOST_TEST(codecs::decode(test::letters, std::string_view{"abq"}, tokens::secret).error() ==
               codecs::error::invalid_character);
    BOOST_TEST(codecs::decode(test::letters, codecs::text<4>{}, tokens::secret).has_value());
}

void a_secret_value_codec() {
    auto const encoded = codecs::encode(secret_values, secret_number{0x1234});
    BOOST_TEST_EQ(encoded.value().size(), 2U);
    BOOST_TEST_EQ(encoded.value().view()[0], 0x12);
    BOOST_TEST_EQ(encoded.value().view()[1], 0x34);
    auto const decoded = codecs::decode<secret_number>(secret_values, encoded.value().view());
    BOOST_TEST(decoded.value() == secret_number{0x1234});
    auto const word = codecs::encode(secret_values, secret_word{"open sesame"});
    BOOST_TEST(word.value().view() == "open sesame");
    // The buffer form of a secret value codec.
    std::array<std::uint8_t, 4> buffer{};
    BOOST_TEST_EQ(codecs::encode(secret_values, secret_number{0xabcd}, std::span{buffer}).value(),
                  2U);
    BOOST_TEST_EQ(buffer[0], 0xab);
    // A run of a size known at run time: the heap.
    secret_run const run{.held_bytes = {0x01, 0xff}};
    auto const run_text = codecs::encode(test::letters, run);
    BOOST_TEST(run_text.value().view() == "abpp");
}

void a_failed_secret_operation_into_assign_to() {
    // The value codec writes its two secret bytes and then fails: assign_to's target keeps what it
    // held, and the scratch that held the bytes was wiped, from the target's allocator and in
    // place.
    std::vector<std::uint8_t> kept{9, 8, 7};
    test::clear_wipes();
    auto const failed =
        codecs::encode(secret_values, secret_failing_number{0x1234}, tokens::assign_to(kept));
    BOOST_TEST(failed.error() == codecs::error::checksum_mismatch);
    BOOST_TEST((kept == std::vector<std::uint8_t>{9, 8, 7}));
    BOOST_TEST(wiped_of_size(2));
    test::clear_wipes();
    auto const bounded = codecs::encode(secret_values, bounded_secret_failing_number{0x1234},
                                        tokens::assign_to(kept));
    BOOST_TEST(bounded.error() == codecs::error::checksum_mismatch);
    BOOST_TEST((kept == std::vector<std::uint8_t>{9, 8, 7}));
    BOOST_TEST(wiped_of_size(2));
    // On success the scratch in place is wiped too, once its bytes are in the target.
    std::string text_target = "kept";
    test::clear_wipes();
    BOOST_TEST(
        codecs::encode(test::letters, make_key32(), tokens::assign_to(text_target)).has_value());
    BOOST_TEST(text_target == key_text());
    BOOST_TEST(wiped_of_size(64));
}

void a_programs_own_secret_token_makes_the_operation_secret() {
    // The spec's tokens requirement: a token's static constexpr bool secret makes the operation
    // secret. Each direction runs tagged_letters' secret overloads and gives the token's result.
    std::array<std::uint8_t, 32> const public_bytes = key_bytes();
    std::string const text_value = key_text();
    test::tagged_calls.reset();
    test::secret_text_token text_token;
    auto const encoded = codecs::encode(test::tagged_letters, public_bytes, text_token);
    BOOST_TEST(encoded.value() == text_value);
    BOOST_TEST_EQ(test::tagged_calls.encoded_size, 1U);
    BOOST_TEST_EQ(test::tagged_calls.encode, 1U);
    BOOST_TEST_EQ(test::tagged_calls.total(), 2U);
    test::tagged_calls.reset();
    test::secret_byte_token byte_token;
    auto const decoded =
        codecs::decode(test::tagged_letters, std::string_view{text_value}, byte_token);
    BOOST_TEST(std::ranges::equal(decoded.value(), public_bytes));
    BOOST_TEST_EQ(test::tagged_calls.decoded_size, 1U);
    BOOST_TEST_EQ(test::tagged_calls.decode, 1U);
    BOOST_TEST_EQ(test::tagged_calls.total(), 2U);
    // Passed as rvalues, the same; a text of a static size too.
    test::tagged_calls.reset();
    BOOST_TEST(
        codecs::encode(test::tagged_letters, public_bytes, test::secret_text_token{}).has_value());
    auto const fixed_text = codecs::encode(test::letters, public_bytes);
    BOOST_TEST(codecs::decode(test::tagged_letters, fixed_text.value(), test::secret_byte_token{})
                   .has_value());
    BOOST_TEST_EQ(test::tagged_calls.total(), 4U);
}

/** A secure::secret<2> of 0x01 and 0xff, whose letters are "abpp". */
secure::secret<2> make_short_secret() {
    secure::secret<2> made;
    made.writable()[0] = 0x01;
    made.writable()[1] = 0xff;
    return made;
}

void the_core_tokens_wipe_what_they_do_not_give() {
    // A secret value codec of text writes its characters and then fails: the token of
    // return_string, of fixed<N> and of append_to wipes what it wrote.
    secret_failing_word const failing{.characters = "xy"};
    test::clear_wipes();
    BOOST_TEST(codecs::encode(secret_values, failing, tokens::return_string).error() ==
               codecs::error::checksum_mismatch);
    BOOST_TEST(wiped_of_size(2));
    test::clear_wipes();
    BOOST_TEST(codecs::encode(secret_values, failing, tokens::fixed<8>{}).error() ==
               codecs::error::checksum_mismatch);
    BOOST_TEST(wiped_of_size(2));
    std::string appended = "kept";
    test::clear_wipes();
    BOOST_TEST(codecs::encode(secret_values, failing, tokens::append_to(appended)).error() ==
               codecs::error::checksum_mismatch);
    BOOST_TEST(appended == "kept");
    BOOST_TEST(wiped_of_size(2));
    std::vector<std::uint8_t> appended_bytes{9};
    test::clear_wipes();
    BOOST_TEST(codecs::encode(secret_values, secret_failing_number{0x1234},
                              tokens::append_to(appended_bytes))
                   .error() == codecs::error::checksum_mismatch);
    BOOST_TEST((appended_bytes == std::vector<std::uint8_t>{9}));
    BOOST_TEST(wiped_of_size(2));
}

void an_assigning_tokens_copy_and_move_take_the_target_alone() {
    // A copy or a move of a token whose scratch is engaged takes the target and no scratch: the
    // scratch is not duplicated (two wipes of one buffer) nor dropped (none), but given back,
    // wiped, once, by the token that prepared it.
    using wiping_token = codecs::detail::assigning_token<std::string, true>;
    static_assert(std::is_nothrow_copy_constructible_v<wiping_token>);
    static_assert(std::is_nothrow_copy_assignable_v<wiping_token>);
    static_assert(std::is_nothrow_move_constructible_v<wiping_token>);
    static_assert(std::is_nothrow_move_assignable_v<wiping_token>);
    std::string target = "kept";
    wiping_token prepared{target};
    std::fill_n(prepared.prepare(40), 40, 'x');  // past a small string: the heap
    test::clear_wipes();
    {
        wiping_token const copied{prepared};
        wiping_token copy_assigned{target};
        copy_assigned = prepared;
        // The source of a move keeps its scratch, which is what the test pins.
        // NOLINTBEGIN(bugprone-use-after-move)
        wiping_token const moved{std::move(prepared)};
        wiping_token move_assigned{target};
        move_assigned = std::move(prepared);
        // NOLINTEND(bugprone-use-after-move)
    }
    BOOST_TEST_EQ(test::wipes.count, 0U);
    // The scratch is still the original's: its result is the text it holds, once.
    // NOLINTNEXTLINE(bugprone-use-after-move)
    BOOST_TEST_EQ(prepared.result().size(), 40U);
    BOOST_TEST_EQ(test::wipes.count, 1U);
    BOOST_TEST(target == std::string(40, 'x'));
}

void a_secret_shrink_wipes_the_tail() {
    // shrinking asks for one character more than it writes: a secret operation's shrink wipes the
    // tail it cuts.
    secure::secret<2> const secret_input = make_short_secret();
    test::clear_wipes();
    auto const returned = codecs::encode(test::shrinking, secret_input, tokens::return_string);
    BOOST_TEST(returned.value() == "abpp");
    BOOST_TEST(wiped_of_size(1));
    test::clear_wipes();
    auto const fixed_text = codecs::encode(test::shrinking, secret_input, tokens::fixed<8>{});
    BOOST_TEST(fixed_text.value().view() == "abpp");
    BOOST_TEST(wiped_of_size(1));
    // The fixed token's own copy of the text is wiped once the result has it.
    BOOST_TEST(wiped_of_size(4));
    std::string appended = "kept";
    test::clear_wipes();
    BOOST_TEST(
        codecs::encode(test::shrinking, secret_input, tokens::append_to(appended)).has_value());
    BOOST_TEST(appended == "keptabpp");
    BOOST_TEST(wiped_of_size(1));
    std::string assigned = "kept";
    test::clear_wipes();
    BOOST_TEST(
        codecs::encode(test::shrinking, secret_input, tokens::assign_to(assigned)).has_value());
    BOOST_TEST(assigned == "abpp");
    BOOST_TEST(wiped_of_size(5));
}

void a_public_operation_wipes_nothing() {
    // Through each token of codecs', whether the conversion fails or shrinks.
    std::array<std::uint8_t, 2> const public_input{0x01, 0xff};
    std::string appended = "kept";
    std::string assigned = "kept";
    std::vector<std::uint8_t> public_bytes{9};
    test::clear_wipes();
    BOOST_TEST(codecs::encode(test::shrinking, public_input, tokens::return_string).has_value());
    BOOST_TEST(codecs::encode(test::shrinking, public_input, tokens::fixed<8>{}).has_value());
    BOOST_TEST(
        codecs::encode(test::shrinking, public_input, tokens::append_to(appended)).has_value());
    BOOST_TEST(
        codecs::encode(test::shrinking, public_input, tokens::assign_to(assigned)).has_value());
    BOOST_TEST(
        !codecs::encode(test::be16, test::failing_number{1}, tokens::return_string).has_value());
    BOOST_TEST(
        !codecs::encode(test::be16, test::failing_number{1}, tokens::fixed<8>{}).has_value());
    BOOST_TEST(!codecs::encode(test::be16, test::failing_number{1}, tokens::append_to(public_bytes))
                    .has_value());
    BOOST_TEST(!codecs::encode(test::be16, test::failing_number{1}, tokens::assign_to(public_bytes))
                    .has_value());
    BOOST_TEST_EQ(test::wipes.count, 0U);
}

void a_value_codecs_secret_arithmetic_runs_in_a_secret_operation() {
    // R7 for a value codec: the core calls its overloads that take secret_tag first in a secret
    // operation, whether the value, the value codec or the token makes it secret, and never in a
    // public one.
    tagged_value_calls = {};
    auto const public_bytes = codecs::encode(tagged_values, tagged_number{0x1234});
    BOOST_TEST(public_bytes.has_value());
    std::array<std::uint8_t, 2> buffer{};
    BOOST_TEST(codecs::encode(tagged_values, tagged_number{0x1234}, std::span{buffer}).has_value());
    BOOST_TEST_EQ(codecs::encoded_size(tagged_values, tagged_number{0x1234}), 2U);
    BOOST_TEST(codecs::decode<tagged_number>(tagged_values, buffer).value() ==
               tagged_number{0x1234});
    BOOST_TEST_EQ(tagged_value_calls.total(), 0U);
    // The secret token: a public value, the secret column, the secret encoded_size and encode.
    auto const through_token = codecs::encode(tagged_values, tagged_number{0x1234}, tokens::secret);
    static_assert(
        std::is_same_v<decltype(through_token), codecs::result<codecs::secret_bytes<2>> const>);
    BOOST_TEST(std::ranges::equal(through_token.value().view(), buffer));
    BOOST_TEST_EQ(tagged_value_calls.encoded_size, 1U);
    BOOST_TEST_EQ(tagged_value_calls.encode, 1U);
    BOOST_TEST_EQ(tagged_value_calls.total(), 2U);
    // A token of a program's own whose secret is true, its result its own.
    tagged_value_calls = {};
    auto const own =
        codecs::encode(tagged_values, tagged_number{0x1234}, test::secret_byte_token{});
    static_assert(std::is_same_v<decltype(own), codecs::result<std::vector<std::uint8_t>> const>);
    BOOST_TEST(std::ranges::equal(own.value(), buffer));
    BOOST_TEST_EQ(tagged_value_calls.encoded_size, 1U);
    BOOST_TEST_EQ(tagged_value_calls.encode, 1U);
    BOOST_TEST_EQ(tagged_value_calls.total(), 2U);
    // A secret value, in each form: the default result, the buffer form, the size, the typed
    // decode.
    tagged_value_calls = {};
    auto const secret_encoded = codecs::encode(tagged_values, tagged_secret_number{0x1234});
    static_assert(
        std::is_same_v<decltype(secret_encoded), codecs::result<codecs::secret_bytes<2>> const>);
    BOOST_TEST(std::ranges::equal(secret_encoded.value().view(), buffer));
    BOOST_TEST_EQ(tagged_value_calls.encoded_size, 1U);
    BOOST_TEST_EQ(tagged_value_calls.encode, 1U);
    tagged_value_calls = {};
    std::array<std::uint8_t, 2> secret_buffer{};
    BOOST_TEST_EQ(
        codecs::encode(tagged_values, tagged_secret_number{0x1234}, std::span{secret_buffer})
            .value(),
        2U);
    BOOST_TEST_EQ(codecs::encoded_size(tagged_values, tagged_secret_number{0x1234}), 2U);
    BOOST_TEST_EQ(tagged_value_calls.encoded_size, 2U);
    BOOST_TEST_EQ(tagged_value_calls.encode, 1U);
    tagged_value_calls = {};
    BOOST_TEST(codecs::decode<tagged_secret_number>(tagged_values, secret_buffer).value() ==
               tagged_secret_number{0x1234});
    BOOST_TEST_EQ(tagged_value_calls.decode, 1U);
    BOOST_TEST_EQ(tagged_value_calls.total(), 1U);
}

// The core's check of a value codec's secret overloads (R7): those that take the core's arguments
// and return what the functions without the tag return pass; one of other parameters is found
// (refused_secret_value_overload is the message case of another return type).
static_assert(codecs::detail::secret_value_overloads_match<tagged_values_t, tagged_number>);
static_assert(codecs::detail::takes_secret_value_decode<tagged_values_t, misread_number>);
static_assert(!codecs::detail::has_secret_value_decode<tagged_values_t, misread_number>);
static_assert(!codecs::detail::secret_value_overloads_match<tagged_values_t, misread_number>);

// The secret overloads are noexcept, as the forms that call them are when nothing allocates.
static_assert(noexcept(codecs::encode(tagged_values, tagged_number{}, tokens::secret)));
static_assert(noexcept(codecs::encode(tagged_values, tagged_secret_number{})));
static_assert(noexcept(codecs::encode(tagged_values, tagged_secret_number{},
                                      std::declval<std::span<std::uint8_t>>())));
static_assert(noexcept(codecs::decode<tagged_secret_number>(tagged_values,
                                                            std::array<std::uint8_t, 2>{})));

void the_secret_arithmetic_runs_in_a_secret_operation_alone() {
    // A public operation runs the format's public arithmetic.
    test::tagged_calls.reset();
    std::array<std::uint8_t, 32> const public_bytes = key_bytes();
    std::string const text_value = key_text();
    BOOST_TEST(codecs::encode(test::tagged_letters, public_bytes).has_value());
    BOOST_TEST(codecs::decode(test::tagged_letters, text_value).has_value());
    BOOST_TEST(
        codecs::encode(test::tagged_letters, public_bytes, tokens::return_string).has_value());
    BOOST_TEST((codecs::decode<std::array<std::uint8_t, 32>>(test::tagged_letters, text_value)
                    .has_value()));
    BOOST_TEST_EQ(test::tagged_calls.total(), 0U);
    // Each secret operation runs its secret arithmetic, once each.
    secure::secret<32> const key = make_secret();
    auto const encoded = codecs::encode(test::tagged_letters, key);
    BOOST_TEST(encoded.value().view() == text_value);
    BOOST_TEST_EQ(test::tagged_calls.encoded_size, 1U);
    BOOST_TEST_EQ(test::tagged_calls.encode, 1U);
    test::tagged_calls.reset();
    auto const decoded = codecs::decode<secure::secret<32>>(test::tagged_letters, text_value);
    BOOST_TEST(decoded.has_value());
    BOOST_TEST_EQ(test::tagged_calls.decoded_size, 1U);
    BOOST_TEST_EQ(test::tagged_calls.decode, 1U);
    test::tagged_calls.reset();
    auto const through_token =
        codecs::decode(test::tagged_letters, std::string_view{text_value}, tokens::secret);
    BOOST_TEST(through_token.has_value());
    auto const heap_encoded =
        codecs::encode(test::tagged_letters, std::vector<std::uint8_t>(2), tokens::secret);
    BOOST_TEST(heap_encoded.value().view() == "aaaa");
    BOOST_TEST_EQ(test::tagged_calls.total(), 4U);
    // The sizes and the buffer form of a secret input.
    test::tagged_calls.reset();
    BOOST_TEST_EQ(codecs::encoded_size(test::tagged_letters, key), 64U);
    std::array<char, 64> buffer{};
    BOOST_TEST_EQ(codecs::encode(test::tagged_letters, key, std::span{buffer}).value(), 64U);
    BOOST_TEST_EQ(test::tagged_calls.encoded_size, 2U);
    BOOST_TEST_EQ(test::tagged_calls.encode, 1U);
    // A format with no secret overloads runs its own arithmetic in a secret operation.
    auto const plain_encoded = codecs::encode(test::letters, key);
    BOOST_TEST(plain_encoded.value().view() == text_value);
}

/** Runs `body` and checks that the counting operator new saw nothing of it. */
template <class Body>
void expect_no_allocation(char const* what, Body body) {
    std::size_t const new_before = test::counted_new.load();
    std::size_t const c_before = test::counted_c.load();
    body();
    std::size_t const new_after = test::counted_new.load();
    std::size_t const c_after = test::counted_c.load();
    if (new_after != new_before || c_after != c_before) {
        std::printf("allocated: %s\n", what);
    }
    BOOST_TEST_EQ(new_after - new_before, 0U);
    BOOST_TEST_EQ(c_after - c_before, 0U);
}

void the_fixed_secret_forms_allocate_nothing() {
    key32 const key = make_key32();
    secure::secret<32> const secret_key = make_secret();
    std::array<std::uint8_t, 32> const public_bytes = key_bytes();
    auto const fixed_text = codecs::encode(test::letters, public_bytes);
    bool volatile verdict = false;
    expect_no_allocation("the fixed secret forms", [&] {
        auto const from_key = codecs::encode(test::letters, key);
        auto const from_secret = codecs::encode(test::letters, secret_key);
        auto const through_token = codecs::encode(test::letters, public_bytes, tokens::secret);
        auto const into_secret =
            codecs::decode<secure::secret<32>>(test::letters, fixed_text.value().view());
        auto const into_bytes =
            codecs::decode<codecs::secret_bytes<32>>(test::letters, fixed_text.value().view());
        auto const into_key = codecs::decode<plain_key>(test::letters, fixed_text.value().view());
        auto const back = codecs::decode(test::letters, fixed_text.value(), tokens::secret);
        auto const number = codecs::encode(secret_values, secret_number{7});
        verdict = from_key.has_value() && from_secret.has_value() && through_token.has_value() &&
                  into_secret.has_value() && into_bytes.has_value() && into_key.has_value() &&
                  back.has_value() && number.has_value();
    });
    BOOST_TEST(verdict);
}

/**
 The spec's scenarios on hex: "A secret type encodes to a wiped text", key32 to secret_text<64>,
 whose storage reads zero through the wipe seam after its destruction; "secure's secret is
 secret", secure::secret<32> to secret_text<64> and back by decode<secure::secret<32>>, both
 secret, with no heap; and "Decode follows the requested type", decode<secret_bytes<32>>, secret,
 its temporary wiped, with no heap.
*/
void the_spec_scenarios_on_hex() {
    std::string const expected =
        codecs::encode(formats::hex, key_bytes(), tokens::return_string).value();
    key32 const key = make_key32();
    void const* storage = nullptr;
    {
        auto const encoded = codecs::encode(formats::hex, key);
        static_assert(
            std::is_same_v<decltype(encoded), codecs::result<codecs::secret_text<64>> const>);
        BOOST_TEST(encoded.has_value() && encoded.value().view() == expected);
        storage = encoded.value().data();
        test::clear_wipes();
    }
    BOOST_TEST(test::wiped(storage, 64));

    secure::secret<32> const secret_key = make_secret();
    static_assert(std::is_same_v<decltype(codecs::encode(formats::hex, secret_key)),
                                 codecs::result<codecs::secret_text<64>>>);
    static_assert(
        std::is_same_v<decltype(codecs::decode<secure::secret<32>>(formats::hex, expected)),
                       codecs::result<secure::secret<32>>>);
    bool volatile verdict = false;
    expect_no_allocation("hex of secure's secret and back", [&] {
        auto const encoded = codecs::encode(formats::hex, secret_key);
        test::clear_wipes();
        auto const decoded =
            codecs::decode<secure::secret<32>>(formats::hex, encoded.value().view());
        std::span<std::uint8_t const> const decoded_bytes =
            decoded.has_value() ? decoded.value().bytes() : std::span<std::uint8_t const>{};
        verdict = encoded.has_value() && encoded.value().view() == expected &&
                  std::ranges::equal(decoded_bytes, key_bytes()) &&
                  wiped_elsewhere(decoded_bytes.data(), 32);
    });
    BOOST_TEST(verdict);

    verdict = false;
    expect_no_allocation("decode<secret_bytes<32>> of hex", [&] {
        test::clear_wipes();
        auto const decoded = codecs::decode<codecs::secret_bytes<32>>(formats::hex, expected);
        verdict = decoded.has_value() && std::ranges::equal(decoded.value().view(), key_bytes()) &&
                  wiped_elsewhere(decoded.value().data(), 32);
    });
    BOOST_TEST(verdict);
    // The errors reach the caller, from a secret operation too.
    BOOST_TEST(codecs::decode<codecs::secret_bytes<32>>(formats::hex, "abc").error() ==
               codecs::error::invalid_length);
    BOOST_TEST(codecs::decode<secure::secret<32>>(formats::hex, "zz").error() ==
               codecs::error::invalid_character);
}

}  // namespace
}  // namespace secret_operation

int main() {
    secret_operation::a_secret_type_encodes_to_a_wiped_text();
    secret_operation::secures_secret_is_secret();
    secret_operation::a_libraries_secret_type_has_its_temporary_wiped();
    secret_operation::a_secret_result_type_is_secret();
    secret_operation::the_secret_token_both_ways();
    secret_operation::a_secret_value_codec();
    secret_operation::a_failed_secret_operation_into_assign_to();
    secret_operation::a_programs_own_secret_token_makes_the_operation_secret();
    secret_operation::the_core_tokens_wipe_what_they_do_not_give();
    secret_operation::an_assigning_tokens_copy_and_move_take_the_target_alone();
    secret_operation::a_secret_shrink_wipes_the_tail();
    secret_operation::a_public_operation_wipes_nothing();
    secret_operation::the_secret_arithmetic_runs_in_a_secret_operation_alone();
    secret_operation::a_value_codecs_secret_arithmetic_runs_in_a_secret_operation();
    secret_operation::the_fixed_secret_forms_allocate_nothing();
    secret_operation::the_spec_scenarios_on_hex();
    return boost::report_errors();
}
