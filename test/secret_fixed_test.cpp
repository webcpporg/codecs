// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The secret results in place: secret_text<N> and secret_bytes<N> are move-only and copied only
// by clone(), have no operator==, read as a view on an lvalue only, and wipe their storage by
// secure::erase_secret on destruction and, the source's, on a move. The wipes are read through
// secure's test seam (support/wipe_recorder.hpp), as the spec's scenario "A secret type encodes
// to a wiped text" reads its storage after its destruction.

#include "support/wipe_recorder.hpp"

#include <webcpp/codecs.hpp>

#include <boost/core/lightweight_test.hpp>

#include <algorithm>
#include <array>
#include <concepts>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <new>
#include <span>
#include <string_view>
#include <type_traits>
#include <utility>

namespace {

namespace codecs = webcpp::codecs;
namespace test = webcpp::codecs::test;

using secret_text_64 = codecs::secret_text<64>;
using secret_bytes_32 = codecs::secret_bytes<32>;

// Move-only: a copy is asked for by name, with clone().
static_assert(!std::is_copy_constructible_v<secret_text_64>);
static_assert(!std::is_copy_assignable_v<secret_text_64>);
static_assert(std::is_nothrow_move_constructible_v<secret_text_64>);
static_assert(std::is_nothrow_move_assignable_v<secret_text_64>);
static_assert(std::is_nothrow_default_constructible_v<secret_text_64>);
static_assert(!std::is_copy_constructible_v<secret_bytes_32>);
static_assert(!std::is_copy_assignable_v<secret_bytes_32>);
static_assert(std::is_nothrow_move_constructible_v<secret_bytes_32>);
static_assert(std::is_nothrow_move_assignable_v<secret_bytes_32>);
static_assert(std::is_nothrow_default_constructible_v<secret_bytes_32>);

// No comparison: an == over secret bytes would answer in a time that tells where they differ.
static_assert(!std::equality_comparable<secret_text_64>);
static_assert(!std::equality_comparable<secret_bytes_32>);

// The view of an lvalue only, as text<N>'s; no conversion to a view at all.
template <class Fixed>
concept has_view = requires { std::declval<Fixed>().view(); };
static_assert(has_view<secret_text_64 const&>);
static_assert(!has_view<secret_text_64>);
static_assert(has_view<secret_bytes_32 const&>);
static_assert(!has_view<secret_bytes_32>);
static_assert(
    std::is_same_v<decltype(std::declval<secret_text_64 const&>().view()), std::string_view>);
static_assert(std::is_same_v<decltype(std::declval<secret_bytes_32 const&>().view()),
                             std::span<std::uint8_t const>>);
static_assert(!std::convertible_to<secret_text_64 const&, std::string_view>);
static_assert(!std::convertible_to<secret_bytes_32 const&, std::span<std::uint8_t const>>);

// The capacity is the template argument, and the storage is the object's.
static_assert(secret_text_64::capacity() == 64);
static_assert(secret_bytes_32::capacity() == 32);
static_assert(sizeof(secret_text_64) >= 64);
static_assert(sizeof(secret_bytes_32) >= 32);

constexpr std::string_view secret_characters = "a secret of thirty-six characters...";

/** A secret text holding `secret_characters`, written as the core writes a fixed result. */
secret_text_64 filled_text() {
    secret_text_64 filled;
    std::ranges::copy(secret_characters, codecs::detail::fixed_access::writable(filled).begin());
    codecs::detail::fixed_access::resize(filled, secret_characters.size());
    return filled;
}

/** 20 secret bytes, 1 to 20. */
std::array<std::uint8_t, 20> secret_values() {
    std::array<std::uint8_t, 20> values{};
    for (std::size_t index = 0; index < values.size(); ++index) {
        values[index] = static_cast<std::uint8_t>(index + 1);
    }
    return values;
}

/** Secret bytes holding `secret_values()`. */
secret_bytes_32 filled_bytes() {
    secret_bytes_32 filled;
    auto const values = secret_values();
    std::ranges::copy(values, codecs::detail::fixed_access::writable(filled).begin());
    codecs::detail::fixed_access::resize(filled, values.size());
    return filled;
}

/** Whether every one of the `count` bytes from `first` reads zero. */
bool all_zero(void const* first, std::size_t count) {
    auto const* const first_byte = static_cast<unsigned char const*>(first);
    return std::all_of(first_byte, first_byte + count,
                       [](unsigned char byte_value) { return byte_value == 0; });
}

void default_constructed_is_empty_and_zero() {
    secret_text_64 const empty_text;
    BOOST_TEST_EQ(empty_text.size(), 0U);
    BOOST_TEST(empty_text.view().empty());
    BOOST_TEST(all_zero(empty_text.data(), secret_text_64::capacity()));
    secret_bytes_32 const empty_bytes;
    BOOST_TEST_EQ(empty_bytes.size(), 0U);
    BOOST_TEST(empty_bytes.view().empty());
    BOOST_TEST(all_zero(empty_bytes.data(), secret_bytes_32::capacity()));
    // A capacity of 0 is a valid secret too: an encoding of nothing.
    codecs::secret_text<0> const nothing;
    BOOST_TEST(nothing.view().empty());
}

void a_move_wipes_the_source() {
    secret_text_64 source = filled_text();
    void const* const source_storage = source.data();
    test::clear_wipes();
    secret_text_64 const taken{std::move(source)};
    BOOST_TEST_EQ(test::wipes.count, 1U);
    BOOST_TEST(test::wipes.entries[0].address == source_storage);
    BOOST_TEST_EQ(test::wipes.entries[0].size, 64U);
    BOOST_TEST(test::wipes.entries[0].zero);
    // NOLINTNEXTLINE(bugprone-use-after-move): the moved-from state is what is checked
    BOOST_TEST_EQ(source.size(), 0U);
    BOOST_TEST(taken.view() == secret_characters);

    secret_bytes_32 byte_source = filled_bytes();
    void const* const byte_storage = byte_source.data();
    test::clear_wipes();
    secret_bytes_32 const byte_taken{std::move(byte_source)};
    BOOST_TEST_EQ(test::wipes.count, 1U);
    BOOST_TEST(test::wipes.entries[0].address == byte_storage);
    BOOST_TEST_EQ(test::wipes.entries[0].size, 32U);
    BOOST_TEST(test::wipes.entries[0].zero);
    // NOLINTNEXTLINE(bugprone-use-after-move): the moved-from state is what is checked
    BOOST_TEST_EQ(byte_source.size(), 0U);
    BOOST_TEST(std::ranges::equal(byte_taken.view(), secret_values()));
}

void a_move_assignment_wipes_the_target_then_the_source() {
    secret_text_64 source = filled_text();
    secret_text_64 target = filled_text();
    codecs::detail::fixed_access::resize(target, 3);
    void const* const source_storage = source.data();
    void const* const target_storage = target.data();
    test::clear_wipes();
    target = std::move(source);
    BOOST_TEST_EQ(test::wipes.count, 2U);
    BOOST_TEST(test::wipes.entries[0].address == target_storage);
    BOOST_TEST(test::wipes.entries[1].address == source_storage);
    BOOST_TEST(test::wipes.entries[0].zero && test::wipes.entries[1].zero);
    BOOST_TEST(target.view() == secret_characters);
    // NOLINTNEXTLINE(bugprone-use-after-move): the moved-from state is what is checked
    BOOST_TEST_EQ(source.size(), 0U);

    secret_bytes_32 byte_source = filled_bytes();
    secret_bytes_32 byte_target;
    void const* const byte_source_storage = byte_source.data();
    void const* const byte_target_storage = byte_target.data();
    test::clear_wipes();
    byte_target = std::move(byte_source);
    BOOST_TEST_EQ(test::wipes.count, 2U);
    BOOST_TEST(test::wipes.entries[0].address == byte_target_storage);
    BOOST_TEST(test::wipes.entries[1].address == byte_source_storage);
    BOOST_TEST(test::wipes.entries[0].zero && test::wipes.entries[1].zero);
    BOOST_TEST(std::ranges::equal(byte_target.view(), secret_values()));
    // NOLINTNEXTLINE(bugprone-use-after-move): the moved-from state is what is checked
    BOOST_TEST_EQ(byte_source.size(), 0U);
}

/** Moves `moved` into `target`, which may be the same object; a function so that the compiler
 does not see a self-move. */
template <class Secret>
void move_into(Secret& target, Secret& moved) {
    target = std::move(moved);
}

void a_move_to_itself_changes_nothing() {
    secret_text_64 kept = filled_text();
    test::clear_wipes();
    move_into(kept, kept);
    BOOST_TEST_EQ(test::wipes.count, 0U);
    BOOST_TEST(kept.view() == secret_characters);
}

void clone_copies_the_value() {
    secret_text_64 const original = filled_text();
    secret_text_64 const copy = original.clone();
    BOOST_TEST(copy.view() == original.view());
    BOOST_TEST(copy.data() != original.data());
    secret_bytes_32 const original_bytes = filled_bytes();
    secret_bytes_32 const copied_bytes = original_bytes.clone();
    BOOST_TEST(std::ranges::equal(copied_bytes.view(), original_bytes.view()));
}

/** Destroys a `Secret` filled by `fill` in storage of the test's own, and checks the one wipe of
 that storage, zero when it was reported. */
template <class Secret, class Fill>
void check_destruction_wipes(Fill fill, std::size_t capacity) {
    alignas(Secret) std::array<std::byte, sizeof(Secret)> storage{};
    auto* const placed = new (storage.data()) Secret{fill()};
    BOOST_TEST(placed->size() > 0U);
    test::clear_wipes();
    std::destroy_at(placed);
    BOOST_TEST_EQ(test::wipes.count, 1U);
    BOOST_TEST(test::wipes.entries[0].address == storage.data());
    BOOST_TEST_EQ(test::wipes.entries[0].size, capacity);
    BOOST_TEST(test::wipes.entries[0].zero);
    // The characters, which start the object, read zero after it.
    BOOST_TEST(all_zero(storage.data(), capacity));
}

void destruction_wipes_the_storage() {
    check_destruction_wipes<secret_text_64>(filled_text, 64);
    check_destruction_wipes<secret_bytes_32>(filled_bytes, 32);
}

}  // namespace

int main() {
    default_constructed_is_empty_and_zero();
    a_move_wipes_the_source();
    a_move_assignment_wipes_the_target_then_the_source();
    a_move_to_itself_changes_nothing();
    clone_copies_the_value();
    destruction_wipes_the_storage();
    return boost::report_errors();
}
