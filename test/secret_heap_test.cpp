// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The secret results on the heap (owner decision 23, D22): basic_secret_byte_vector<A> and
// basic_secret_string<A> wipe every buffer by secure::erase_secret, its whole capacity, before the
// allocator gets it back: on destruction, on shrink_to_fit, and the old buffer when they grow,
// one allocation for each growth past the capacity. A wipe-checking counting allocator sees every
// buffer zero at deallocate (the spec's scenario "A secret type's buffers are wiped before
// deallocate, also on growth", given 32 bytes and decoded from 64 hex digits, as the spec writes
// it), and secure's test seam (support/wipe_recorder.hpp) sees the wipes the allocator cannot:
// clear(), a cut, and the source's buffer of a move between unequal allocators that do not
// propagate, which copies the bytes into the target's memory. The propagation follows
// std::allocator_traits, and the approved spellings are the std::allocator aliases.

#include "support/wipe_recorder.hpp"

#include "support/allocators.hpp"

#include <webcpp/codecs.hpp>
#include <webcpp/codecs/hex.hpp>

#include <boost/core/lightweight_test.hpp>

#include <algorithm>
#include <concepts>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <memory_resource>
#include <span>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <vector>

namespace {

namespace codecs = webcpp::codecs;
namespace formats = webcpp::codecs::formats;
namespace test = webcpp::codecs::test;

using checked_bytes = codecs::basic_secret_byte_vector<test::wipe_checking_allocator<std::uint8_t>>;
using checked_string = codecs::basic_secret_string<test::wipe_checking_allocator<char>>;
using separate_bytes =
    codecs::basic_secret_byte_vector<test::non_propagating_allocator<std::uint8_t>>;

// The approved spellings are unchanged (the spec's scenario "The approved spelling is
// unchanged"), and the pmr aliases are over std::pmr::polymorphic_allocator.
static_assert(
    std::is_same_v<codecs::secret_string, codecs::basic_secret_string<std::allocator<char>>>);
static_assert(std::is_same_v<codecs::secret_byte_vector,
                             codecs::basic_secret_byte_vector<std::allocator<std::uint8_t>>>);
static_assert(std::is_same_v<codecs::basic_secret_string<>, codecs::secret_string>);
static_assert(std::is_same_v<codecs::basic_secret_byte_vector<>, codecs::secret_byte_vector>);
static_assert(std::is_same_v<codecs::pmr::secret_string,
                             codecs::basic_secret_string<std::pmr::polymorphic_allocator<char>>>);
static_assert(std::is_same_v<
              codecs::pmr::secret_byte_vector,
              codecs::basic_secret_byte_vector<std::pmr::polymorphic_allocator<std::uint8_t>>>);
static_assert(std::is_same_v<codecs::secret_string::allocator_type, std::allocator<char>>);
static_assert(std::is_same_v<codecs::pmr::secret_byte_vector::allocator_type,
                             std::pmr::polymorphic_allocator<std::uint8_t>>);

// Move-only, and a move construction never allocates; a move assignment cannot throw when the
// allocator propagates or is always equal, and may copy, so allocate, when it is neither.
static_assert(!std::is_copy_constructible_v<codecs::secret_byte_vector>);
static_assert(!std::is_copy_assignable_v<codecs::secret_byte_vector>);
static_assert(!std::is_copy_constructible_v<codecs::secret_string>);
static_assert(!std::is_copy_assignable_v<codecs::secret_string>);
static_assert(std::is_nothrow_move_constructible_v<codecs::secret_byte_vector>);
static_assert(std::is_nothrow_move_constructible_v<codecs::pmr::secret_string>);
static_assert(std::is_nothrow_move_constructible_v<separate_bytes>);
static_assert(std::is_nothrow_move_assignable_v<codecs::secret_byte_vector>);
static_assert(std::is_nothrow_move_assignable_v<codecs::secret_string>);
static_assert(!std::is_nothrow_move_assignable_v<codecs::pmr::secret_byte_vector>);
static_assert(!std::is_nothrow_move_assignable_v<separate_bytes>);
static_assert(std::is_move_assignable_v<codecs::pmr::secret_string>);

// No comparison, and the view of an lvalue only.
static_assert(!std::equality_comparable<codecs::secret_byte_vector>);
static_assert(!std::equality_comparable<codecs::secret_string>);
template <class Secret>
concept has_view = requires { std::declval<Secret>().view(); };
static_assert(has_view<codecs::secret_string const&>);
static_assert(!has_view<codecs::secret_string>);
static_assert(has_view<codecs::secret_byte_vector const&>);
static_assert(!has_view<codecs::secret_byte_vector>);
static_assert(std::is_same_v<decltype(std::declval<codecs::secret_string const&>().view()),
                             std::string_view>);
static_assert(std::is_same_v<decltype(std::declval<codecs::secret_byte_vector const&>().view()),
                             std::span<std::uint8_t const>>);

// The default constructor is not explicit (LWG 2193), as the standard containers': `return {};`
// and a member initialized by `{}` make an empty one, and it is noexcept when the allocator's
// default construction is.
static_assert(std::is_nothrow_default_constructible_v<codecs::secret_string>);
static_assert(std::is_nothrow_default_constructible_v<codecs::pmr::secret_byte_vector>);
static_assert(!std::is_convertible_v<std::allocator<char>, codecs::secret_string>);
static_assert(!std::is_convertible_v<std::allocator<std::uint8_t>, codecs::secret_byte_vector>);
// An allocator that has no default constructor gives none.
static_assert(!std::is_default_constructible_v<separate_bytes>);

/** An aggregate whose members are made by `{}`, a copy-list-initialization. */
struct secret_pair {
    /** Characters. */
    codecs::secret_string characters;
    /** Bytes. */
    codecs::pmr::secret_byte_vector held_bytes;
};

/** An empty string, by `return {};`. */
codecs::secret_string empty_string() {
    return {};
}

/** An allocator that propagates on swap, numbered so that a swap of two of them shows. */
template <class T>
class swapping_allocator {
public:
    /** The element type. */
    using value_type = T;
    /** The allocator goes with its buffer on a swap. */
    using propagate_on_container_swap = std::true_type;

    /** Constructs the allocator numbered `identity`. */
    explicit swapping_allocator(int identity) noexcept : identity_(identity) {}

    /** Constructs the allocator of another element type with this one's number. */
    template <class Other>
    // NOLINTNEXTLINE(google-explicit-constructor,hicpp-explicit-conversions,misc-explicit-constructor)
    swapping_allocator(swapping_allocator<Other> const& other) noexcept
        : identity_(other.identity()) {}

    /** Allocates `count` elements. */
    [[nodiscard]] T* allocate(std::size_t count) { return std::allocator<T>{}.allocate(count); }

    /** Returns the elements. */
    void deallocate(T* pointer, std::size_t count) noexcept {
        std::allocator<T>{}.deallocate(pointer, count);
    }

    /** The number. */
    [[nodiscard]] int identity() const noexcept { return identity_; }

    /** Any two give back each other's memory: std::allocator's. */
    template <class Other>
    [[nodiscard]] bool operator==(swapping_allocator<Other> const& /*other*/) const noexcept {
        return true;
    }

private:
    int identity_;
};

/** `count` bytes from `first_value` up, wrapping. */
std::vector<std::uint8_t> byte_run(std::size_t count, unsigned first_value) {
    std::vector<std::uint8_t> run(count);
    for (std::size_t index = 0; index < count; ++index) {
        run[index] = static_cast<std::uint8_t>(first_value + index);
    }
    return run;
}

/** `count` characters, letters from `first_letter` on, wrapping. */
std::string letter_run(std::size_t count, char first_letter) {
    std::string run(count, ' ');
    for (std::size_t index = 0; index < count; ++index) {
        run[index] = static_cast<char>('a' + ((first_letter - 'a' + index) % 26));
    }
    return run;
}

/** Whether `secret` holds `expected`, by its view. */
template <class Secret, class Expected>
bool holds(Secret const& secret, Expected const& expected) {
    return std::ranges::equal(secret.view(), expected);
}

void the_buffers_of_a_byte_vector_are_wiped_on_growth_and_destruction() {
    test::wipe_checking_allocator<std::uint8_t> const allocator;
    auto const& counts = *allocator.state();
    std::vector<std::uint8_t> expected = byte_run(32, 1);
    {
        checked_bytes secret{allocator};
        BOOST_TEST_EQ(counts.allocations, 0U);  // nothing allocated before a byte is held
        secret.append(expected);
        BOOST_TEST_EQ(counts.allocations, 1U);
        BOOST_TEST_EQ(secret.capacity(), 32U);
        // Past the capacity: one allocation, and the old buffer comes back wiped.
        auto const one_more = byte_run(1, 0xa0);
        secret.append(one_more);
        expected.insert(expected.end(), one_more.begin(), one_more.end());
        BOOST_TEST_EQ(counts.allocations, 2U);
        BOOST_TEST_EQ(counts.deallocations, 1U);
        BOOST_TEST(secret.capacity() > 32U);
        // Past the capacity again.
        auto const many_more = byte_run(secret.capacity(), 0x40);
        secret.append(many_more);
        expected.insert(expected.end(), many_more.begin(), many_more.end());
        BOOST_TEST_EQ(counts.allocations, 3U);
        BOOST_TEST_EQ(counts.deallocations, 2U);
        BOOST_TEST(holds(secret, expected));
        BOOST_TEST_EQ(secret.size(), expected.size());
    }
    BOOST_TEST_EQ(counts.allocations, 3U);
    BOOST_TEST_EQ(counts.deallocations, 3U);
    BOOST_TEST_EQ(counts.wiped_deallocations, 3U);
}

void the_buffers_of_a_string_are_wiped_on_growth_and_destruction() {
    test::wipe_checking_allocator<char> const allocator;
    auto const& counts = *allocator.state();
    std::string expected = letter_run(32, 'a');
    {
        checked_string secret{allocator};
        secret.append(expected);
        BOOST_TEST_EQ(counts.allocations, 1U);
        secret.append("z");
        expected += 'z';
        BOOST_TEST_EQ(counts.allocations, 2U);
        std::string const many_more = letter_run(secret.capacity(), 'k');
        secret.append(many_more);
        expected += many_more;
        BOOST_TEST_EQ(counts.allocations, 3U);
        BOOST_TEST(secret.view() == expected);
    }
    BOOST_TEST_EQ(counts.deallocations, 3U);
    BOOST_TEST_EQ(counts.wiped_deallocations, 3U);
}

/**
 The spec's scenario, as it writes it: a basic_secret_byte_vector decoded from 64 hex digits with
 a wipe-checking allocator, then appended to past its capacity twice, then destroyed, gives back
 three buffers, each read zero at deallocate; a basic_secret_string decoded likewise.
*/
void a_vector_decoded_from_hex_is_wiped_on_growth_and_destruction() {
    std::vector<std::uint8_t> expected = byte_run(32, 1);
    std::string const text = codecs::encode(formats::hex, expected).value();
    BOOST_TEST_EQ(text.size(), 64U);
    test::wipe_checking_allocator<std::uint8_t> const allocator;
    auto const& counts = *allocator.state();
    {
        auto decoded = codecs::decode<checked_bytes>(formats::hex, text, allocator);
        BOOST_TEST(decoded.has_value());
        checked_bytes& secret = decoded.value();
        BOOST_TEST_EQ(counts.allocations, 1U);
        BOOST_TEST(holds(secret, expected));
        auto const one_more = byte_run(secret.capacity() - secret.size() + 1, 0xa0);
        secret.append(one_more);
        expected.insert(expected.end(), one_more.begin(), one_more.end());
        BOOST_TEST_EQ(counts.allocations, 2U);
        BOOST_TEST_EQ(counts.deallocations, 1U);
        auto const many_more = byte_run(secret.capacity() - secret.size() + 1, 0x40);
        secret.append(many_more);
        expected.insert(expected.end(), many_more.begin(), many_more.end());
        BOOST_TEST_EQ(counts.allocations, 3U);
        BOOST_TEST_EQ(counts.deallocations, 2U);
        BOOST_TEST(holds(secret, expected));
    }
    BOOST_TEST_EQ(counts.deallocations, 3U);
    BOOST_TEST_EQ(counts.wiped_deallocations, 3U);

    std::string expected_text = letter_run(32, 'a');
    std::string const letters_hex = codecs::encode(formats::hex, expected_text).value();
    test::wipe_checking_allocator<char> const character_allocator;
    auto const& character_counts = *character_allocator.state();
    {
        auto decoded =
            codecs::decode<checked_string>(formats::hex, letters_hex, character_allocator);
        BOOST_TEST(decoded.has_value());
        checked_string& secret = decoded.value();
        BOOST_TEST_EQ(character_counts.allocations, 1U);
        BOOST_TEST(secret.view() == expected_text);
        std::string const one_more = letter_run(secret.capacity() - secret.size() + 1, 'k');
        secret.append(one_more);
        expected_text += one_more;
        BOOST_TEST_EQ(character_counts.allocations, 2U);
        std::string const many_more = letter_run(secret.capacity() - secret.size() + 1, 'q');
        secret.append(many_more);
        expected_text += many_more;
        BOOST_TEST_EQ(character_counts.allocations, 3U);
        BOOST_TEST(secret.view() == expected_text);
    }
    BOOST_TEST_EQ(character_counts.deallocations, 3U);
    BOOST_TEST_EQ(character_counts.wiped_deallocations, 3U);
}

void every_wipe_covers_the_whole_capacity() {
    test::wipe_checking_allocator<std::uint8_t> const allocator;
    checked_bytes secret{allocator};
    secret.reserve(48);
    BOOST_TEST_EQ(secret.capacity(), 48U);
    secret.append(byte_run(10, 1));
    void const* const buffer = secret.data();
    test::clear_wipes();
    {
        checked_bytes const ending{std::move(secret)};
        BOOST_TEST(ending.data() == buffer);  // a move construction takes the buffer
        BOOST_TEST_EQ(test::wipes.count, 0U);
    }
    BOOST_TEST_EQ(test::wipes.count, 1U);
    BOOST_TEST(test::wiped(buffer, 48));
    BOOST_TEST_EQ(allocator.state()->wiped_deallocations, allocator.state()->deallocations);
}

void reserve_and_shrink_to_fit_wipe_the_old_buffer() {
    test::wipe_checking_allocator<std::uint8_t> const allocator;
    auto const& counts = *allocator.state();
    auto const held = byte_run(20, 7);
    checked_bytes secret{allocator};
    secret.append(held);
    secret.reserve(10);  // no smaller: nothing happens
    BOOST_TEST_EQ(counts.allocations, 1U);
    secret.reserve(100);
    BOOST_TEST_EQ(secret.capacity(), 100U);
    BOOST_TEST_EQ(counts.allocations, 2U);
    BOOST_TEST_EQ(counts.deallocations, 1U);
    BOOST_TEST(holds(secret, held));
    secret.shrink_to_fit();
    BOOST_TEST_EQ(secret.capacity(), 20U);
    BOOST_TEST_EQ(counts.allocations, 3U);
    BOOST_TEST_EQ(counts.deallocations, 2U);
    BOOST_TEST(holds(secret, held));
    secret.shrink_to_fit();  // it fits: nothing happens
    BOOST_TEST_EQ(counts.allocations, 3U);
    // Emptied, shrink_to_fit gives the buffer back, wiped.
    secret.clear();
    secret.shrink_to_fit();
    BOOST_TEST_EQ(secret.capacity(), 0U);
    BOOST_TEST(secret.data() == nullptr);
    BOOST_TEST_EQ(counts.allocations, 3U);
    BOOST_TEST_EQ(counts.deallocations, 3U);
    BOOST_TEST_EQ(counts.wiped_deallocations, 3U);
}

void clear_and_a_cut_wipe_the_bytes() {
    test::wipe_checking_allocator<char> const allocator;
    checked_string secret{allocator};
    secret.append(letter_run(30, 'c'));
    void const* const buffer = secret.data();
    std::size_t const capacity = secret.capacity();
    // A cut by resize_for_overwrite wipes the characters cut off.
    test::clear_wipes();
    secret.resize_for_overwrite(12);
    BOOST_TEST_EQ(secret.size(), 12U);
    BOOST_TEST(secret.view() == letter_run(12, 'c'));
    BOOST_TEST(test::wiped(secret.data() + 12, 18));
    // clear wipes the characters and keeps the buffer.
    test::clear_wipes();
    secret.clear();
    BOOST_TEST(secret.empty());
    BOOST_TEST_EQ(secret.size(), 0U);
    BOOST_TEST_EQ(secret.capacity(), capacity);
    BOOST_TEST(secret.data() == buffer);
    BOOST_TEST(test::wiped(buffer, 12));
    BOOST_TEST_EQ(allocator.state()->deallocations, 0U);
}

void resize_for_overwrite_gives_room_to_write() {
    test::wipe_checking_allocator<std::uint8_t> const allocator;
    checked_bytes secret{allocator};
    secret.append(byte_run(4, 1));
    secret.resize_for_overwrite(40);  // past the capacity: one allocation, the bytes kept
    BOOST_TEST_EQ(secret.size(), 40U);
    BOOST_TEST(secret.capacity() >= 40U);
    BOOST_TEST_EQ(allocator.state()->allocations, 2U);
    BOOST_TEST_EQ(allocator.state()->wiped_deallocations, 1U);
    auto const kept = byte_run(4, 1);
    BOOST_TEST(std::equal(kept.begin(), kept.end(), secret.data()));
    std::fill(secret.data() + 4, secret.data() + 40, std::uint8_t{0x77});
    BOOST_TEST_EQ(secret.view()[39], 0x77);
    secret.resize_for_overwrite(40);  // the same size: nothing happens
    BOOST_TEST_EQ(allocator.state()->allocations, 2U);
}

void an_append_of_its_own_bytes() {
    test::wipe_checking_allocator<std::uint8_t> const allocator;
    checked_bytes secret{allocator};
    auto const held = byte_run(16, 3);
    secret.append(held);
    BOOST_TEST_EQ(secret.capacity(), 16U);
    // Its own view, appended past its capacity: read before the old buffer goes.
    secret.append(secret.view());
    std::vector<std::uint8_t> twice = held;
    twice.insert(twice.end(), held.begin(), held.end());
    BOOST_TEST(holds(secret, twice));
    // And within its capacity.
    secret.reserve(64);
    secret.append(secret.view().first(4));
    twice.insert(twice.end(), held.begin(), held.begin() + 4);
    BOOST_TEST(holds(secret, twice));
    // Nothing appended, nothing allocated.
    checked_bytes empty_secret{allocator};
    std::size_t const before = allocator.state()->allocations;
    empty_secret.append(std::span<std::uint8_t const>{});
    BOOST_TEST_EQ(allocator.state()->allocations, before);
    BOOST_TEST(empty_secret.empty());
    BOOST_TEST(empty_secret.view().empty());
}

void a_move_takes_the_buffer() {
    test::wipe_checking_allocator<std::uint8_t> const allocator;
    auto const held = byte_run(24, 9);
    checked_bytes source{allocator};
    source.append(held);
    void const* const buffer = source.data();
    checked_bytes taken{std::move(source)};
    BOOST_TEST(taken.data() == buffer);
    BOOST_TEST(holds(taken, held));
    // NOLINTBEGIN(bugprone-use-after-move): the moved-from state is what is checked
    BOOST_TEST_EQ(source.size(), 0U);
    BOOST_TEST_EQ(source.capacity(), 0U);
    BOOST_TEST(source.data() == nullptr);
    // NOLINTEND(bugprone-use-after-move)
    BOOST_TEST_EQ(allocator.state()->allocations, 1U);
    // A move assignment between equal allocators takes the buffer, and wipes the target's own.
    checked_bytes target{allocator};
    target.append(byte_run(8, 1));
    target = std::move(taken);
    BOOST_TEST(target.data() == buffer);
    BOOST_TEST(holds(target, held));
    BOOST_TEST_EQ(allocator.state()->deallocations, 1U);
    BOOST_TEST_EQ(allocator.state()->wiped_deallocations, 1U);
    // std::allocator propagates: the buffer is taken.
    codecs::secret_byte_vector standard_source;
    standard_source.append(held);
    void const* const standard_buffer = standard_source.data();
    codecs::secret_byte_vector standard_target;
    standard_target.append(byte_run(100, 1));
    standard_target = std::move(standard_source);
    BOOST_TEST(standard_target.data() == standard_buffer);
    BOOST_TEST(holds(standard_target, held));
}

void a_move_between_unequal_allocators_copies_and_wipes_the_source() {
    test::non_propagating_allocator<std::uint8_t> const first_allocator{1};
    test::non_propagating_allocator<std::uint8_t> const second_allocator{2};
    auto const held = byte_run(40, 5);
    // A target too small for the bytes: a buffer of its allocator's.
    {
        separate_bytes source{second_allocator};
        source.append(held);
        void const* const source_buffer = source.data();
        std::size_t const source_capacity = source.capacity();
        separate_bytes target{first_allocator};
        target.append(byte_run(3, 1));
        test::clear_wipes();
        target = std::move(source);
        BOOST_TEST_EQ(target.get_allocator().identity(), 1);
        BOOST_TEST(target.data() != source_buffer);
        BOOST_TEST(holds(target, held));
        BOOST_TEST(test::wiped(source_buffer, source_capacity));
        // NOLINTBEGIN(bugprone-use-after-move): the moved-from state is what is checked
        BOOST_TEST_EQ(source.size(), 0U);
        BOOST_TEST_EQ(source.capacity(), 0U);
        BOOST_TEST_EQ(source.get_allocator().identity(), 2);
        // NOLINTEND(bugprone-use-after-move)
    }
    // A target with room: the bytes are copied into its buffer, the rest of its bytes wiped.
    {
        separate_bytes source{second_allocator};
        source.append(std::span<std::uint8_t const>{held}.first(10));
        void const* const source_buffer = source.data();
        std::size_t const source_capacity = source.capacity();
        separate_bytes target{first_allocator};
        target.append(byte_run(60, 1));
        void const* const target_buffer = target.data();
        test::clear_wipes();
        target = std::move(source);
        BOOST_TEST(target.data() == target_buffer);
        BOOST_TEST(holds(target, std::span<std::uint8_t const>{held}.first(10)));
        BOOST_TEST(test::wiped(target.data() + 10, 50));
        BOOST_TEST(test::wiped(source_buffer, source_capacity));
    }
    // Equal allocators that do not propagate: the buffer is taken.
    {
        separate_bytes source{first_allocator};
        source.append(held);
        void const* const source_buffer = source.data();
        separate_bytes target{first_allocator};
        target = std::move(source);
        BOOST_TEST(target.data() == source_buffer);
        BOOST_TEST(holds(target, held));
    }
}

void clone_copies_with_the_allocator() {
    test::wipe_checking_allocator<char> const allocator;
    checked_string original{allocator};
    original.append("a string longer than any small buffer would hold");
    std::size_t const before = allocator.state()->allocations;
    checked_string const copy = original.clone();
    BOOST_TEST(copy.view() == original.view());
    BOOST_TEST(copy.data() != original.data());
    BOOST_TEST(copy.get_allocator() == allocator);
    BOOST_TEST_EQ(copy.capacity(), copy.size());
    BOOST_TEST_EQ(allocator.state()->allocations - before, 1U);
    // An empty one allocates nothing.
    checked_string const empty_secret{allocator};
    checked_string const empty_copy = empty_secret.clone();
    BOOST_TEST(empty_copy.empty());
    BOOST_TEST_EQ(allocator.state()->allocations - before, 1U);
}

void the_default_constructor_is_not_explicit() {
    codecs::secret_string const made = empty_string();
    BOOST_TEST(made.empty());
    secret_pair const pair{};
    BOOST_TEST(pair.characters.empty());
    BOOST_TEST(pair.held_bytes.empty());
    BOOST_TEST(pair.held_bytes.get_allocator().resource() == std::pmr::get_default_resource());
}

void swap_exchanges_the_buffers() {
    // Equal allocators that do not propagate: the buffers change hands, nothing is copied.
    test::wipe_checking_allocator<char> const allocator;
    checked_string first_string{allocator};
    first_string.append(letter_run(40, 'a'));
    checked_string second_string{allocator};
    second_string.append(letter_run(3, 'x'));
    char const* const first_buffer = first_string.data();
    char const* const second_buffer = second_string.data();
    std::size_t const allocations = allocator.state()->allocations;
    test::clear_wipes();
    first_string.swap(second_string);
    BOOST_TEST(first_string.view() == letter_run(3, 'x'));
    BOOST_TEST(second_string.view() == letter_run(40, 'a'));
    BOOST_TEST(first_string.data() == second_buffer);
    BOOST_TEST(second_string.data() == first_buffer);
    BOOST_TEST_EQ(allocator.state()->allocations, allocations);
    BOOST_TEST_EQ(test::wipes.count, 0U);
    // The free swap, found by argument-dependent lookup.
    using std::swap;
    swap(first_string, second_string);
    BOOST_TEST(first_string.view() == letter_run(40, 'a'));
    // An allocator that propagates on swap goes with its buffer.
    using swapping_bytes = codecs::basic_secret_byte_vector<swapping_allocator<std::uint8_t>>;
    swapping_bytes first_bytes{swapping_allocator<std::uint8_t>{1}};
    first_bytes.append(byte_run(5, 1));
    swapping_bytes second_bytes{swapping_allocator<std::uint8_t>{2}};
    swap(first_bytes, second_bytes);
    BOOST_TEST(first_bytes.empty());
    BOOST_TEST(holds(second_bytes, byte_run(5, 1)));
    BOOST_TEST_EQ(first_bytes.get_allocator().identity(), 2);
    BOOST_TEST_EQ(second_bytes.get_allocator().identity(), 1);
    // Equal non-propagating allocators keep their places.
    separate_bytes kept_first{test::non_propagating_allocator<std::uint8_t>{7}};
    kept_first.append(byte_run(2, 9));
    separate_bytes kept_second{test::non_propagating_allocator<std::uint8_t>{7}};
    kept_first.swap(kept_second);
    BOOST_TEST(holds(kept_second, byte_run(2, 9)));
    BOOST_TEST(kept_first.empty());
    static_assert(noexcept(
        std::declval<codecs::secret_string&>().swap(std::declval<codecs::secret_string&>())));
    static_assert(noexcept(swap(std::declval<swapping_bytes&>(), std::declval<swapping_bytes&>())));
    static_assert(
        !noexcept(swap(std::declval<separate_bytes&>(), std::declval<separate_bytes&>())));
}

void a_moved_allocator_stays_equal() {
    // The allocator requirements: a move leaves the source equal to what it was.
    test::wipe_checking_allocator<char> const original;
    test::wipe_checking_allocator<char> source{original};
    test::wipe_checking_allocator<char> const moved{std::move(source)};
    // NOLINTNEXTLINE(bugprone-use-after-move): the moved-from allocator is what is checked
    BOOST_TEST(source == original);
    BOOST_TEST(moved == original);
    test::wipe_checking_allocator<char> assigned;
    test::wipe_checking_allocator<char> assigned_source{original};
    assigned = std::move(assigned_source);
    BOOST_TEST(assigned == original);
    // NOLINTNEXTLINE(bugprone-use-after-move): the moved-from allocator is what is checked
    BOOST_TEST(assigned_source == original);
    // A secret string moved with its allocator keeps a source that can still allocate.
    checked_string string_source{original};
    string_source.append("kept");
    checked_string const string_target{std::move(string_source)};
    // NOLINTNEXTLINE(bugprone-use-after-move): the moved-from string is reused
    string_source.append("again");
    BOOST_TEST(string_source.view() == "again");
    BOOST_TEST(string_target.view() == "kept");
#ifndef WEBCPP_CODECS_NO_EXCEPTIONS
    test::throwing_allocator<std::uint8_t> const throwing{0};
    test::throwing_allocator<std::uint8_t> throwing_source{throwing};
    test::throwing_allocator<std::uint8_t> const throwing_moved{std::move(throwing_source)};
    // NOLINTNEXTLINE(bugprone-use-after-move): the moved-from allocator is what is checked
    BOOST_TEST(throwing_source == throwing);
    BOOST_TEST(throwing_moved == throwing);
#endif
}

void the_default_allocator() {
    codecs::secret_string secret;
    BOOST_TEST(secret.empty());
    BOOST_TEST(secret.get_allocator() == std::allocator<char>{});
    secret.append("kept");
    BOOST_TEST(secret.view() == "kept");
    codecs::secret_byte_vector bytes;
    bytes.append(byte_run(3, 1));
    BOOST_TEST_EQ(bytes.size(), 3U);
}

}  // namespace

int main() {
    the_buffers_of_a_byte_vector_are_wiped_on_growth_and_destruction();
    the_buffers_of_a_string_are_wiped_on_growth_and_destruction();
    a_vector_decoded_from_hex_is_wiped_on_growth_and_destruction();
    every_wipe_covers_the_whole_capacity();
    reserve_and_shrink_to_fit_wipe_the_old_buffer();
    clear_and_a_cut_wipe_the_bytes();
    resize_for_overwrite_gives_room_to_write();
    an_append_of_its_own_bytes();
    a_move_takes_the_buffer();
    a_move_between_unequal_allocators_copies_and_wipes_the_source();
    clone_copies_with_the_allocator();
    the_default_constructor_is_not_explicit();
    swap_exchanges_the_buffers();
    a_moved_allocator_stays_equal();
    the_default_allocator();
    return boost::report_errors();
}
