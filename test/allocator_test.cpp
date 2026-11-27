// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The allocator rows of codecs (owner decision 23): every allocation of a form that takes an
// allocator, or whose token holds a container with one, goes through that allocator, and the
// global operator new, counted by support/counting.hpp, sees none. A recording memory resource is
// the arena; the allocators of the tests' own are checked against the standard's rules, too. A
// standard container's own block, which the MSVC STL's debug containers allocate through their
// allocator, is no allocation of an operation: the arena leaves it out (support/bookkeeping.hpp),
// as document's and trystero's tests do, and it reaches the global operator new never. The secret
// heap types over the arena, and tokens::secret with the arena's allocator, give it back every
// buffer wiped. each and buffered with the arena's allocator take their storage from it. base58
// takes no allocator, its scratch in place (owner decision 25): buffered over its encoder takes its
// storage from the arena, its decode into a pmr token allocates the token's buffer alone, and over
// with base58 takes its intermediate from its allocator. Later tasks add their rows.

#include "support/counting.hpp"

#include "support/allocators.hpp"
#include "support/arena.hpp"
#include "support/be16.hpp"
#include "support/letters.hpp"
#include "support/toy_media.hpp"

#include <webcpp/codecs.hpp>
#include <webcpp/codecs/base58.hpp>
#include <webcpp/codecs/base64.hpp>
#include <webcpp/codecs/hex.hpp>

#include <boost/core/lightweight_test.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <memory_resource>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <vector>

namespace {

namespace codecs = webcpp::codecs;
namespace test = webcpp::codecs::test;
namespace tokens = webcpp::codecs::tokens;

/** The allocations of the whole program so far: operator new's and the C library's. */
std::size_t global_allocations() {
    return test::counted_new.load() + test::counted_c.load();
}

/** Runs `body`, and checks that the global operator new saw nothing of it. */
template <class Body>
void expect_no_global_allocation(char const* what, Body body) {
    std::size_t const before = global_allocations();
    body();
    std::size_t const after = global_allocations();
    if (after != before) {
        std::printf("allocated globally: %s\n", what);
    }
    BOOST_TEST_EQ(after - before, 0U);
}

/** 32 bytes, and the text the format letters gives for them. */
std::array<std::uint8_t, 32> bytes_32() {
    std::array<std::uint8_t, 32> held_bytes{};
    for (std::size_t index = 0; index < held_bytes.size(); ++index) {
        held_bytes[index] = static_cast<std::uint8_t>((index * 37U) + 1U);
    }
    return held_bytes;
}

void return_string_over_an_arena() {
    test::recording_resource arena;
    auto const input = bytes_32();
    std::string const expected =
        codecs::encode(test::letters, input, tokens::return_string).value();
    std::pmr::polymorphic_allocator<char> const allocator{&arena};
    expect_no_global_allocation("return_string over an arena, encode", [&] {
        auto const encoded = codecs::encode(test::letters, input, tokens::return_string(allocator));
        static_assert(std::is_same_v<decltype(encoded), codecs::result<std::pmr::string> const>);
        BOOST_TEST(encoded.has_value());
        BOOST_TEST(std::string_view{encoded.value()} == expected);
        BOOST_TEST(arena.owns(encoded.value().data()));
        auto const& encoded_string = encoded.value();
        BOOST_TEST(encoded_string.get_allocator().resource() == &arena);
    });
    BOOST_TEST_EQ(arena.allocation_count(), 1U);
    BOOST_TEST_GE(arena.allocation(0).size, expected.size() + 1);
    // The decode gives the bytes as a string of the same kind.
    std::size_t const before = arena.allocation_count();
    expect_no_global_allocation("return_string over an arena, decode", [&] {
        auto const decoded =
            codecs::decode(test::letters, expected, tokens::return_string(allocator));
        static_assert(std::is_same_v<decltype(decoded), codecs::result<std::pmr::string> const>);
        BOOST_TEST(decoded.has_value());
        BOOST_TEST_EQ(decoded.value().size(), input.size());
        BOOST_TEST(arena.owns(decoded.value().data()));
    });
    BOOST_TEST_EQ(arena.allocation_count() - before, 1U);
}

void append_to_a_pmr_string() {
    test::recording_resource arena;
    auto const input = bytes_32();
    std::string const expected =
        codecs::encode(test::letters, input, tokens::return_string).value();
    std::pmr::string target{&arena};
    target = "kept";
    BOOST_TEST_EQ(arena.allocation_count(), 0U);  // four characters stay in the string
    expect_no_global_allocation("append_to a pmr string", [&] {
        auto const encoded = codecs::encode(test::letters, input, tokens::append_to(target));
        static_assert(std::is_same_v<decltype(encoded), codecs::result<std::pmr::string&> const>);
        BOOST_TEST(encoded.has_value());
        BOOST_TEST_EQ(&encoded.value(), &target);
    });
    BOOST_TEST(std::string_view{target} == "kept" + expected);
    BOOST_TEST(arena.allocation_count() >= 1U);
    BOOST_TEST(arena.owns(target.data()));
}

void assign_to_a_pmr_vector() {
    test::recording_resource arena;
    auto const input = bytes_32();
    std::string const text_value =
        codecs::encode(test::letters, input, tokens::return_string).value();
    std::pmr::vector<std::uint8_t> target{&arena};
    expect_no_global_allocation("assign_to a pmr vector", [&] {
        auto const decoded = codecs::decode(test::letters, text_value, tokens::assign_to(target));
        static_assert(std::is_same_v<decltype(decoded),
                                     codecs::result<std::pmr::vector<std::uint8_t>&> const>);
        BOOST_TEST(decoded.has_value());
        BOOST_TEST_EQ(&decoded.value(), &target);
    });
    BOOST_TEST_EQ(target.size(), input.size());
    BOOST_TEST(std::equal(input.begin(), input.end(), target.begin()));
    // The scratch (a text of a size known at run time), then the vector's own buffer, which it
    // lacked: the scratch is copied into the vector and given back.
    BOOST_TEST_EQ(arena.allocation_count(), 2U);
    BOOST_TEST(arena.owns(target.data()));
    // A vector that holds the result keeps its buffer: the scratch alone is allocated.
    std::uint8_t const* const kept_buffer = target.data();
    std::size_t const before_kept = arena.allocation_count();
    BOOST_TEST(codecs::decode(test::letters, text_value, tokens::assign_to(target)).has_value());
    BOOST_TEST_EQ(arena.allocation_count(), before_kept + 1);
    BOOST_TEST(target.data() == kept_buffer);
    // The same for append_to.
    std::pmr::vector<std::uint8_t> appended{&arena};
    std::size_t const before = arena.allocation_count();
    expect_no_global_allocation("append_to a pmr vector", [&] {
        BOOST_TEST(
            codecs::decode(test::letters, text_value, tokens::append_to(appended)).has_value());
    });
    BOOST_TEST_EQ(appended.size(), input.size());
    BOOST_TEST(arena.allocation_count() > before);
}

void a_typed_decode_with_an_allocator() {
    test::recording_resource arena;
    auto const input = bytes_32();
    std::string const text_value =
        codecs::encode(test::letters, input, tokens::return_string).value();
    std::pmr::polymorphic_allocator<std::uint8_t> const allocator{&arena};
    expect_no_global_allocation("a typed decode into a pmr vector", [&] {
        auto const decoded =
            codecs::decode<std::pmr::vector<std::uint8_t>>(test::letters, text_value, allocator);
        static_assert(std::is_same_v<decltype(decoded),
                                     codecs::result<std::pmr::vector<std::uint8_t>> const>);
        BOOST_TEST(decoded.has_value());
        BOOST_TEST_EQ(decoded.value().size(), input.size());
        auto const& decoded_vector = decoded.value();
        BOOST_TEST(decoded_vector.get_allocator().resource() == &arena);
        BOOST_TEST(arena.owns(decoded.value().data()));
    });
    BOOST_TEST_EQ(arena.allocation_count(), 1U);
    // A string takes an allocator too, and a heap type of std::allocator takes its own.
    std::pmr::polymorphic_allocator<char> const char_allocator{&arena};
    auto const as_string =
        codecs::decode<std::pmr::string>(test::letters, text_value, char_allocator);
    BOOST_TEST(as_string.has_value());
    BOOST_TEST_EQ(as_string.value().size(), input.size());
    BOOST_TEST(arena.owns(as_string.value().data()));
    auto const plain = codecs::decode<std::vector<std::uint8_t>>(test::letters, text_value,
                                                                 std::allocator<std::uint8_t>{});
    BOOST_TEST(plain.has_value());
    BOOST_TEST_EQ(plain.value().size(), input.size());
    // The errors reach the caller, and the arena was given nothing.
    std::size_t const before = arena.allocation_count();
    auto const refused = codecs::decode<std::pmr::vector<std::uint8_t>>(
        test::letters, std::string_view{"abq"}, allocator);
    BOOST_TEST(refused.error() == codecs::error::invalid_character);
    BOOST_TEST_EQ(arena.allocation_count(), before);
}

/**
 The spec's "An arena receives every allocation", on base64's typed decode: a text decoded with
 `codecs::decode<std::pmr::vector<std::uint8_t>>(formats::base64, text, allocator)` lands in the
 arena, which records its one allocation, and the global operator new counts none; base64url
 likewise, and an error gives the arena nothing.
*/
void base64_typed_decode_into_an_arena() {
    namespace formats = webcpp::codecs::formats;
    test::recording_resource arena;
    auto const input = bytes_32();
    std::string const text_value =
        codecs::encode(formats::base64, input, tokens::return_string).value();
    std::string const url_text =
        codecs::encode(formats::base64url, input, tokens::return_string).value();
    std::pmr::polymorphic_allocator<std::uint8_t> const allocator{&arena};
    std::pmr::polymorphic_allocator<char> const char_allocator{&arena};
    std::optional<codecs::result<std::pmr::vector<std::uint8_t>>> decoded;
    std::optional<codecs::result<std::pmr::vector<std::uint8_t>>> url_decoded;
    std::optional<codecs::result<std::pmr::string>> encoded;
    expect_no_global_allocation("base64's typed decode into a pmr vector", [&] {
        decoded.emplace(
            codecs::decode<std::pmr::vector<std::uint8_t>>(formats::base64, text_value, allocator));
    });
    BOOST_TEST_EQ(arena.allocation_count(), 1U);
    expect_no_global_allocation("base64url's typed decode into a pmr vector", [&] {
        url_decoded.emplace(codecs::decode<std::pmr::vector<std::uint8_t>>(formats::base64url,
                                                                           url_text, allocator));
    });
    BOOST_TEST_EQ(arena.allocation_count(), 2U);
    expect_no_global_allocation("base64's return_string over an arena", [&] {
        encoded.emplace(
            codecs::encode(formats::base64, input, tokens::return_string(char_allocator)));
    });
    BOOST_TEST_EQ(arena.allocation_count(), 3U);
    BOOST_TEST(decoded->has_value() && std::ranges::equal(decoded->value(), input));
    BOOST_TEST(decoded->has_value() && arena.owns(decoded->value().data()));
    BOOST_TEST(decoded->has_value() && decoded->value().get_allocator().resource() == &arena);
    BOOST_TEST(url_decoded->has_value() && std::ranges::equal(url_decoded->value(), input));
    BOOST_TEST(url_decoded->has_value() && arena.owns(url_decoded->value().data()));
    BOOST_TEST(encoded->has_value() && std::string_view{encoded->value()} == text_value);
    BOOST_TEST(encoded->has_value() && arena.owns(encoded->value().data()));
    // An error reaches the caller and the arena is given nothing.
    auto const refused = codecs::decode<std::pmr::vector<std::uint8_t>>(
        formats::base64, std::string_view{"Zh=="}, allocator);
    BOOST_TEST(refused.error() == codecs::error::invalid_padding);
    BOOST_TEST_EQ(arena.allocation_count(), 3U);
}

/** Checks that every block the arena gave out reads zero in it now. */
void expect_every_block_zero(test::recording_resource const& arena) {
    for (std::size_t index = 0; index < arena.allocation_count(); ++index) {
        auto const& block = arena.allocation(index);
        auto const* const first_byte = static_cast<unsigned char const*>(block.pointer);
        BOOST_TEST(std::all_of(first_byte, first_byte + block.size,
                               [](unsigned char byte_value) { return byte_value == 0; }));
    }
}

/** The secret heap types over the arena (Task 5): every buffer, the old ones of a growth too, comes
 from the arena and goes back to it wiped, and the global operator new sees none. */
void secret_types_over_an_arena() {
    test::recording_resource arena;
    auto const input = bytes_32();
    expect_no_global_allocation("pmr::secret_byte_vector", [&] {
        codecs::pmr::secret_byte_vector secret{&arena};
        secret.append(input);
        BOOST_TEST_EQ(arena.allocation_count(), 1U);
        BOOST_TEST(arena.owns(secret.data()));
        secret.append(input);  // past the capacity: a second buffer of the arena's
        BOOST_TEST_EQ(arena.allocation_count(), 2U);
        BOOST_TEST(arena.owns(secret.data()));
        BOOST_TEST_EQ(arena.deallocation_count(), 1U);
        BOOST_TEST_EQ(secret.size(), 2 * input.size());
        // A clone takes the allocator std::allocator_traits gives a copy: for a
        // polymorphic_allocator, the default memory resource, as a std::pmr container's copy.
        std::array<std::byte, 256> copy_storage{};
        std::pmr::monotonic_buffer_resource copies{copy_storage.data(), copy_storage.size(),
                                                   std::pmr::null_memory_resource()};
        std::pmr::memory_resource* const previous = std::pmr::set_default_resource(&copies);
        auto const copy = secret.clone();
        std::pmr::set_default_resource(previous);
        BOOST_TEST(copy.get_allocator().resource() == &copies);
        BOOST_TEST(std::ranges::equal(copy.view(), secret.view()));
    });
    BOOST_TEST_EQ(arena.allocation_count(), 2U);
    BOOST_TEST_EQ(arena.deallocation_count(), 2U);
    // A monotonic arena never reuses what it is given back: each buffer still reads zero in it.
    expect_every_block_zero(arena);
    std::string const characters(40, 's');
    expect_no_global_allocation("pmr::secret_string", [&] {
        codecs::pmr::secret_string secret{&arena};
        secret.append(characters);
        BOOST_TEST(arena.owns(secret.data()));
        BOOST_TEST(secret.view() == characters);
        BOOST_TEST(secret.get_allocator().resource() == &arena);
        // A move assignment between two strings of the same arena takes the buffer.
        codecs::pmr::secret_string target{&arena};
        target = std::move(secret);
        BOOST_TEST(target.view() == characters);
    });
    BOOST_TEST_EQ(arena.allocation_count(), 3U);
    BOOST_TEST_EQ(arena.deallocation_count(), 3U);
    // The string's buffer, the third block, reads zero too.
    expect_every_block_zero(arena);
    // With no allocator, the default memory resource, as std::pmr's containers.
    codecs::pmr::secret_byte_vector const defaulted;
    BOOST_TEST(defaulted.get_allocator().resource() == std::pmr::get_default_resource());
}

/** tokens::secret with an allocator (Task 6): a secret result on the arena, both ways, its buffers
 given back wiped, and a typed decode into a pmr secret type likewise. */
void the_secret_token_over_an_arena() {
    test::recording_resource arena;
    std::vector<std::uint8_t> const input(40, 0x5a);  // a size known at run time: the heap
    std::string const text_value =
        codecs::encode(test::letters, input, tokens::return_string).value();
    std::pmr::polymorphic_allocator<char> const allocator{&arena};
    expect_no_global_allocation("tokens::secret over an arena, encode", [&] {
        auto const encoded = codecs::encode(test::letters, input, tokens::secret(allocator));
        static_assert(
            std::is_same_v<decltype(encoded), codecs::result<codecs::pmr::secret_string> const>);
        BOOST_TEST(encoded.value().view() == text_value);
        BOOST_TEST(arena.owns(encoded.value().data()));
        auto const& encoded_secret = encoded.value();
        BOOST_TEST(encoded_secret.get_allocator().resource() == &arena);
    });
    BOOST_TEST_EQ(arena.allocation_count(), 1U);
    BOOST_TEST_EQ(arena.deallocation_count(), 1U);
    // The decode rebinds the allocator to the bytes.
    expect_no_global_allocation("tokens::secret over an arena, decode", [&] {
        auto const decoded = codecs::decode(test::letters, text_value, tokens::secret(allocator));
        static_assert(std::is_same_v<decltype(decoded),
                                     codecs::result<codecs::pmr::secret_byte_vector> const>);
        BOOST_TEST(std::ranges::equal(decoded.value().view(), input));
        BOOST_TEST(arena.owns(decoded.value().data()));
    });
    BOOST_TEST_EQ(arena.allocation_count(), 2U);
    expect_no_global_allocation("a typed decode into a pmr secret", [&] {
        auto const decoded = codecs::decode<codecs::pmr::secret_byte_vector>(
            test::letters, text_value, std::pmr::polymorphic_allocator<std::uint8_t>{&arena});
        BOOST_TEST(std::ranges::equal(decoded.value().view(), input));
        BOOST_TEST(arena.owns(decoded.value().data()));
    });
    BOOST_TEST_EQ(arena.allocation_count(), 3U);
    BOOST_TEST_EQ(arena.deallocation_count(), 3U);
    expect_every_block_zero(arena);
}

/** over with its own allocator (Task 7, owner decision 23): the heap intermediate of a chain on a
 vector input comes from the arena, one block for each time a link runs into it (the exact size,
 then the encode), and the global operator new sees none; in place, with a size known at compile
 time, the allocator is not asked at all. A secret chain gives its intermediates back wiped. */
void over_takes_its_intermediate_from_its_allocator() {
    test::recording_resource arena;
    std::pmr::polymorphic_allocator<std::uint8_t> const allocator{&arena};
    auto const chain = codecs::over{test::letters, test::letters, allocator};
    static_assert(std::is_same_v<std::remove_cv_t<decltype(chain)>,
                                 codecs::over<test::letters_t, test::letters_t,
                                              std::pmr::polymorphic_allocator<std::uint8_t>>>);
    std::vector<std::uint8_t> const input(40, 0x5a);
    std::string const inner_text =
        codecs::encode(test::letters, input, tokens::return_string).value();
    std::string const expected =
        codecs::encode(test::letters, inner_text, tokens::return_string).value();
    // The result goes to the arena too, so that the global operator new sees nothing.
    std::pmr::polymorphic_allocator<char> const char_allocator{&arena};
    expect_no_global_allocation("over over an arena, encode", [&] {
        auto const encoded = codecs::encode(chain, input, tokens::return_string(char_allocator));
        BOOST_TEST(encoded.has_value());
        BOOST_TEST(std::string_view{encoded.value()} == expected);
        BOOST_TEST(arena.owns(encoded.value().data()));
    });
    // The exact size's intermediate, the encode's, and the string.
    BOOST_TEST_EQ(arena.allocation_count(), 3U);
    BOOST_TEST_GE(arena.allocation(0).size, inner_text.size());
    BOOST_TEST_GE(arena.allocation(1).size, inner_text.size());
    for (std::size_t index = 0; index < 2; ++index) {
        BOOST_TEST(arena.owns(arena.allocation(index).pointer));
    }
    std::size_t const before = arena.allocation_count();
    expect_no_global_allocation("over over an arena, decode", [&] {
        auto const decoded = codecs::decode(chain, expected, tokens::return_string(char_allocator));
        BOOST_TEST(decoded.has_value());
        BOOST_TEST_EQ(decoded.value().size(), input.size());
    });
    // The exact size's intermediate, the decode's, and the string.
    BOOST_TEST_EQ(arena.allocation_count() - before, 3U);
    // With a size known at compile time, the allocator is not asked.
    std::array<std::uint8_t, 16> const known{};
    std::size_t const before_known = arena.allocation_count();
    BOOST_TEST(codecs::encode(chain, known).has_value());
    BOOST_TEST_EQ(arena.allocation_count(), before_known);
    // A value codec of text with no stated bound takes the arena too.
    test::recording_resource value_arena;
    auto const value_chain = codecs::over{
        test::letters, test::be16, std::pmr::polymorphic_allocator<std::uint8_t>{&value_arena}};
    BOOST_TEST(
        codecs::encode(value_chain, test::hex_number{0x1234},
                       tokens::return_string(std::pmr::polymorphic_allocator<char>{&value_arena}))
            .has_value());
    // The exact size's intermediate and the encode's; the eight characters stay in the string.
    BOOST_TEST_GE(value_arena.allocation_count(), 2U);
}

/** A secret chain over an arena (Task 7): each intermediate comes from the arena and goes back to
 it wiped, with the secret result on the arena too. */
void a_secret_over_gives_its_intermediates_back_wiped() {
    test::recording_resource arena;
    std::pmr::polymorphic_allocator<std::uint8_t> const allocator{&arena};
    auto const chain = codecs::over{test::letters, test::letters, allocator};
    std::vector<std::uint8_t> const input(40, 0x5a);
    std::pmr::polymorphic_allocator<char> const char_allocator{&arena};
    expect_no_global_allocation("a secret over over an arena, encode", [&] {
        auto const encoded = codecs::encode(chain, input, tokens::secret(char_allocator));
        BOOST_TEST(encoded.has_value());
        auto const& secret_text = encoded.value();
        BOOST_TEST_EQ(secret_text.view().size(), 160U);
    });
    // The exact size's intermediate, the encode's, and the secret text.
    BOOST_TEST_EQ(arena.allocation_count(), 3U);
    BOOST_TEST_EQ(arena.deallocation_count(), 3U);
    expect_every_block_zero(arena);
    // The decode: the outer link's intermediates, and the secret bytes, wiped likewise.
    std::string const inner_text =
        codecs::encode(test::letters, input, tokens::return_string).value();
    std::string const text_value =
        codecs::encode(test::letters, inner_text, tokens::return_string).value();
    std::size_t const before = arena.allocation_count();
    expect_no_global_allocation("a secret over over an arena, decode", [&] {
        auto const decoded = codecs::decode(chain, text_value, tokens::secret(char_allocator));
        static_assert(std::is_same_v<decltype(decoded),
                                     codecs::result<codecs::pmr::secret_byte_vector> const>);
        BOOST_TEST(std::ranges::equal(decoded.value().view(), input));
    });
    BOOST_TEST_EQ(arena.allocation_count() - before, 3U);
    BOOST_TEST_EQ(arena.deallocation_count(), arena.allocation_count());
    expect_every_block_zero(arena);
}

/** Frames 0 to `Count - 1`. */
template <std::size_t Count>
std::array<test::frame, Count> frames_from_zero() {
    std::array<test::frame, Count> frames{};
    for (std::size_t index = 0; index < Count; ++index) {
        frames[index] = test::make_frame(static_cast<std::uint32_t>(index));
    }
    return frames;
}

/**
 Streams `frames` through `adapter`, receiving into `output` after each send and after flush, and
 returns the bytes received, or 0 when a call fails; it allocates nothing of its own.
*/
template <class Adapter>
std::size_t frames_through(Adapter& adapter, std::span<test::frame const> frames,
                           std::span<std::uint8_t> output) {
    std::size_t total = 0;
    auto const receive_all = [&]() -> bool {
        for (;;) {
            auto const received = adapter.receive(output);
            if (!received.has_value()) {
                return false;
            }
            total += received->count;
            if (received->flow != codecs::flow::output_pending) {
                return true;
            }
        }
    };
    std::span<test::frame const> rest = frames;
    while (!rest.empty()) {
        auto const sent = adapter.send(rest.first(std::min<std::size_t>(rest.size(), 2)));
        if (!sent.has_value() || sent->count == 0 || !receive_all()) {
            return 0;
        }
        rest = rest.subspan(sent->count);
    }
    if (!adapter.flush().has_value() || !receive_all()) {
        return 0;
    }
    return total;
}

/**
 each and buffered with an allocator (Task 10): each over a frame-to-bytes transformer with no
 constant bound (the spec's scenario "An arena receives every allocation") and buffered over the
 bounded one take their storage from the arena, rebound to their elements, and the global
 operator new sees none of it.
*/
void each_and_buffered_over_an_arena() {
    auto const frames = frames_from_zero<5>();
    std::array<std::uint8_t, 3> small_output{};
    std::array<std::uint8_t, 64> output{};
    test::recording_resource each_arena;
    std::pmr::polymorphic_allocator<std::uint8_t> const each_allocator{&each_arena};
    std::size_t total = 0;
    expect_no_global_allocation("each(frame_to_bytes) over an arena", [&] {
        auto adapter = codecs::each(test::frame_to_bytes{}, each_allocator);
        total = frames_through(adapter, frames, small_output);
    });
    // Frames 0 to 4 are 2, 3, 4, 2 and 3 bytes.
    BOOST_TEST_EQ(total, 14U);
    BOOST_TEST_GE(each_arena.allocation_count(), 1U);
    for (std::size_t index = 0;
         index < std::min(each_arena.allocation_count(), test::recording_resource::most_records);
         ++index) {
        BOOST_TEST(each_arena.owns(each_arena.allocation(index).pointer));
    }
    test::recording_resource buffered_arena;
    std::pmr::polymorphic_allocator<std::uint8_t> const buffered_allocator{&buffered_arena};
    expect_no_global_allocation("buffered(frame_to_bytes_bounded) over an arena", [&] {
        auto adapter = codecs::buffered(test::frame_to_bytes_bounded(), buffered_allocator);
        total = frames_through(adapter, frames, output);
    });
    BOOST_TEST_EQ(total, 14U);
    // The frames and the bytes, at least one block each.
    BOOST_TEST_GE(buffered_arena.allocation_count(), 2U);
    for (std::size_t index = 0; index < std::min(buffered_arena.allocation_count(),
                                                 test::recording_resource::most_records);
         ++index) {
        BOOST_TEST(buffered_arena.owns(buffered_arena.allocation(index).pointer));
    }
}

/**
 base58 over an arena (owner decision 25, the spec's "An arena receives every allocation"):
 buffered(encoder(base58)) with the arena's allocator takes its storage, the input and the text,
 from it; a decode into a std::pmr::vector token allocates the token's own buffer alone, its scratch
 in place, one block of the arena; over{hex, base58} with the arena's allocator takes base58's text,
 its intermediate, from it; and the global operator new sees none of them.
*/
void base58_over_an_arena() {
    namespace formats = webcpp::codecs::formats;
    auto const input = bytes_32();
    std::string const text_value =
        codecs::encode(formats::base58, input, tokens::return_string).value();
    test::recording_resource buffered_arena;
    std::pmr::polymorphic_allocator<std::uint8_t> const buffered_allocator{&buffered_arena};
    std::array<char, 64> streamed{};
    std::size_t streamed_count = 0;
    expect_no_global_allocation("buffered(encoder(base58)) over an arena", [&] {
        auto adapter = codecs::buffered(codecs::encoder(formats::base58), buffered_allocator);
        BOOST_TEST(adapter.send(std::span{input}).has_value());
        BOOST_TEST(adapter.flush().has_value());
        auto const received = adapter.receive(std::span{streamed});
        BOOST_TEST(received.has_value() && received->flow == codecs::flow::finished);
        streamed_count = received.has_value() ? received->count : 0;
    });
    BOOST_TEST(std::string_view(streamed.data(), streamed_count) == text_value);
    // The input and the text, at least one block each.
    BOOST_TEST_GE(buffered_arena.allocation_count(), 2U);

    test::recording_resource token_arena;
    std::pmr::vector<std::uint8_t> target{&token_arena};
    expect_no_global_allocation("base58's decode into a pmr vector token", [&] {
        auto const decoded = codecs::decode(formats::base58, text_value, tokens::append_to(target));
        BOOST_TEST(decoded.has_value());
    });
    BOOST_TEST(std::ranges::equal(target, input));
    BOOST_TEST(token_arena.owns(target.data()));
    BOOST_TEST_EQ(token_arena.allocation_count(), 1U);
    BOOST_TEST_EQ(token_arena.allocation(0).size, input.size());

    test::recording_resource chain_arena;
    auto const chain = codecs::over{formats::hex, formats::base58,
                                    std::pmr::polymorphic_allocator<std::uint8_t>{&chain_arena}};
    std::vector<std::uint8_t> const heap_input(input.begin(), input.end());
    std::string const expected = codecs::encode(formats::hex, text_value).value();
    std::pmr::polymorphic_allocator<char> const char_allocator{&chain_arena};
    expect_no_global_allocation("over{hex, base58} over an arena", [&] {
        auto const encoded =
            codecs::encode(chain, heap_input, tokens::return_string(char_allocator));
        BOOST_TEST(encoded.has_value() && std::string_view{encoded.value()} == expected);
        auto const decoded = codecs::decode(chain, expected, tokens::return_string(char_allocator));
        BOOST_TEST(decoded.has_value() && decoded.value().size() == input.size());
    });
    // The exact size's intermediate, the operation's and the string, in each direction.
    BOOST_TEST_EQ(chain_arena.allocation_count(), 6U);
}

void the_allocators_of_the_tests_own() {
    // non_propagating_allocator: equal only to a copy.
    test::non_propagating_allocator<char> const first_allocator{1};
    test::non_propagating_allocator<char> const second_allocator{2};
    BOOST_TEST(first_allocator == test::non_propagating_allocator<char>{1});
    BOOST_TEST(!(first_allocator == second_allocator));
    static_assert(
        !std::allocator_traits<
            test::non_propagating_allocator<char>>::propagate_on_container_move_assignment::value);
    // wipe_checking_allocator: a block is counted, and a zero one is told from a written one.
    test::wipe_checking_allocator<std::uint8_t> checking;
    std::uint8_t* const zeros = checking.allocate(16);
    std::fill(zeros, zeros + 16, std::uint8_t{0});
    checking.deallocate(zeros, 16);
    std::uint8_t* const written = checking.allocate(16);
    std::fill(written, written + 16, std::uint8_t{0x5a});
    checking.deallocate(written, 16);
    BOOST_TEST_EQ(checking.state()->allocations, 2U);
    BOOST_TEST_EQ(checking.state()->deallocations, 2U);
    BOOST_TEST_EQ(checking.state()->wiped_deallocations, 1U);
    // The arena records sizes and pointers, and refuses past its buffer.
    test::recording_resource arena;
    void* const block = arena.allocate(100, 8);
    BOOST_TEST_EQ(arena.allocation_count(), 1U);
    BOOST_TEST_EQ(arena.allocation(0).size, 100U);
    BOOST_TEST(arena.allocation(0).pointer == block);
    BOOST_TEST(arena.owns(block));
    int on_the_stack = 0;
    BOOST_TEST(!arena.owns(&on_the_stack));
    arena.deallocate(block, 100, 8);
    BOOST_TEST_EQ(arena.deallocation_count(), 1U);
}

}  // namespace

int main() {
    return_string_over_an_arena();
    append_to_a_pmr_string();
    assign_to_a_pmr_vector();
    a_typed_decode_with_an_allocator();
    base64_typed_decode_into_an_arena();
    secret_types_over_an_arena();
    the_secret_token_over_an_arena();
    over_takes_its_intermediate_from_its_allocator();
    a_secret_over_gives_its_intermediates_back_wiped();
    each_and_buffered_over_an_arena();
    base58_over_an_arena();
    the_allocators_of_the_tests_own();
    return boost::report_errors();
}
