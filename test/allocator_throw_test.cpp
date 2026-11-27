// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// An allocator that fails (owner decision 24): for every N, the Nth allocation of the operation
// throws std::bad_alloc, which reaches the caller unchanged; the token's container still holds
// what it held; and the first N that does not throw gives the right result. A program that needs
// exceptions, built with them on in every lane (the Jamfile). A standard container's own block
// (the MSVC STL's debug proxy, allocated in noexcept constructors) is neither counted nor failed by
// throwing_allocator (support/bookkeeping.hpp, as document's tests leave it out). A secret heap
// type whose allocation throws keeps its value, and every buffer it gives back reads zero; so does
// every buffer of a secret operation through tokens::secret(allocator), and assign_to's scratch
// of a secret operation. buffered and each with the allocator: a send that throws accepts nothing,
// and the stream converts the same input after the exception; a receive that throws leaves its
// item pending; a flush that throws leaves the stream resettable. base58's decode into
// tokens::secret(allocator) allocates the token's buffer alone, its scratch in place (owner
// decision 25), and over's heap intermediate with base58 as its inner link throws through and, on a
// secret chain, gives back every buffer wiped. Later tasks add their rows.

#include "support/allocators.hpp"
#include "support/letters.hpp"
#include "support/toy_media.hpp"

#include <webcpp/codecs.hpp>
#include <webcpp/codecs/base58.hpp>
#include <webcpp/codecs/hex.hpp>
#include <webcpp/secure/secret.hpp>

#include <boost/core/lightweight_test.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <new>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace {

namespace codecs = webcpp::codecs;
namespace test = webcpp::codecs::test;
namespace tokens = webcpp::codecs::tokens;

using throwing_string =
    std::basic_string<char, std::char_traits<char>, test::throwing_allocator<char>>;
using throwing_bytes = std::vector<std::uint8_t, test::throwing_allocator<std::uint8_t>>;
using throwing_secret = codecs::basic_secret_byte_vector<test::throwing_allocator<std::uint8_t>>;

/** More than a small string holds: the allocation cannot be avoided. */
constexpr std::size_t input_size = 24;

std::array<std::uint8_t, input_size> input_bytes() {
    std::array<std::uint8_t, input_size> held_bytes{};
    for (std::size_t index = 0; index < held_bytes.size(); ++index) {
        held_bytes[index] = static_cast<std::uint8_t>((index * 11U) + 3U);
    }
    return held_bytes;
}

/** The text letters gives for `input_bytes()`. */
std::string expected_text() {
    auto const held_bytes = input_bytes();
    return codecs::encode(test::letters, held_bytes, tokens::return_string).value();
}

void return_string_throws_through() {
    auto const held_bytes = input_bytes();
    std::string const expected = expected_text();
    std::size_t attempts = 0;
    for (std::size_t fail_at = 1;; ++fail_at) {
        test::throwing_allocator<char> const allocator{fail_at};
        bool thrown = false;
        try {
            auto const encoded =
                codecs::encode(test::letters, held_bytes, tokens::return_string(allocator));
            BOOST_TEST(encoded.has_value());
            BOOST_TEST(std::string_view{encoded.value()} == expected);
        } catch (std::bad_alloc const&) {
            thrown = true;
        }
        if (!thrown) {
            // Past the last allocation of the operation: it needed fewer than fail_at - 1 + 1.
            BOOST_TEST_EQ(allocator.allocations(), fail_at - 1);
            break;
        }
        BOOST_TEST_EQ(allocator.allocations(), fail_at);
        ++attempts;
    }
    BOOST_TEST(attempts >= 1U);
    // The same for a decode, which gives the bytes in a string.
    for (std::size_t fail_at = 1;; ++fail_at) {
        test::throwing_allocator<char> const allocator{fail_at};
        bool thrown = false;
        try {
            auto const decoded =
                codecs::decode(test::letters, expected, tokens::return_string(allocator));
            BOOST_TEST(decoded.has_value());
            BOOST_TEST_EQ(decoded.value().size(), input_size);
        } catch (std::bad_alloc const&) {
            thrown = true;
        }
        if (!thrown) {
            break;
        }
    }
}

/** Whether `target` holds the characters of `expected`. */
bool holds(throwing_string const& target, std::string_view expected) {
    return std::string_view{target.data(), target.size()} == expected;
}

void append_to_keeps_the_string() {
    auto const held_bytes = input_bytes();
    std::string const expected = "kept" + expected_text();
    std::size_t attempts = 0;
    for (std::size_t fail_at = 1;; ++fail_at) {
        test::throwing_allocator<char> const allocator{0};
        throwing_string target{"kept", allocator};
        allocator.arm(fail_at);
        bool thrown = false;
        try {
            auto const encoded =
                codecs::encode(test::letters, held_bytes, tokens::append_to(target));
            BOOST_TEST(encoded.has_value());
            BOOST_TEST_EQ(&encoded.value(), &target);
            BOOST_TEST(holds(target, expected));
        } catch (std::bad_alloc const&) {
            thrown = true;
            // The failed append left the string as it was.
            BOOST_TEST(holds(target, "kept"));
        }
        if (!thrown) {
            BOOST_TEST_EQ(allocator.allocations(), fail_at - 1);
            break;
        }
        ++attempts;
    }
    BOOST_TEST(attempts >= 1U);
}

void assign_to_keeps_the_string() {
    auto const held_bytes = input_bytes();
    std::string const expected = expected_text();
    std::size_t attempts = 0;
    for (std::size_t fail_at = 1;; ++fail_at) {
        test::throwing_allocator<char> const allocator{0};
        throwing_string target{"kept", allocator};
        allocator.arm(fail_at);
        bool thrown = false;
        try {
            BOOST_TEST(
                codecs::encode(test::letters, held_bytes, tokens::assign_to(target)).has_value());
            BOOST_TEST(holds(target, expected));
        } catch (std::bad_alloc const&) {
            thrown = true;
            BOOST_TEST(holds(target, "kept"));
        }
        if (!thrown) {
            break;
        }
        ++attempts;
    }
    BOOST_TEST(attempts >= 1U);
}

void decode_into_a_vector_keeps_it() {
    std::string const expected = expected_text();
    std::size_t attempts = 0;
    for (std::size_t fail_at = 1;; ++fail_at) {
        test::throwing_allocator<std::uint8_t> const allocator{0};
        throwing_bytes target{{9, 9}, allocator};
        allocator.arm(fail_at);
        bool thrown = false;
        try {
            BOOST_TEST(
                codecs::decode(test::letters, expected, tokens::append_to(target)).has_value());
            BOOST_TEST_EQ(target.size(), 2 + input_size);
        } catch (std::bad_alloc const&) {
            thrown = true;
            BOOST_TEST_EQ(target.size(), 2U);
            BOOST_TEST_EQ(target[0], 9);
            BOOST_TEST_EQ(target[1], 9);
        }
        if (!thrown) {
            break;
        }
        ++attempts;
    }
    BOOST_TEST(attempts >= 1U);
}

void assign_to_a_vector_keeps_it() {
    // A text of a size known at run time: assign_to's scratch comes from the vector's allocator,
    // and when that allocation throws the vector holds what it held.
    std::string const expected = expected_text();
    auto const held_bytes = input_bytes();
    std::size_t attempts = 0;
    for (std::size_t fail_at = 1;; ++fail_at) {
        test::throwing_allocator<std::uint8_t> const allocator{0};
        throwing_bytes target{{9, 9}, allocator};
        allocator.arm(fail_at);
        bool thrown = false;
        try {
            BOOST_TEST(
                codecs::decode(test::letters, expected, tokens::assign_to(target)).has_value());
            BOOST_TEST(std::ranges::equal(target, held_bytes));
        } catch (std::bad_alloc const&) {
            thrown = true;
            BOOST_TEST((target == throwing_bytes{{9, 9}, allocator}));
        }
        if (!thrown) {
            break;
        }
        ++attempts;
    }
    BOOST_TEST(attempts >= 1U);
}

void a_typed_decode_throws_through() {
    std::string const expected = expected_text();
    auto const held_bytes = input_bytes();
    std::size_t attempts = 0;
    for (std::size_t fail_at = 1;; ++fail_at) {
        test::throwing_allocator<std::uint8_t> const allocator{fail_at};
        bool thrown = false;
        try {
            auto const decoded = codecs::decode<throwing_bytes>(test::letters, expected, allocator);
            BOOST_TEST(decoded.has_value());
            BOOST_TEST_EQ(decoded.value().size(), input_size);
            BOOST_TEST(std::equal(held_bytes.begin(), held_bytes.end(), decoded.value().begin()));
        } catch (std::bad_alloc const&) {
            thrown = true;
        }
        if (!thrown) {
            break;
        }
        ++attempts;
    }
    BOOST_TEST(attempts >= 1U);
}

/** Whether `secret` holds `expected`. */
bool holds(throwing_secret const& secret, std::span<std::uint8_t const> expected) {
    return std::ranges::equal(secret.view(), expected);
}

void a_secret_growth_keeps_its_bytes() {
    auto const all_bytes = input_bytes();
    auto const held = std::span<std::uint8_t const>{all_bytes}.first(16);
    std::size_t attempts = 0;
    for (std::size_t fail_at = 1;; ++fail_at) {
        test::throwing_allocator<std::uint8_t> const allocator{0};
        std::vector<std::uint8_t> expected(held.begin(), held.end());
        bool thrown = false;
        {
            throwing_secret secret{allocator};
            secret.append(held);
            allocator.arm(fail_at);
            try {
                // Each call allocates once: a growth past the capacity, a larger capacity, a
                // buffer of the size, a copy.
                secret.append(all_bytes);
                expected.insert(expected.end(), all_bytes.begin(), all_bytes.end());
                secret.reserve(secret.capacity() + 1);
                secret.shrink_to_fit();
                auto const copy = secret.clone();
                BOOST_TEST(holds(copy, expected));
            } catch (std::bad_alloc const&) {
                thrown = true;
            }
            // The value is the one before the call that threw.
            BOOST_TEST(holds(secret, expected));
        }
        // Every buffer came back, and none of them held a byte.
        BOOST_TEST(allocator.state()->deallocations >= 1U);
        BOOST_TEST_EQ(allocator.state()->unwiped_deallocations, 0U);
        if (!thrown) {
            BOOST_TEST_EQ(allocator.allocations(), fail_at - 1);
            break;
        }
        ++attempts;
    }
    BOOST_TEST_EQ(attempts, 4U);
}

void a_secret_move_between_unequal_allocators_keeps_both() {
    auto const all_bytes = input_bytes();
    auto const target_bytes = std::span<std::uint8_t const>{all_bytes}.first(4);
    std::size_t attempts = 0;
    for (std::size_t fail_at = 1;; ++fail_at) {
        test::throwing_allocator<std::uint8_t> const target_allocator{0};
        test::throwing_allocator<std::uint8_t> const source_allocator{0};
        bool thrown = false;
        {
            throwing_secret target{target_allocator};
            target.append(target_bytes);
            throwing_secret source{source_allocator};
            source.append(all_bytes);
            target_allocator.arm(fail_at);
            try {
                // Unequal and not propagating: a copy into a buffer of the target's allocator.
                target = std::move(source);
                BOOST_TEST(holds(target, all_bytes));
            } catch (std::bad_alloc const&) {
                thrown = true;
                BOOST_TEST(holds(target, target_bytes));
                // NOLINTNEXTLINE(bugprone-use-after-move): a move that threw left it whole
                BOOST_TEST(holds(source, all_bytes));
            }
        }
        BOOST_TEST_EQ(target_allocator.state()->unwiped_deallocations, 0U);
        BOOST_TEST_EQ(source_allocator.state()->unwiped_deallocations, 0U);
        if (!thrown) {
            break;
        }
        ++attempts;
    }
    BOOST_TEST_EQ(attempts, 1U);
}

void the_secret_token_throws_through() {
    // A secret encode through tokens::secret(allocator), then a clone of its result: two
    // allocations, so that the second fails after the first gave a buffer that held the secret
    // text. The allocator's exception reaches the caller, and every buffer allocated before it was
    // given back zero.
    std::vector<std::uint8_t> const held_bytes(input_size, 0x5a);  // the heap: not a static size
    std::string const expected =
        codecs::encode(test::letters, held_bytes, tokens::return_string).value();
    std::size_t attempts = 0;
    for (std::size_t fail_at = 1;; ++fail_at) {
        test::throwing_allocator<char> const allocator{fail_at};
        bool thrown = false;
        try {
            auto const encoded =
                codecs::encode(test::letters, held_bytes, tokens::secret(allocator));
            BOOST_TEST(encoded.value().view() == expected);
            auto const copy = encoded.value().clone();
            BOOST_TEST(copy.view() == expected);
        } catch (std::bad_alloc const&) {
            thrown = true;
        }
        BOOST_TEST_EQ(allocator.state()->unwiped_deallocations, 0U);
        BOOST_TEST_EQ(allocator.state()->deallocations, allocator.allocations() - (thrown ? 1 : 0));
        if (!thrown) {
            BOOST_TEST_EQ(allocator.allocations(), fail_at - 1);
            break;
        }
        // From the second on, a buffer of the secret text was allocated before the throw.
        BOOST_TEST_EQ(allocator.state()->deallocations, fail_at - 1);
        ++attempts;
    }
    BOOST_TEST_EQ(attempts, 2U);
    // The same for a decode, and a typed decode into a secret vector of the allocator: the second
    // allocation fails after the decode's buffer held the secret bytes.
    attempts = 0;
    for (std::size_t fail_at = 1;; ++fail_at) {
        test::throwing_allocator<std::uint8_t> const allocator{fail_at};
        bool thrown = false;
        try {
            auto const decoded = codecs::decode(test::letters, expected, tokens::secret(allocator));
            BOOST_TEST(holds(decoded.value(), held_bytes));
            auto const typed = codecs::decode<throwing_secret>(test::letters, expected, allocator);
            BOOST_TEST(holds(typed.value(), held_bytes));
        } catch (std::bad_alloc const&) {
            thrown = true;
        }
        BOOST_TEST_EQ(allocator.state()->unwiped_deallocations, 0U);
        BOOST_TEST_EQ(allocator.state()->deallocations, allocator.allocations() - (thrown ? 1 : 0));
        if (!thrown) {
            BOOST_TEST_EQ(allocator.allocations(), fail_at - 1);
            break;
        }
        BOOST_TEST_EQ(allocator.state()->deallocations, fail_at - 1);
        ++attempts;
    }
    BOOST_TEST_EQ(attempts, 2U);
}

void a_secret_assign_to_wipes_its_scratch_when_the_target_throws() {
    // A secret input whose encoding (4200 letters) is past the bound of a scratch in place:
    // assign_to's scratch comes from the string's allocator (the first allocation), and the copy
    // into a string too short for it allocates the second. When the second throws, the string holds
    // what it held and the scratch, which held the secret text, was given back zero.
    webcpp::secure::secret<2100> key;
    std::ranges::fill(key.writable(), std::uint8_t{0x5a});
    std::size_t attempts = 0;
    for (std::size_t fail_at = 1;; ++fail_at) {
        test::throwing_allocator<char> const allocator{0};
        throwing_string target{"kept", allocator};
        allocator.arm(fail_at);
        bool thrown = false;
        try {
            BOOST_TEST(codecs::encode(test::letters, key, tokens::assign_to(target)).has_value());
            BOOST_TEST_EQ(target.size(), 4200U);
        } catch (std::bad_alloc const&) {
            thrown = true;
            BOOST_TEST(holds(target, "kept"));
        }
        // Read before the string, which holds the text when the operation succeeded, goes.
        BOOST_TEST_EQ(allocator.state()->unwiped_deallocations, 0U);
        BOOST_TEST_EQ(allocator.state()->deallocations, fail_at == 1 ? 0U : 1U);
        if (!thrown) {
            BOOST_TEST_EQ(allocator.allocations(), fail_at - 1);
            break;
        }
        ++attempts;
    }
    BOOST_TEST_EQ(attempts, 2U);
}

/** Runs `operation`, which is given a chain of letters over letters whose allocator throws on its
 `fail_at`th allocation, for every `fail_at` until it does not: an exception reaches the caller
 from the first and the second allocation (the exact size's intermediate and the operation's),
 every buffer is given back, and on a secret chain every one reads zero. */
template <class Operation>
void for_each_failing_allocation(bool secret, Operation operation) {
    std::size_t attempts = 0;
    for (std::size_t fail_at = 1;; ++fail_at) {
        test::throwing_allocator<std::uint8_t> const allocator{fail_at};
        auto const chain = codecs::over{test::letters, test::letters, allocator};
        bool thrown = false;
        try {
            operation(chain);
        } catch (std::bad_alloc const&) {
            thrown = true;
        }
        if (secret) {
            BOOST_TEST_EQ(allocator.state()->unwiped_deallocations, 0U);
        }
        BOOST_TEST_EQ(allocator.state()->deallocations, allocator.allocations() - (thrown ? 1 : 0));
        if (!thrown) {
            BOOST_TEST_EQ(allocator.allocations(), fail_at - 1);
            break;
        }
        ++attempts;
    }
    BOOST_TEST_EQ(attempts, 2U);
}

void an_over_throws_through_and_wipes_when_secret() {
    // over's heap intermediate (Task 7): the exact size's intermediate is the first allocation and
    // the operation's the second; on a secret chain every buffer the allocator was given back
    // reads zero.
    std::vector<std::uint8_t> const input(input_size, 0x5a);
    std::string const inner_text =
        codecs::encode(test::letters, input, tokens::return_string).value();
    std::string const expected =
        codecs::encode(test::letters, inner_text, tokens::return_string).value();
    for_each_failing_allocation(false, [&](auto const& chain) {
        BOOST_TEST(codecs::encode(chain, input).value() == expected);
    });
    for_each_failing_allocation(true, [&](auto const& chain) {
        auto const encoded = codecs::encode(chain, input, tokens::secret);
        BOOST_TEST(encoded.value().view() == expected);
    });
    for_each_failing_allocation(false, [&](auto const& chain) {
        BOOST_TEST((codecs::decode(chain, expected).value() == input));
    });
    for_each_failing_allocation(true, [&](auto const& chain) {
        auto const decoded = codecs::decode(chain, expected, tokens::secret);
        BOOST_TEST(std::ranges::equal(decoded.value().view(), input));
    });
    // The buffer form allocates, too (finding F17), and the exception reaches the caller.
    test::throwing_allocator<std::uint8_t> const allocator{1};
    auto const chain = codecs::over{test::letters, test::letters, allocator};
    std::array<char, 4 * input_size> buffer{};
    bool thrown = false;
    try {
        BOOST_TEST(codecs::encode(chain, input, std::span<char>{buffer}).has_value());
    } catch (std::bad_alloc const&) {
        thrown = true;
    }
    BOOST_TEST(thrown);
}

/**
 base58's decode of a secret text into tokens::secret(allocator), for every failing allocation
 (owner decision 25): its scratch is in place, so that the token's buffer is the one allocation;
 when it throws, the exception reaches the caller, and every buffer given back reads zero.
*/
void a_base58_decode_throws_through() {
    namespace formats = codecs::formats;
    std::vector<std::uint8_t> const held_bytes(input_size, 0x5a);
    std::string const text = codecs::encode(formats::base58, held_bytes).value();
    std::size_t attempts = 0;
    for (std::size_t fail_at = 1;; ++fail_at) {
        test::throwing_allocator<std::uint8_t> const allocator{fail_at};
        bool thrown = false;
        try {
            auto const decoded = codecs::decode(formats::base58, text, tokens::secret(allocator));
            BOOST_TEST(holds(decoded.value(), held_bytes));
        } catch (std::bad_alloc const&) {
            thrown = true;
        }
        BOOST_TEST_EQ(allocator.state()->unwiped_deallocations, 0U);
        BOOST_TEST_EQ(allocator.state()->deallocations, allocator.allocations() - (thrown ? 1 : 0));
        if (!thrown) {
            BOOST_TEST_EQ(allocator.allocations(), fail_at - 1);
            break;
        }
        ++attempts;
    }
    BOOST_TEST_EQ(attempts, 1U);
}

/**
 over{hex, base58} with an allocator that throws on its fail_at-th allocation, for every fail_at
 until it does not: base58's text is the heap intermediate, of the exact size's run and of the
 operation's, and the exception reaches the caller from each; every buffer is given back, and on a
 secret chain each reads zero.
*/
void an_over_of_base58_throws_through() {
    namespace formats = codecs::formats;
    std::vector<std::uint8_t> const input(input_size, 0x5a);
    std::string const inner_text = codecs::encode(formats::base58, input).value();
    std::string const expected = codecs::encode(formats::hex, inner_text).value();
    for (bool const secret : {false, true}) {
        std::size_t attempts = 0;
        for (std::size_t fail_at = 1;; ++fail_at) {
            test::throwing_allocator<std::uint8_t> const allocator{fail_at};
            auto const chain = codecs::over{formats::hex, formats::base58, allocator};
            bool thrown = false;
            try {
                if (secret) {
                    auto const decoded = codecs::decode(chain, expected, tokens::secret);
                    BOOST_TEST(std::ranges::equal(decoded.value().view(), input));
                } else {
                    BOOST_TEST(codecs::encode(chain, input).value() == expected);
                }
            } catch (std::bad_alloc const&) {
                thrown = true;
            }
            if (secret) {
                BOOST_TEST_EQ(allocator.state()->unwiped_deallocations, 0U);
            }
            BOOST_TEST_EQ(allocator.state()->deallocations,
                          allocator.allocations() - (thrown ? 1 : 0));
            if (!thrown) {
                BOOST_TEST_EQ(allocator.allocations(), fail_at - 1);
                break;
            }
            ++attempts;
        }
        BOOST_TEST_EQ(attempts, 2U);
    }
}

/** Frames 0 to 19, whose bytes frame_to_bytes writes 2 + index % 3 a frame. */
std::array<test::frame, 20> twenty_frames() {
    std::array<test::frame, 20> frames{};
    for (std::size_t index = 0; index < frames.size(); ++index) {
        frames[index] = test::make_frame(static_cast<std::uint32_t>(index));
    }
    return frames;
}

/** The bytes of `frames`, the one-shot form. */
std::vector<std::uint8_t> bytes_of_frames(std::span<test::frame const> frames) {
    std::vector<std::uint8_t> bytes(4 * frames.size());
    bytes.resize(test::frame_to_bytes::transform(frames, bytes).value());
    return bytes;
}

/**
 Receives everything `adapter` holds into `received`, one span of up to 5 bytes at a time, while
 it reports output_pending; a receive that throws is called again, and true is returned when one
 did: the item stays pending, and the stream delivers it.
*/
template <class Adapter>
bool receive_all(Adapter& adapter, std::vector<std::uint8_t>& received) {
    std::array<std::uint8_t, 5> output{};
    bool thrown = false;
    for (;;) {
        codecs::result<codecs::step> step_taken =
            codecs::step{.count = 0, .flow = codecs::flow::needs_input};
        try {
            step_taken = adapter.receive(output);
        } catch (std::bad_alloc const&) {
            thrown = true;
            continue;
        }
        if (!BOOST_TEST(step_taken.has_value())) {
            return thrown;
        }
        received.insert(received.end(), output.begin(),
                        output.begin() + static_cast<std::ptrdiff_t>(step_taken->count));
        if (step_taken->flow != codecs::flow::output_pending) {
            return thrown;
        }
    }
}

/**
 buffered with an allocator that throws on its fail_at-th allocation, for every fail_at until the
 stream needs fewer (Task 10): the frames go in chunks of 3, growing the input, and flush sizes the
 output. A send that throws accepts nothing: the same chunk sent again gives the right bytes, with
 no frame twice. A flush that throws leaves the stream resettable: reset, the same frames give the
 right bytes. Every block is given back.
*/
void buffered_throws_through() {
    auto const frames = twenty_frames();
    std::vector<std::uint8_t> const expected = bytes_of_frames(frames);
    std::size_t attempts = 0;
    for (std::size_t fail_at = 1;; ++fail_at) {
        test::throwing_allocator<std::uint8_t> const allocator{fail_at};
        bool thrown = false;
        {
            codecs::buffered adapter{test::frame_to_bytes_bounded(), allocator};
            auto const send_all = [&] {
                for (std::size_t first = 0; first < frames.size(); first += 3) {
                    std::span<test::frame const> const chunk =
                        std::span{frames}.subspan(first, std::min<std::size_t>(3, 20 - first));
                    codecs::result<codecs::step> sent =
                        codecs::step{.count = 0, .flow = codecs::flow::needs_input};
                    try {
                        sent = adapter.send(chunk);
                    } catch (std::bad_alloc const&) {
                        thrown = true;
                        sent = adapter.send(chunk);
                    }
                    BOOST_TEST(sent.has_value() && sent->count == chunk.size());
                }
            };
            send_all();
            codecs::result<codecs::flow> flushed = codecs::flow::needs_input;
            try {
                flushed = adapter.flush();
            } catch (std::bad_alloc const&) {
                thrown = true;
                adapter.reset();
                send_all();
                flushed = adapter.flush();
            }
            BOOST_TEST(flushed.has_value());
            std::vector<std::uint8_t> received;
            static_cast<void>(receive_all(adapter, received));
            BOOST_TEST(received == expected);
        }
        BOOST_TEST_EQ(allocator.state()->deallocations, allocator.allocations() - (thrown ? 1 : 0));
        if (!thrown) {
            BOOST_TEST_EQ(allocator.allocations(), fail_at - 1);
            break;
        }
        ++attempts;
    }
    // The input's growths and the output.
    BOOST_TEST_GE(attempts, 2U);
}

/**
 each with an allocator that throws on its fail_at-th allocation, for every fail_at until the
 stream needs fewer (Task 10): frame_to_bytes states no bound, so that receive grows the item
 storage by doubling. A receive that throws leaves the item pending: receiving again delivers it,
 and the stream gives the right bytes; reset, it converts the frames again. Every block is given
 back.
*/
void each_throws_through() {
    auto const frames = twenty_frames();
    std::vector<std::uint8_t> const expected = bytes_of_frames(frames);
    std::size_t attempts = 0;
    for (std::size_t fail_at = 1;; ++fail_at) {
        test::throwing_allocator<std::uint8_t> const allocator{fail_at};
        bool thrown = false;
        {
            codecs::each adapter{test::frame_to_bytes{}, allocator};
            std::vector<std::uint8_t> received;
            for (std::size_t index = 0; index < frames.size(); ++index) {
                auto const sent = adapter.send(std::span{frames}.subspan(index));
                BOOST_TEST(sent.has_value() && sent->count == 1);
                thrown = receive_all(adapter, received) || thrown;
            }
            BOOST_TEST(received == expected);
            BOOST_TEST_EQ(adapter.completed_items(), frames.size());
            adapter.reset();
            received.clear();
            for (std::size_t index = 0; index < frames.size(); ++index) {
                BOOST_TEST(adapter.send(std::span{frames}.subspan(index)).has_value());
                static_cast<void>(receive_all(adapter, received));
            }
            BOOST_TEST(received == expected);
        }
        BOOST_TEST_EQ(allocator.state()->deallocations, allocator.allocations() - (thrown ? 1 : 0));
        if (!thrown) {
            BOOST_TEST_EQ(allocator.allocations(), fail_at - 1);
            break;
        }
        ++attempts;
    }
    // The storage's doublings.
    BOOST_TEST_GE(attempts, 2U);
}

}  // namespace

int main() {
    return_string_throws_through();
    append_to_keeps_the_string();
    assign_to_keeps_the_string();
    decode_into_a_vector_keeps_it();
    assign_to_a_vector_keeps_it();
    a_typed_decode_throws_through();
    a_secret_growth_keeps_its_bytes();
    a_secret_move_between_unequal_allocators_keeps_both();
    the_secret_token_throws_through();
    a_secret_assign_to_wipes_its_scratch_when_the_target_throws();
    an_over_throws_through_and_wipes_when_secret();
    a_base58_decode_throws_through();
    an_over_of_base58_throws_through();
    buffered_throws_through();
    each_throws_through();
    return boost::report_errors();
}
