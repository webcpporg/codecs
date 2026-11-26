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
// throwing_allocator (support/bookkeeping.hpp, as document's tests leave it out). Later tasks add
// their rows.

#include "support/allocators.hpp"
#include "support/letters.hpp"

#include <webcpp/codecs.hpp>

#include <boost/core/lightweight_test.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <new>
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

}  // namespace

int main() {
    return_string_throws_through();
    append_to_keeps_the_string();
    assign_to_keeps_the_string();
    decode_into_a_vector_keeps_it();
    a_typed_decode_throws_through();
    return boost::report_errors();
}
