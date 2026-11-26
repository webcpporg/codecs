// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// Which forms are noexcept: every function that allocates nothing is, and a function that
// allocates is not, so that an allocator's exception propagates (owner decision 24). Later tasks
// add their rows, both ways.

#include "support/be16.hpp"
#include "support/letters.hpp"

#include <webcpp/codecs.hpp>

#include <array>
#include <cstdint>
#include <memory>
#include <memory_resource>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {

namespace codecs = webcpp::codecs;
namespace test = webcpp::codecs::test;

// The sizes and the buffer forms (Task 2).
static_assert(noexcept(codecs::encode(test::letters, std::span<std::uint8_t const>{},
                                      std::span<char>{})));
static_assert(noexcept(codecs::encode(test::letters, std::vector<std::uint8_t>{},
                                      std::span<char>{})));
static_assert(noexcept(codecs::decode(test::letters, std::string_view{},
                                      std::span<std::uint8_t>{})));
static_assert(noexcept(codecs::encoded_size(test::letters, std::array<std::uint8_t, 2>{})));
static_assert(noexcept(codecs::max_decoded_size(test::letters, std::string_view{})));

// The fixed results and the typed decodes (Task 3): a result that holds its elements in place is
// noexcept, a heap one is not.
static_assert(noexcept(codecs::encode(test::letters, std::array<std::uint8_t, 32>{})));
static_assert(noexcept(codecs::encode(test::letters,
                                      std::declval<std::span<std::uint8_t const, 32>>())));
static_assert(!noexcept(codecs::encode(test::letters, std::vector<std::uint8_t>{})));
static_assert(!noexcept(codecs::encode(test::letters, std::string_view{})));
static_assert(!noexcept(codecs::encode(test::letters, "ab")));
static_assert(noexcept(codecs::encode(test::be16, test::number{})));
static_assert(noexcept(codecs::decode(test::letters, codecs::text<64>{})));
static_assert(!noexcept(codecs::decode(test::letters, std::string{})));
static_assert(!noexcept(codecs::decode(test::letters, std::string_view{})));
static_assert(noexcept(codecs::decode<std::array<std::uint8_t, 2>>(test::letters, "ab")));
static_assert(noexcept(codecs::decode<codecs::bytes<2>>(test::letters, "ab")));
static_assert(noexcept(codecs::decode<test::number>(test::be16, std::array<std::uint8_t, 2>{})));
static_assert(!noexcept(codecs::decode<std::string>(test::letters, "ab")));
static_assert(!noexcept(codecs::decode<std::vector<std::uint8_t>>(test::letters, "ab")));
// The buffer forms of a value codec.
static_assert(noexcept(codecs::encode(test::be16, test::number{}, std::span<std::uint8_t>{})));
static_assert(noexcept(codecs::encode(test::be16, test::hex_number{}, std::span<char>{})));
// The default result of a value codec of text with no stated bound is the heap.
static_assert(!noexcept(codecs::encode(test::be16, test::hex_number{})));

// The tokens (Task 4): the forms that allocate are not noexcept, fixed<N> is; the default token
// follows the default result.
namespace tokens = webcpp::codecs::tokens;
static_assert(!noexcept(codecs::encode(test::letters, std::array<std::uint8_t, 2>{},
                                       tokens::return_string)));
static_assert(!noexcept(codecs::decode(test::letters, "ab", tokens::return_string)));
static_assert(!noexcept(codecs::encode(test::letters, std::array<std::uint8_t, 2>{},
                                       tokens::append_to(std::declval<std::string&>()))));
static_assert(!noexcept(codecs::encode(test::letters, std::array<std::uint8_t, 2>{},
                                       tokens::assign_to(std::declval<std::string&>()))));
static_assert(!noexcept(codecs::decode(
    test::letters, "ab", tokens::append_to(std::declval<std::vector<std::uint8_t>&>()))));
static_assert(!noexcept(codecs::decode(
    test::letters, "ab", tokens::assign_to(std::declval<std::vector<std::uint8_t>&>()))));
static_assert(noexcept(codecs::encode(test::letters, std::array<std::uint8_t, 2>{},
                                      tokens::fixed<8>{})));
static_assert(noexcept(codecs::encode(test::letters, std::vector<std::uint8_t>{},
                                      tokens::fixed<8>{})));
static_assert(noexcept(codecs::decode(test::letters, "ab", tokens::fixed<8>{})));
static_assert(noexcept(codecs::encode(test::be16, test::number{}, tokens::fixed<8>{})));
static_assert(noexcept(codecs::encode(test::letters, std::array<std::uint8_t, 2>{},
                                      tokens::automatic{})));
static_assert(!noexcept(codecs::encode(test::letters, std::vector<std::uint8_t>{},
                                       tokens::automatic{})));
// The forms with an allocator.
static_assert(
    !noexcept(codecs::encode(test::letters, std::array<std::uint8_t, 2>{},
                             tokens::return_string(std::pmr::polymorphic_allocator<char>{}))));
static_assert(!noexcept(codecs::decode<std::pmr::vector<std::uint8_t>>(
    test::letters, "ab", std::pmr::polymorphic_allocator<std::uint8_t>{})));
static_assert(!noexcept(codecs::decode<std::string>(test::letters, "ab", std::allocator<char>{})));
// append_to of a vector is for decode, and a vector token is no text token.
static_assert(!codecs::detail::text_token<
              decltype(tokens::append_to(std::declval<std::vector<std::uint8_t>&>()))>);
static_assert(codecs::detail::byte_token<
              decltype(tokens::append_to(std::declval<std::vector<std::uint8_t>&>()))>);

}  // namespace
