// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// A typed decode with an allocator into a type that is no string or vector of bytes, or into one
// the allocator does not construct, stops in the core's refusal, whose requirement names the type
// and the allocator's type: only a heap result takes an allocator, and one it constructs.

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so the
// whole text stays on one line.
// clang-format off
// expected-error@webcpp/codecs/detail/core/contract.hpp:* {{static assertion failed due to requirement 'webcpp::codecs::detail::allocator_accepted<not_a_heap_result, std::allocator<char>>': webcpp::codecs: only a string or a vector of bytes, a std::basic_string<char>, a std::vector<std::uint8_t> or a secret one, takes an allocator, and the allocator must construct it}}
// expected-error-re@webcpp/codecs/detail/core/contract.hpp:* {{static assertion failed due to requirement 'webcpp::codecs::detail::allocator_accepted<{{.*}}, unrelated_allocator>': webcpp::codecs: only a string or a vector of bytes, a std::basic_string<char>, a std::vector<std::uint8_t> or a secret one, takes an allocator, and the allocator must construct it}}
// clang-format on

#include "../../support/letters.hpp"

#include <webcpp/codecs.hpp>

#include <memory>
#include <memory_resource>
#include <vector>

/** A type that is no heap result. */
struct not_a_heap_result {};

/** An allocator that constructs no vector. */
struct unrelated_allocator {};

int main() {
    namespace codecs = webcpp::codecs;
    auto const decoded =
        codecs::decode<not_a_heap_result>(codecs::test::letters, "ab", std::allocator<char>{});
    auto const not_constructed = codecs::decode<std::pmr::vector<std::uint8_t>>(
        codecs::test::letters, "ab", unrelated_allocator{});
    return decoded.has_value() || not_constructed.has_value() ? 0 : 1;
}
