// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// Which forms are noexcept: every function that allocates nothing is, and a function that
// allocates is not, so that an allocator's exception propagates (owner decision 24). Later tasks
// add their rows, both ways.

#include "support/letters.hpp"

#include <webcpp/codecs.hpp>

#include <array>
#include <cstdint>
#include <span>
#include <string_view>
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

}  // namespace
