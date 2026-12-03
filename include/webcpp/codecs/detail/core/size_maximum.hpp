// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

/**
 The largest `std::size_t`, the bound of every size of webcpp::codecs that does not fit, written
 once so that a bare `<windows.h>` before a header of codecs breaks none of them; and the most
 elements the core holds in place, which the core's headers share.
*/
#ifndef WEBCPP_CODECS_DETAIL_CORE_SIZE_MAXIMUM_HPP
#define WEBCPP_CODECS_DETAIL_CORE_SIZE_MAXIMUM_HPP

#include <webcpp/codecs/config.hpp>

#include <cstddef>
#include <limits>

namespace webcpp::codecs::detail {

/**
 `SIZE_MAX`, which a bound saturates at to say "does not fit". It is written
 `(std::numeric_limits<std::size_t>::max)()`, so that `<windows.h>`'s macro `max`, defined before
 without `NOMINMAX`, does not expand it.
*/
// NOLINTNEXTLINE(readability-redundant-parentheses): they stop <windows.h>'s macro max
inline constexpr std::size_t size_maximum = (std::numeric_limits<std::size_t>::max)();

/**
 The most elements the core holds in place of a bound known at compile time: a scratch of an
 operation into `assign_to`, and an intermediate of `over` sized by a value codec's decode bound
 (`max_decode_input_size`); past it, or when the bound is not known at compile time, the scratch
 is a container of the target's allocator and the intermediate comes from `over`'s allocator (the
 owner's ruling of 2026-11-26, design R5 of one-verb), so that a format's bound never costs every
 caller a large stack.
*/
inline constexpr std::size_t in_place_scratch_limit = 4096;

}  // namespace webcpp::codecs::detail

#endif  // WEBCPP_CODECS_DETAIL_CORE_SIZE_MAXIMUM_HPP
