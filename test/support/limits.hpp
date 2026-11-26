// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// Toys for the limits of the heap forms of each and buffered (D19): a transformer whose static
// bound is past what any allocator holds, a transformer with no bound that needs a stated number
// of bytes, and an allocator that holds at most a few elements.

#ifndef WEBCPP_CODECS_TEST_SUPPORT_LIMITS_HPP
#define WEBCPP_CODECS_TEST_SUPPORT_LIMITS_HPP

#include <webcpp/codecs.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <memory>
#include <span>

namespace webcpp::codecs::test {

/**
 Copies bytes; its static bound is the input's size up to `Past` elements and `SIZE_MAX` for an
 input past them, as a bound saturated by a huge input is.
*/
template <std::size_t Past>
struct saturated_bound {
    /** The bytes read. */
    using input_type = std::uint8_t;
    /** The bytes written. */
    using output_type = std::uint8_t;

    /** The input's size, or `SIZE_MAX` past `Past`. */
    static constexpr std::size_t max_output_size(std::size_t input_size) noexcept {
        return input_size > Past ? std::numeric_limits<std::size_t>::max() : input_size;
    }

    /** Copies the bytes, or reports `output_too_small`. */
    static result<std::size_t> transform(std::span<std::uint8_t const> input,
                                         std::span<std::uint8_t> output) noexcept {
        if (output.size() < input.size()) {
            return error::output_too_small;
        }
        std::ranges::copy(input, output.begin());
        return input.size();
    }
};

/**
 Writes `Need` bytes for any input and states no size, so that a heap form finds it by doubling;
 it reports `output_too_small` for a shorter output.
*/
template <std::size_t Need>
struct needs_bytes {
    /** The bytes read. */
    using input_type = std::uint8_t;
    /** The bytes written. */
    using output_type = std::uint8_t;

    /** Writes `Need` zero bytes, or reports `output_too_small`. */
    static result<std::size_t> transform(std::span<std::uint8_t const> /*input*/,
                                         std::span<std::uint8_t> output) noexcept {
        if (output.size() < Need) {
            return error::output_too_small;
        }
        std::ranges::fill(output.first(Need), std::uint8_t{0});
        return Need;
    }
};

/** An allocator of `std::allocator`'s memory that holds at most `Max` elements, in any rebind. */
template <class T, std::size_t Max>
struct limited_allocator {
    /** The element. */
    using value_type = T;

    /** A default allocator. */
    limited_allocator() noexcept = default;

    /** The allocator of other elements, which `std::allocator_traits` cannot deduce. */
    template <class U>
    struct rebind {
        /** The allocator of `U`. */
        using other = limited_allocator<U, Max>;
    };

    /** A rebind of `other`. */
    template <class U>
    explicit limited_allocator(limited_allocator<U, Max> const& /*other*/) noexcept {}

    /** The most elements: `Max`. */
    [[nodiscard]] static std::size_t max_size() noexcept { return Max; }

    /** Memory for `count` elements. */
    [[nodiscard]] T* allocate(std::size_t count) { return std::allocator<T>{}.allocate(count); }

    /** Gives back memory for `count` elements. */
    void deallocate(T* pointer, std::size_t count) noexcept {
        std::allocator<T>{}.deallocate(pointer, count);
    }

    /** All are equal. */
    template <class U>
    [[nodiscard]] bool operator==(limited_allocator<U, Max> const& /*other*/) const noexcept {
        return true;
    }
};

}  // namespace webcpp::codecs::test

#endif  // WEBCPP_CODECS_TEST_SUPPORT_LIMITS_HPP
