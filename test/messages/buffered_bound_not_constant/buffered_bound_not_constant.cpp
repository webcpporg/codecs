// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// buffered in place reads the bound at its capacity, not at one element: a bound that is a
// constant expression for small inputs alone (it calls a function that is not constexpr past
// eight elements) stops the build with buffered's message, which names the fix, rather than with
// an error about a constant expression in the storage's size.

// The notes that follow the error say the bound at sixteen is not a constant expression.

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so the
// whole text stays on one line.
// clang-format off
// expected-error@webcpp/codecs/detail/core/adapters.hpp:* {{static assertion failed: webcpp::codecs: buffered(transformer, capacity<N>) needs T::max_output_size(N) as a constant expression; declare it, or pass an allocator}}
// expected-note@webcpp/codecs/detail/core/transformer.hpp:* {{non-type template argument is not a constant expression}}
// clang-format on

#include <webcpp/codecs.hpp>

#include <cstddef>
#include <cstdint>
#include <span>

namespace {

/** A bound past eight elements that is not a constant expression. */
std::size_t computed_bound(std::size_t input_size) noexcept {
    return input_size * 2;
}

/** Copies bytes twice each; its bound is a constant expression up to eight elements alone. */
struct short_bound {
    /** The bytes read. */
    using input_type = std::uint8_t;
    /** The bytes written. */
    using output_type = std::uint8_t;

    /** Two bytes a byte: a constant expression up to eight elements. */
    static constexpr std::size_t max_output_size(std::size_t input_size) noexcept {
        return input_size <= 8 ? input_size * 2 : computed_bound(input_size);
    }

    /** Writes each byte twice. */
    static webcpp::codecs::result<std::size_t> transform(std::span<std::uint8_t const> input,
                                                         std::span<std::uint8_t> output) noexcept {
        if (output.size() < input.size() * 2) {
            return webcpp::codecs::error::output_too_small;
        }
        for (std::size_t index = 0; index < input.size(); ++index) {
            output[2 * index] = input[index];
            output[(2 * index) + 1] = input[index];
        }
        return input.size() * 2;
    }
};

// The bound is a constant expression at one element, which the trait's default reads, and not at
// sixteen.
static_assert(webcpp::codecs::detail::has_constant_max_output_size<short_bound>);
static_assert(!webcpp::codecs::detail::has_constant_max_output_size<short_bound, 16>);

}  // namespace

int main() {
    namespace codecs = webcpp::codecs;
    auto const adapter = codecs::buffered(short_bound{}, codecs::capacity<16>);
    static_cast<void>(adapter);
    return 0;
}
