// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// secret_wide, a secret transformer of the tests' own whose elements are not trivially copyable,
// for the message cases that refuse a secret stream whose storage secure::erase_secret could not
// wipe: `wide` to `wide`, one-shot and stream, copying its input. It is not for conversion; its
// calls do the least that satisfies the concepts.

#ifndef WEBCPP_CODECS_TEST_SUPPORT_SECRET_WIDE_HPP
#define WEBCPP_CODECS_TEST_SUPPORT_SECRET_WIDE_HPP

#include <webcpp/codecs.hpp>

#include <algorithm>
#include <cstddef>
#include <span>
#include <type_traits>

namespace webcpp::codecs::test {

/** An element with a copy constructor of its own: not trivially copyable. */
struct wide {
    /** The value. */
    int value = 0;

    /** A default element. */
    wide() = default;

    /** A copy, user-provided. */
    wide(wide const& other) noexcept : value(other.value) {}

    /** A copy assignment, user-provided. */
    wide& operator=(wide const& other) noexcept {
        value = other.value;
        return *this;
    }

    ~wide() = default;
};

/** Copies `wide` elements, as a one-shot and a stream transformer. */
class secret_wide {
public:
    /** The elements read. */
    using input_type = wide;
    /** The elements written. */
    using output_type = wide;

    /** As many elements out as in. */
    [[nodiscard]] static constexpr std::size_t max_output_size(std::size_t input_size) noexcept {
        return input_size;
    }

    /** Copies `input` into `output`. */
    [[nodiscard]] static result<std::size_t> transform(std::span<wide const> input,
                                                       std::span<wide> output) noexcept {
        if (output.size() < input.size()) {
            return error::output_too_small;
        }
        std::ranges::copy(input, output.begin());
        return input.size();
    }

    /** Accepts nothing. */
    [[nodiscard]] static result<step> send(std::span<wide const> /*input*/) noexcept {
        return step{.count = 0, .flow = flow::needs_input};
    }

    /** Writes nothing. */
    [[nodiscard]] static result<step> receive(std::span<wide> /*output*/) noexcept {
        return step{.count = 0, .flow = flow::needs_input};
    }

    /** Ends the input. */
    [[nodiscard]] static result<flow> flush() noexcept { return flow::finished; }

    /** Nothing is held. */
    static void reset() noexcept {}
};

}  // namespace webcpp::codecs::test

/** secret_wide is secret. */
template <>
struct webcpp::codecs::is_secret<webcpp::codecs::test::secret_wide> : std::true_type {};

#endif
