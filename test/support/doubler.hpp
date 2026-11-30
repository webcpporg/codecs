// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// doubler, a stream transformer of the tests' own: `char` to `char`, every character written
// twice, so that the stream protocol (D18) is proven before any format streams. It borrows what
// `send` accepts and reads it during `receive`, straight into the caller's span; when the span has
// room for the first copy of a character alone, it holds the second, its whole pending state one
// character. It never fails, is not constant time and is not secret. A moved-from doubler is in
// the state `reset` leaves (Review Focus 5).

#ifndef WEBCPP_CODECS_TEST_SUPPORT_DOUBLER_HPP
#define WEBCPP_CODECS_TEST_SUPPORT_DOUBLER_HPP

#include <webcpp/codecs.hpp>

#include <cstddef>
#include <span>

namespace webcpp::codecs::test {

/** Writes every character twice, as a stream transformer. */
class doubler {
public:
    /** The characters read. */
    using input_type = char;
    /** The characters written. */
    using output_type = char;

    /** A doubler in `needs_input`. */
    doubler() noexcept = default;

    /** A copy borrows what `other` borrows. */
    doubler(doubler const& other) noexcept = default;

    /** Takes `other`'s state and leaves `other` as `reset` does. */
    doubler(doubler&& other) noexcept
        : borrowed_(other.borrowed_),
          position_(other.position_),
          held_(other.held_),
          holding_(other.holding_),
          flushed_(other.flushed_) {
        other.reset();
    }

    /** A copy borrows what `other` borrows. */
    doubler& operator=(doubler const& other) noexcept = default;

    /** Takes `other`'s state and leaves `other` as `reset` does. */
    doubler& operator=(doubler&& other) noexcept {
        if (this != &other) {
            borrowed_ = other.borrowed_;
            position_ = other.position_;
            held_ = other.held_;
            holding_ = other.holding_;
            flushed_ = other.flushed_;
            other.reset();
        }
        return *this;
    }

    ~doubler() = default;

    /** Borrows all of `input` in `needs_input`; accepts nothing in another state. */
    result<step> send(std::span<char const> input) noexcept {
        if (state() != flow::needs_input) {
            return step{.count = 0, .flow = state()};
        }
        borrowed_ = input;
        position_ = 0;
        return step{.count = input.size(), .flow = state()};
    }

    /** Writes the held character, then each borrowed one twice, as far as `output` has room. */
    result<step> receive(std::span<char> output) noexcept {
        std::size_t written = 0;
        if (holding_ && written < output.size()) {
            output[written++] = held_;
            holding_ = false;
        }
        while (position_ < borrowed_.size() && written < output.size()) {
            char const character = borrowed_[position_++];
            output[written++] = character;
            if (written < output.size()) {
                output[written++] = character;
            } else {
                held_ = character;
                holding_ = true;
            }
        }
        if (!holding_ && position_ == borrowed_.size()) {
            // Everything borrowed is processed: the caller's input is free again.
            borrowed_ = {};
            position_ = 0;
        }
        return step{.count = written, .flow = state()};
    }

    /** Ends the input: `output_pending` while output remains, else `finished`. */
    result<flow> flush() noexcept {
        flushed_ = true;
        return state();
    }

    /** Back to `needs_input`, nothing borrowed or held. */
    void reset() noexcept {
        borrowed_ = {};
        position_ = 0;
        held_ = '\0';
        holding_ = false;
        flushed_ = false;
    }

private:
    /** The state the next call sees. */
    [[nodiscard]] flow state() const noexcept {
        if (holding_ || position_ < borrowed_.size()) {
            return flow::output_pending;
        }
        return flushed_ ? flow::finished : flow::needs_input;
    }

    /** The input `send` accepted, the caller's until the doubler reports `needs_input`. */
    std::span<char const> borrowed_;
    /** The next borrowed character to read. */
    std::size_t position_ = 0;
    /** The second copy of a character that found no room. */
    char held_ = '\0';
    /** Whether `held_` waits. */
    bool holding_ = false;
    /** Whether `flush` ended the input. */
    bool flushed_ = false;
};

}  // namespace webcpp::codecs::test

#endif  // WEBCPP_CODECS_TEST_SUPPORT_DOUBLER_HPP
