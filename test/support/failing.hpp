// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// failing, a stream transformer of the tests' own whose data is always at fault: `char` to `char`,
// it echoes what it is sent and reports `invalid_character` at `flush`, the first call that has
// processed the whole input, as the stream protocol (D18) places a data fault; every call returns
// it until `reset`. It is not constant time and is not secret. A moved-from failing is in the
// state `reset` leaves (Review Focus 5).

#ifndef WEBCPP_CODECS_TEST_SUPPORT_FAILING_HPP
#define WEBCPP_CODECS_TEST_SUPPORT_FAILING_HPP

#include <webcpp/codecs.hpp>

#include <cstddef>
#include <span>

namespace webcpp::codecs::test {

/** Echoes the characters it is sent, and reports `invalid_character` at `flush`. */
class failing {
public:
    /** The characters read. */
    using input_type = char;
    /** The characters written. */
    using output_type = char;

    /** A failing transformer in `needs_input`. */
    failing() noexcept = default;
    /** Copies are not needed. */
    failing(failing const&) = delete;
    /** Copies are not needed. */
    failing& operator=(failing const&) = delete;

    /** Takes `other`'s state and leaves `other` as `reset` does. */
    failing(failing&& other) noexcept
        : borrowed_(other.borrowed_), position_(other.position_), failed_(other.failed_) {
        other.reset();
    }

    /** Takes `other`'s state and leaves `other` as `reset` does. */
    failing& operator=(failing&& other) noexcept {
        if (this != &other) {
            borrowed_ = other.borrowed_;
            position_ = other.position_;
            failed_ = other.failed_;
            other.reset();
        }
        return *this;
    }

    ~failing() = default;

    /** Borrows all of `input` in `needs_input`. */
    result<step> send(std::span<char const> input) noexcept {
        if (failed_) {
            return error::invalid_character;
        }
        if (state() != flow::needs_input) {
            return step{.count = 0, .flow = state()};
        }
        borrowed_ = input;
        position_ = 0;
        return step{.count = input.size(), .flow = state()};
    }

    /** Writes the borrowed characters. */
    result<step> receive(std::span<char> output) noexcept {
        if (failed_) {
            return error::invalid_character;
        }
        std::size_t written = 0;
        while (position_ < borrowed_.size() && written < output.size()) {
            output[written++] = borrowed_[position_++];
        }
        if (position_ == borrowed_.size()) {
            borrowed_ = {};
            position_ = 0;
        }
        return step{.count = written, .flow = state()};
    }

    /** Reports the error, and every call returns it until `reset`. */
    result<flow> flush() noexcept {
        failed_ = true;
        return error::invalid_character;
    }

    /** Back to `needs_input`, the error forgotten. */
    void reset() noexcept {
        borrowed_ = {};
        position_ = 0;
        failed_ = false;
    }

private:
    /** The state the next call sees. */
    [[nodiscard]] flow state() const noexcept {
        return position_ < borrowed_.size() ? flow::output_pending : flow::needs_input;
    }

    /** The input `send` accepted. */
    std::span<char const> borrowed_;
    /** The next borrowed character to read. */
    std::size_t position_ = 0;
    /** Whether `flush` reported the error. */
    bool failed_ = false;
};

}  // namespace webcpp::codecs::test

#endif  // WEBCPP_CODECS_TEST_SUPPORT_FAILING_HPP
