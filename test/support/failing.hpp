// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// failing and refusing, stream transformers of the tests' own whose data is at fault: `char` to
// `char`, they echo what they are sent and report `invalid_character`, the one where the stream
// protocol (D18) places a data fault found at the end, at `flush` (failing), the other a fault met
// in the middle of the stream, in the `receive` whose next character is `!` (refusing); every call
// returns it until `reset`. They are not constant time and not secret. A moved-from one is in the
// state `reset` leaves (Review Focus 5).

#ifndef WEBCPP_CODECS_TEST_SUPPORT_FAILING_HPP
#define WEBCPP_CODECS_TEST_SUPPORT_FAILING_HPP

#include <webcpp/codecs.hpp>

#include <cstddef>
#include <span>

namespace webcpp::codecs::test {

/** Where an echoing transformer finds its data at fault. */
enum class fault_at : unsigned char {
    /** `flush` reports the error, the first call that has processed the whole input. */
    flush,
    /** The `receive` whose next character is `!` reports it, writing nothing. */
    bang,
};

/** Echoes the characters it is sent, and reports `invalid_character` where `Where` says. */
template <fault_at Where>
class echo_fault {
public:
    /** The characters read. */
    using input_type = char;
    /** The characters written. */
    using output_type = char;

    /** An echoing transformer in `needs_input`. */
    echo_fault() noexcept = default;
    /** Copies are not needed. */
    echo_fault(echo_fault const&) = delete;
    /** Copies are not needed. */
    echo_fault& operator=(echo_fault const&) = delete;

    /** Takes `other`'s state and leaves `other` as `reset` does. */
    echo_fault(echo_fault&& other) noexcept
        : borrowed_(other.borrowed_),
          position_(other.position_),
          flushed_(other.flushed_),
          failed_(other.failed_) {
        other.reset();
    }

    /** Takes `other`'s state and leaves `other` as `reset` does. */
    echo_fault& operator=(echo_fault&& other) noexcept {
        if (this != &other) {
            borrowed_ = other.borrowed_;
            position_ = other.position_;
            flushed_ = other.flushed_;
            failed_ = other.failed_;
            other.reset();
        }
        return *this;
    }

    ~echo_fault() = default;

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

    /** Writes the borrowed characters, up to a `!` for `fault_at::bang`, which it refuses. */
    result<step> receive(std::span<char> output) noexcept {
        if (failed_ || (Where == fault_at::bang && position_ < borrowed_.size() &&
                        borrowed_[position_] == '!')) {
            failed_ = true;
            return error::invalid_character;
        }
        std::size_t written = 0;
        while (position_ < borrowed_.size() && written < output.size() &&
               (Where != fault_at::bang || borrowed_[position_] != '!')) {
            output[written++] = borrowed_[position_++];
        }
        if (position_ == borrowed_.size()) {
            borrowed_ = {};
            position_ = 0;
        }
        return step{.count = written, .flow = state()};
    }

    /** Ends the input; reports the error for `fault_at::flush`, which every call then returns. */
    result<flow> flush() noexcept {
        if (failed_ || Where == fault_at::flush) {
            failed_ = true;
            return error::invalid_character;
        }
        flushed_ = true;
        return state();
    }

    /** Back to `needs_input`, the error forgotten. */
    void reset() noexcept {
        borrowed_ = {};
        position_ = 0;
        flushed_ = false;
        failed_ = false;
    }

private:
    /** The state the next call sees. */
    [[nodiscard]] flow state() const noexcept {
        if (position_ < borrowed_.size()) {
            return flow::output_pending;
        }
        return flushed_ ? flow::finished : flow::needs_input;
    }

    /** The input `send` accepted. */
    std::span<char const> borrowed_;
    /** The next borrowed character to read. */
    std::size_t position_ = 0;
    /** Whether `flush` ended the input. */
    bool flushed_ = false;
    /** Whether the error was reported. */
    bool failed_ = false;
};

/** Reports `invalid_character` at `flush`. */
using failing = echo_fault<fault_at::flush>;
/** Refuses a `!` in `receive`. */
using refusing = echo_fault<fault_at::bang>;

}  // namespace webcpp::codecs::test

#endif  // WEBCPP_CODECS_TEST_SUPPORT_FAILING_HPP
