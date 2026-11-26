// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// pipe (D19): two stream transformers composed by their element types alone, in place. A pipe of
// two doublers quadruples every character for every chunking of the input and every size of the
// caller's span, with the default intermediate and with one of one element; three links are a
// pipe of a pipe; one-byte element types meet through the intermediate; the first error of
// either part is the pipe's until reset; a moved-from pipe converts a new input from the start
// (Review Focus 5).

#include "support/doubler.hpp"
#include "support/failing.hpp"

#include <webcpp/codecs.hpp>

#include <boost/core/lightweight_test.hpp>
#include <boost/system/error_code.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <span>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>

namespace {

namespace codecs = webcpp::codecs;
namespace test = webcpp::codecs::test;

/**
 Copies each element it is sent to a character, as a stream, accepting at most `Limit` elements a
 send; constant time.
*/
template <class Input, std::size_t Limit>
class echo {
public:
    /** The elements read. */
    using input_type = Input;
    /** The characters written. */
    using output_type = char;

    /** The transformer runs in a time that does not depend on its data. */
    static constexpr bool constant_time = true;

    /** An echo in `needs_input`. */
    echo() noexcept = default;
    /** Copies are not needed. */
    echo(echo const&) = delete;
    /** Copies are not needed. */
    echo& operator=(echo const&) = delete;

    /** Takes `other`'s state and leaves `other` as `reset` does. */
    echo(echo&& other) noexcept
        : borrowed_(other.borrowed_), position_(other.position_), flushed_(other.flushed_) {
        other.reset();
    }

    /** Takes `other`'s state and leaves `other` as `reset` does. */
    echo& operator=(echo&& other) noexcept {
        if (this != &other) {
            borrowed_ = other.borrowed_;
            position_ = other.position_;
            flushed_ = other.flushed_;
            other.reset();
        }
        return *this;
    }

    ~echo() = default;

    /** Borrows at most `Limit` elements of `input` in `needs_input`. */
    codecs::result<codecs::step> send(std::span<Input const> input) noexcept {
        if (state() != codecs::flow::needs_input) {
            return codecs::step{.count = 0, .flow = state()};
        }
        borrowed_ = input.first(std::min(input.size(), Limit));
        position_ = 0;
        return codecs::step{.count = borrowed_.size(), .flow = state()};
    }

    /** Writes each borrowed element as a character. */
    codecs::result<codecs::step> receive(std::span<char> output) noexcept {
        std::size_t written = 0;
        while (position_ < borrowed_.size() && written < output.size()) {
            output[written++] = static_cast<char>(borrowed_[position_++]);
        }
        if (position_ == borrowed_.size()) {
            borrowed_ = {};
            position_ = 0;
        }
        return codecs::step{.count = written, .flow = state()};
    }

    /** Ends the input. */
    codecs::result<codecs::flow> flush() noexcept {
        flushed_ = true;
        return state();
    }

    /** Back to `needs_input`. */
    void reset() noexcept {
        borrowed_ = {};
        position_ = 0;
        flushed_ = false;
    }

private:
    /** The state the next call sees. */
    [[nodiscard]] codecs::flow state() const noexcept {
        if (position_ < borrowed_.size()) {
            return codecs::flow::output_pending;
        }
        return flushed_ ? codecs::flow::finished : codecs::flow::needs_input;
    }

    /** The input `send` accepted. */
    std::span<Input const> borrowed_;
    /** The next borrowed element to read. */
    std::size_t position_ = 0;
    /** Whether `flush` ended the input. */
    bool flushed_ = false;
};

/** Every byte it is sent, as a character. */
using byte_echo = echo<std::uint8_t, std::numeric_limits<std::size_t>::max()>;
/** Every character it is sent, taking two a send. */
using two_at_a_time = echo<char, 2>;

/**
 Echoes the characters it is sent and refuses `!`: a `receive` whose next character is `!` reports
 `invalid_character` and writes nothing, a fault met in the middle of the stream, as a decoder of
 other data may meet one in a packet; every call returns it until `reset`.
*/
class refusing {
public:
    /** The characters read. */
    using input_type = char;
    /** The characters written. */
    using output_type = char;

    /** A refusing transformer in `needs_input`. */
    refusing() noexcept = default;
    /** Copies are not needed. */
    refusing(refusing const&) = delete;
    /** Copies are not needed. */
    refusing& operator=(refusing const&) = delete;

    /** Takes `other`'s state and leaves `other` as `reset` does. */
    refusing(refusing&& other) noexcept
        : borrowed_(other.borrowed_),
          position_(other.position_),
          flushed_(other.flushed_),
          failed_(other.failed_) {
        other.reset();
    }

    /** Takes `other`'s state and leaves `other` as `reset` does. */
    refusing& operator=(refusing&& other) noexcept {
        if (this != &other) {
            borrowed_ = other.borrowed_;
            position_ = other.position_;
            flushed_ = other.flushed_;
            failed_ = other.failed_;
            other.reset();
        }
        return *this;
    }

    ~refusing() = default;

    /** Borrows all of `input` in `needs_input`. */
    codecs::result<codecs::step> send(std::span<char const> input) noexcept {
        if (failed_) {
            return codecs::error::invalid_character;
        }
        if (state() != codecs::flow::needs_input) {
            return codecs::step{.count = 0, .flow = state()};
        }
        borrowed_ = input;
        position_ = 0;
        return codecs::step{.count = input.size(), .flow = state()};
    }

    /** Writes the borrowed characters up to a `!`, or refuses the `!` that comes next. */
    codecs::result<codecs::step> receive(std::span<char> output) noexcept {
        if (failed_ || (position_ < borrowed_.size() && borrowed_[position_] == '!')) {
            failed_ = true;
            return codecs::error::invalid_character;
        }
        std::size_t written = 0;
        while (position_ < borrowed_.size() && written < output.size() &&
               borrowed_[position_] != '!') {
            output[written++] = borrowed_[position_++];
        }
        if (position_ == borrowed_.size()) {
            borrowed_ = {};
            position_ = 0;
        }
        return codecs::step{.count = written, .flow = state()};
    }

    /** Ends the input. */
    codecs::result<codecs::flow> flush() noexcept {
        if (failed_) {
            return codecs::error::invalid_character;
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
    [[nodiscard]] codecs::flow state() const noexcept {
        if (position_ < borrowed_.size()) {
            return codecs::flow::output_pending;
        }
        return flushed_ ? codecs::flow::finished : codecs::flow::needs_input;
    }

    /** The input `send` accepted. */
    std::span<char const> borrowed_;
    /** The next borrowed character to read. */
    std::size_t position_ = 0;
    /** Whether `flush` ended the input. */
    bool flushed_ = false;
    /** Whether a `!` was refused. */
    bool failed_ = false;
};

static_assert(codecs::stream_transformer<byte_echo>);
static_assert(codecs::stream_transformer<two_at_a_time>);
static_assert(codecs::stream_transformer<test::failing>);
static_assert(codecs::stream_transformer<refusing>);

/** Every character of `text` written `times` times. */
std::string repeated(std::string_view text, std::size_t times) {
    std::string repeated_text;
    for (char const character : text) {
        repeated_text.append(times, character);
    }
    return repeated_text;
}

/**
 Receives from `transformer` into spans of `span_size` until it reports `needs_input` or
 `finished`, appending to `output`; false on an error or a call that makes no progress.
*/
template <class Transformer>
bool receive_all(Transformer& transformer, std::size_t span_size, std::string& output) {
    std::array<char, 1024> buffer{};
    for (;;) {
        auto const received = transformer.receive(std::span{buffer}.first(span_size));
        if (!received.has_value()) {
            return false;
        }
        output.append(buffer.data(), received->count);
        if (received->flow != codecs::flow::output_pending) {
            return true;
        }
        if (received->count == 0) {
            return false;
        }
    }
}

/**
 Streams `input` through `transformer` in chunks of `chunk_size`, receiving into spans of
 `span_size` after each send and after `flush`, and returns everything received, or "<failed>"
 when a call fails or a state is not the protocol's.
*/
template <class Transformer>
std::string stream(Transformer& transformer, std::string_view input, std::size_t chunk_size,
                   std::size_t span_size) {
    std::string output;
    std::string_view rest = input;
    while (!rest.empty()) {
        std::string_view const chunk = rest.substr(0, chunk_size);
        auto const sent = transformer.send(chunk);
        if (!sent.has_value() || sent->count == 0 || sent->count > chunk.size()) {
            return "<failed>";
        }
        rest.remove_prefix(sent->count);
        if (!receive_all(transformer, span_size, output)) {
            return "<failed>";
        }
    }
    auto const flushed = transformer.flush();
    if (!flushed.has_value()) {
        return "<failed>";
    }
    if (*flushed == codecs::flow::output_pending && !receive_all(transformer, span_size, output)) {
        return "<failed>";
    }
    auto const after = transformer.receive(std::span<char>{});
    if (!after.has_value() || after->flow != codecs::flow::finished) {
        return "<failed>";
    }
    return output;
}

constexpr std::string_view sentence = "the quick brown fox jumps over 13 lazy dogs";

/** A pipe of two doublers quadruples every character for each chunking and span size. */
template <class Capacity>
void check_quadruples(Capacity capacity) {
    std::string const expected = repeated(sentence, 4);
    for (std::size_t const chunk_size : {std::size_t{1}, std::size_t{2}, std::size_t{7}}) {
        for (std::size_t const span_size : {std::size_t{1}, std::size_t{1024}}) {
            auto piped = codecs::pipe(test::doubler{}, test::doubler{}, capacity);
            BOOST_TEST_EQ(stream(piped, sentence, chunk_size, span_size), expected);
            // Reset, the same pipe converts the same input again.
            piped.reset();
            BOOST_TEST_EQ(stream(piped, sentence, chunk_size, span_size), expected);
        }
    }
}

void quadruples() {
    // The default intermediate.
    using default_pipe = decltype(codecs::pipe(test::doubler{}, test::doubler{}));
    static_assert(std::is_same_v<default_pipe, codecs::piped<test::doubler, test::doubler, 512>>);
    static_assert(std::is_same_v<default_pipe::input_type, char>);
    static_assert(std::is_same_v<default_pipe::output_type, char>);
    static_assert(codecs::stream_transformer<default_pipe>);
    check_quadruples(codecs::capacity<codecs::default_capacity_v<char>>);
    // An intermediate of one element.
    static_assert(std::is_same_v<decltype(codecs::pipe(test::doubler{}, test::doubler{},
                                                       codecs::capacity<1>)),
                                 codecs::piped<test::doubler, test::doubler, 1>>);
    check_quadruples(codecs::capacity<1>);
    check_quadruples(codecs::capacity<3>);
}

/** Three links are a pipe of a pipe, each with the default intermediate. */
void three_links() {
    using three = decltype(codecs::pipe(test::doubler{}, test::doubler{}, test::doubler{}));
    static_assert(
        std::is_same_v<three, codecs::piped<codecs::piped<test::doubler, test::doubler, 512>,
                                            test::doubler, 512>>);
    std::string const expected = repeated(sentence, 8);
    for (std::size_t const chunk_size : {std::size_t{1}, std::size_t{2}, std::size_t{7}}) {
        for (std::size_t const span_size : {std::size_t{1}, std::size_t{1024}}) {
            auto piped = codecs::pipe(test::doubler{}, test::doubler{}, test::doubler{});
            BOOST_TEST_EQ(stream(piped, sentence, chunk_size, span_size), expected);
        }
    }
    // Four links.
    auto four = codecs::pipe(test::doubler{}, test::doubler{}, test::doubler{}, test::doubler{});
    BOOST_TEST_EQ(stream(four, "ab", 1, 5), repeated("ab", 16));
    // A capacity after the last link sets the last intermediate's alone; the others keep the
    // default.
    using three_with_capacity = decltype(codecs::pipe(test::doubler{}, test::doubler{},
                                                      test::doubler{}, codecs::capacity<3>));
    static_assert(
        std::is_same_v<
            three_with_capacity,
            codecs::piped<codecs::piped<test::doubler, test::doubler, 512>, test::doubler, 3>>);
    using four_with_capacity = decltype(codecs::pipe(
        test::doubler{}, test::doubler{}, test::doubler{}, test::doubler{}, codecs::capacity<5>));
    static_assert(
        std::is_same_v<four_with_capacity,
                       codecs::piped<codecs::piped<codecs::piped<test::doubler, test::doubler, 512>,
                                                   test::doubler, 512>,
                                     test::doubler, 5>>);
    for (std::size_t const chunk_size : {std::size_t{1}, std::size_t{7}}) {
        for (std::size_t const span_size : {std::size_t{1}, std::size_t{1024}}) {
            auto piped = codecs::pipe(test::doubler{}, test::doubler{}, test::doubler{},
                                      codecs::capacity<3>);
            BOOST_TEST_EQ(stream(piped, sentence, chunk_size, span_size), expected);
        }
    }
}

/** One-byte element types meet through the intermediate: a char is read as a std::uint8_t. */
void compatible_elements() {
    static_assert(codecs::detail::compatible_elements<char, std::uint8_t>);
    static_assert(codecs::detail::compatible_elements<std::byte, char>);
    static_assert(!codecs::detail::compatible_elements<char, std::uint16_t>);

    // char to std::uint8_t, then std::uint8_t to char.
    auto chars_to_bytes = codecs::pipe(test::doubler{}, byte_echo{});
    static_assert(std::is_same_v<decltype(chars_to_bytes)::input_type, char>);
    static_assert(std::is_same_v<decltype(chars_to_bytes)::output_type, char>);
    for (std::size_t const chunk_size : {std::size_t{1}, std::size_t{2}, std::size_t{7}}) {
        for (std::size_t const span_size : {std::size_t{1}, std::size_t{1024}}) {
            chars_to_bytes.reset();
            BOOST_TEST_EQ(stream(chars_to_bytes, sentence, chunk_size, span_size),
                          repeated(sentence, 2));
        }
    }
    // Every byte value goes through the view unchanged, char signed or not.
    std::string every_byte;
    for (unsigned value = 0; value < 256; ++value) {
        every_byte.push_back(static_cast<char>(value));
    }
    auto echoed = codecs::pipe(test::doubler{}, byte_echo{}, codecs::capacity<5>);
    BOOST_TEST(stream(echoed, every_byte, 7, 3) == repeated(every_byte, 2));
}

/** The pipe is constant time when both parts are. */
void constant_time() {
    using both = codecs::piped<byte_echo, byte_echo, 512>;
    using one = codecs::piped<test::doubler, byte_echo, 512>;
    static_assert(codecs::is_constant_time_v<both>);
    static_assert(!codecs::is_constant_time_v<one>);
    static_assert(!codecs::is_constant_time_v<codecs::piped<test::doubler, test::doubler, 512>>);
}

/** Whether `received` is the step `{count, state}`. */
bool is_step(codecs::result<codecs::step> const& received, std::size_t count, codecs::flow state) {
    return received.has_value() && received->count == count && received->flow == state;
}

/** Whether `returned` is the error `invalid_character`. */
template <class Result>
bool is_invalid_character(Result const& returned) {
    return !returned.has_value() && returned.error() == codecs::error::invalid_character;
}

/** The protocol's states of a pipe: it starts in needs_input and refuses input in another. */
void protocol() {
    auto piped = codecs::pipe(test::doubler{}, test::doubler{});
    std::array<char, 64> output{};
    // It starts in needs_input; an empty span returns {0, state}.
    BOOST_TEST(is_step(piped.receive(std::span<char>{}), 0, codecs::flow::needs_input));
    BOOST_TEST(is_step(piped.receive(output), 0, codecs::flow::needs_input));
    BOOST_TEST(is_step(piped.send(std::string_view{"ab"}), 2, codecs::flow::output_pending));
    // Output pending: no more input.
    BOOST_TEST(is_step(piped.send(std::string_view{"c"}), 0, codecs::flow::output_pending));
    BOOST_TEST(is_step(piped.receive(std::span<char>{}), 0, codecs::flow::output_pending));
    BOOST_TEST(is_step(piped.receive(std::span{output}.first(3)), 3, codecs::flow::output_pending));
    BOOST_TEST(is_step(piped.receive(output), 5, codecs::flow::needs_input));
    BOOST_TEST_EQ((std::string_view{output.data(), 5}), "abbbb");
    // Flushed with nothing pending: finished, and nothing more is accepted.
    BOOST_TEST(piped.flush().has_value() && piped.flush().value() == codecs::flow::finished);
    BOOST_TEST(is_step(piped.send(std::string_view{"c"}), 0, codecs::flow::finished));
    BOOST_TEST(is_step(piped.receive(output), 0, codecs::flow::finished));
    // A flush while output is pending.
    piped.reset();
    BOOST_TEST(is_step(piped.send(std::string_view{"xy"}), 2, codecs::flow::output_pending));
    auto const flushed = piped.flush();
    BOOST_TEST(flushed.has_value() && flushed.value() == codecs::flow::output_pending);
    BOOST_TEST(is_step(piped.receive(output), 8, codecs::flow::finished));
    BOOST_TEST_EQ((std::string_view{output.data(), 8}), "xxxxyyyy");
    // A flush of an empty stream.
    piped.reset();
    auto const empty = piped.flush();
    BOOST_TEST(empty.has_value() && empty.value() == codecs::flow::finished);
}

/** The first error of either part is the pipe's, and every call returns it until reset. */
void errors() {
    std::array<char, 64> output{};
    {
        // The error at the pipe's flush, which flushes the second part at once.
        auto piped = codecs::pipe(test::doubler{}, test::failing{});
        BOOST_TEST(is_step(piped.send(std::string_view{"ab"}), 2, codecs::flow::output_pending));
        BOOST_TEST(is_step(piped.receive(output), 4, codecs::flow::needs_input));
        BOOST_TEST_EQ((std::string_view{output.data(), 4}), "aabb");
        BOOST_TEST(is_invalid_character(piped.flush()));
        BOOST_TEST(is_invalid_character(piped.flush()));
        BOOST_TEST(is_invalid_character(piped.send(std::string_view{"c"})));
        BOOST_TEST(is_invalid_character(piped.receive(output)));
        BOOST_TEST(is_invalid_character(piped.receive(std::span<char>{})));
        // Reset forgets it: the pipe converts again, and fails again at the end.
        piped.reset();
        BOOST_TEST(is_step(piped.send(std::string_view{"x"}), 1, codecs::flow::output_pending));
        BOOST_TEST(is_step(piped.receive(output), 2, codecs::flow::needs_input));
        BOOST_TEST_EQ((std::string_view{output.data(), 2}), "xx");
        BOOST_TEST(is_invalid_character(piped.flush()));
    }
    {
        // The error in a receive that has written output: that receive returns its output, and
        // the next call returns the error, so a call that reports it writes nothing.
        auto piped = codecs::pipe(test::doubler{}, test::failing{});
        BOOST_TEST(is_step(piped.send(std::string_view{"ab"}), 2, codecs::flow::output_pending));
        auto const flushed = piped.flush();
        BOOST_TEST(flushed.has_value() && flushed.value() == codecs::flow::output_pending);
        output.fill('-');
        BOOST_TEST(is_step(piped.receive(output), 4, codecs::flow::output_pending));
        BOOST_TEST_EQ((std::string_view{output.data(), 5}), "aabb-");
        output.fill('-');
        BOOST_TEST(is_invalid_character(piped.receive(output)));
        BOOST_TEST_EQ(output[0], '-');
        BOOST_TEST(is_invalid_character(piped.send(std::string_view{"c"})));
        BOOST_TEST(is_invalid_character(piped.flush()));
        piped.reset();
        BOOST_TEST(is_step(piped.receive(output), 0, codecs::flow::needs_input));
    }
    {
        // The first part's error.
        auto piped = codecs::pipe(test::failing{}, test::doubler{});
        BOOST_TEST(is_step(piped.send(std::string_view{"ab"}), 2, codecs::flow::output_pending));
        BOOST_TEST(is_step(piped.receive(output), 4, codecs::flow::needs_input));
        BOOST_TEST(is_invalid_character(piped.flush()));
        BOOST_TEST(is_invalid_character(piped.receive(output)));
        piped.reset();
        BOOST_TEST(is_step(piped.send(std::string_view{"c"}), 1, codecs::flow::output_pending));
    }
}

/**
 The first part's error in a receive, met while the pipe refills the intermediate: the receive
 returns what the second part wrote from the first refill, and the next call the error.
*/
void first_part_error_while_refilling() {
    std::array<char, 64> output{};
    auto piped = codecs::pipe(refusing{}, test::doubler{}, codecs::capacity<2>);
    BOOST_TEST(is_step(piped.send(std::string_view{"ab!c"}), 4, codecs::flow::output_pending));
    output.fill('-');
    BOOST_TEST(is_step(piped.receive(output), 4, codecs::flow::output_pending));
    BOOST_TEST_EQ((std::string_view{output.data(), 5}), "aabb-");
    output.fill('-');
    BOOST_TEST(is_invalid_character(piped.receive(output)));
    BOOST_TEST_EQ(output[0], '-');
    BOOST_TEST(is_invalid_character(piped.send(std::string_view{"c"})));
    BOOST_TEST(is_invalid_character(piped.flush()));
    // Reset forgets it.
    piped.reset();
    BOOST_TEST_EQ(stream(piped, "xyz", 2, 1), repeated("xyz", 2));
}

/**
 A moved-from pipe is in reset's state and converts a new input from the start, whether it was
 moved from by construction or by assignment, mid-stream (Review Focus 5); the moved-to pipe
 carries on with the stream.
*/
void moved_from() {
    std::string const expected_first = repeated("abcdef", 4);
    std::string const expected_new = repeated("xyz", 4);
    {
        // Mid-stream, in needs_input: one chunk sent and received, the stream not ended.
        auto piped = codecs::pipe(test::doubler{}, test::doubler{}, codecs::capacity<3>);
        std::string output;
        BOOST_TEST(is_step(piped.send(std::string_view{"abc"}), 3, codecs::flow::output_pending));
        BOOST_TEST(receive_all(piped, 5, output));
        auto moved{std::move(piped)};
        // The moved-to pipe carries on.
        BOOST_TEST(is_step(moved.send(std::string_view{"def"}), 3, codecs::flow::output_pending));
        BOOST_TEST(receive_all(moved, 5, output));
        BOOST_TEST(moved.flush().has_value());
        BOOST_TEST(receive_all(moved, 5, output));
        BOOST_TEST_EQ(output, expected_first);
        // The moved-from pipe starts again.
        // NOLINTNEXTLINE(bugprone-use-after-move,hicpp-invalid-access-moved): the case under test
        BOOST_TEST_EQ(stream(piped, "xyz", 2, 1), expected_new);
    }
    {
        // Mid-stream, with output pending: a chunk sent, nothing received yet.
        auto piped = codecs::pipe(test::doubler{}, test::doubler{}, codecs::capacity<3>);
        auto moved = codecs::pipe(test::doubler{}, test::doubler{}, codecs::capacity<3>);
        std::string output;
        BOOST_TEST(is_step(piped.send(std::string_view{"abc"}), 3, codecs::flow::output_pending));
        moved = std::move(piped);
        BOOST_TEST(receive_all(moved, 1024, output));
        BOOST_TEST(is_step(moved.send(std::string_view{"def"}), 3, codecs::flow::output_pending));
        BOOST_TEST(moved.flush().has_value());
        BOOST_TEST(receive_all(moved, 1, output));
        BOOST_TEST_EQ(output, expected_first);
        // NOLINTNEXTLINE(bugprone-use-after-move,hicpp-invalid-access-moved): the case under test
        BOOST_TEST_EQ(stream(piped, "xyz", 7, 1024), expected_new);
    }
    {
        // Mid-stream with elements in the intermediate that the second part has not taken: it
        // takes two a send, and the caller's span of 2 is full when it hands them back. The
        // moved-to pipe holds the rest of the intermediate.
        auto piped = codecs::pipe(test::doubler{}, two_at_a_time{}, codecs::capacity<8>);
        std::array<char, 2> output{};
        BOOST_TEST(is_step(piped.send(std::string_view{"abc"}), 3, codecs::flow::output_pending));
        BOOST_TEST(is_step(piped.receive(output), 2, codecs::flow::output_pending));
        BOOST_TEST_EQ((std::string_view{output.data(), 2}), "aa");
        auto moved{std::move(piped)};
        std::string rest;
        BOOST_TEST(receive_all(moved, 1024, rest));
        BOOST_TEST_EQ(rest, "bbcc");
        BOOST_TEST(is_step(moved.send(std::string_view{"d"}), 1, codecs::flow::output_pending));
        BOOST_TEST(moved.flush().has_value());
        BOOST_TEST(receive_all(moved, 1, rest));
        BOOST_TEST_EQ(rest, "bbccdd");
        // NOLINTNEXTLINE(bugprone-use-after-move,hicpp-invalid-access-moved): the case under test
        BOOST_TEST_EQ(stream(piped, "xyz", 1, 3), repeated("xyz", 2));
    }
    {
        // A pipe that has reported an error while its second part borrows the intermediate may
        // be moved: it never calls that part again before reset. The moved-to pipe keeps the
        // error; the moved-from one starts again.
        auto piped = codecs::pipe(test::doubler{}, refusing{});
        std::array<char, 64> output{};
        BOOST_TEST(is_step(piped.send(std::string_view{"a!"}), 2, codecs::flow::output_pending));
        BOOST_TEST(
            is_step(piped.receive(std::span{output}.first(1)), 1, codecs::flow::output_pending));
        // The second part borrows "aa!!" and refuses the first "!" after writing the second "a".
        BOOST_TEST(is_step(piped.receive(output), 1, codecs::flow::output_pending));
        auto moved{std::move(piped)};
        BOOST_TEST(is_invalid_character(moved.receive(output)));
        BOOST_TEST(is_invalid_character(moved.flush()));
        moved.reset();
        BOOST_TEST_EQ(stream(moved, "xyz", 2, 1), repeated("xyz", 2));
        // NOLINTNEXTLINE(bugprone-use-after-move,hicpp-invalid-access-moved): the case under test
        BOOST_TEST_EQ(stream(piped, "xyz", 7, 1024), repeated("xyz", 2));
    }
}

/** A second part that accepts a prefix of each send takes the rest of the intermediate later. */
void partial_sends() {
    for (std::size_t const chunk_size : {std::size_t{1}, std::size_t{2}, std::size_t{7}}) {
        for (std::size_t const span_size : {std::size_t{1}, std::size_t{1024}}) {
            auto piped = codecs::pipe(test::doubler{}, two_at_a_time{});
            BOOST_TEST_EQ(stream(piped, sentence, chunk_size, span_size), repeated(sentence, 2));
            auto small = codecs::pipe(test::doubler{}, two_at_a_time{}, codecs::capacity<5>);
            BOOST_TEST_EQ(stream(small, sentence, chunk_size, span_size), repeated(sentence, 2));
        }
    }
}

}  // namespace

int main() {
    quadruples();
    three_links();
    compatible_elements();
    constant_time();
    protocol();
    errors();
    first_part_error_while_refilling();
    moved_from();
    partial_sends();
    return boost::report_errors();
}
