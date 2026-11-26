// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

/**
 The composition of stream transformers (D19): `pipe`, which joins two by their element types
 alone through an intermediate in place, and `drain`, which receives from one into a sink; a pipe
 of a secret part is secret, and a drain of a secret transformer wipes its buffer (D21).
*/
#ifndef WEBCPP_CODECS_DETAIL_CORE_PIPE_HPP
#define WEBCPP_CODECS_DETAIL_CORE_PIPE_HPP

#include <webcpp/codecs/config.hpp>

#include <webcpp/codecs/detail/core/error.hpp>
#include <webcpp/codecs/detail/core/secrecy.hpp>
#include <webcpp/codecs/detail/core/transformer.hpp>
#include <webcpp/secure/erase_secret.hpp>
#include <webcpp/secure/timing_guard.hpp>

#include <boost/assert.hpp>
#include <boost/system/error_code.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <span>
#include <type_traits>
#include <utility>

namespace webcpp::codecs {

namespace detail {

/**
 The capacity of a pipe's intermediate when the call names none: the default of the first
 transformer's output elements, and one element for a type that states none, which `pipe` refuses.
*/
template <class First>
constexpr std::size_t default_intermediate_capacity() noexcept {
    if constexpr (transformer_types<First>) {
        return default_capacity_v<typename First::output_type>;
    } else {
        return 1;
    }
}

/** Whether every call of the stream transformer `T` is `noexcept`. */
template <class T>
concept nothrow_stream_calls =
    requires(T& transformer, std::span<typename T::input_type const> input,
             std::span<typename T::output_type> output) {
        { transformer.send(input) } noexcept;
        { transformer.receive(output) } noexcept;
        { transformer.flush() } noexcept;
    };

/** The element types of a pipe's two parts, the first's output and the second's input. */
template <class From, class To>
struct element_pair {};

/**
 Whether elements of `From` are read as elements of `To`. The types are deduced from the pair,
 which drops the names they were spelled by (`typename First::output_type`): clang prints a
 concept's requirement as its first check spelled it, and this check comes first, so that a
 refusal's requirement names both element types in full on every clang (ruling R2).
*/
template <class From, class To>
constexpr bool elements_compatible(element_pair<From, To> /*elements*/) noexcept {
    // Spelled as the refusal spells it, which prints this spelling.
    return detail::compatible_elements<From, To>;
}

/**
 Whether `First` and `Second` are stream transformers and the first's output elements are read
 as the second's input.
*/
template <class First, class Second>
concept pipeable =
    stream_transformer<First> && stream_transformer<Second> &&
    elements_compatible(element_pair<typename First::output_type, typename Second::input_type>{});

/**
 Stops the build: `pipe` was given two transformers, the first of which writes elements of `From`
 that the second, which reads elements of `To`, cannot read.
*/
template <class From, class To>
constexpr void refuse_elements(element_pair<From, To> /*elements*/) noexcept {
    // Qualified, so that the compiler's message names the requirement as the core's.
    static_assert(detail::compatible_elements<From, To>,
                  "webcpp::codecs: the first transformer's output_type is not the second's "
                  "input_type");
}

/** Whether each of `Types` is moved without throwing. */
template <class... Types>
inline constexpr bool nothrow_movable_v = (std::is_nothrow_move_constructible_v<Types> && ...);

}  // namespace detail

/**
 A stream transformer that sends its input through `First` and then through `Second`, holding the
 elements between them in an intermediate of `Capacity` elements in place (D19).

 It is made by @ref pipe.

 `send` gives the input to `First`, which borrows it as the protocol says. `receive` moves
 `First`'s output into the intermediate, sends it to `Second`, which borrows it until it reports
 `flow::needs_input`, and receives `Second`'s output into the caller's span, as long as the span
 has room. `flush` flushes `First`, and `Second` once `First` is finished and `Second` has taken
 the whole intermediate. `reset` resets both. The first error of either part is the pipe's, and
 every later call returns it until `reset`; a `receive` that has already written output when it
 meets the error returns that output, and the next call returns the error, so that a call that
 reports an error writes nothing.

 The pipe allocates nothing. It is constant time when both parts are, and each call is `noexcept`
 when the parts' calls are. It is not copyable: `Second` may borrow its intermediate. A move takes
 the parts and the intermediate's elements that `Second` has not taken, and leaves the moved-from
 pipe in the state `reset` leaves, so that it converts a new input from the start. Between a
 `receive` that reports `flow::output_pending` and the next call that reports `flow::needs_input`
 or `flow::finished`, `Second` may still borrow the intermediate, which a move would carry away
 from it: the pipe must not be moved in that window, unless the pipe has reported an error (it
 calls `Second` no more until `reset`).

 The pipe is secret when either part is (`codecs::is_secret_v`, D21): then each of its calls,
 `reset` included, holds an engaged `secure::timing_guard`, which nests with its parts' own, and
 its intermediate, whose elements must then be trivially copyable, is wiped by
 `secure::erase_secret` on `reset`, on destruction, in the moved-from pipe on a move (after the
 check that `Second` does not borrow it) and in the pipe a move assigns to before it takes the
 other's elements; each part wipes its own state.

 @tparam First The first transformer, whose input is the pipe's.
 @tparam Second The second transformer, whose output is the pipe's.
 @tparam Capacity The intermediate's elements, at least one.
*/
template <stream_transformer First, stream_transformer Second, std::size_t Capacity>
class piped {
    static_assert(Capacity > 0, "webcpp::codecs: a pipe's intermediate holds at least one element");
    // pipe() refuses incompatible elements first; this check stops a piped named directly, whose
    // Second would otherwise read the intermediate's elements as wider ones. Through the element
    // pair, so that the requirement clang prints names both element types in full (ruling R2).
    static_assert(detail::elements_compatible(detail::element_pair<typename First::output_type,
                                                                   typename Second::input_type>{}),
                  "webcpp::codecs: the first transformer's output_type is not the second's "
                  "input_type");

    /** The elements between the parts. */
    using intermediate_type = First::output_type;
    /** The elements `Second` reads. */
    using second_input_type = Second::input_type;

    /** Whether the pipe is secret: either part is. */
    static constexpr bool secret = is_secret_v<First> || is_secret_v<Second>;

    static_assert(detail::wipeable_elements_v<secret, intermediate_type>,
                  "webcpp::codecs: a secret pipe wipes its intermediate with secure::erase_secret, "
                  "so the first transformer's output_type is trivially copyable");

    /** Whether every call of both parts is `noexcept`. */
    static constexpr bool nothrow_calls =
        detail::nothrow_stream_calls<First> && detail::nothrow_stream_calls<Second>;

    /** Whether the parts and the intermediate's elements are moved without throwing. */
    static constexpr bool nothrow_moves =
        detail::nothrow_movable_v<First, Second, intermediate_type> &&
        std::is_nothrow_move_assignable_v<First> && std::is_nothrow_move_assignable_v<Second> &&
        std::is_nothrow_move_assignable_v<intermediate_type>;

public:
    /** The elements the pipe reads: `First`'s. */
    using input_type = First::input_type;
    /** The elements the pipe writes: `Second`'s. */
    using output_type = Second::output_type;

    /** The pipe runs in a time that does not depend on its data when both parts do. */
    static constexpr bool constant_time = is_constant_time_v<First> && is_constant_time_v<Second>;

    /**
     Makes a pipe of `first` and then `second`, in `flow::needs_input`; both are reset, so that the
     pipe starts with nothing borrowed or pending.

     @param first The first transformer.
     @param second The second transformer.
    */
    piped(First first, Second second) noexcept(detail::nothrow_movable_v<First, Second>)
        : first_(std::move(first)), second_(std::move(second)) {
        first_.reset();
        second_.reset();
    }

    /** Not copyable: `Second` may borrow the intermediate. */
    piped(piped const&) = delete;
    /** Not copyable: `Second` may borrow the intermediate. */
    piped& operator=(piped const&) = delete;

    /**
     Takes `other`'s parts, state and the intermediate's elements that `Second` has not taken, and
     leaves `other` as `reset` does.

     `other`'s `Second` must not borrow its intermediate, unless `other` has reported an error.

     @param other The pipe moved from.
    */
    piped(piped&& other) noexcept(nothrow_moves)
        : first_(std::move(other.first_)), second_(std::move(other.second_)) {
        take_state(other);
    }

    /**
     Takes `other`'s parts, state and the intermediate's elements that `Second` has not taken, and
     leaves `other` as `reset` does.

     `other`'s `Second` must not borrow its intermediate, unless `other` has reported an error.

     @param other The pipe moved from.
     @return This pipe.
    */
    piped& operator=(piped&& other) noexcept(nothrow_moves) {
        if (this != &other) {
            first_ = std::move(other.first_);
            second_ = std::move(other.second_);
            // The elements this pipe held go before it takes the other's.
            wipe_intermediate();
            take_state(other);
        }
        return *this;
    }

    /** Destroys both parts, the intermediate wiped first: a secret pipe's. */
    ~piped()
        requires(secret)
    {
        wipe_intermediate();
    }

    /** Destroys both parts; a public pipe wipes nothing, and is trivially destructible when they
     * are. */
    ~piped() = default;

    /**
     Gives `input` to `First` in `flow::needs_input`; accepts nothing in another state.

     @param input The elements to convert, borrowed as `First` borrows them.
     @return The elements accepted and the state after, or the pipe's error.
    */
    [[nodiscard]] result<step> send(std::span<input_type const> input) noexcept(nothrow_calls) {
        secure::timing_guard const timing_scope{secret};
        if (error_) {
            return error_;
        }
        if (state() != flow::needs_input) {
            return step{.count = 0, .flow = state()};
        }
        auto const sent = first_.send(input);
        if (!sent) {
            error_ = sent.error();
            return error_;
        }
        step const accepted = sent.unsafe_value();
        first_flow_ = accepted.flow;
        return step{.count = accepted.count, .flow = state()};
    }

    /**
     Writes `Second`'s output into `output`, moving `First`'s output through the intermediate as
     long as `output` has room.

     @param output The span to write into.
     @return The elements written and the state after, or the pipe's error.
    */
    [[nodiscard]] result<step> receive(std::span<output_type> output) noexcept(nothrow_calls) {
        secure::timing_guard const timing_scope{secret};
        if (error_) {
            return error_;
        }
        std::size_t written = 0;
        bool progressed = true;
        while (progressed && written < output.size()) {
            auto const advanced = advance(output.subspan(written));
            if (!advanced) {
                return fail(advanced.error(), written);
            }
            written += advanced.unsafe_value().written;
            progressed = advanced.unsafe_value().progressed;
        }
        if (auto const flushed = flush_second_when_due(); !flushed) {
            return fail(flushed.error(), written);
        }
        return step{.count = written, .flow = state()};
    }

    /**
     Ends the input: flushes `First`, and `Second` once `First` is finished and `Second` has taken
     the whole intermediate.

     @return `flow::output_pending` while output remains, `flow::finished` when none does, or the
     pipe's error.
    */
    [[nodiscard]] result<flow> flush() noexcept(nothrow_calls) {
        secure::timing_guard const timing_scope{secret};
        if (error_) {
            return error_;
        }
        auto const flushed = first_.flush();
        if (!flushed) {
            error_ = flushed.error();
            return error_;
        }
        first_flow_ = flushed.unsafe_value();
        if (auto const second_flushed = flush_second_when_due(); !second_flushed) {
            error_ = second_flushed.error();
            return error_;
        }
        return state();
    }

    /**
     Resets both parts and returns to `flow::needs_input`, with nothing pending and no error; the
     intermediate is wiped when the pipe is secret.
    */
    void reset() noexcept {
        secure::timing_guard const timing_scope{secret};
        first_.reset();
        second_.reset();
        wipe_intermediate();
        first_flow_ = flow::needs_input;
        second_flow_ = flow::needs_input;
        sent_ = 0;
        size_ = 0;
        lent_ = false;
        error_.clear();
    }

private:
    /** What one step of `receive`'s work did. */
    struct advanced_step {
        /** The elements written into the caller's span. */
        std::size_t written;
        /** Whether a part wrote, accepted or changed its state. */
        bool progressed;
    };

    /** The state the next call sees. */
    [[nodiscard]] flow state() const noexcept {
        if (second_flow_ == flow::finished) {
            return flow::finished;
        }
        if (first_flow_ != flow::needs_input || sent_ < size_ ||
            second_flow_ == flow::output_pending) {
            return flow::output_pending;
        }
        return flow::needs_input;
    }

    /** The intermediate's elements not yet sent to `Second`, as it reads them. */
    [[nodiscard]] std::span<second_input_type const> unsent() const noexcept {
        std::span<intermediate_type const> const elements =
            std::span{intermediate_}.subspan(sent_, size_ - sent_);
        if constexpr (std::is_same_v<intermediate_type, second_input_type>) {
            return elements;
        } else {
            // One-byte elements are read as each other's type, as any object is read through a
            // char, an unsigned char or a std::byte (D19).
            return {reinterpret_cast<second_input_type const*>(elements.data()), elements.size()};
        }
    }

    /**
     One step of `receive`'s work, `Second`'s output first: receive from `Second` while it has
     output; send it the rest of the intermediate while it needs input; when it has taken the
     whole intermediate, refill it from `First`, or flush `Second` once `First` is finished.
    */
    [[nodiscard]] result<advanced_step> advance(std::span<output_type> output) noexcept(
        nothrow_calls) {
        if (second_flow_ == flow::output_pending) {
            auto const received = second_.receive(output);
            if (!received) {
                return received.error();
            }
            step const taken = received.unsafe_value();
            bool const progressed = taken.count > 0 || taken.flow != second_flow_;
            second_flow_ = taken.flow;
            lent_ = lent_ && second_flow_ == flow::output_pending;
            return advanced_step{.written = taken.count, .progressed = progressed};
        }
        if (second_flow_ == flow::finished) {
            return advanced_step{.written = 0, .progressed = false};
        }
        if (sent_ < size_) {
            auto const sent = second_.send(unsent());
            if (!sent) {
                return sent.error();
            }
            step const accepted = sent.unsafe_value();
            bool const progressed = accepted.count > 0 || accepted.flow != second_flow_;
            sent_ += accepted.count;
            second_flow_ = accepted.flow;
            lent_ = second_flow_ == flow::output_pending && (lent_ || accepted.count > 0);
            return advanced_step{.written = 0, .progressed = progressed};
        }
        // Second has taken the whole intermediate and handed it back: it is free.
        sent_ = 0;
        size_ = 0;
        if (first_flow_ == flow::output_pending) {
            auto const received = first_.receive(std::span{intermediate_});
            if (!received) {
                return received.error();
            }
            step const taken = received.unsafe_value();
            bool const progressed = taken.count > 0 || taken.flow != first_flow_;
            size_ = taken.count;
            first_flow_ = taken.flow;
            return advanced_step{.written = 0, .progressed = progressed};
        }
        auto const flushed = flush_second_when_due();
        if (!flushed) {
            return flushed.error();
        }
        return advanced_step{.written = 0, .progressed = flushed.unsafe_value()};
    }

    /**
     Flushes `Second` when `First` is finished and `Second` has taken and handed back the whole
     intermediate, once.

     @return Whether it flushed `Second`, or `Second`'s error.
    */
    [[nodiscard]] result<bool> flush_second_when_due() noexcept(nothrow_calls) {
        if (first_flow_ != flow::finished || sent_ < size_ || second_flow_ != flow::needs_input) {
            return false;
        }
        auto const flushed = second_.flush();
        if (!flushed) {
            return flushed.error();
        }
        second_flow_ = flushed.unsafe_value();
        return true;
    }

    /**
     Keeps `error` as the pipe's. A `receive` that has written `written` elements returns them,
     and the next call the error.
    */
    [[nodiscard]] result<step> fail(boost::system::error_code error, std::size_t written) noexcept {
        error_ = error;
        if (written == 0) {
            return error_;
        }
        return step{.count = written, .flow = flow::output_pending};
    }

    /**
     Takes `other`'s state and the intermediate's elements `Second` has not taken, its parts being
     moved already, and leaves `other` as `reset` does.
    */
    void take_state(piped& other) noexcept(nothrow_moves) {
        // Second's borrow of the intermediate cannot follow it to another object; a pipe that has
        // reported an error never calls Second again before reset, which ends the borrow. Checked
        // before other.reset() wipes the intermediate a borrowing Second would still read.
        BOOST_ASSERT(!other.lent_ || other.error_);
        std::span<intermediate_type> const unsent_elements =
            std::span{other.intermediate_}.subspan(other.sent_, other.size_ - other.sent_);
        std::ranges::move(unsent_elements, intermediate_.begin());
        first_flow_ = other.first_flow_;
        second_flow_ = other.second_flow_;
        sent_ = 0;
        size_ = unsent_elements.size();
        lent_ = false;
        error_ = other.error_;
        other.reset();
    }

    /** Wipes the intermediate when the pipe is secret (D21); a public pipe's is left as it is. */
    void wipe_intermediate() noexcept {
        if constexpr (secret) {
            secure::erase_secret(intermediate_);
        }
    }

    /** The first transformer. */
    First first_;
    /** The second transformer. */
    Second second_;
    /** The elements `First` wrote and `Second` reads. */
    std::array<intermediate_type, Capacity> intermediate_{};
    /** `First`'s state after its last call. */
    flow first_flow_ = flow::needs_input;
    /** `Second`'s state after its last call. */
    flow second_flow_ = flow::needs_input;
    /** The intermediate's elements sent to `Second`. */
    std::size_t sent_ = 0;
    /** The intermediate's elements `First` wrote. */
    std::size_t size_ = 0;
    /** Whether `Second` borrows elements of the intermediate. */
    bool lent_ = false;
    /** The pipe's error, which every call returns until `reset`. */
    boost::system::error_code error_;
};

// The reference's check (tools/doc/doc_comments.py) keys the partial specializations of one
// template by its name, so that every @tparam of them must name a parameter of the first: this one
// states its parameters in its text.

/**
 A pipe is secret when either of its parts, `First` or `Second`, is (D21), whatever the capacity of
 its intermediate.
*/
template <stream_transformer First, stream_transformer Second, std::size_t Capacity>
struct is_secret<piped<First, Second, Capacity>>
    : std::bool_constant<is_secret_v<First> || is_secret_v<Second>> {};

/**
 A stream transformer of `first` and then `second`, with an intermediate in place of `N` elements
 of `first`'s output (D19).

 It compiles only when both are stream transformers and `first`'s `output_type` is compatible with
 `second`'s `input_type`: the same type, or both one-byte character or byte types. A one-shot
 transformer is made a stream by `codecs::each` (per item) or `codecs::buffered` (accumulating).

 @tparam First The first transformer's type.
 @tparam Second The second transformer's type.
 @tparam N The intermediate's elements.
 @param first The first transformer.
 @param second The second transformer.
 @return A @ref piped of the two.
*/
template <class First, class Second, std::size_t N>
[[nodiscard]] auto pipe(First first, Second second, capacity_t<N> /*capacity*/) noexcept(
    detail::nothrow_movable_v<First, Second>) {
    if constexpr (!(stream_transformer<First> && stream_transformer<Second>)) {
        static_assert(stream_transformer<First> && stream_transformer<Second>,
                      "webcpp::codecs: pipe and drain take stream transformers; make a one-shot "
                      "transformer one with codecs::each (per item) or codecs::buffered "
                      "(accumulating)");
    } else if constexpr (!detail::pipeable<First, Second>) {
        detail::refuse_elements(
            detail::element_pair<typename First::output_type, typename Second::input_type>{});
    } else {
        return piped<First, Second, N>{std::move(first), std::move(second)};
    }
}

/**
 A stream transformer of `first` and then `second`, with an intermediate in place of
 `codecs::default_capacity_v` elements of `first`'s output (D19).

 `codecs::capacity<N>` as a third argument sets another capacity. It compiles only when both are
 stream transformers and `first`'s `output_type` is compatible with `second`'s `input_type`.

 @tparam First The first transformer's type.
 @tparam Second The second transformer's type.
 @param first The first transformer.
 @param second The second transformer.
 @return A @ref piped of the two.
*/
template <class First, class Second>
[[nodiscard]] auto pipe(First first,
                        Second second) noexcept(detail::nothrow_movable_v<First, Second>) {
    return codecs::pipe(std::move(first), std::move(second),
                        capacity<detail::default_intermediate_capacity<First>()>);
}

namespace detail {

/**
 Whether the pipe of three or more transformers cannot throw: the moves of its arguments and the
 pipes it makes; true when it refuses them.
*/
template <class First, class Second, class Third, class... Rest>
constexpr bool nothrow_pipe_of_many() noexcept {
    if constexpr (pipeable<First, Second>) {
        using first_two = piped<First, Second, default_intermediate_capacity<First>()>;
        if constexpr (sizeof...(Rest) == 0) {
            return nothrow_movable_v<First, Second, Third, first_two>;
        } else {
            return nothrow_movable_v<First, Second> &&
                   nothrow_pipe_of_many<first_two, Third, Rest...>();
        }
    } else {
        return true;
    }
}

}  // namespace detail

/**
 The pipe of three or more stream transformers, from the left: `pipe(a, b, c)` is
 `pipe(pipe(a, b), c)`, each intermediate of the default capacity.

 A `codecs::capacity<N>` after the last transformer, `pipe(a, b, c, codecs::capacity<N>)`, is
 `pipe(pipe(a, b), c, codecs::capacity<N>)`: it sets the last intermediate's capacity alone, and
 the others keep the default.

 @tparam First The first transformer's type.
 @tparam Second The second transformer's type.
 @tparam Third The third transformer's type.
 @tparam Rest The types of the transformers after the third, and of a last capacity tag.
 @param first The first transformer.
 @param second The second transformer.
 @param third The third transformer.
 @param rest The transformers after the third, and optionally a `codecs::capacity<N>` last.
 @return A @ref piped whose first part is the pipe of the transformers before the last.
*/
template <class First, class Second, class Third, class... Rest>
[[nodiscard]] auto pipe(First first, Second second, Third third, Rest... rest) noexcept(
    detail::nothrow_pipe_of_many<First, Second, Third, Rest...>()) {
    if constexpr (detail::pipeable<First, Second>) {
        return codecs::pipe(codecs::pipe(std::move(first), std::move(second)), std::move(third),
                            std::move(rest)...);
    } else {
        // Refuses the first two, with their message.
        return codecs::pipe(std::move(first), std::move(second));
    }
}

namespace detail {

/** Whether a drain of `T` into `Sink` cannot throw: `T`'s `receive` and the sink's call cannot. */
template <class T, class Sink>
constexpr bool nothrow_drain() noexcept {
    if constexpr (stream_transformer<T>) {
        using output_type = T::output_type;
        return noexcept(std::declval<T&>().receive(std::declval<std::span<output_type>>())) &&
               std::is_nothrow_invocable_v<Sink&, std::span<output_type const>>;
    } else {
        return true;
    }
}

/**
 Receives from `transformer` into `buffer` until it reports `flow::needs_input` or
 `flow::finished`, giving each non-empty piece to `sink`.
*/
template <class T, class Sink>
[[nodiscard]] result<flow> drain_through(
    T& transformer, Sink& sink,
    std::span<typename T::output_type> buffer) noexcept(nothrow_drain<T, Sink>()) {
    using output_type = T::output_type;
    for (;;) {
        auto const received = transformer.receive(buffer);
        if (!received) {
            return received.error();
        }
        step const taken = received.unsafe_value();
        if (taken.count > 0) {
            std::span<output_type const> const piece = buffer.first(taken.count);
            if constexpr (std::is_void_v<
                              std::invoke_result_t<Sink&, std::span<output_type const>>>) {
                sink(piece);
            } else if (auto const sunk = sink(piece); !sunk) {
                return sunk.error();
            }
        }
        if (taken.flow != flow::output_pending) {
            return taken.flow;
        }
        if (taken.count == 0) {
            // Output is pending and the buffer took none of it: another call would not either.
            return error::output_too_small;
        }
    }
}

}  // namespace detail

/**
 Receives from `transformer` until it reports `flow::needs_input` or `flow::finished`, and calls
 `sink(std::span<output_type const>)` with each non-empty piece, through a buffer in place of
 `codecs::default_capacity_v` elements (D19).

 The sink is called directly, as a template parameter, and returns `void` or
 `codecs::result<void>`, whose error stops the drain. When output is pending and the transformer
 writes none of it into the buffer, the drain stops with `error::output_too_small`. Of a secret
 transformer (`codecs::is_secret_v`, D21), the buffer is wiped by `secure::erase_secret` before the
 drain returns, by every path.

 @tparam T The transformer's type.
 @tparam Sink The sink's type.
 @param transformer A stream transformer; a one-shot transformer is made one by `codecs::each`
 (per item) or `codecs::buffered` (accumulating).
 @param sink What takes each piece.
 @return The state the drain stopped at, or the first error, the transformer's or the sink's.
*/
template <class T, class Sink>
[[nodiscard]] result<flow> drain(T& transformer,
                                 Sink&& sink) noexcept(detail::nothrow_drain<T, Sink>()) {
    if constexpr (stream_transformer<T>) {
        using output_type = T::output_type;
        std::array<output_type, default_capacity_v<output_type>> buffer{};
        detail::temporary_wipe<is_secret_v<T>, output_type> const buffer_wipe{std::span{buffer}};
        return detail::drain_through(transformer, sink, std::span{buffer});
    } else {
        static_assert(stream_transformer<T>,
                      "webcpp::codecs: pipe and drain take stream transformers; make a one-shot "
                      "transformer one with codecs::each (per item) or codecs::buffered "
                      "(accumulating)");
        return error::output_too_small;
    }
}

/**
 Receives from `transformer` into `sink` as @ref drain does, through a buffer in place of `N`
 elements, wiped before the drain returns when the transformer is secret.

 @tparam T The transformer's type.
 @tparam Sink The sink's type.
 @tparam N The buffer's elements.
 @param transformer A stream transformer.
 @param sink What takes each piece, of at most `N` elements.
 @return The state the drain stopped at, or the first error, the transformer's or the sink's.
*/
template <class T, class Sink, std::size_t N>
[[nodiscard]] result<flow> drain(T& transformer, Sink&& sink, capacity_t<N> /*capacity*/) noexcept(
    detail::nothrow_drain<T, Sink>()) {
    if constexpr (stream_transformer<T>) {
        using output_type = T::output_type;
        std::array<output_type, N> buffer{};
        detail::temporary_wipe<is_secret_v<T>, output_type> const buffer_wipe{std::span{buffer}};
        return detail::drain_through(transformer, sink, std::span{buffer});
    } else {
        static_assert(stream_transformer<T>,
                      "webcpp::codecs: pipe and drain take stream transformers; make a one-shot "
                      "transformer one with codecs::each (per item) or codecs::buffered "
                      "(accumulating)");
        return error::output_too_small;
    }
}

/**
 Receives from `transformer` into `sink` as @ref drain does, through the caller's `buffer`: each
 piece is a view of its first elements.

 The buffer stays the caller's, who wipes it as the caller's own secret buffers are wiped: the
 drain does not, also of a secret transformer.

 @tparam T The transformer's type.
 @tparam Sink The sink's type.
 @param transformer A stream transformer.
 @param sink What takes each piece.
 @param buffer The span the transformer writes each piece into.
 @return The state the drain stopped at, or the first error, the transformer's or the sink's.
*/
template <class T, class Sink>
[[nodiscard]] result<flow> drain(
    T& transformer, Sink&& sink,
    std::span<typename T::output_type> buffer) noexcept(detail::nothrow_drain<T, Sink>()) {
    if constexpr (stream_transformer<T>) {
        return detail::drain_through(transformer, sink, buffer);
    } else {
        static_assert(stream_transformer<T>,
                      "webcpp::codecs: pipe and drain take stream transformers; make a one-shot "
                      "transformer one with codecs::each (per item) or codecs::buffered "
                      "(accumulating)");
        return error::output_too_small;
    }
}

}  // namespace webcpp::codecs

#endif  // WEBCPP_CODECS_DETAIL_CORE_PIPE_HPP
