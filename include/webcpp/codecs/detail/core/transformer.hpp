// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

/**
 The conversion contract of webcpp::codecs (D17, D18): the two transformer concepts, one-shot and
 stream, over elements of any type; the flow state and the step of the stream protocol; the tags
 of a capacity in place and of a secret operation; and the traits the compositions read.
*/
#ifndef WEBCPP_CODECS_DETAIL_CORE_TRANSFORMER_HPP
#define WEBCPP_CODECS_DETAIL_CORE_TRANSFORMER_HPP

#include <webcpp/codecs/config.hpp>

#include <webcpp/codecs/detail/core/contract.hpp>
#include <webcpp/codecs/detail/core/error.hpp>

#include <concepts>
#include <cstddef>
#include <optional>
#include <span>
#include <type_traits>

namespace webcpp::codecs {

/**
 The state of a stream transformer after a call, beside its result and never an error (D18).

 "Receive again" and "send more" are the normal course of a stream, so they are not error codes:
 a result's error is a real fault alone.
*/
enum class flow : unsigned char {
    /** Everything accepted is processed: send more, or flush. */
    needs_input = 1,
    /** Output is waiting: receive it. */
    output_pending = 2,
    /** Flushed and every output received: reset to start again. */
    finished = 3,
};

/** What a stream transformer's `send` or `receive` did: a count of elements and the state after. */
struct step {
    /** The elements `send` accepted, or the elements `receive` wrote. */
    std::size_t count;
    /** The state after the call. */
    codecs::flow flow;
};

namespace detail {

/** An element type of a transformer: a cv-unqualified object type of any kind. */
template <class T>
concept transformer_element = std::is_object_v<T> && std::same_as<T, std::remove_cv_t<T>>;

/**
 The types both transformer concepts require: `T` is movable, and its `input_type` and
 `output_type` are cv-unqualified object types (D17).
*/
template <class T>
concept transformer_types = std::movable<T> && requires {
    typename T::input_type;
    typename T::output_type;
} && transformer_element<typename T::input_type> && transformer_element<typename T::output_type>;

}  // namespace detail

/**
 A transformer that converts a whole input at once: `transform(input, output)` writes all of its
 output and returns the count, or writes nothing and returns an error (D17).

 Its `input_type` and `output_type` are any cv-unqualified object types (a byte, a character, a
 compressed packet, a decoded frame) and every transfer is a contiguous span of elements, read
 from the caller's input and written into the caller's output. A short output is
 @ref error::output_too_small, with nothing written. `transform` takes the transformer by
 non-const reference, so that it may keep state between calls (a media encoder's context). A type
 may add overloads of its own; the concept requires the span form alone, and assumes no bytes,
 characters, constant time or secrecy. A moved-from `T` must still transform: `each` and `buffered`
 move their transformer along with the rest of their state, and a moved-from one keeps calling the
 `T` it was left holding, so a stateful move-only `T` has to leave its moved-from object able to
 convert (the concept cannot check it).

 Optional members, read when present and never required: a static `max_output_size(std::size_t)`,
 a bound on the output of that many input elements, constexpr where it can be (a bound of the
 object's own, a non-static member, is not read, and `each` and `buffered` size such a
 transformer's output by doubling), and `output_size(input)`, the exact size;
 `static constexpr bool constant_time`, read through @ref is_constant_time_v.

 @tparam T The type to check.
*/
template <class T>
concept one_shot_transformer =
    detail::transformer_types<T> &&
    requires(T& transformer, std::span<typename T::input_type const> input,
             std::span<typename T::output_type> output) {
        { transformer.transform(input, output) } -> std::same_as<result<std::size_t>>;
    };

/**
 A transformer that converts a stream: `send` gives it input, `receive` takes its output, `flush`
 ends the input and `reset` starts again, with the protocol of D18.

 It starts in @ref flow::needs_input. `send(input)` in that state accepts a prefix of `input` and
 returns how many elements it accepted with the state after; in any other state it accepts
 nothing and returns `{0, state}`. The elements accepted stay the caller's, alive and unchanged,
 until the transformer next reports @ref flow::needs_input or @ref flow::finished, or is reset or
 destroyed: it reads them during `receive`, from the caller's input straight into the caller's
 output. `receive(output)` writes up to `output.size()` elements and returns how many with the
 state after; an empty span returns `{0, state}`. `flush()` ends the input and returns
 @ref flow::output_pending while output remains and @ref flow::finished when none does; after it
 nothing is accepted until `reset`. A fault of the data is reported once, after `flush`, by the
 first call that has processed the whole input, and every call returns it until `reset`.
 `reset()` returns the transformer to @ref flow::needs_input with nothing borrowed, nothing pending
 and no error, and a moved-from transformer is in the state `reset` leaves, so that it converts a
 new input from the start; the concept cannot check either, and every transformer of codecs keeps
 both.

 The concept assumes no bytes, characters, constant time or secrecy; a type may satisfy it and
 @ref one_shot_transformer both.

 @tparam T The type to check.
*/
template <class T>
concept stream_transformer = detail::transformer_types<T> &&
                             requires(T& transformer, std::span<typename T::input_type const> input,
                                      std::span<typename T::output_type> output) {
                                 { transformer.send(input) } -> std::same_as<result<step>>;
                                 { transformer.receive(output) } -> std::same_as<result<step>>;
                                 { transformer.flush() } -> std::same_as<result<flow>>;
                                 { transformer.reset() } noexcept -> std::same_as<void>;
                             };

/**
 The tag of a capacity in place of `N` elements, which a composition takes instead of its default
 (`pipe`'s intermediate, `drain`'s buffer) or of an allocator (`buffered`, `each`).

 @tparam N The capacity, in elements.
*/
template <std::size_t N>
struct capacity_t {
    /** The capacity, in elements. */
    static constexpr std::size_t value = N;
};

/**
 A capacity in place of `N` elements: `codecs::pipe(first, second, codecs::capacity<64>)`.

 @tparam N The capacity, in elements.
*/
template <std::size_t N>
inline constexpr capacity_t<N> capacity{};

/** The tag that makes a transformer of a format secret: `encoder(format, secret_operation)`. */
struct secret_operation_t {
    /** Constructed by name only, so that `{}` never stands for it. */
    explicit secret_operation_t() = default;
};

/** The tag that makes a transformer of a format secret, wiped and under secure's timing guard. */
inline constexpr secret_operation_t secret_operation{};

namespace detail {

/** Whether `T` states `constant_time`, a constant. */
template <class T>
concept states_constant_time = requires {
    { std::bool_constant<static_cast<bool>(T::constant_time)>{} };
};

/** `T::constant_time` when `T` states it, else false. */
template <class T>
constexpr bool constant_time_of() noexcept {
    if constexpr (states_constant_time<T>) {
        return static_cast<bool>(T::constant_time);
    } else {
        return false;
    }
}

}  // namespace detail

/**
 Whether a transformer of type `T` runs in a time that does not depend on its data: its
 `static constexpr bool constant_time` when it states one, and false otherwise.

 @tparam T The transformer's type; a reference and `const` are ignored.
*/
template <class T>
inline constexpr bool is_constant_time_v = detail::constant_time_of<std::remove_cvref_t<T>>();

/**
 The default capacity in place of a composition's buffer of elements of type `Element`: 512 bytes,
 at least one element (B32).

 @tparam Element The buffer's element type.
*/
template <class Element>
inline constexpr std::size_t default_capacity_v =
    sizeof(Element) >= 512 ? 1 : 512 / sizeof(Element);

namespace detail {

/**
 Whether elements of `From` are read as elements of `To` with no copy: the same type, or both
 one-byte character or byte types (`char`, `unsigned char`, which is `std::uint8_t`, and
 `std::byte`), as `over` reads text as bytes (D19).
*/
template <class From, class To>
concept compatible_elements = std::same_as<From, To> || (byte_element<From> && byte_element<To>);

/**
 Whether `T` states a bound on its output, `T::max_output_size(std::size_t)`, a static member: a
 bound of the object's own (a non-static member, which a configured format's may be) is not one.
*/
template <class T>
concept has_max_output_size = requires(std::size_t input_size) {
    { T::max_output_size(input_size) } -> std::convertible_to<std::size_t>;
};

/**
 Whether `T` states its bound for `InputSize` input elements as a constant expression, which an
 in-place storage sizes itself by: `each` reads it at one element, `buffered` at its capacity,
 where a bound constant at one element may not be.
*/
template <class T, std::size_t InputSize = 1>
concept has_constant_max_output_size = has_max_output_size<T> && requires {
    typename std::integral_constant<std::size_t, T::max_output_size(InputSize)>;
};

/**
 How a composition that holds a one-shot transformer (`buffered`, `each`) asks it for the fault of
 its configuration, which it reports from its first call, before any data: none for a transformer
 that has no configuration; a format's transformer gives its format's (format_transformer.hpp).

 @tparam T The transformer's type.
*/
template <class T>
struct transformer_configuration_probe {
    /**
     The fault of `transformer`'s configuration.

     @return `std::nullopt`.
    */
    [[nodiscard]] static constexpr std::optional<error> fault(T const& /*transformer*/) noexcept {
        return std::nullopt;
    }
};

}  // namespace detail

}  // namespace webcpp::codecs

#endif  // WEBCPP_CODECS_DETAIL_CORE_TRANSFORMER_HPP
