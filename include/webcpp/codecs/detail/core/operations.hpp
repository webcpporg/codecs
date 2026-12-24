// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

/**
 The operations of webcpp::codecs that return their result: `encode` and `decode` with the default
 result, the typed `decode` into the type the caller names, and the buffer forms of `encode` for a
 value codec. A secret operation (D10) holds secure's timing guard in the function that runs it,
 returns D9's secret column, runs the format's secret arithmetic where it has one (R7) and wipes
 every temporary of the core.
*/
#ifndef WEBCPP_CODECS_DETAIL_CORE_OPERATIONS_HPP
#define WEBCPP_CODECS_DETAIL_CORE_OPERATIONS_HPP

#include <webcpp/codecs/config.hpp>

#include <webcpp/codecs/detail/core/contract.hpp>
#include <webcpp/codecs/detail/core/error.hpp>
#include <webcpp/codecs/detail/core/results.hpp>
#include <webcpp/codecs/detail/core/secrecy.hpp>
#include <webcpp/codecs/detail/core/secret_types.hpp>
#include <webcpp/codecs/detail/core/size_maximum.hpp>
#include <webcpp/codecs/detail/core/sizes.hpp>
#include <webcpp/codecs/detail/core/tokens.hpp>
#include <webcpp/secure/timing_guard.hpp>

#include <boost/scope/scope_exit.hpp>

#include <array>
#include <concepts>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <vector>

namespace webcpp::codecs {

namespace detail {

/** A value codec can require a counted view for character arrays with interior zeroes. */
template <class F, class Input, class Value>
concept accepts_input_extent =
    !std::is_array_v<Input> || !std::same_as<std::remove_cv_t<std::remove_extent_t<Input>>, char> ||
    (!requires { value_codec<F, Value>::requires_counted_input; }) ||
    (!value_codec<F, Value>::requires_counted_input);

/** Whether the value codec accepts the input and an existing mutable public value. */
template <class F, class Input, class Value>
concept accepts_destination =
    format<F> && std::same_as<Value, std::remove_cvref_t<Value>> &&
    declaration_allows<direction::decode, F, Value> &&
    requires { sizeof(value_codec<F, Value>); } && accepts_input_extent<F, Input, Value> &&
    ((value_codec<F, Value>::output == output_kind::bytes && byte_input<Input>) ||
     (value_codec<F, Value>::output == output_kind::text && text_input<Input>)) &&
    (!secret_operation_v<F, Value, void>) &&
    requires(F const& format_value, value_input_view<F, Value> view, Value& destination) {
        {
            value_codec<F, Value>::decode_into(format_value, view, destination)
        } -> std::same_as<result<void>>;
    };

/**
 Whether `T` holds its elements in place: `text<N>`, `bytes<N>`, `secret_text<N>` or
 `secret_bytes<N>`.
*/
template <class T>
inline constexpr bool is_fixed_result = fixed_result_type<T>::value;

/** A `secret_text<N>`. */
template <std::size_t N>
inline constexpr bool is_fixed_result<secret_text<N>> = true;

/** A `secret_bytes<N>`. */
template <std::size_t N>
inline constexpr bool is_fixed_result<secret_bytes<N>> = true;

/** Whether `Input` is a value that a value codec of `F` encodes into bytes. */
template <class Input, class F>
constexpr bool encodes_to_bytes() noexcept {
    if constexpr (value_encodable<Input, F>) {
        return value_codec<F, std::remove_cvref_t<Input>>::output == output_kind::bytes;
    } else {
        return false;
    }
}

/**
 The bound on the encoding of `Input` in `F` when it is known at compile time (D9): the value
 codec's `max_encoded_size`, or the format's bound for an input of a static size; else
 `std::dynamic_extent`, also for a bound that saturates, which is no size to hold in place (the
 run-time path refuses such an input).
*/
template <class F, class Input>
constexpr std::size_t static_encoded_bound() noexcept {
    if constexpr (value_encodable<Input, F>) {
        using value_type = value_codec<F, std::remove_cvref_t<Input>>;
        if constexpr (has_encoded_bound<value_type>) {
            return value_type::max_encoded_size;
        } else {
            return std::dynamic_extent;
        }
    } else if constexpr (byte_input<Input> && has_codec<F> &&
                         static_input_size_v<Input> != std::dynamic_extent) {
        constexpr std::size_t bound = codec<F>::max_encoded_size(static_input_size_v<Input>);
        if constexpr (bound != detail::size_maximum) {
            return bound;
        } else {
            return std::dynamic_extent;
        }
    } else {
        return std::dynamic_extent;
    }
}

/**
 The bound on the bytes of the text `Text` in `F` when the text's size is known at compile time
 (`text<N>`, a `std::array<char, N>`), else `std::dynamic_extent`, also for a bound that saturates.
*/
template <class F, class Text>
constexpr std::size_t static_decoded_bound() noexcept {
    if constexpr (has_codec<F> && static_input_size_v<Text> != std::dynamic_extent) {
        constexpr std::size_t bound = codec<F>::max_decoded_size(static_input_size_v<Text>);
        if constexpr (bound != detail::size_maximum) {
            return bound;
        } else {
            return std::dynamic_extent;
        }
    } else {
        return std::dynamic_extent;
    }
}

/**
 The result of D9's table: in place when `Bound` is known (`text<Bound>` or `bytes<Bound>`, or
 `secret_text<Bound>` or `secret_bytes<Bound>` when `Secret`), else on the heap with `Allocator`
 rebound to the element (`std::basic_string` or `std::vector<std::uint8_t>`, or
 `basic_secret_string` or `basic_secret_byte_vector` when `Secret`).

 @tparam Bytes Whether the result holds bytes rather than characters.
 @tparam Secret Whether the operation is secret.
 @tparam Bound The most elements, or `std::dynamic_extent` when not known at compile time.
 @tparam Allocator The allocator of a heap result, rebound to its element.
*/
template <bool Bytes, bool Secret, std::size_t Bound, class Allocator>
constexpr auto table_result_type() noexcept {
    if constexpr (Bound != std::dynamic_extent) {
        if constexpr (Secret && Bytes) {
            return std::type_identity<secret_bytes<Bound>>{};
        } else if constexpr (Secret) {
            return std::type_identity<secret_text<Bound>>{};
        } else if constexpr (Bytes) {
            return std::type_identity<bytes<Bound>>{};
        } else {
            return std::type_identity<text<Bound>>{};
        }
    } else {
        using element_type = std::conditional_t<Bytes, std::uint8_t, char>;
        using element_allocator =
            std::allocator_traits<Allocator>::template rebind_alloc<element_type>;
        if constexpr (Secret && Bytes) {
            return std::type_identity<basic_secret_byte_vector<element_allocator>>{};
        } else if constexpr (Secret) {
            return std::type_identity<basic_secret_string<element_allocator>>{};
        } else if constexpr (Bytes) {
            return std::type_identity<std::vector<std::uint8_t, element_allocator>>{};
        } else {
            return std::type_identity<
                std::basic_string<char, std::char_traits<char>, element_allocator>>{};
        }
    }
}

/** The result of D9's table, as `table_result_type` gives it. */
template <bool Bytes, bool Secret, std::size_t Bound, class Allocator>
using table_result = decltype(table_result_type<Bytes, Secret, Bound, Allocator>())::type;

/**
 The type `encode` returns, without a token, for `Input` in `F` (D9): `text<M>` or `bytes<M>`
 when the size is known at compile time, `std::string` or `std::vector<std::uint8_t>` otherwise,
 and their secret column when the operation is secret. A pair that is not `encodable` gets
 `std::string` (or `secret_string`), which its refusal never returns.
*/
template <class F, class Input>
using default_encode_result =
    table_result<encodes_to_bytes<Input, F>(), secret_operation_v<F, Input, void>,
                 static_encoded_bound<F, Input>(), std::allocator<char>>;

/**
 The type `decode` returns, without a token, for the text `Text` in `F` (D9): `bytes<M>` when the
 text's size is known at compile time, `std::vector<std::uint8_t>` otherwise; a decode is secret
 through its token or its requested type alone.
*/
template <class F, class Text>
using default_decode_result =
    table_result<true, false, static_decoded_bound<F, Text>(), std::allocator<std::uint8_t>>;

/**
 The type an encode of `Input` in `F` into the tag `tokens::secret_t<Allocator>` returns: D9's
 secret column, in place when the bound is static (the allocator ignored), else on the heap of the
 tag's allocator.
*/
template <class F, class Input, class Allocator>
using secret_encode_result =
    table_result<encodes_to_bytes<Input, F>(), true, static_encoded_bound<F, Input>(), Allocator>;

/**
 The type a decode of `Text` in `F` into the tag `tokens::secret_t<Allocator>` returns:
 `secret_bytes<M>` when the text's size is static, else `basic_secret_byte_vector` of the tag's
 allocator.
*/
template <class F, class Text, class Allocator>
using secret_decode_result = table_result<true, true, static_decoded_bound<F, Text>(), Allocator>;

/** Whether `T` is a string or a vector of bytes, public or secret: a result that takes an
 * allocator. */
template <class T>
struct heap_result_type : std::false_type {};

/** A string of `char`, whatever its traits and allocator. */
template <class Traits, class Allocator>
struct heap_result_type<std::basic_string<char, Traits, Allocator>> : std::true_type {};

/** A vector of `std::uint8_t`, whatever its allocator. */
template <class Allocator>
struct heap_result_type<std::vector<std::uint8_t, Allocator>> : std::true_type {};

/** A secret string on the heap, whatever its allocator. */
template <class Allocator>
struct heap_result_type<basic_secret_string<Allocator>> : std::true_type {};

/** Secret bytes on the heap, whatever their allocator. */
template <class Allocator>
struct heap_result_type<basic_secret_byte_vector<Allocator>> : std::true_type {};

/** A byte result that lives on the heap, made with the caller's allocator or a default one. */
template <class T>
concept heap_result = heap_result_type<T>::value;

/** The `Target` an operation fills, made with the caller's allocator when there is one. */
template <class Target, class... Allocators>
[[nodiscard]] Target make_target(Allocators const&... allocator_values) {
    if constexpr (sizeof...(Allocators) == 0) {
        return Target{};
    } else {
        return Target(allocator_values...);
    }
}

/**
 Sizes `heap_value`, a heap result, to `element_count` elements for the conversion to write (a
 secret one by `resize_for_overwrite`, which wipes what it cuts), and returns them.
*/
template <class Heap>
[[nodiscard]] auto heap_elements(Heap& heap_value, std::size_t element_count) {
    if constexpr (requires { heap_value.resize_for_overwrite(element_count); }) {
        heap_value.resize_for_overwrite(element_count);
    } else {
        heap_value.resize(element_count);
    }
    return std::span{heap_value.data(), element_count};
}

/**
 Encodes into a `Result`, which `encode` picked for the pair (D9): the exact size is asked, the
 `Result` made to hold it (with the caller's allocator when there is one), and the format's own
 `encode` writes into it; its secret arithmetic when `Secret` and it has one (R7).

 @tparam Result `text<M>`, `bytes<M>`, `secret_text<M>`, `secret_bytes<M>`, or a heap result.
 @tparam Secret Whether the operation is secret.
 @tparam Allocators None, or the allocator a heap `Result` is made with.
*/
template <class Result, bool Secret, class F, class Input, class... Allocators>
[[nodiscard]] result<Result> encode_as(
    F const& format_value, Input const& input_value,
    Allocators const&... allocator_values) noexcept(is_fixed_result<Result> &&
                                                    encode_calls_are_noexcept<F, Input, Secret>()) {
    if (auto const configuration_error = configuration_fault_of(format_value)) {
        return *configuration_error;
    }
    if (auto const encode_error = encode_fault_of<Secret>(format_value, input_value)) {
        return *encode_error;
    }
    auto const input_view = [&] {
        if constexpr (value_encodable<Input, F>) {
            return std::span<std::uint8_t const>{};
        } else {
            return bounded_input_bytes(input_value);
        }
    }();
    std::size_t output_size = 0;
    if constexpr (value_encodable<Input, F>) {
        output_size = value_encoded_size<Secret>(format_value, input_value);
    } else {
        if (auto const size_fault = input_size_fault(format_value, input_view.size())) {
            return *size_fault;
        }
        output_size = codec_encoded_size<Secret>(format_value, input_view);
    }
    if (output_size == size_maximum) {
        return error::input_too_long;  // the sentinel: a link refused the size
    }
    if constexpr (is_fixed_result<Result>) {
        if (output_size > Result::capacity()) {
            return error::output_too_small;
        }
    }
    auto output_value = make_target<Result>(allocator_values...);
    auto const output_span = [&] {
        if constexpr (is_fixed_result<Result>) {
            return fixed_access::writable(output_value).first(output_size);
        } else {
            return heap_elements(output_value, output_size);
        }
    };
    result<std::size_t> written_size = std::size_t{0};
    if constexpr (value_encodable<Input, F>) {
        written_size = value_encode<Secret>(format_value, input_value, output_span());
    } else {
        written_size = codec_encode<Secret>(format_value, input_view, output_span());
    }
    if (!written_size) {
        return written_size.error();
    }
    // Read unchecked: the error was returned above.
    if constexpr (is_fixed_result<Result>) {
        fixed_access::resize(output_value, written_size.unsafe_value());
    } else {
        static_cast<void>(heap_elements(output_value, written_size.unsafe_value()));
    }
    return output_value;
}

/** Whether `T` is a `std::array` of `std::uint8_t`. */
template <class T>
inline constexpr bool is_byte_array = false;

/** An array of `N` bytes. */
template <std::size_t N>
inline constexpr bool is_byte_array<std::array<std::uint8_t, N>> = true;

/** Whether a decode of text into `Target`, a byte result, allocates nothing and cannot throw. */
template <class Target>
inline constexpr bool decode_is_fixed =
    is_fixed_result<Target> || fixed_target<Target> || is_byte_array<Target>;

/**
 Whether a typed decode of `Input` into `Value` in `F` cannot throw: a value codec's decode is
 `noexcept` as the value codec declares it for the view it is given, so that an allocating value
 codec's exception propagates (owner decision 24); a byte result is when it holds its bytes in
 place and the codec's functions are (ruling R3).
*/
template <class Value, class F, class Input>
constexpr bool typed_decode_is_noexcept() {
    constexpr bool secret = secret_operation_v<F, Value, void>;
    if constexpr (declaration_refuses<direction::decode, Value, F>) {
        // Refused in the body, its only error (design D10).
        return true;
    } else if constexpr (value_decodable<Value, F>) {
        using value_type = value_codec<F, Value>;
        if constexpr (value_type::output == output_kind::bytes && byte_input<Input>) {
            return value_decode_is_noexcept<secret, F, Value, input_view_t<Input>>();
        } else if constexpr (value_type::output == output_kind::text && text_input<Input>) {
            return value_decode_is_noexcept<secret, F, Value, text_view_t<Input>>();
        } else {
            return value_decode_is_noexcept<secret, F, Value, value_input_view<F, Value>>();
        }
    } else {
        return has_codec<F> && decode_is_fixed<Value> &&
               decode_calls_are_noexcept<F, Input, secret>();
    }
}

/** The whole storage of `target_value`, a byte result that holds its bytes in place. */
template <class Target>
[[nodiscard]] std::span<std::uint8_t> fixed_storage(Target& target_value) noexcept {
    if constexpr (is_fixed_result<Target>) {
        return fixed_access::writable(target_value);
    } else if constexpr (fixed_target<Target>) {
        return fixed_byte_storage<Target>::writable(target_value);
    } else {
        return std::span<std::uint8_t>{target_value};
    }
}

/**
 Decodes the text into a `Target` that holds the bytes: the exact size is asked, the `Target`
 made to hold it (or refused as too small, or of the wrong length), and the format's own `decode`
 writes into it; its secret arithmetic when `Secret` and it has one (R7). In a secret operation a
 `Target` in place is the core's temporary until it is moved into the result: a scope guard wipes
 it then, also when the decode fails.

 @tparam Target `bytes<N>` or `secret_bytes<N>` (up to `N` bytes), `std::array<std::uint8_t, N>`
 or a `fixed_target` (exactly its size), or a heap result.
 @tparam Secret Whether the operation is secret.
 @tparam Allocators None, or the allocator a heap `Target` is made with.
*/
template <class Target, bool Secret, class F, class Text, class... Allocators>
[[nodiscard]] result<Target> decode_as(
    F const& format_value, Text const& text_value,
    Allocators const&... allocator_values) noexcept(decode_is_fixed<Target> &&
                                                    decode_calls_are_noexcept<F, Text, Secret>()) {
    if (auto const configuration_error = configuration_fault_of(format_value)) {
        return *configuration_error;
    }
    auto const text_characters = bounded_text_view(text_value);
    if (auto const size_fault = text_size_fault(format_value, text_characters.size())) {
        return *size_fault;
    }
    result<std::size_t> const decoded_count =
        codec_decoded_size<Secret>(format_value, text_characters);
    if (!decoded_count) {
        return decoded_count.error();
    }
    // Read unchecked: the error was returned above.
    std::size_t const byte_count = decoded_count.unsafe_value();
    auto target_value = make_target<Target>(allocator_values...);
    // A heap secret result wipes its own buffers; a public operation wipes nothing.
    constexpr bool wipes_temporary = Secret && decode_is_fixed<Target>;
    [[maybe_unused]] temporary_wipe<wipes_temporary, std::uint8_t> const target_wipe([&] {
        if constexpr (wipes_temporary) {
            return fixed_storage(target_value);
        } else {
            return std::span<std::uint8_t>{};
        }
    }());
    std::span<std::uint8_t> output_span;
    if constexpr (is_fixed_result<Target>) {
        if (byte_count > Target::capacity()) {
            return error::output_too_small;
        }
        output_span = fixed_access::writable(target_value).first(byte_count);
    } else if constexpr (fixed_target<Target>) {
        if (byte_count != fixed_byte_storage<Target>::size) {
            return error::invalid_length;
        }
        output_span = fixed_byte_storage<Target>::writable(target_value);
    } else if constexpr (is_byte_array<Target>) {
        if (byte_count != std::tuple_size_v<Target>) {
            return error::invalid_length;
        }
        output_span = std::span<std::uint8_t>{target_value};
    } else {
        auto const heap_span = heap_elements(target_value, byte_count);
        // A char is written through an unsigned char, which may alias any object.
        output_span =
            std::span<std::uint8_t>{reinterpret_cast<std::uint8_t*>(heap_span.data()), byte_count};
    }
    result<std::size_t> const written_count =
        codec_decode<Secret>(format_value, text_characters, output_span);
    if (!written_count) {
        return written_count.error();
    }
    if constexpr (is_fixed_result<Target>) {
        fixed_access::resize(target_value, written_count.unsafe_value());
    } else if constexpr (!fixed_target<Target> && !is_byte_array<Target>) {
        static_cast<void>(heap_elements(target_value, written_count.unsafe_value()));
    }
    return target_value;
}

/** A pointer a token's `prepare` returned, as the bytes a value codec of bytes writes. */
template <class Pointer>
[[nodiscard]] std::uint8_t* as_byte_pointer(Pointer prepared) noexcept {
    if constexpr (std::same_as<Pointer, std::uint8_t*>) {
        return prepared;
    } else {
        // A one-byte element is written through an unsigned char, which may alias any object.
        return reinterpret_cast<std::uint8_t*>(prepared);
    }
}

/** A pointer a token's `prepare` returned, as the characters a value codec of text writes. */
template <class Pointer>
[[nodiscard]] char* as_char_pointer(Pointer prepared) noexcept {
    if constexpr (std::same_as<Pointer, char*>) {
        return prepared;
    } else {
        // A one-byte element is written through a char, which may alias any object.
        return reinterpret_cast<char*>(prepared);
    }
}

/**
 Encodes into `token_object`, a concrete token (B6): the checks of the input (the
 configuration's, the encode's, the size's), then the token's `capacity` against the exact size,
 then one `prepare` with that size, the format's `encode` into what it returned (its secret
 arithmetic when `Secret` and it has one, R7), and one `result`. A token is untouched when a check
 fails. When the conversion itself fails after `prepare` (a value codec's own error), a token of
 codecs' that appends is put back as it was and one that assigns has written into its scratch alone;
 a token of a program's own is left as `prepare` made it. A token of codecs' is cut to the count the
 format wrote, and in a secret operation wipes what it takes back.
*/
template <bool Secret, class Token, class F, class Input>
[[nodiscard]] result<typename Token::result_type> encode_to(
    F const& format_value, Input const& input_value,
    Token& token_object) noexcept(token_is_noexcept<Token> &&
                                  encode_calls_are_noexcept<F, Input, Secret>()) {
    if (auto const configuration_error = configuration_fault_of(format_value)) {
        return *configuration_error;
    }
    if (auto const encode_error = encode_fault_of<Secret>(format_value, input_value)) {
        return *encode_error;
    }
    constexpr bool from_value = value_encodable<Input, F>;
    auto const input_view = [&] {
        if constexpr (from_value) {
            return std::span<std::uint8_t const>{};
        } else {
            return bounded_input_bytes(input_value);
        }
    }();
    std::size_t output_size = 0;
    if constexpr (from_value) {
        output_size = value_encoded_size<Secret>(format_value, input_value);
    } else {
        if (auto const size_fault = input_size_fault(format_value, input_view.size())) {
            return *size_fault;
        }
        output_size = codec_encoded_size<Secret>(format_value, input_view);
    }
    if (output_size == size_maximum) {
        return error::input_too_long;  // the sentinel: a link refused the size
    }
    if constexpr (has_token_capacity<Token>) {
        if (output_size > Token::capacity) {
            return error::output_too_small;
        }
    }
    auto* const prepared = token_object.prepare(output_size);
    result<std::size_t> written_size = std::size_t{0};
    if constexpr (from_value) {
        if constexpr (value_codec<F, Input>::output == output_kind::bytes) {
            written_size = value_encode<Secret>(
                format_value, input_value,
                std::span<std::uint8_t>{as_byte_pointer(prepared), output_size});
        } else {
            written_size = value_encode<Secret>(
                format_value, input_value, std::span<char>{as_char_pointer(prepared), output_size});
        }
    } else {
        written_size =
            codec_encode<Secret>(format_value, input_view, std::span<char>{prepared, output_size});
    }
    if (!written_size) {
        if constexpr (abandonable_token<Token>) {
            token_object.abandon();
        }
        return written_size.error();
    }
    if constexpr (shrinkable_token<Token>) {
        token_object.shrink_to(written_size.unsafe_value());
    }
    return token_object.result();
}

/**
 Decodes into `token_object`, a concrete token (B6): the checks of the text, the whole text
 checked, then the token's `capacity` against the exact size, then one `prepare` with that size,
 the format's `decode` into what it returned (its secret arithmetic when `Secret` and it has one,
 R7), and one `result`. A token is untouched when a check fails.
*/
template <bool Secret, class Token, class F, class Text>
[[nodiscard]] result<typename Token::result_type> decode_to(
    F const& format_value, Text const& text_value,
    Token& token_object) noexcept(token_is_noexcept<Token> &&
                                  decode_calls_are_noexcept<F, Text, Secret>()) {
    if (auto const configuration_error = configuration_fault_of(format_value)) {
        return *configuration_error;
    }
    auto const text_characters = bounded_text_view(text_value);
    if (auto const size_fault = text_size_fault(format_value, text_characters.size())) {
        return *size_fault;
    }
    result<std::size_t> const decoded_count =
        codec_decoded_size<Secret>(format_value, text_characters);
    if (!decoded_count) {
        return decoded_count.error();
    }
    // Read unchecked: the error was returned above.
    std::size_t const byte_count = decoded_count.unsafe_value();
    if constexpr (has_token_capacity<Token>) {
        if (byte_count > Token::capacity) {
            return error::output_too_small;
        }
    }
    auto* const prepared = token_object.prepare(byte_count);
    result<std::size_t> const written_count =
        codec_decode<Secret>(format_value, text_characters,
                             std::span<std::uint8_t>{as_byte_pointer(prepared), byte_count});
    if (!written_count) {
        if constexpr (abandonable_token<Token>) {
            token_object.abandon();
        }
        return written_count.error();
    }
    if constexpr (shrinkable_token<Token>) {
        token_object.shrink_to(written_count.unsafe_value());
    }
    return token_object.result();
}

/**
 Converts by `convert`, which runs `encode_to` or `decode_to` into the token it is given, into
 `token_object`, the token of `assign_to`, through a scratch in place of `Bound` elements, wiped
 when `Secret`; the container gets the result only on success, by one copy.
*/
template <bool Secret, std::size_t Bound, class Container, bool Wiped, class Convert>
[[nodiscard]] result<Container&> assign_in_place(assigning_token<Container, Wiped>& token_object,
                                                 Convert convert) {
    in_place_scratch<typename Container::value_type, Bound, Secret> scratch;
    auto const written = convert(scratch);
    if (!written) {
        return written.error();
    }
    // Read unchecked: the error was returned above.
    return token_object.assign(written.unsafe_value());
}

/**
 Whether an operation into `assign_to` whose bound is `Bound` converts into a scratch in place: a
 bound known at compile time and at most `in_place_scratch_limit` (`std::dynamic_extent`, a bound
 not known, is `SIZE_MAX`, past it).
*/
template <std::size_t Bound>
inline constexpr bool assigns_in_place = Bound <= in_place_scratch_limit;

/**
 Encodes into `token`, as it was passed, a token or a tag of `codecs::tokens` the core turns into
 one (B6), under the guard of the public function that calls it; `assign_to` of a static bound of
 at most `in_place_scratch_limit` through a scratch in place.
*/
template <bool Secret, class F, class Input, class Token>
[[nodiscard]] auto encode_into(F const& format_value, Input const& input_value, Token& token) {
    auto&& concrete_token = detail::concrete_token<encodes_to_bytes<Input, F>(), Secret>(token);
    constexpr std::size_t bound = static_encoded_bound<F, Input>();
    if constexpr (is_assigning_token<std::remove_cvref_t<decltype(concrete_token)>> &&
                  assigns_in_place<bound>) {
        return assign_in_place<Secret, bound>(concrete_token, [&](auto& scratch) {
            return encode_to<Secret>(format_value, input_value, scratch);
        });
    } else {
        return encode_to<Secret>(format_value, input_value, concrete_token);
    }
}

/**
 Decodes into `token`, as it was passed, a byte token or a tag of `codecs::tokens` the core turns
 into one (B6), under the guard of the public function that calls it; `assign_to` of a text of a
 static size whose bound is at most `in_place_scratch_limit` through a scratch in place.
*/
template <bool Secret, class F, class Text, class Token>
[[nodiscard]] auto decode_into(F const& format_value, Text const& text_value, Token& token) {
    auto&& concrete_token = detail::concrete_token<true, Secret>(token);
    constexpr std::size_t bound = static_decoded_bound<F, Text>();
    if constexpr (is_assigning_token<std::remove_cvref_t<decltype(concrete_token)>> &&
                  assigns_in_place<bound>) {
        return assign_in_place<Secret, bound>(concrete_token, [&](auto& scratch) {
            return decode_to<Secret>(format_value, text_value, scratch);
        });
    } else {
        return decode_to<Secret>(format_value, text_value, concrete_token);
    }
}

/**
 Encodes `input_value`, a value of a value codec, into the caller's buffer: the exact size checked
 against the buffer's, then the value codec's `encode` into the first elements; its secret
 overloads when `Secret` and it has them (R7).
*/
template <bool Secret, class F, class Input, class Element>
[[nodiscard]] result<std::size_t> encode_value_into_buffer(
    F const& format_value, Input const& input_value,
    std::span<Element> output_buffer) noexcept(encode_calls_are_noexcept<F, Input, Secret>()) {
    if (auto const configuration_error = configuration_fault_of(format_value)) {
        return *configuration_error;
    }
    if (auto const encode_error = encode_fault_of<Secret>(format_value, input_value)) {
        return *encode_error;
    }
    std::size_t const output_size = value_encoded_size<Secret>(format_value, input_value);
    if (output_size == size_maximum) {
        return error::input_too_long;
    }
    if (output_buffer.size() < output_size) {
        return error::output_too_small;
    }
    return value_encode<Secret>(format_value, input_value, output_buffer.first(output_size));
}

/** Whether an ordinary value codec can append directly to this vector. */
template <class F, class Input, class Allocator>
concept supports_append =
    declaration_allows<direction::encode, F, Input> && value_encodable<Input, F> &&
    (value_codec<F, Input>::output == output_kind::bytes) &&
    (!secret_operation_v<F, Input, void>) &&
    requires(F const& format_value, Input const& input_value,
             std::vector<std::uint8_t, Allocator>& output) {
        {
            value_codec<F, Input>::encode_append(format_value, input_value, output)
        } -> std::same_as<result<std::size_t>>;
    };

/** Enter once and check both faults before constructing or changing a vector. */
template <class F, class Input>
[[nodiscard]] std::optional<error> enter_append(F const& format_value,
                                                Input const& input_value) noexcept {
    check_secret_value_overloads<F, Input>();
    check_value_bounds<F, Input>();
    detail::enter_operation(format_value);
    if (auto const fault = configuration_fault_of(format_value)) {
        return fault;
    }
    return encode_fault_of<false>(format_value, input_value);
}

/** Append the encoding and check the reported length against the vector's growth. */
template <class F, class Input, class Allocator>
[[nodiscard]] result<void> append_value(F const& format_value, Input const& input_value,
                                        std::vector<std::uint8_t, Allocator>& output) {
    auto const prefix = output.size();
    auto const written = value_codec<F, Input>::encode_append(format_value, input_value, output);
    if (!written) {
        return written.error();
    }
    if (output.size() - prefix != written.unsafe_value()) {
        return error::invalid_length;
    }
    return {};
}

/** Whether an encode of `Input` in `F` into `Token`, as it was passed, cannot throw. */
template <class F, class Input, class Token>
constexpr bool encode_token_is_noexcept() {
    using tag_type = std::remove_cvref_t<Token>;
    if constexpr (std::same_as<tag_type, tokens::automatic>) {
        return is_fixed_result<default_encode_result<F, Input>> &&
               encode_calls_are_noexcept<F, Input, secret_operation_v<F, Input, void>>();
    } else if constexpr (is_secret_tag<tag_type>) {
        return is_fixed_result<secret_encode_result<F, Input, decltype(tag_type::allocator)>> &&
               encode_calls_are_noexcept<F, Input, true>();
    } else {
        return token_is_noexcept<concrete_token_t<encodes_to_bytes<Input, F>(),
                                                  secret_operation_v<F, Input, Token>, Token>> &&
               encode_calls_are_noexcept<F, Input, secret_operation_v<F, Input, Token>>();
    }
}

/** Whether a decode in `F` into `Token`, as it was passed, cannot throw. */
template <class F, class Text, class Token>
constexpr bool decode_token_is_noexcept() {
    using tag_type = std::remove_cvref_t<Token>;
    if constexpr (std::same_as<tag_type, tokens::automatic>) {
        return is_fixed_result<default_decode_result<F, Text>> &&
               decode_calls_are_noexcept<F, Text, false>();
    } else if constexpr (is_secret_tag<tag_type>) {
        return is_fixed_result<secret_decode_result<F, Text, decltype(tag_type::allocator)>> &&
               decode_calls_are_noexcept<F, Text, true>();
    } else {
        return token_is_noexcept<
                   concrete_token_t<true, secret_operation_v<F, decoded_bytes, Token>, Token>> &&
               decode_calls_are_noexcept<F, Text, secret_operation_v<F, decoded_bytes, Token>>();
    }
}

}  // namespace detail

/**
 Encodes a value into a new byte vector in one pass.

 The call checks the format before reserving any space and skips the exact size pass.
 The vector can grow beyond the initial capacity. Allocation exceptions propagate.
 Secret operations cannot use this overload.

 @tparam F The format's type.
 @tparam Input The value whose byte codec provides `encode_append`.
 @tparam Allocator The allocator to rebind to bytes.
 @param format_value The format.
 @param input_value The value to encode.
 @param policy The allocation policy from `tokens::dynamic` or `tokens::reserve`.
 @return A byte vector or the encoding error.
*/
template <format F, class Input, class Allocator>
    requires detail::supports_append<F, Input,
                                     typename tokens::dynamic_t<Allocator>::byte_allocator>
[[nodiscard]] auto encode(F const& format_value, Input const& input_value,
                          tokens::dynamic_t<Allocator> const& policy)
    -> result<std::vector<std::uint8_t, typename tokens::dynamic_t<Allocator>::byte_allocator>> {
    if (auto const fault = detail::enter_append(format_value, input_value)) {
        return *fault;
    }
    using byte_allocator = tokens::dynamic_t<Allocator>::byte_allocator;
    auto output = std::vector<std::uint8_t, byte_allocator>(byte_allocator(policy.allocator));
    if (policy.initial_capacity > output.max_size()) {
        return error::input_too_long;
    }
    output.reserve(policy.initial_capacity);
    auto const appended = detail::append_value(format_value, input_value, output);
    if (!appended) {
        return appended.error();
    }
    return output;
}

/**
 Appends one value directly to the vector borrowed by `policy`.

 The prefix is preserved on errors and exceptions. The vector may reallocate, even
 on failure. Secret operations cannot use this overload.

 @tparam F The format's type.
 @tparam Input The value type whose byte codec provides `encode_append`.
 @tparam Allocator The vector's allocator.
 @param format_value The format.
 @param input_value The value to encode, disjoint from the vector.
 @param policy The destination chosen by `tokens::reuse`.
 @return The vector by reference or the encoding error.
*/
template <format F, class Input, class Allocator>
    requires detail::supports_append<F, Input, Allocator>
[[nodiscard]] result<std::vector<std::uint8_t, Allocator>&> encode(
    F const& format_value, Input const& input_value, tokens::reuse_t<Allocator> policy) {
    if (auto const fault = detail::enter_append(format_value, input_value)) {
        return *fault;
    }
    auto& target = policy.target;
    auto const previous_size = target.size();
    boost::scope::scope_exit rollback([&] noexcept {
        while (target.size() > previous_size) {
            target.pop_back();
        }
    });
    auto const appended = detail::append_value(format_value, input_value, target);
    if (!appended) {
        return appended.error();
    }
    rollback.set_active(false);
    return target;
}

/**
 Encodes `input_value` in `format_value` and returns the encoding, with the default result (D9):
 `text<M>` (or `bytes<M>` for a value codec of bytes) when the input's size is known at compile
 time or the value codec states `max_encoded_size`, `M` being the format's bound, and
 `std::string` (or `std::vector<std::uint8_t>`) otherwise.

 A secret operation (D10: the input's `is_secret_v`, or the value codec's `secret`) gives the
 secret column instead, `secret_text<M>` (or `secret_bytes<M>`) and `secret_string` (or
 `secret_byte_vector`), holds secure's timing guard for its duration and runs the format's secret
 arithmetic where it has one.

 It is `noexcept` exactly when the result is held in place, which allocates nothing. A fault of
 the format's configuration is returned first (its codec's `configuration_fault`), then a fault of
 the encode (its codec's `encode_fault`: bech32's missing human-readable part, the armor's missing
 label), whatever the input's size, before any result is made; an input whose encoding does not
 fit in `std::size_t` is @ref error::input_too_long, before it is read. A value
 codec of `F` and `Input` is used when it encodes, else `codec<F>`. A pair that is not
 @ref encodable stops the build with a message that the format does not convert this type; a pair
 of a type that declares its formats (@ref value_formats) is taken by the overload that refuses it
 by its declaration.

 @tparam F The format's type.
 @tparam Input The input's type: a byte input, or a value of a value codec.
 @param format_value The format.
 @param input_value The bytes, or the value, to encode.
 @return The encoding, or the error.
*/
template <format F, class Input>
    requires(!detail::declaration_refuses<direction::encode, Input, F>)
[[nodiscard]] auto encode(F const& format_value, Input const& input_value) noexcept(
    detail::is_fixed_result<detail::default_encode_result<F, Input>> &&
    detail::encode_calls_are_noexcept<F, Input, detail::secret_operation_v<F, Input, void>>()) {
    detail::enter_operation(format_value);
    using result_type = detail::default_encode_result<F, Input>;
    if constexpr (!encodable<Input, F>) {
        detail::refuse_conversion<direction::encode, Input, F>();
        return result<std::string>{std::string{}};
    } else if constexpr (detail::secret_operation_v<F, Input, void>) {
        secure::timing_guard const timing_scope{true};
        return detail::encode_as<result_type, true>(format_value, input_value);
    } else {
        return detail::encode_as<result_type, false>(format_value, input_value);
    }
}

/**
 Refuses the encode of `Input`, a type that declares its formats, in a format whose pair does not
 convert by that declaration (@ref value_formats).

 The build stops with design D10's one error, the declaration's reason, else the list's
 assertion, else the assertion that no value codec of the pair encodes it. Its declaration and
 exception specification are well-formed, so that the refusal is the build's only error.

 @tparam F The format's type.
 @tparam Input The value's type.
 @return Never used: the build stops.
*/
template <format F, class Input>
    requires detail::declaration_refuses<direction::encode, Input, F>
[[nodiscard]] result<std::string> encode(F const& /*format_value*/,
                                         Input const& /*input_value*/) noexcept {
    detail::refuse_conversion<direction::encode, Input, F>();
    // Unreachable once the refusal stops the build: an error, never a value.
    return result<std::string>{make_error_code(error::invalid_length)};
}

/**
 Encodes `input_value`, a value of a value codec of bytes, in `format_value` into the caller's
 buffer, allocating nothing.

 The format's configuration and encoding checks run first. A size of `SIZE_MAX` reports
 @ref error::input_too_long before checking the capacity of `output_buffer`. A smaller size
 that exceeds the capacity reports @ref error::output_too_small. Neither refusal calls the
 value codec's writer or changes the buffer. The bytes are then written at the start of
 `output_buffer`, whose other bytes are unchanged. The errors the value codec returns reach the
 caller unchanged. A secret value (`is_secret_v`, or the value codec's `secret`) holds secure's
 timing guard while the value codec runs, which runs its overloads that take `detail::secret_tag`
 first where it has them (R7). A type that declares its formats (@ref value_formats) is taken
 whatever its pair, and a pair that does not convert by its declaration stops the build with
 design D10's one error, never with no matching function.

 @tparam F The format's type.
 @tparam Input The value's type, one `value_codec<F, Input>` encodes into bytes.
 @param format_value The format.
 @param input_value The value to encode.
 @param output_buffer The buffer the bytes are written to.
 @return The number of bytes written, or the error.
*/
template <format F, class Input>
    requires((detail::value_encodable<Input, F> &&
              value_codec<F, Input>::output == output_kind::bytes) ||
             detail::declaration_refuses<direction::encode, Input, F>)
[[nodiscard]] result<std::size_t> encode(
    F const& format_value, Input const& input_value,
    std::span<std::uint8_t> output_buffer) noexcept(detail::encode_form_is_noexcept<F, Input>()) {
    detail::enter_operation(format_value);
    if constexpr (detail::declaration_refuses<direction::encode, Input, F>) {
        detail::refuse_conversion<direction::encode, Input, F>();
        // Unreachable once the refusal stops the build: an error, never a size written.
        return error::invalid_length;
    } else if constexpr (detail::secret_operation_v<F, Input, void>) {
        secure::timing_guard const timing_scope{true};
        return detail::encode_value_into_buffer<true>(format_value, input_value, output_buffer);
    } else {
        return detail::encode_value_into_buffer<false>(format_value, input_value, output_buffer);
    }
}

/**
 Encodes `input_value`, a value of a value codec of text, in `format_value` into the caller's
 buffer, allocating nothing.

 The format's configuration and encoding checks run first. A size of `SIZE_MAX` reports
 @ref error::input_too_long before checking the capacity of `output_buffer`. A smaller size
 that exceeds the capacity reports @ref error::output_too_small. Neither refusal calls the
 value codec's writer or changes the buffer. The text is then written at the start of
 `output_buffer`, whose other characters are unchanged. The errors the value codec returns reach
 the caller unchanged. A secret value (`is_secret_v`, or the value codec's `secret`) holds
 secure's timing guard while the value codec runs, which runs its overloads that take
 `detail::secret_tag` first where it has them (R7). A type that declares its formats
 (@ref value_formats) is taken whatever its pair, and a pair that does not convert by its
 declaration stops the build with design D10's one error, never with no matching function.

 @tparam F The format's type.
 @tparam Input The value's type, one `value_codec<F, Input>` encodes into text.
 @param format_value The format.
 @param input_value The value to encode.
 @param output_buffer The buffer the text is written to.
 @return The number of characters written, or the error.
*/
template <format F, class Input>
    requires((detail::value_encodable<Input, F> &&
              value_codec<F, Input>::output == output_kind::text) ||
             detail::declaration_refuses<direction::encode, Input, F>)
[[nodiscard]] result<std::size_t> encode(
    F const& format_value, Input const& input_value,
    std::span<char> output_buffer) noexcept(detail::encode_form_is_noexcept<F, Input>()) {
    detail::enter_operation(format_value);
    if constexpr (detail::declaration_refuses<direction::encode, Input, F>) {
        detail::refuse_conversion<direction::encode, Input, F>();
        // Unreachable once the refusal stops the build: an error, never a size written.
        return error::invalid_length;
    } else if constexpr (detail::secret_operation_v<F, Input, void>) {
        secure::timing_guard const timing_scope{true};
        return detail::encode_value_into_buffer<true>(format_value, input_value, output_buffer);
    } else {
        return detail::encode_value_into_buffer<false>(format_value, input_value, output_buffer);
    }
}

/**
 Decodes `text_value` in `format_value` and returns the bytes, with the default result (D9):
 `bytes<M>` when the text's size is known at compile time (`text<N>`, a `std::array<char, N>`),
 `M` being the format's bound, and `std::vector<std::uint8_t>` otherwise.

 It is `noexcept` exactly when the result is a `bytes`, which allocates nothing. A fault of the
 format's configuration is returned first (its codec's `configuration_fault`); a text whose bytes
 do not fit in `std::size_t` is @ref error::input_too_long, before it is read; the whole text is
 then checked, and its data error with the lowest value of @ref error is returned. A format with
 no `codec` specialization stops the build with a message that the format does not convert bytes
 (named `webcpp::codecs::detail::decoded_bytes`).

 @tparam F The format's type.
 @tparam Text The text's type: anything a `std::string_view` is made from, or a contiguous
 sized range of `char`.
 @param format_value The format.
 @param text_value The text to decode; a string literal is read up to its terminating zero.
 @return The bytes, or the error.
*/
template <format F, detail::text_input Text>
[[nodiscard]] auto decode(F const& format_value, Text const& text_value) noexcept(
    detail::is_fixed_result<detail::default_decode_result<F, Text>> &&
    detail::decode_calls_are_noexcept<F, Text, false>()) {
    detail::enter_operation(format_value);
    if constexpr (detail::has_codec<F>) {
        return detail::decode_as<detail::default_decode_result<F, Text>, false>(format_value,
                                                                                text_value);
    } else {
        detail::refuse<detail::decoded_bytes, F>();
        return result<std::vector<std::uint8_t>>{std::vector<std::uint8_t>{}};
    }
}

/**
 Encodes `input_value` in `format_value` into `token`, which says where the result goes and what
 it is.

 `token` is one of the tags of `codecs::tokens` (`automatic`, which is the default result of the
 form without a token; `return_string` and `return_string(allocator)`, a string; `append_to` and
 `assign_to` of a string, which return the string by reference; `fixed<N>`, a `text<N>`, or a
 `bytes<N>` for a value codec of bytes; `secret` and `secret(allocator)`, D9's secret column, in
 place when the bound is known at compile time and on the heap of the allocator otherwise) or an
 object of the token contract of Boost.URL's string tokens, used as given. The result is
 `result<typename Token::result_type>`. The order is that of the buffer form's: a fault of the
 format's configuration first, then a fault of the encode (its codec's `encode_fault`: bech32's
 missing human-readable part, a text past its longest, a word above 31; the armor's missing label),
 whatever the input's size, then every other check of the input (an input whose encoding does not
 fit in `std::size_t` is @ref error::input_too_long), then the token's `capacity` against the
 exact size
 (@ref error::output_too_small), then one `prepare` with the exact size, the conversion, one
 `result`. A token is untouched when a check fails, and a token of codecs' also when the
 conversion fails after `prepare` (an error of a value codec's own): `append_to` is put back as it
 was, and `assign_to` converts into a scratch (in place when the bound is known at compile time
 and at most 4096 elements, else of the container's allocator) and copies it into the container
 only on success; a token of a program's own is left as `prepare` made it. A token of codecs'
 holds what the format wrote. The forms that allocate are not `noexcept` (an allocator's exception
 propagates, owner decision 24); `fixed<N>` is, and `secret` when its result is in place. The
 operation is secret (D10) when the input's `is_secret_v`, the value codec's `secret` or the
 token's `secret` says so: it then holds secure's timing guard and runs the format's secret
 arithmetic where it has one, and the result is the token's (a secret input into `return_string`
 gives a `std::string`, as the caller asked); a token of codecs' then wipes, by
 `secure::erase_secret`, what the caller does not get (what it wrote when the conversion fails,
 the tail it cuts, its own copy, `assign_to`'s scratch). A pair that is not @ref encodable stops
 the build with a message that the format does not convert this type, and a token that does not
 take the pair's encoding (`append_to` of a vector for a text output) with one that names the
 token's type. A pair of a type that declares its formats (@ref value_formats) and does not
 convert by that declaration is taken by the overload that refuses it by its declaration.

 @tparam F The format's type.
 @tparam Input The input's type: a byte input, or a value of a value codec.
 @tparam Token A tag of `codecs::tokens`, or a text token (a byte token for a value codec).
 @param format_value The format.
 @param input_value The bytes, or the value, to encode.
 @param token The token.
 @return The token's result, or the error.
*/
template <format F, class Input, class Token>
    requires(detail::token_argument<Token> &&
             !detail::declaration_refuses<direction::encode, Input, F>)
[[nodiscard]] auto encode(F const& format_value, Input const& input_value, Token&& token) noexcept(
    detail::encode_token_is_noexcept<F, Input, Token>()) {
    if constexpr (!std::same_as<std::remove_cvref_t<Token>, tokens::automatic>) {
        detail::enter_operation(format_value);
    }
    using tag_type = std::remove_cvref_t<Token>;
    if constexpr (std::same_as<tag_type, tokens::automatic>) {
        return webcpp::codecs::encode(format_value, input_value);
    } else if constexpr (!encodable<Input, F>) {
        detail::refuse_conversion<direction::encode, Input, F>();
        return result<std::string>{std::string{}};
    } else if constexpr (detail::is_secret_tag<tag_type>) {
        using result_type = detail::secret_encode_result<F, Input, decltype(tag_type::allocator)>;
        secure::timing_guard const timing_scope{true};
        if constexpr (detail::is_fixed_result<result_type>) {
            return detail::encode_as<result_type, true>(format_value, input_value);
        } else {
            return detail::encode_as<result_type, true>(
                format_value, input_value, typename result_type::allocator_type(token.allocator));
        }
    } else {
        constexpr bool to_bytes = detail::encodes_to_bytes<Input, F>();
        constexpr bool secret = detail::secret_operation_v<F, Input, Token>;
        using concrete_type = detail::concrete_token_t<to_bytes, secret, Token>;
        if constexpr (!(detail::value_encodable<Input, F> ? detail::byte_token<concrete_type>
                                                          : detail::text_token<concrete_type>)) {
            detail::refuse_token<tag_type, F>();
            return result<std::string>{std::string{}};
        } else if constexpr (secret) {
            secure::timing_guard const timing_scope{true};
            return detail::encode_into<true>(format_value, input_value, token);
        } else {
            return detail::encode_into<false>(format_value, input_value, token);
        }
    }
}

/**
 Refuses the encode into a token of `Input`, a type that declares its formats (@ref value_formats),
 in a format whose pair does not convert by that declaration, as the form without a token does:
 design D10's one error, whatever the token.

 @tparam F The format's type.
 @tparam Input The value's type.
 @tparam Token A tag of `codecs::tokens`, or a token.
 @return Never used: the build stops.
*/
template <format F, class Input, class Token>
    requires(detail::token_argument<Token> &&
             detail::declaration_refuses<direction::encode, Input, F>)
[[nodiscard]] result<std::string> encode(F const& /*format_value*/, Input const& /*input_value*/,
                                         Token&& /*token*/) noexcept {
    detail::refuse_conversion<direction::encode, Input, F>();
    // Unreachable once the refusal stops the build: an error, never a value.
    return result<std::string>{make_error_code(error::invalid_length)};
}

/**
 Decodes `text_value` in `format_value` into `token`, which says where the bytes go and what they
 are.

 `token` is one of the tags of `codecs::tokens` (`automatic`, the default result of the form
 without a token; `return_string` and `return_string(allocator)`, the bytes as a string;
 `append_to` and `assign_to` of a string or a vector of `std::uint8_t`, which return the container
 by reference; `fixed<N>`, a `bytes<N>`; `secret` and `secret(allocator)`, `secret_bytes<M>` for a
 text of a size known at compile time and `basic_secret_byte_vector` of the allocator otherwise)
 or an object of the token contract (a byte token), used as given. The result is `result<typename
 Token::result_type>`. The order is that of the buffer form's: a fault of the format's
 configuration first, a text whose bytes do not fit in `std::size_t` is
 @ref error::input_too_long, the whole text is checked and its data error with the
 lowest value of @ref error returned, then the token's `capacity` against the exact size (@ref
 error::output_too_small), then one `prepare` with the exact size, the conversion, one `result`. A
 token is untouched when a check fails, and a token of codecs' also when the conversion fails after
 `prepare` (see `encode`). The forms that allocate are not `noexcept`; `fixed<N>` is, and `secret`
 when its result is in place. A decode is secret (D10) through its token alone (`secret`, or a token
 whose `secret` is true): it then holds secure's timing guard and runs the format's secret
 arithmetic where it has one. A format with no `codec` specialization stops the build with a message
 that the format does not convert bytes (named `webcpp::codecs::detail::decoded_bytes`), and a token
 that is not a byte token with one that names the token's type.

 @tparam F The format's type.
 @tparam Text The text's type: anything a `std::string_view` is made from, or a contiguous
 sized range of `char`.
 @tparam Token A tag of `codecs::tokens`, or a byte token.
 @param format_value The format.
 @param text_value The text to decode; a string literal is read up to its terminating zero.
 @param token The token.
 @return The token's result, or the error.
*/
template <format F, detail::text_input Text, class Token>
    requires detail::token_argument<Token>
[[nodiscard]] auto decode(F const& format_value, Text const& text_value, Token&& token) noexcept(
    detail::decode_token_is_noexcept<F, Text, Token>()) {
    if constexpr (!std::same_as<std::remove_cvref_t<Token>, tokens::automatic>) {
        detail::enter_operation(format_value);
    }
    using tag_type = std::remove_cvref_t<Token>;
    if constexpr (!detail::has_codec<F>) {
        detail::refuse<detail::decoded_bytes, F>();
        return result<std::vector<std::uint8_t>>{std::vector<std::uint8_t>{}};
    } else if constexpr (std::same_as<tag_type, tokens::automatic>) {
        return decode(format_value, text_value);
    } else if constexpr (detail::is_secret_tag<tag_type>) {
        using result_type = detail::secret_decode_result<F, Text, decltype(tag_type::allocator)>;
        secure::timing_guard const timing_scope{true};
        if constexpr (detail::is_fixed_result<result_type>) {
            return detail::decode_as<result_type, true>(format_value, text_value);
        } else {
            return detail::decode_as<result_type, true>(
                format_value, text_value, typename result_type::allocator_type(token.allocator));
        }
    } else if constexpr (!detail::byte_token<detail::concrete_token_t<
                             true, detail::secret_operation_v<F, detail::decoded_bytes, Token>,
                             Token>>) {
        detail::refuse_token<tag_type, F>();
        return result<std::vector<std::uint8_t>>{std::vector<std::uint8_t>{}};
    } else if constexpr (detail::secret_operation_v<F, detail::decoded_bytes, Token>) {
        secure::timing_guard const timing_scope{true};
        return detail::decode_into<true>(format_value, text_value, token);
    } else {
        return detail::decode_into<false>(format_value, text_value, token);
    }
}

/**
 Decodes `input_value` in `format_value` into a `Value`, the type the caller names.

 `Value` is a type a value codec of `F` decodes (read from a byte input for a value codec of
 bytes, a text input for one of text; its errors reach the caller unchanged), or a byte result of
 a format with a `codec`: a `std::array<std::uint8_t, N>`, which takes exactly `N` bytes, or a
 type of `fixed_byte_storage`, which takes exactly its size (@ref error::invalid_length
 otherwise), `secure::secret<N>` among them; a `bytes<N>` or a `secret_bytes<N>`, which take up
 to `N` bytes (@ref error::output_too_small otherwise); a `std::string`, a
 `std::vector<std::uint8_t>`, a `basic_secret_string` or a `basic_secret_byte_vector`, which take
 the heap. A fault of the format's configuration is returned first, before any data, in every
 case (its codec's `configuration_fault`, or a chain's links'). A value codec that states
 `max_decode_input_size` then refuses a longer input with @ref error::input_too_long before it is
 called, whatever the input's type, public or secret (owner decision 29); an input whose size is
 known at compile time and at most the bound skips the check. It is `noexcept` for the fixed
 byte results, and for a value codec as the value codec's `decode` is declared; the heap types
 allocate and are not. The operation is secret (D10) when
 `Value`'s `is_secret_v` or the value codec's `secret` says so: it then holds secure's timing
 guard, runs the format's secret arithmetic where it has one, and wipes the temporary it decodes
 into before it returns, by `secure::erase_secret`. A pair `F` does not convert stops the build with
 a message that the format does not convert this type; for a `Value` that declares its formats
 (@ref value_formats), with design D10's one error, the declaration's reason, else the list's
 assertion, else the assertion that no value codec of the pair decodes it. An input the pair does
 not read stops it with one that names the input's type: a value codec of bytes given what is no
 byte input says that it decodes from bytes, one of text given what is no text that it decodes
 from text (ruling R25), and a decode into bytes given what is no text that the format does not
 convert it.

 @tparam Value The type to decode into.
 @tparam F The format's type.
 @tparam Input The input's type.
 @param format_value The format.
 @param input_value The text, or the bytes of a value codec of bytes, to decode.
 @return The value, or the error.
*/
template <class Value, class F, class Input>
    requires detail::accepts_input_extent<F, Input, Value>
[[nodiscard]] result<Value> decode(F const& format_value, Input const& input_value) noexcept(
    detail::typed_decode_is_noexcept<Value, F, Input>()) {
    detail::enter_operation(format_value);
    constexpr bool secret = detail::secret_operation_v<F, Value, void>;
    if constexpr (detail::value_decodable<Value, F> &&
                  !detail::declaration_refuses<direction::decode, Value, F>) {
        using value_type = value_codec<F, Value>;
        if (auto const configuration_error = detail::configuration_fault_of(format_value)) {
            return make_error_code(*configuration_error);
        }
        if constexpr (value_type::output == output_kind::bytes && detail::byte_input<Input>) {
            if constexpr (secret) {
                secure::timing_guard const timing_scope{true};
                return detail::value_decode<true, Value>(format_value,
                                                         detail::bounded_input_bytes(input_value));
            } else {
                return detail::value_decode<false, Value>(format_value,
                                                          detail::bounded_input_bytes(input_value));
            }
        } else if constexpr (value_type::output == output_kind::text && detail::text_input<Input>) {
            if constexpr (secret) {
                secure::timing_guard const timing_scope{true};
                return detail::value_decode<true, Value>(format_value,
                                                         detail::bounded_text_view(input_value));
            } else {
                return detail::value_decode<false, Value>(format_value,
                                                          detail::bounded_text_view(input_value));
            }
        } else {
            // The pair converts; this input is not what the value codec reads (ruling R25).
            detail::refuse_input<Input, F, value_type::output>();
            return make_error_code(error::invalid_length);
        }
    } else if constexpr (detail::byte_result<Value> && detail::has_codec<F> &&
                         !detail::value_decodable<Value, F>) {
        if constexpr (!detail::text_input<Input>) {
            // The pair converts; this input is not a text.
            detail::refuse<Input, F>();
            return make_error_code(error::invalid_length);
        } else if constexpr (secret) {
            secure::timing_guard const timing_scope{true};
            return detail::decode_as<Value, true>(format_value, input_value);
        } else {
            return detail::decode_as<Value, false>(format_value, input_value);
        }
    } else {
        // A pair that does not convert: a declared type's by its declaration (design D10).
        detail::refuse_conversion<direction::decode, Value, F>();
        return make_error_code(error::invalid_length);
    }
}

/**
 Decodes `input_value` in `format_value` into a `Value`, a string or a vector of `std::uint8_t`,
 public or secret, that is made with `allocator_value`, as a standard container constructed with
 it is (`decode<std::pmr::vector<std::uint8_t>>(format, text, allocator)`); the form without an
 allocator makes a default-constructed one, so `decode<std::pmr::vector<std::uint8_t>>` uses the
 default memory resource.

 The order and the errors are those of the typed decode without an allocator, and a secret `Value`
 (`basic_secret_byte_vector`, `basic_secret_string`) makes the operation secret as there. It
 allocates, and is not `noexcept`: the allocator's exception propagates (owner decision 24). A
 `Value` that is not a string or a vector of bytes, or that `allocator_value` does not construct,
 stops the build with a message that only those take an allocator that constructs them, a format
 with no `codec` with one that the format does not convert bytes, and an input that is not a text
 with one that names the input's type.

 @tparam Value The string or vector to decode into.
 @tparam F The format's type.
 @tparam Input The text's type.
 @tparam Allocator The allocator's type, one `Value` is constructed from.
 @param format_value The format.
 @param input_value The text to decode.
 @param allocator_value The allocator the result is made with.
 @return The value, or the error.
*/
template <class Value, class F, class Input, class Allocator>
[[nodiscard]] result<Value> decode(F const& format_value, Input const& input_value,
                                   Allocator const& allocator_value) {
    detail::enter_operation(format_value);
    if constexpr (!detail::has_codec<F>) {
        detail::refuse<detail::decoded_bytes, F>();
        return make_error_code(error::invalid_length);
    } else if constexpr (detail::heap_result<Value> &&
                         std::constructible_from<Value, Allocator const&>) {
        if constexpr (!detail::text_input<Input>) {
            detail::refuse<Input, F>();
            return make_error_code(error::invalid_length);
        } else if constexpr (detail::secret_operation_v<F, Value, void>) {
            secure::timing_guard const timing_scope{true};
            return detail::decode_as<Value, true>(format_value, input_value, allocator_value);
        } else {
            return detail::decode_as<Value, false>(format_value, input_value, allocator_value);
        }
    } else {
        detail::refuse_allocator<Value, Allocator>();
        return make_error_code(error::invalid_length);
    }
}

/**
 Decode a complete input directly into an existing value.

 The format must satisfy @ref format. The value codec opts in with a matching `decode_into`
 operation. An owning `decode` is optional.
 A format excluded by @ref value_formats in the decode direction is ineligible, even for a byte
 result. The destination need not be default constructible, assignable or movable. Codecs does
 not construct an intermediate value. A configuration fault or input bound refusal leaves
 the destination unchanged. Once the value codec starts, a failure can leave
 partial output. The destination remains valid for destruction or reuse. There
 is no rollback. Allocator exceptions propagate as declared by the value codec.

 @tparam F The format's type.
 @tparam Input The type of the bytes or text.
 @tparam Value The mutable application type.
 @param format_value The format and its options.
 @param input_value One complete encoded value, disjoint from the destination.
 @param destination The object to populate, keeping its allocator.
 @return Success or the first error.
*/
template <class F, class Input, class Value>
    requires detail::accepts_destination<F, Input, Value>
[[nodiscard]] result<void>
decode_into(F const& format_value, Input const& input_value, Value& destination) noexcept(
    noexcept(value_codec<F, Value>::decode_into(format_value, detail::value_input_view<F, Value>{},
                                                destination))) {
    detail::enter_operation(format_value);
    if (auto const fault = detail::configuration_fault_of(format_value)) {
        return make_error_code(*fault);
    }
    auto const view = [&] {
        if constexpr (value_codec<F, Value>::output == output_kind::bytes) {
            return detail::bounded_input_bytes(input_value);
        } else {
            return detail::bounded_text_view(input_value);
        }
    }();
    if (detail::exceeds_decode_bound<F, Value>(view)) {
        return make_error_code(error::input_too_long);
    }
    return value_codec<F, Value>::decode_into(format_value, view, destination);
}

}  // namespace webcpp::codecs

#endif  // WEBCPP_CODECS_DETAIL_CORE_OPERATIONS_HPP
