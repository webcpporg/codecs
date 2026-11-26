// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

/**
 The operations of webcpp::codecs that return their result: `encode` and `decode` with the default
 result, the typed `decode` into the type the caller names, and the buffer forms of `encode` for a
 value codec.
*/
#ifndef WEBCPP_CODECS_DETAIL_CORE_OPERATIONS_HPP
#define WEBCPP_CODECS_DETAIL_CORE_OPERATIONS_HPP

#include <webcpp/codecs/config.hpp>

#include <webcpp/codecs/detail/core/contract.hpp>
#include <webcpp/codecs/detail/core/error.hpp>
#include <webcpp/codecs/detail/core/results.hpp>
#include <webcpp/codecs/detail/core/sizes.hpp>
#include <webcpp/codecs/detail/core/tokens.hpp>

#include <array>
#include <concepts>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <span>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <vector>

namespace webcpp::codecs {

namespace detail {

/** Whether `T` is `text<N>` or `bytes<N>`: a result that holds its elements in place. */
template <class T>
inline constexpr bool is_fixed_result = fixed_result_type<T>::value;

/** Whether `Codec`, a value codec, states `max_encoded_size`: its result is a fixed one. */
template <class Codec>
concept has_encoded_bound = requires {
    { Codec::max_encoded_size } -> std::convertible_to<std::size_t>;
};

/**
 The type `encode` returns, without a token, for `Input` in `F` (D9): `text<M>` or `bytes<M>`
 when the size is known at compile time, `std::string` or `std::vector<std::uint8_t>` otherwise.
 A pair that is not `encodable` gets `std::string`, which its refusal never returns.
*/
template <class F, class Input>
constexpr auto default_encode_type() noexcept {
    if constexpr (value_encodable<Input, F>) {
        using value_type = value_codec<F, std::remove_cvref_t<Input>>;
        constexpr bool writes_bytes = value_type::output == output_kind::bytes;
        if constexpr (has_encoded_bound<value_type>) {
            constexpr std::size_t bound = value_type::max_encoded_size;
            if constexpr (writes_bytes) {
                return std::type_identity<bytes<bound>>{};
            } else {
                return std::type_identity<text<bound>>{};
            }
        } else if constexpr (writes_bytes) {
            return std::type_identity<std::vector<std::uint8_t>>{};
        } else {
            return std::type_identity<std::string>{};
        }
    } else if constexpr (byte_input<Input> && has_codec<F> &&
                         static_input_size_v<Input> != std::dynamic_extent) {
        constexpr std::size_t bound = codec<F>::max_encoded_size(static_input_size_v<Input>);
        // A bound that saturates is no size to hold in place: the run-time path refuses the input.
        if constexpr (bound != std::numeric_limits<std::size_t>::max()) {
            return std::type_identity<text<bound>>{};
        } else {
            return std::type_identity<std::string>{};
        }
    } else {
        return std::type_identity<std::string>{};
    }
}

/** The type `encode` returns for `Input` in `F`, without a token. */
template <class F, class Input>
using default_encode_result = decltype(default_encode_type<F, Input>())::type;

/**
 The type `decode` returns, without a token, for the text `Text` in `F` (D9): `bytes<M>` when the
 text's size is known at compile time, `std::vector<std::uint8_t>` otherwise.
*/
template <class F, class Text>
constexpr auto default_decode_type() noexcept {
    if constexpr (has_codec<F> && static_input_size_v<Text> != std::dynamic_extent) {
        constexpr std::size_t bound = codec<F>::max_decoded_size(static_input_size_v<Text>);
        // A bound that saturates is no size to hold in place: the run-time path refuses the text.
        if constexpr (bound != std::numeric_limits<std::size_t>::max()) {
            return std::type_identity<bytes<bound>>{};
        } else {
            return std::type_identity<std::vector<std::uint8_t>>{};
        }
    } else {
        return std::type_identity<std::vector<std::uint8_t>>{};
    }
}

/** The type `decode` returns for the text `Text` in `F`, without a token. */
template <class F, class Text>
using default_decode_result = decltype(default_decode_type<F, Text>())::type;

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
 Whether a typed decode into `Value` in `F` cannot throw: a value codec's decode is `noexcept` as
 the value codec declares it, so that an allocating value codec's exception propagates (owner
 decision 24); a byte result is when it holds its bytes in place.
*/
template <class Value, class F>
constexpr bool typed_decode_is_noexcept() noexcept {
    if constexpr (value_decodable<Value, F>) {
        return noexcept(value_codec<F, Value>::decode(std::declval<F const&>(),
                                                      std::declval<value_input_view<F, Value>>()));
    } else {
        return has_codec<F> && decode_is_fixed<Value>;
    }
}

/**
 Encodes into a `Result`, which `encode` picked for the pair (D9): the exact size is asked, the
 `Result` made to hold it, and the format's own `encode` writes into it.

 @tparam Result `text<M>`, `bytes<M>`, `std::string` or `std::vector<std::uint8_t>`.
*/
template <class Result, class F, class Input>
[[nodiscard]] result<Result> encode_as(F const& format_value,
                                       Input const& input_value) noexcept(is_fixed_result<Result>) {
    std::span<std::uint8_t const> const input_view = [&] {
        if constexpr (value_encodable<Input, F>) {
            return std::span<std::uint8_t const>{};
        } else {
            return input_bytes(input_value);
        }
    }();
    std::size_t output_size = 0;
    if constexpr (value_encodable<Input, F>) {
        output_size = value_codec<F, Input>::encoded_size(format_value, input_value);
    } else {
        if (auto const size_fault = input_size_fault(format_value, input_view.size())) {
            return *size_fault;
        }
        output_size = codec<F>::encoded_size(format_value, input_view);
    }
    Result output_value{};
    auto const output_span = [&] {
        if constexpr (is_fixed_result<Result>) {
            return fixed_access::writable(output_value).first(output_size);
        } else {
            output_value.resize(output_size);
            return std::span{output_value};
        }
    };
    if constexpr (is_fixed_result<Result>) {
        if (output_size > Result::capacity()) {
            return error::output_too_small;
        }
    }
    result<std::size_t> written_size = std::size_t{0};
    if constexpr (value_encodable<Input, F>) {
        written_size = value_codec<F, Input>::encode(format_value, input_value, output_span());
    } else {
        written_size = codec<F>::encode(format_value, input_view, output_span());
    }
    if (!written_size) {
        return written_size.error();
    }
    // Read unchecked: the error was returned above.
    if constexpr (is_fixed_result<Result>) {
        fixed_access::resize(output_value, written_size.unsafe_value());
    } else {
        output_value.resize(written_size.unsafe_value());
    }
    return output_value;
}

/** Whether `T` is a string or a vector of bytes, a result that takes an allocator. */
template <class T>
struct heap_result_type : std::false_type {};

/** A string of `char`, whatever its traits and allocator. */
template <class Traits, class Allocator>
struct heap_result_type<std::basic_string<char, Traits, Allocator>> : std::true_type {};

/** A vector of `std::uint8_t`, whatever its allocator. */
template <class Allocator>
struct heap_result_type<std::vector<std::uint8_t, Allocator>> : std::true_type {};

/** A byte result that lives on the heap, made with the caller's allocator or a default one. */
template <class T>
concept heap_result = heap_result_type<T>::value;

/** The `Target` a decode fills, made with the caller's allocator when there is one. */
template <class Target, class... Allocators>
[[nodiscard]] Target make_target(Allocators const&... allocator_values) {
    if constexpr (sizeof...(Allocators) == 0) {
        return Target{};
    } else {
        return Target(allocator_values...);
    }
}

/**
 Decodes the text into a `Target` that holds the bytes: the exact size is asked, the `Target`
 made to hold it (or refused as too small, or of the wrong length), and the format's own `decode`
 writes into it.

 @tparam Target `bytes<N>` (up to `N` bytes), `std::array<std::uint8_t, N>` or a `fixed_target`
 (exactly its size), `std::string` or `std::vector<std::uint8_t>`.
 @tparam Allocators None, or the allocator a heap `Target` is made with.
*/
template <class Target, class F, class Text, class... Allocators>
[[nodiscard]] result<Target> decode_as(
    F const& format_value, Text const& text_value,
    Allocators const&... allocator_values) noexcept(decode_is_fixed<Target>) {
    std::string_view const text_characters = text_view(text_value);
    if (auto const size_fault = text_size_fault(format_value, text_characters.size())) {
        return *size_fault;
    }
    result<std::size_t> const decoded_count = codec<F>::decoded_size(format_value, text_characters);
    if (!decoded_count) {
        return decoded_count.error();
    }
    std::size_t const byte_count = decoded_count.unsafe_value();
    auto target_value = make_target<Target>(allocator_values...);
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
        target_value.resize(byte_count);
        // A char is written through an unsigned char, which may alias any object.
        output_span = std::span<std::uint8_t>{reinterpret_cast<std::uint8_t*>(target_value.data()),
                                              byte_count};
    }
    result<std::size_t> const written_count =
        codec<F>::decode(format_value, text_characters, output_span);
    if (!written_count) {
        return written_count.error();
    }
    if constexpr (is_fixed_result<Target>) {
        fixed_access::resize(target_value, written_count.unsafe_value());
    } else if constexpr (!fixed_target<Target> && !is_byte_array<Target>) {
        target_value.resize(written_count.unsafe_value());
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
 Encodes into `token_object`, a concrete token (B6): the checks of the input, then the token's
 `capacity` against the exact size, then one `prepare` with that size, the format's `encode` into
 what it returned, and one `result`. A token is untouched when a check fails. When the conversion
 itself fails after `prepare` (a value codec's own error), a token of codecs' that appends is put
 back as it was; an assigning token has lost its old content and a token of a program's own is
 left as `prepare` made it. A token of codecs' is cut to the count the format wrote.
*/
template <class Token, class F, class Input>
[[nodiscard]] result<typename Token::result_type> encode_to(
    F const& format_value, Input const& input_value,
    Token& token_object) noexcept(token_is_noexcept<Token>) {
    constexpr bool from_value = value_encodable<Input, F>;
    std::span<std::uint8_t const> const input_view = [&] {
        if constexpr (from_value) {
            return std::span<std::uint8_t const>{};
        } else {
            return input_bytes(input_value);
        }
    }();
    std::size_t output_size = 0;
    if constexpr (from_value) {
        output_size = value_codec<F, Input>::encoded_size(format_value, input_value);
    } else {
        if (auto const size_fault = input_size_fault(format_value, input_view.size())) {
            return *size_fault;
        }
        output_size = codec<F>::encoded_size(format_value, input_view);
    }
    if constexpr (has_token_capacity<Token>) {
        if (output_size > Token::capacity) {
            return error::output_too_small;
        }
    }
    auto* const prepared = token_object.prepare(output_size);
    result<std::size_t> written_size = std::size_t{0};
    if constexpr (from_value) {
        using value_type = value_codec<F, Input>;
        if constexpr (value_type::output == output_kind::bytes) {
            written_size =
                value_type::encode(format_value, input_value,
                                   std::span<std::uint8_t>{as_byte_pointer(prepared), output_size});
        } else {
            written_size = value_type::encode(
                format_value, input_value, std::span<char>{as_char_pointer(prepared), output_size});
        }
    } else {
        written_size =
            codec<F>::encode(format_value, input_view, std::span<char>{prepared, output_size});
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
 the format's `decode` into what it returned, and one `result`. A token is untouched when a check
 fails.
*/
template <class Token, class F, class Text>
[[nodiscard]] result<typename Token::result_type> decode_to(
    F const& format_value, Text const& text_value,
    Token& token_object) noexcept(token_is_noexcept<Token>) {
    std::string_view const text_characters = text_view(text_value);
    if (auto const size_fault = text_size_fault(format_value, text_characters.size())) {
        return *size_fault;
    }
    result<std::size_t> const decoded_count = codec<F>::decoded_size(format_value, text_characters);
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
        codec<F>::decode(format_value, text_characters,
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

/** Whether `Input` is a value that a value codec of `F` encodes into bytes. */
template <class Input, class F>
constexpr bool encodes_to_bytes() noexcept {
    if constexpr (value_encodable<Input, F>) {
        return value_codec<F, std::remove_cvref_t<Input>>::output == output_kind::bytes;
    } else {
        return false;
    }
}

/** Whether an encode of `Input` in `F` into `Token`, as it was passed, cannot throw. */
template <class F, class Input, class Token>
constexpr bool encode_token_is_noexcept() noexcept {
    if constexpr (std::same_as<std::remove_cvref_t<Token>, tokens::automatic>) {
        return is_fixed_result<default_encode_result<F, Input>>;
    } else {
        return token_is_noexcept<concrete_token_t<encodes_to_bytes<Input, F>(), Token>>;
    }
}

/** Whether a decode in `F` into `Token`, as it was passed, cannot throw. */
template <class F, class Text, class Token>
constexpr bool decode_token_is_noexcept() noexcept {
    if constexpr (std::same_as<std::remove_cvref_t<Token>, tokens::automatic>) {
        return is_fixed_result<default_decode_result<F, Text>>;
    } else {
        return token_is_noexcept<concrete_token_t<true, Token>>;
    }
}

}  // namespace detail

/**
 Encodes `input_value` in `format_value` and returns the encoding, with the default result (D9):
 `text<M>` (or `bytes<M>` for a value codec of bytes) when the input's size is known at compile
 time or the value codec states `max_encoded_size`, `M` being the format's bound, and
 `std::string` (or `std::vector<std::uint8_t>`) otherwise.

 It is `noexcept` exactly when the result is a `text` or a `bytes`, which allocate nothing. An
 input whose encoding does not fit in `std::size_t` is @ref error::input_too_long, before it is
 read. A value codec of `F` and `Input` is used when it encodes, else `codec<F>`. A pair that is
 not @ref encodable stops the build with a message that the format does not convert this type.

 @tparam F The format's type.
 @tparam Input The input's type: a byte input, or a value of a value codec.
 @param format_value The format.
 @param input_value The bytes, or the value, to encode.
 @return The encoding, or the error.
*/
template <format F, class Input>
[[nodiscard]] auto encode(F const& format_value, Input const& input_value) noexcept(
    detail::is_fixed_result<detail::default_encode_result<F, Input>>) {
    if constexpr (encodable<Input, F>) {
        return detail::encode_as<detail::default_encode_result<F, Input>>(format_value,
                                                                          input_value);
    } else {
        detail::refuse<Input, F>();
        return result<std::string>{std::string{}};
    }
}

/**
 Encodes `input_value`, a value of a value codec of bytes, in `format_value` into the caller's
 buffer, allocating nothing.

 The checks come first, and on every error nothing is written: an `output_buffer` shorter than
 the exact size is @ref error::output_too_small. The bytes are then written at the start of
 `output_buffer`, whose other bytes are unchanged. The errors the value codec returns reach the
 caller unchanged.

 @tparam F The format's type.
 @tparam Input The value's type, one `value_codec<F, Input>` encodes into bytes.
 @param format_value The format.
 @param input_value The value to encode.
 @param output_buffer The buffer the bytes are written to.
 @return The number of bytes written, or the error.
*/
template <format F, class Input>
    requires(detail::value_encodable<Input, F> &&
             value_codec<F, Input>::output == output_kind::bytes)
[[nodiscard]] result<std::size_t> encode(F const& format_value, Input const& input_value,
                                         std::span<std::uint8_t> output_buffer) noexcept {
    std::size_t const bytes_size = value_codec<F, Input>::encoded_size(format_value, input_value);
    if (output_buffer.size() < bytes_size) {
        return error::output_too_small;
    }
    return value_codec<F, Input>::encode(format_value, input_value,
                                         output_buffer.first(bytes_size));
}

/**
 Encodes `input_value`, a value of a value codec of text, in `format_value` into the caller's
 buffer, allocating nothing.

 The checks come first, and on every error nothing is written: an `output_buffer` shorter than
 the exact size is @ref error::output_too_small. The text is then written at the start of
 `output_buffer`, whose other characters are unchanged. The errors the value codec returns reach
 the caller unchanged.

 @tparam F The format's type.
 @tparam Input The value's type, one `value_codec<F, Input>` encodes into text.
 @param format_value The format.
 @param input_value The value to encode.
 @param output_buffer The buffer the text is written to.
 @return The number of characters written, or the error.
*/
template <format F, class Input>
    requires(detail::value_encodable<Input, F> &&
             value_codec<F, Input>::output == output_kind::text)
[[nodiscard]] result<std::size_t> encode(F const& format_value, Input const& input_value,
                                         std::span<char> output_buffer) noexcept {
    std::size_t const text_size = value_codec<F, Input>::encoded_size(format_value, input_value);
    if (output_buffer.size() < text_size) {
        return error::output_too_small;
    }
    return value_codec<F, Input>::encode(format_value, input_value, output_buffer.first(text_size));
}

/**
 Decodes `text_value` in `format_value` and returns the bytes, with the default result (D9):
 `bytes<M>` when the text's size is known at compile time (`text<N>`, a `std::array<char, N>`),
 `M` being the format's bound, and `std::vector<std::uint8_t>` otherwise.

 It is `noexcept` exactly when the result is a `bytes`, which allocates nothing. A text whose
 bytes do not fit in `std::size_t` is @ref error::input_too_long, before it is read; the whole text
 is then checked, and its data error with the lowest value of @ref error is returned. A format with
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
    detail::is_fixed_result<detail::default_decode_result<F, Text>>) {
    if constexpr (detail::has_codec<F>) {
        return detail::decode_as<detail::default_decode_result<F, Text>>(format_value, text_value);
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
 `bytes<N>` for a value codec of bytes) or an object of the token contract of Boost.URL's string
 tokens, used as given. The result is `result<typename Token::result_type>`. The order is that of
 the buffer form's: every check of the input (an input whose encoding does not fit in
 `std::size_t` is @ref error::input_too_long), then the token's `capacity` against the exact size
 (@ref error::output_too_small), then one `prepare` with the exact size, the conversion, one
 `result`. A token is untouched when a check fails (an error of a value codec's own, found after
 `prepare`, puts an `append_to` token back as it was; an `assign_to` token and a token of a
 program's own are left as `prepare` made them). A token of codecs' holds what the format wrote. The
 forms that allocate are not `noexcept` (an allocator's exception propagates, owner decision 24);
 `fixed<N>` is. A pair that is not
 @ref encodable stops the build with a message that the format does not convert this type, and a
 token that does not take the pair's encoding (`append_to` of a vector, which is for decode)
 with one that names the token's type.

 @tparam F The format's type.
 @tparam Input The input's type: a byte input, or a value of a value codec.
 @tparam Token A tag of `codecs::tokens`, or a text token (a byte token for a value codec).
 @param format_value The format.
 @param input_value The bytes, or the value, to encode.
 @param token The token.
 @return The token's result, or the error.
*/
template <format F, class Input, class Token>
    requires detail::token_argument<Token>
[[nodiscard]] auto encode(F const& format_value, Input const& input_value, Token&& token) noexcept(
    detail::encode_token_is_noexcept<F, Input, Token>()) {
    if constexpr (std::same_as<std::remove_cvref_t<Token>, tokens::automatic>) {
        return encode(format_value, input_value);
    } else if constexpr (encodable<Input, F>) {
        constexpr bool to_bytes = detail::encodes_to_bytes<Input, F>();
        using concrete_type = detail::concrete_token_t<to_bytes, Token>;
        if constexpr (detail::value_encodable<Input, F> ? detail::byte_token<concrete_type>
                                                        : detail::text_token<concrete_type>) {
            auto&& concrete_token = detail::concrete_token<to_bytes>(token);
            return detail::encode_to(format_value, input_value, concrete_token);
        } else {
            detail::refuse_token<std::remove_cvref_t<Token>, F>();
            return result<std::string>{std::string{}};
        }
    } else {
        detail::refuse<Input, F>();
        return result<std::string>{std::string{}};
    }
}

/**
 Decodes `text_value` in `format_value` into `token`, which says where the bytes go and what they
 are.

 `token` is one of the tags of `codecs::tokens` (`automatic`, the default result of the form
 without a token; `return_string` and `return_string(allocator)`, the bytes as a string;
 `append_to` and `assign_to` of a string or a vector of `std::uint8_t`, which return the container
 by reference; `fixed<N>`, a `bytes<N>`) or an object of the token contract (a byte token), used
 as given. The result is `result<typename Token::result_type>`. The order is that of the buffer
 form's: a text whose bytes do not fit in `std::size_t` is @ref error::input_too_long, the whole
 text is checked and its data error with the lowest value of @ref error returned, then the token's
 `capacity` against the exact size (@ref error::output_too_small), then one `prepare` with the
 exact size, the conversion, one `result`. A token is untouched when a check fails (a conversion
 that fails after `prepare` puts an `append_to` token back; see `encode`). The forms that allocate
 are not `noexcept`; `fixed<N>` is. A format with no `codec` specialization stops the
 build with a message that the format does not convert bytes (named
 `webcpp::codecs::detail::decoded_bytes`), and a token that is not a byte token with one that
 names the token's type.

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
    if constexpr (!detail::has_codec<F>) {
        detail::refuse<detail::decoded_bytes, F>();
        return result<std::vector<std::uint8_t>>{std::vector<std::uint8_t>{}};
    } else if constexpr (std::same_as<std::remove_cvref_t<Token>, tokens::automatic>) {
        return decode(format_value, text_value);
    } else if constexpr (detail::byte_token<detail::concrete_token_t<true, Token>>) {
        auto&& concrete_token = detail::concrete_token<true>(token);
        return detail::decode_to(format_value, text_value, concrete_token);
    } else {
        detail::refuse_token<std::remove_cvref_t<Token>, F>();
        return result<std::vector<std::uint8_t>>{std::vector<std::uint8_t>{}};
    }
}

/**
 Decodes `input_value` in `format_value` into a `Value`, the type the caller names.

 `Value` is a type a value codec of `F` decodes (read from a byte input for a value codec of
 bytes, a text input for one of text; its errors reach the caller unchanged), or a byte result of
 a format with a `codec`: a `std::array<std::uint8_t, N>`, which takes exactly `N` bytes, or a
 type of `fixed_byte_storage`, which takes exactly its size (@ref error::invalid_length
 otherwise); a `bytes<N>`, which takes up to `N` bytes (@ref error::output_too_small otherwise);
 a `std::string` or a `std::vector<std::uint8_t>`, which take the heap. It is `noexcept` for the
 fixed byte results, and for a value codec as the value codec's `decode` is declared; the heap
 types allocate and are not. A pair `F` does not convert stops the build with a message that the
 format does not convert this type, and an input the pair does not read (a byte input given to a
 decode of text, a value codec of bytes given a text) with one that names the input's type.

 @tparam Value The type to decode into.
 @tparam F The format's type.
 @tparam Input The input's type.
 @param format_value The format.
 @param input_value The text, or the bytes of a value codec of bytes, to decode.
 @return The value, or the error.
*/
template <class Value, class F, class Input>
[[nodiscard]] result<Value> decode(F const& format_value, Input const& input_value) noexcept(
    detail::typed_decode_is_noexcept<Value, F>()) {
    if constexpr (detail::value_decodable<Value, F>) {
        using value_type = value_codec<F, Value>;
        if constexpr (value_type::output == output_kind::bytes && detail::byte_input<Input>) {
            return value_type::decode(format_value, detail::input_bytes(input_value));
        } else if constexpr (value_type::output == output_kind::text && detail::text_input<Input>) {
            return value_type::decode(format_value, detail::text_view(input_value));
        } else {
            // The pair converts; this input is not what the value codec reads.
            detail::refuse<Input, F>();
            return make_error_code(error::invalid_length);
        }
    } else if constexpr (detail::byte_result<Value> && detail::has_codec<F>) {
        if constexpr (detail::text_input<Input>) {
            return detail::decode_as<Value>(format_value, input_value);
        } else {
            // The pair converts; this input is not a text.
            detail::refuse<Input, F>();
            return make_error_code(error::invalid_length);
        }
    } else {
        detail::refuse<Value, F>();
        return make_error_code(error::invalid_length);
    }
}

/**
 Decodes `input_value` in `format_value` into a `Value`, a string or a vector of `std::uint8_t`
 that is made with `allocator_value`, as a standard container constructed with it is
 (`decode<std::pmr::vector<std::uint8_t>>(format, text, allocator)`); the form without an
 allocator makes a default-constructed one, so `decode<std::pmr::vector<std::uint8_t>>` uses the
 default memory resource.

 The order and the errors are those of the typed decode without an allocator. It allocates, and
 is not `noexcept`: the allocator's exception propagates (owner decision 24). A `Value` that is
 not a string or a vector of bytes, or that `allocator_value` does not construct, stops the build
 with a message that only those take an allocator that constructs them, a format with no `codec`
 with one that the format does not convert bytes, and an input that is not a text with one that
 names the input's type.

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
    if constexpr (!detail::has_codec<F>) {
        detail::refuse<detail::decoded_bytes, F>();
        return make_error_code(error::invalid_length);
    } else if constexpr (detail::heap_result<Value> &&
                         std::constructible_from<Value, Allocator const&>) {
        if constexpr (detail::text_input<Input>) {
            return detail::decode_as<Value>(format_value, input_value, allocator_value);
        } else {
            detail::refuse<Input, F>();
            return make_error_code(error::invalid_length);
        }
    } else {
        detail::refuse_allocator<Value, Allocator>();
        return make_error_code(error::invalid_length);
    }
}

}  // namespace webcpp::codecs

#endif  // WEBCPP_CODECS_DETAIL_CORE_OPERATIONS_HPP
