// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

/**
 The sizes of webcpp::codecs, the exact size of an encoding and the bound of a decoding, and the
 buffer forms, which convert into the caller's buffer; of a secret input, they hold secure's timing
 guard and run the format's secret arithmetic (D10, R7).
*/
#ifndef WEBCPP_CODECS_DETAIL_CORE_SIZES_HPP
#define WEBCPP_CODECS_DETAIL_CORE_SIZES_HPP

#include <webcpp/codecs/config.hpp>

#include <webcpp/codecs/detail/core/contract.hpp>
#include <webcpp/codecs/detail/core/error.hpp>
#include <webcpp/codecs/detail/core/secrecy.hpp>
#include <webcpp/codecs/detail/core/size_maximum.hpp>
#include <webcpp/secure/timing_guard.hpp>

#include <cstddef>
#include <cstdint>
#include <limits>
#include <optional>
#include <span>
#include <string_view>
#include <type_traits>
#include <utility>

namespace webcpp::codecs {

namespace detail {

/** The sum of two sizes, or `SIZE_MAX` when it does not fit in `std::size_t`. */
constexpr std::size_t saturating_add(std::size_t first_size, std::size_t second_size) noexcept {
    return first_size > size_maximum - second_size ? size_maximum : first_size + second_size;
}

/** The product of two sizes, or `SIZE_MAX` when it does not fit in `std::size_t`. */
constexpr std::size_t saturating_multiply(std::size_t first_size,
                                          std::size_t second_size) noexcept {
    if (first_size != 0 && second_size > size_maximum / first_size) {
        return size_maximum;
    }
    return first_size * second_size;
}

/**
 @ref error::input_too_long when the encoding of `input_size` bytes does not fit, its bound
 saturated at `SIZE_MAX`; no error otherwise. Every form checks it before it reads the input.
*/
template <format F>
    requires has_codec<F>
[[nodiscard]] constexpr std::optional<error> input_size_fault(F const& /*format*/,
                                                              std::size_t input_size) noexcept {
    if (codec<F>::max_encoded_size(input_size) == detail::size_maximum) {
        return error::input_too_long;
    }
    return std::nullopt;
}

/**
 @ref error::input_too_long when the bytes of `text_size` characters do not fit, their bound
 saturated at `SIZE_MAX`; no error otherwise. Every form checks it before it reads the text.
*/
template <format F>
    requires has_codec<F>
[[nodiscard]] constexpr std::optional<error> text_size_fault(F const& /*format*/,
                                                             std::size_t text_size) noexcept {
    if (codec<F>::max_decoded_size(text_size) == detail::size_maximum) {
        return error::input_too_long;
    }
    return std::nullopt;
}

/**
 Whether the calls of a format's functions that an encode of `Input` in `F` makes cannot throw:
 the value codec's `encoded_size` and `encode` as it declares them (its secret overloads when
 `Secret` and it has them), or the codec's through the core's dispatchers, which are `noexcept`
 for every codec but `over` with a heap intermediate (ruling R3). A pair that is not encodable is
 refused elsewhere.

 @tparam F The format's type.
 @tparam Input The input's type.
 @tparam Secret Whether the operation is secret.
*/
template <class F, class Input, bool Secret>
[[nodiscard]] constexpr bool encode_calls_are_noexcept() {
    using input_type = std::remove_cvref_t<Input>;
    if constexpr (value_encodable<input_type, F>) {
        return value_encoded_size_is_noexcept<Secret, F, input_type>() &&
               value_encode_is_noexcept<Secret, F, input_type>();
    } else if constexpr (byte_input<input_type> && has_codec<F>) {
        using view_type = input_view_t<input_type>;
        return codec_encoded_size_is_noexcept<Secret, F, view_type>() &&
               codec_encode_is_noexcept<Secret, F, view_type>();
    } else {
        return true;
    }
}

/**
 Whether a form of encode of `Input` in `F` whose result is fixed by its declaration (a buffer, a
 size) cannot throw: a pair refused by the declaration of `Input`, whose refusal is the form's one
 error, is `noexcept` (design D10), and another as @ref encode_calls_are_noexcept says with the
 operation's secrecy.

 @tparam F The format's type.
 @tparam Input The input's type.
*/
template <class F, class Input>
[[nodiscard]] constexpr bool encode_form_is_noexcept() {
    if constexpr (declaration_refuses<direction::encode, Input, F>) {
        return true;
    } else {
        return encode_calls_are_noexcept<F, Input, secret_operation_v<F, Input, void>>();
    }
}

/**
 Whether the calls of a codec's functions that a decode of `Text` in `F` makes cannot throw, as
 for @ref encode_calls_are_noexcept.

 @tparam F The format's type.
 @tparam Text The text's type.
 @tparam Secret Whether the operation is secret.
*/
template <class F, class Text, bool Secret>
[[nodiscard]] constexpr bool decode_calls_are_noexcept() {
    if constexpr (has_codec<F>) {
        using view_type = text_view_t<std::remove_cvref_t<Text>>;
        return codec_decoded_size_is_noexcept<Secret, F, view_type>() &&
               codec_decode_is_noexcept<Secret, F, view_type>();
    } else {
        return true;
    }
}

/**
 The exact size of what `encode` writes for `input_value`, a format whose configuration has no
 fault: the size of every size for an input the encode refuses (`SIZE_MAX` for its size, 0 for a
 fault of the encode), else the format's own, its secret arithmetic when `Secret` (R7).
*/
template <bool Secret, format F, class Input>
[[nodiscard]] constexpr std::size_t checked_encoded_size(
    F const& format_value,
    Input const& input_value) noexcept(encode_calls_are_noexcept<F, Input, Secret>()) {
    if (auto const encode_error = encode_fault_of<Secret>(format_value, input_value)) {
        return refused_size(*encode_error);
    }
    if constexpr (value_encodable<Input, F>) {
        return value_encoded_size<Secret>(format_value, input_value);
    } else {
        auto const input_view = bounded_input_bytes(input_value);
        if (input_size_fault(format_value, input_view.size())) {
            return detail::size_maximum;
        }
        return codec_encoded_size<Secret>(format_value, input_view);
    }
}

/**
 The exact size of what `encode` writes for the secret `input_value`: the format's secret
 arithmetic (R7), under secure's timing guard, which a constant expression cannot hold.
*/
template <format F, class Input>
[[nodiscard]] std::size_t secret_encoded_size(
    F const& format_value,
    Input const& input_value) noexcept(encode_calls_are_noexcept<F, Input, true>()) {
    secure::timing_guard const timing_scope{true};
    return checked_encoded_size<true>(format_value, input_value);
}

/**
 Encodes the bytes of `input_value` into `output_buffer`, with the format's secret arithmetic
 where `Secret` and the format has one (R7): the buffer form's checks, the configuration's first,
 then the encode's, the size's and the buffer's, then the conversion.
*/
template <bool Secret, format F, byte_input Input>
[[nodiscard]] result<std::size_t> encode_into_buffer(
    F const& format_value, Input const& input_value,
    std::span<char> output_buffer) noexcept(encode_calls_are_noexcept<F, Input, Secret>()) {
    if (auto const configuration_error = configuration_fault_of(format_value)) {
        return *configuration_error;
    }
    if (auto const encode_error = encode_fault_of<Secret>(format_value, input_value)) {
        return *encode_error;
    }
    auto const input_view = bounded_input_bytes(input_value);
    if (auto const size_fault = input_size_fault(format_value, input_view.size())) {
        return *size_fault;
    }
    std::size_t const text_size = codec_encoded_size<Secret>(format_value, input_view);
    if (text_size == size_maximum) {
        return error::input_too_long;  // the sentinel: a link refused the size
    }
    if (output_buffer.size() < text_size) {
        return error::output_too_small;
    }
    return codec_encode<Secret>(format_value, input_view, output_buffer.first(text_size));
}

/**
 Decodes `text_value` into `output_buffer`, with the format's secret arithmetic where `Secret` and
 the format has one (R7): the buffer form's checks, the configuration's first, the whole text
 checked, then the conversion.
*/
template <bool Secret, format F, text_input Text>
[[nodiscard]] result<std::size_t> decode_into_buffer(
    F const& format_value, Text const& text_value,
    std::span<std::uint8_t> output_buffer) noexcept(decode_calls_are_noexcept<F, Text, Secret>()) {
    if (auto const configuration_error = configuration_fault_of(format_value)) {
        return *configuration_error;
    }
    auto const text_characters = bounded_text_view(text_value);
    if (auto const size_fault = text_size_fault(format_value, text_characters.size())) {
        return *size_fault;
    }
    result<std::size_t> const byte_count =
        codec_decoded_size<Secret>(format_value, text_characters);
    if (!byte_count) {
        return byte_count;
    }
    // Read unchecked: the error was returned above.
    std::size_t const bytes_size = byte_count.unsafe_value();
    if (output_buffer.size() < bytes_size) {
        return error::output_too_small;
    }
    return codec_decode<Secret>(format_value, text_characters, output_buffer.first(bytes_size));
}

}  // namespace detail

/**
 The exact size of what `encode` writes for `input_value` in `format_value`: characters, or bytes
 for a value codec of bytes.

 It is a constant expression where the format and the input are, and the input's bytes are
 `std::uint8_t` or `unsigned char` (or the input is a value of a value codec whose `encoded_size`
 is `constexpr`), and the input is not secret. A value codec of `F` and `Input` is used when it
 encodes, else `codec<F>`. Of a secret input (`is_secret_v`, or a value codec's `secret`) it holds
 secure's timing guard and runs the format's secret arithmetic where it has one (D10). It has no
 error channel, and keeps the one rule of every size for an input that every `encode` refuses, as
 a transformer's `output_size` does: `SIZE_MAX` when it is refused for its size (its encoding does
 not fit, or bech32's text is past the instance's longest), 0 when it is refused for a fault of the
 format's configuration or of the encode (bech32's missing human-readable part or a word above 31,
 the armor's missing label); the format's other functions are then not called (B23).

 A pair that is not @ref encodable stops the build with a message that the format does not
 convert this type; for a type that declares its formats (@ref value_formats), with design D10's
 one error, the declaration's reason, else the list's assertion, else the assertion that no value
 codec of the pair encodes it.

 @tparam F The format's type.
 @tparam Input The input's type: a byte input, or a value of a value codec.
 @param format_value The format.
 @param input_value The bytes, or the value, to encode.
 @return The size; `SIZE_MAX` for an input refused for its size, 0 for one refused for a fault of
 the configuration or of the encode.
*/
template <format F, class Input>
[[nodiscard]] constexpr std::size_t encoded_size(
    F const& format_value,
    Input const& input_value) noexcept(detail::encode_form_is_noexcept<F, Input>()) {
    if constexpr (!encodable<Input, F>) {
        detail::refuse_conversion<direction::encode, Input, F>();
        return 0;
    } else {
        if (detail::configuration_fault_of(format_value)) {
            // The format's functions are called only for a configuration without a fault (D3).
            return 0;
        }
        if constexpr (detail::secret_operation_v<F, Input, void>) {
            return detail::secret_encoded_size(format_value, input_value);
        } else {
            return detail::checked_encoded_size<false>(format_value, input_value);
        }
    }
}

/**
 A bound on the bytes `decode` writes for `text_value` in `format_value`, from the text's size
 alone.

 It is a constant expression where the format and the text are. A format with no `codec`
 specialization stops the build with a message that the format does not convert bytes (named
 `webcpp::codecs::detail::decoded_bytes`).

 @tparam F The format's type.
 @tparam Text The text's type: anything a `std::string_view` is made from, or a contiguous
 sized range of `char`.
 @param format_value The format.
 @param text_value The text; a string literal is read up to its terminating zero.
 @return The bound, `SIZE_MAX` when it does not fit in `std::size_t`.
*/
template <format F, detail::text_input Text>
[[nodiscard]] constexpr std::size_t max_decoded_size([[maybe_unused]] F const& format_value,
                                                     Text const& text_value) noexcept {
    if constexpr (detail::has_codec<F>) {
        return codec<F>::max_decoded_size(detail::text_view(text_value).size());
    } else {
        detail::refuse<detail::decoded_bytes, F>();
        return 0;
    }
}

/**
 Encodes `input_value` in `format_value` into the caller's buffer, allocating nothing.

 The checks come first, and on every error nothing is written: a fault of the format's
 configuration is returned first, as its codec's `configuration_fault` gives it; then a fault of
 the encode, as its codec's `encode_fault` gives it (bech32's missing human-readable part, the
 armor's missing label), whatever the input's size; an input whose encoding does not fit in
 `std::size_t` is @ref error::input_too_long, before it is read; an `output_buffer` shorter than
 the exact size is @ref error::output_too_small. The text is then written at the start of
 `output_buffer`, whose other characters are unchanged.

 A secret input (`is_secret_v`, as `secure::secret<N>`) makes the operation secret: it holds
 secure's timing guard and runs the format's secret arithmetic where it has one (D10). A format
 with no `codec` specialization stops the build with a message that the format does not convert
 this type. A type a value codec of `F` encodes takes the value codec's buffer form instead
 (operations.hpp), as a type that declares its formats (@ref value_formats) and whose pair does not
 convert does, which refuses it by its declaration.

 @tparam F The format's type.
 @tparam Input The input's type: a contiguous sized range of `std::uint8_t`, `unsigned char`,
 `char` or `std::byte` (a string literal is read without its terminating zero), or a type of a
 constant `size()` that converts to a span of that many bytes, as `secure::secret<N>`.
 @param format_value The format.
 @param input_value The bytes to encode.
 @param output_buffer The buffer the text is written to.
 @return The number of characters written, or the error.
*/
template <format F, detail::byte_input Input>
    requires(!detail::value_encodable<Input, F> &&
             !detail::declaration_refuses<direction::encode, Input, F>)
[[nodiscard]] result<std::size_t>
encode(F const& format_value, Input const& input_value, std::span<char> output_buffer) noexcept(
    detail::encode_calls_are_noexcept<F, Input, detail::secret_operation_v<F, Input, void>>()) {
    detail::enter_operation(format_value);
    if constexpr (!detail::has_codec<F>) {
        detail::refuse<Input, F>();
        return std::size_t{0};
    } else if constexpr (detail::secret_operation_v<F, Input, void>) {
        secure::timing_guard const timing_scope{true};
        return detail::encode_into_buffer<true>(format_value, input_value, output_buffer);
    } else {
        return detail::encode_into_buffer<false>(format_value, input_value, output_buffer);
    }
}

/**
 Decodes `text_value` in `format_value` into the caller's buffer, allocating nothing.

 The checks come first, and on every error nothing is written: a fault of the format's
 configuration is returned first, as its codec's `configuration_fault` gives it; a text whose
 bytes do not fit in `std::size_t` is @ref error::input_too_long, before it is read; then the
 whole text is checked, and its data error with the lowest value of @ref error is returned; then
 an `output_buffer` shorter than the exact size is @ref error::output_too_small. The bytes are
 then written at the start of `output_buffer`, whose other bytes are unchanged. Where the
 format's page says so, `output_buffer` may be the text's own storage.

 A format with no `codec` specialization stops the build with a message that the format does not
 convert bytes (named `webcpp::codecs::detail::decoded_bytes`).

 @tparam F The format's type.
 @tparam Text The text's type: anything a `std::string_view` is made from, or a contiguous
 sized range of `char`.
 @param format_value The format.
 @param text_value The text to decode; a string literal is read up to its terminating zero.
 @param output_buffer The buffer the bytes are written to.
 @return The number of bytes written, or the error.
*/
template <format F, detail::text_input Text>
[[nodiscard]] result<std::size_t> decode(
    F const& format_value, Text const& text_value,
    std::span<std::uint8_t>
        output_buffer) noexcept(detail::decode_calls_are_noexcept<F, Text, false>()) {
    detail::enter_operation(format_value);
    if constexpr (detail::has_codec<F>) {
        return detail::decode_into_buffer<false>(format_value, text_value, output_buffer);
    } else {
        detail::refuse<detail::decoded_bytes, F>();
        return std::size_t{0};
    }
}

}  // namespace webcpp::codecs

#endif  // WEBCPP_CODECS_DETAIL_CORE_SIZES_HPP
