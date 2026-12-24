// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

/**
 The secrecy of webcpp::codecs (D10): the trait `is_secret`, its specializations for secure's
 `secret<N>` and codecs' secret results, `secure::secret<N>` as the target of a typed decode, when
 an operation is secret, and the core's call of the secret arithmetic of a format's codec or value
 codec (ruling R7).
*/
#ifndef WEBCPP_CODECS_DETAIL_CORE_SECRECY_HPP
#define WEBCPP_CODECS_DETAIL_CORE_SECRECY_HPP

#include <webcpp/codecs/config.hpp>

#include <webcpp/codecs/detail/core/contract.hpp>
#include <webcpp/codecs/detail/core/error.hpp>
#include <webcpp/secure/erase_secret.hpp>
#include <webcpp/secure/secret.hpp>

#include <concepts>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>
#include <type_traits>
#include <utility>

namespace webcpp::codecs {

template <std::size_t N>
class secret_text;

template <std::size_t N>
class secret_bytes;

template <class Allocator>
class basic_secret_string;

template <class Allocator>
class basic_secret_byte_vector;

/**
 Whether values of `T` are secret: false unless a library specializes it for its secret types,
 which makes every operation on such a value secret (D10).

 codecs specializes it for `secure::secret<N>`, for its own secret results, and for its
 transformers, which are secret when made with `codecs::secret_operation` or of a secret part
 (D21). A specialization derives from `std::true_type`, or from `std::bool_constant` where the
 type is secret by its parameters, as a pipe is by its parts.

 @tparam T The type, cv-unqualified and not a reference.
*/
template <class T>
struct is_secret : std::false_type {};

/**
 Whether values of `T` are secret, `T`'s references and `const` ignored.

 @tparam T The type.
*/
template <class T>
inline constexpr bool is_secret_v = is_secret<std::remove_cvref_t<T>>::value;

/**
 secure's secret is secret.

 @tparam N The size of the secret.
*/
template <std::size_t N>
struct is_secret<secure::secret<N>> : std::true_type {};

/**
 The text of a secret encoding is secret.

 @tparam N The most characters it holds.
*/
template <std::size_t N>
struct is_secret<secret_text<N>> : std::true_type {};

/**
 The bytes of a secret decoding are secret.

 @tparam N The most bytes they hold.
*/
template <std::size_t N>
struct is_secret<secret_bytes<N>> : std::true_type {};

// The reference's check (tools/doc/doc_comments.py) keys the partial specializations of one
// template by its name, so that every @tparam of them must name a parameter of the first: these
// two state their allocator in their text.

/** A secret string on the heap is secret, whatever its allocator. */
template <class Allocator>
struct is_secret<basic_secret_string<Allocator>> : std::true_type {};

/** Secret bytes on the heap are secret, whatever their allocator. */
template <class Allocator>
struct is_secret<basic_secret_byte_vector<Allocator>> : std::true_type {};

/**
 `secure::secret<N>` is the target of a typed decode of exactly `N` bytes, written through its
 `writable()` (owner decision 14).

 @tparam N The size of the secret.
*/
template <std::size_t N>
struct fixed_byte_storage<secure::secret<N>> {
    /** The bytes a decode fills. */
    static constexpr std::size_t size = N;

    /**
     The storage of `target_secret`, which the decode fills.

     @param target_secret The secret decoded into.
     @return Its bytes.
    */
    [[nodiscard]] static std::span<std::uint8_t, N> writable(
        secure::secret<N>& target_secret) noexcept {
        return target_secret.writable();
    }
};

namespace detail {

/** `secret_bytes<N>`: a decode fills up to `N` bytes. */
template <std::size_t N>
struct byte_result_type<secret_bytes<N>> : std::true_type {};

/** Secret bytes on the heap, whatever their allocator. */
template <class Allocator>
struct byte_result_type<basic_secret_byte_vector<Allocator>> : std::true_type {};

/** A secret string on the heap, whatever its allocator: the bytes as characters. */
template <class Allocator>
struct byte_result_type<basic_secret_string<Allocator>> : std::true_type {};

/** Whether `Codec`, a value codec, states `secret`, a constant. */
template <class Codec>
concept states_secret = requires {
    { std::bool_constant<static_cast<bool>(Codec::secret)>{} };
};

/** Whether the value codec of `Format` and `Value` exists and says that its values are secret. */
template <class Format, class Value>
constexpr bool value_codec_is_secret() noexcept {
    using value_type = std::remove_cvref_t<Value>;
    if constexpr (requires { sizeof(value_codec<Format, value_type>); }) {
        if constexpr (states_secret<value_codec<Format, value_type>>) {
            return static_cast<bool>(value_codec<Format, value_type>::secret);
        } else {
            return false;
        }
    } else {
        return false;
    }
}

/** Whether the token type states `static constexpr bool secret`, true (D8). */
template <class Token>
constexpr bool token_is_secret() noexcept {
    using token_type = std::remove_cvref_t<Token>;
    if constexpr (states_secret<token_type>) {
        return static_cast<bool>(token_type::secret);
    } else {
        return false;
    }
}

/**
 Whether an operation of the format `Format` on `Value` into `Token` is secret (D10): the value's
 `is_secret_v`, the value codec's `secret` or the token's `secret` says so.

 `Value` is the input of an encode and the requested type of a typed decode; a decode into a token
 is secret through its token alone, and names `decoded_bytes` as its value. A secret operation
 returns D9's secret column, holds secure's timing guard and wipes every temporary of the core.

 @tparam Format The format's type.
 @tparam Value The value's type.
 @tparam Token The token's type, as it was passed; `void` for none (the forms without a token,
 and `automatic`, which gives their result).
*/
template <class Format, class Value, class Token>
inline constexpr bool secret_operation_v =
    is_secret_v<Value> || value_codec_is_secret<Format, Value>() || token_is_secret<Token>();

/**
 The tag a format's codec takes first in the overloads of its functions whose arithmetic differs
 when the operation is secret (ruling R7): base58's, whose public arithmetic exits early. The core
 calls such an overload of `encoded_size`, `decoded_size`, `encode` or `decode` in a secret
 operation when it exists, and the format's function of D3 otherwise; an overload that returns
 another type than the function without the tag, or takes parameters the core's arguments do not
 convert to, stops the build. A value codec's `encoded_size`, `encode` and `decode` take it alike:
 its overloads run in an operation made secret by its token too (`tokens::secret`, a token whose
 `secret` is true), where the value codec's own `secret` does not say so (`over`'s, which then
 wipes its intermediate and runs its outer link's secret arithmetic).
*/
struct secret_tag {
    /** Constructed by name only, so that `{}` never stands for it. */
    explicit secret_tag() = default;
};

/**
 Whether `codec<F>` has an `encoded_size` of the arity of the core's call that takes `secret_tag`
 first, of any parameters after it and any result: an overload the core's arguments do not
 convert to (a `std::span<std::uint8_t>` input) is found too, so that it cannot be passed over.
*/
template <class F>
concept takes_secret_encoded_size = requires(F const& format_value) {
    codec<F>::encoded_size(secret_tag{}, format_value, any_argument{});
};

/** Whether `codec<F>` has a `decoded_size` of that arity that takes `secret_tag` first. */
template <class F>
concept takes_secret_decoded_size = requires(F const& format_value) {
    codec<F>::decoded_size(secret_tag{}, format_value, any_argument{});
};

/** Whether `codec<F>` has an `encode` of that arity that takes `secret_tag` first. */
template <class F>
concept takes_secret_encode = requires(F const& format_value) {
    codec<F>::encode(secret_tag{}, format_value, any_argument{}, any_argument{});
};

/** Whether `codec<F>` has a `decode` of that arity that takes `secret_tag` first. */
template <class F>
concept takes_secret_decode = requires(F const& format_value) {
    codec<F>::decode(secret_tag{}, format_value, any_argument{}, any_argument{});
};

/** Whether `codec<F>` has an `encoded_size` that takes `secret_tag` first and gives a size. */
template <class F>
concept has_secret_encoded_size =
    requires(F const& format_value, std::span<std::uint8_t const> input_view) {
        {
            codec<F>::encoded_size(secret_tag{}, format_value, input_view)
        } -> std::same_as<std::size_t>;
    };

/** Whether `codec<F>` has a `decoded_size` that takes `secret_tag` first and gives a result. */
template <class F>
concept has_secret_decoded_size =
    requires(F const& format_value, std::string_view text_characters) {
        {
            codec<F>::decoded_size(secret_tag{}, format_value, text_characters)
        } -> std::same_as<result<std::size_t>>;
    };

/** Whether `codec<F>` has an `encode` that takes `secret_tag` first and gives a result. */
template <class F>
concept has_secret_encode = requires(
    F const& format_value, std::span<std::uint8_t const> input_view, std::span<char> output_span) {
    {
        codec<F>::encode(secret_tag{}, format_value, input_view, output_span)
    } -> std::same_as<result<std::size_t>>;
};

/** Whether `codec<F>` has a `decode` that takes `secret_tag` first and gives a result. */
template <class F>
concept has_secret_decode = requires(F const& format_value, std::string_view text_characters,
                                     std::span<std::uint8_t> output_span) {
    {
        codec<F>::decode(secret_tag{}, format_value, text_characters, output_span)
    } -> std::same_as<result<std::size_t>>;
};

/**
 Whether every overload of `codec<F>` that takes `secret_tag` first, whatever its parameters, is
 one the core calls and returns what the function of its name without the tag returns (D3): the
 requirement of the check below.
*/
template <class F>
inline constexpr bool secret_overloads_match =
    (!takes_secret_encoded_size<F> || has_secret_encoded_size<F>) &&
    (!takes_secret_decoded_size<F> || has_secret_decoded_size<F>) &&
    (!takes_secret_encode<F> || has_secret_encode<F>) &&
    (!takes_secret_decode<F> || has_secret_decode<F>);

/**
 Stops the build when an overload of `codec<F>` that takes `secret_tag` first returns another type
 than the function without the tag, or takes parameters the core's arguments do not convert to:
 such an overload would otherwise be passed over, and a secret operation would run the public
 arithmetic in silence (R7).
*/
template <class F>
constexpr void check_secret_overloads() noexcept {
    // Qualified, so that the compiler's message names the requirement as the core's.
    static_assert(webcpp::codecs::detail::secret_overloads_match<F>,
                  "webcpp::codecs: an overload of a codec's encoded_size, decoded_size, encode or "
                  "decode that takes detail::secret_tag first takes the parameters of the function "
                  "without it and returns what it returns: std::size_t for encoded_size, "
                  "webcpp::codecs::result<std::size_t> for the others");
}

/**
 Whether the call of `codec<F>::encoded_size` that @ref codec_encoded_size makes cannot throw: the
 contract says every function of a codec is `noexcept`, and `over` with a heap intermediate is
 the one that is not (ruling R3).
*/
template <bool Secret, class F, class View>
[[nodiscard]] constexpr bool codec_encoded_size_is_noexcept() {
    if constexpr (Secret && has_secret_encoded_size<F>) {
        return noexcept(
            codec<F>::encoded_size(secret_tag{}, std::declval<F const&>(), std::declval<View>()));
    } else {
        return noexcept(codec<F>::encoded_size(std::declval<F const&>(), std::declval<View>()));
    }
}

/** Whether the call @ref codec_decoded_size makes cannot throw, as for @ref codec_encoded_size. */
template <bool Secret, class F, class View>
[[nodiscard]] constexpr bool codec_decoded_size_is_noexcept() {
    if constexpr (Secret && has_secret_decoded_size<F>) {
        return noexcept(
            codec<F>::decoded_size(secret_tag{}, std::declval<F const&>(), std::declval<View>()));
    } else {
        return noexcept(codec<F>::decoded_size(std::declval<F const&>(), std::declval<View>()));
    }
}

/** Whether the call @ref codec_encode makes cannot throw, as for @ref codec_encoded_size. */
template <bool Secret, class F, class View>
[[nodiscard]] constexpr bool codec_encode_is_noexcept() {
    if constexpr (Secret && has_secret_encode<F>) {
        return noexcept(codec<F>::encode(secret_tag{}, std::declval<F const&>(),
                                         std::declval<View>(), std::declval<std::span<char>>()));
    } else {
        return noexcept(codec<F>::encode(std::declval<F const&>(), std::declval<View>(),
                                         std::declval<std::span<char>>()));
    }
}

/** Whether the call @ref codec_decode makes cannot throw, as for @ref codec_encoded_size. */
template <bool Secret, class F, class View>
[[nodiscard]] constexpr bool codec_decode_is_noexcept() {
    if constexpr (Secret && has_secret_decode<F>) {
        return noexcept(codec<F>::decode(secret_tag{}, std::declval<F const&>(),
                                         std::declval<View>(),
                                         std::declval<std::span<std::uint8_t>>()));
    } else {
        return noexcept(codec<F>::decode(std::declval<F const&>(), std::declval<View>(),
                                         std::declval<std::span<std::uint8_t>>()));
    }
}

/**
 The exact size of the text of `input_view`: the format's secret arithmetic in a secret operation
 when it has one (R7), its `encoded_size` otherwise. `input_view` is the bytes as a `std::span`,
 or as a @ref bounded_bytes when their type states a bound, which a codec that holds an
 intermediate in place reads.
*/
template <bool Secret, class F, byte_view View>
[[nodiscard]] constexpr std::size_t codec_encoded_size(
    F const& format_value,
    View input_view) noexcept(codec_encoded_size_is_noexcept<Secret, F, View>()) {
    check_secret_overloads<F>();
    if constexpr (Secret && has_secret_encoded_size<F>) {
        return codec<F>::encoded_size(secret_tag{}, format_value, input_view);
    } else {
        return codec<F>::encoded_size(format_value, input_view);
    }
}

/**
 The exact size of the bytes of `text_characters`, the whole text checked: the format's secret
 arithmetic in a secret operation when it has one (R7), its `decoded_size` otherwise.
 `text_characters` is a `std::string_view`, or a @ref bounded_text when the text's type states a
 bound.
*/
template <bool Secret, class F, character_view View>
[[nodiscard]] constexpr result<std::size_t> codec_decoded_size(
    F const& format_value,
    View text_characters) noexcept(codec_decoded_size_is_noexcept<Secret, F, View>()) {
    check_secret_overloads<F>();
    if constexpr (Secret && has_secret_decoded_size<F>) {
        return codec<F>::decoded_size(secret_tag{}, format_value, text_characters);
    } else {
        return codec<F>::decoded_size(format_value, text_characters);
    }
}

/**
 Writes the text of `input_view` into `output_span`: the format's secret arithmetic in a secret
 operation when it has one (R7), its `encode` otherwise.
*/
template <bool Secret, class F, byte_view View>
[[nodiscard]] constexpr result<std::size_t> codec_encode(
    F const& format_value, View input_view,
    std::span<char> output_span) noexcept(codec_encode_is_noexcept<Secret, F, View>()) {
    check_secret_overloads<F>();
    if constexpr (Secret && has_secret_encode<F>) {
        return codec<F>::encode(secret_tag{}, format_value, input_view, output_span);
    } else {
        return codec<F>::encode(format_value, input_view, output_span);
    }
}

/**
 Writes the bytes of `text_characters` into `output_span`: the format's secret arithmetic in a
 secret operation when it has one (R7), its `decode` otherwise.
*/
template <bool Secret, class F, character_view View>
[[nodiscard]] constexpr result<std::size_t> codec_decode(
    F const& format_value, View text_characters,
    std::span<std::uint8_t> output_span) noexcept(codec_decode_is_noexcept<Secret, F, View>()) {
    check_secret_overloads<F>();
    if constexpr (Secret && has_secret_decode<F>) {
        return codec<F>::decode(secret_tag{}, format_value, text_characters, output_span);
    } else {
        return codec<F>::decode(format_value, text_characters, output_span);
    }
}

/**
 Whether `value_codec<F, V>` has an `encoded_size` of the arity of the core's call that takes
 `secret_tag` first, of any parameters after it and any result, as for a codec's.
*/
template <class F, class V>
concept takes_secret_value_encoded_size = requires(F const& format_value) {
    value_codec<F, V>::encoded_size(secret_tag{}, format_value, any_argument{});
};

/** Whether `value_codec<F, V>` has an `encode` of that arity that takes `secret_tag` first. */
template <class F, class V>
concept takes_secret_value_encode = requires(F const& format_value) {
    value_codec<F, V>::encode(secret_tag{}, format_value, any_argument{}, any_argument{});
};

/** Whether `value_codec<F, V>` has a `decode` of that arity that takes `secret_tag` first. */
template <class F, class V>
concept takes_secret_value_decode = requires(F const& format_value) {
    value_codec<F, V>::decode(secret_tag{}, format_value, any_argument{});
};

/** Whether `value_codec<F, V>` has an `encoded_size` that takes `secret_tag` first, a size. */
template <class F, class V>
concept has_secret_value_encoded_size = requires(F const& format_value, V const& held_value) {
    {
        value_codec<F, V>::encoded_size(secret_tag{}, format_value, held_value)
    } -> std::same_as<std::size_t>;
};

/** Whether `value_codec<F, V>` has an `encode` that takes `secret_tag` first and gives a result. */
template <class F, class V>
concept has_secret_value_encode =
    requires(F const& format_value, V const& held_value, value_output_span<F, V> output_span) {
        {
            value_codec<F, V>::encode(secret_tag{}, format_value, held_value, output_span)
        } -> std::same_as<result<std::size_t>>;
    };

/** Whether `value_codec<F, V>` has a `decode` that takes `secret_tag` first and gives a value. */
template <class F, class V>
concept has_secret_value_decode =
    requires(F const& format_value, value_input_view<F, V> input_view) {
        {
            value_codec<F, V>::decode(secret_tag{}, format_value, input_view)
        } -> std::same_as<result<V>>;
    };

/**
 Whether every overload of `value_codec<F, V>` that takes `secret_tag` first, whatever its
 parameters, is one the core calls and returns what the function of its name without the tag
 returns: the requirement of the check below.
*/
template <class F, class V>
inline constexpr bool secret_value_overloads_match =
    (!takes_secret_value_encoded_size<F, V> || has_secret_value_encoded_size<F, V>) &&
    (!takes_secret_value_encode<F, V> || has_secret_value_encode<F, V>) &&
    (!takes_secret_value_decode<F, V> || has_secret_value_decode<F, V>);

/**
 Stops the build when an overload of `value_codec<F, V>` that takes `secret_tag` first returns
 another type than the function without the tag, or takes parameters the core's arguments do not
 convert to, as @ref check_secret_overloads does for a codec (R7).
*/
template <class F, class V>
constexpr void check_secret_value_overloads() noexcept {
    // Qualified, so that the compiler's message names the requirement as the core's.
    static_assert(webcpp::codecs::detail::secret_value_overloads_match<F, V>,
                  "webcpp::codecs: an overload of a value codec's encoded_size, encode or decode "
                  "that takes detail::secret_tag first takes the parameters of the function "
                  "without it and returns what it returns: std::size_t for encoded_size, "
                  "webcpp::codecs::result<std::size_t> for encode, webcpp::codecs::result<Value> "
                  "for decode");
}

/**
 Whether the two bounds of `value_codec<F, V>` are in order: true unless it states both and its
 `max_decode_input_size` is below its `max_encoded_size`, the requirement of the check below.
*/
template <class F, class V>
inline constexpr bool value_bounds_ordered = [] {
    if constexpr (has_encoded_bound<value_codec<F, V>> &&
                  has_decode_input_bound<value_codec<F, V>>) {
        return std::size_t{value_codec<F, V>::max_decode_input_size} >=
               std::size_t{value_codec<F, V>::max_encoded_size};
    } else {
        return true;
    }
}();

/**
 Stops the build when `value_codec<F, V>` states a `max_decode_input_size` below its
 `max_encoded_size`: its decode would refuse its own longest encoding (ruling R2). Every encode
 and decode of the pair checks it, `over`'s of it included.
*/
template <class F, class V>
constexpr void check_value_bounds() noexcept {
    // Qualified, so that the compiler's message names the requirement as the core's.
    static_assert(webcpp::codecs::detail::value_bounds_ordered<F, V>,
                  "webcpp::codecs: a value codec's max_decode_input_size is below its "
                  "max_encoded_size, so its decode would refuse its own longest encoding");
}

/**
 Whether the call of `value_codec<F, V>::encoded_size` that @ref value_encoded_size makes cannot
 throw, as the value codec declares it.
*/
template <bool Secret, class F, class V>
[[nodiscard]] constexpr bool value_encoded_size_is_noexcept() {
    if constexpr (Secret && has_secret_value_encoded_size<F, V>) {
        return noexcept(value_codec<F, V>::encoded_size(secret_tag{}, std::declval<F const&>(),
                                                        std::declval<V const&>()));
    } else {
        return noexcept(
            value_codec<F, V>::encoded_size(std::declval<F const&>(), std::declval<V const&>()));
    }
}

/** Whether the call @ref value_encode makes cannot throw, as the value codec declares it. */
template <bool Secret, class F, class V>
[[nodiscard]] constexpr bool value_encode_is_noexcept() {
    if constexpr (Secret && has_secret_value_encode<F, V>) {
        return noexcept(value_codec<F, V>::encode(secret_tag{}, std::declval<F const&>(),
                                                  std::declval<V const&>(),
                                                  std::declval<value_output_span<F, V>>()));
    } else {
        return noexcept(value_codec<F, V>::encode(std::declval<F const&>(),
                                                  std::declval<V const&>(),
                                                  std::declval<value_output_span<F, V>>()));
    }
}

/**
 Whether the call @ref value_decode makes with a `View` cannot throw, as the value codec declares
 it for that view.
*/
template <bool Secret, class F, class V, class View>
[[nodiscard]] constexpr bool value_decode_is_noexcept() {
    if constexpr (Secret && has_secret_value_decode<F, V>) {
        return noexcept(value_codec<F, V>::decode(secret_tag{}, std::declval<F const&>(),
                                                  std::declval<View>()));
    } else {
        return noexcept(value_codec<F, V>::decode(std::declval<F const&>(), std::declval<View>()));
    }
}

/**
 The exact size of the encoding of `held_value`: the value codec's overload that takes
 `secret_tag` first in a secret operation when it has one (R7, which value codecs share with
 codecs), its `encoded_size` otherwise.
*/
template <bool Secret, class F, class V>
[[nodiscard]] constexpr std::size_t value_encoded_size(
    F const& format_value,
    V const& held_value) noexcept(value_encoded_size_is_noexcept<Secret, F, V>()) {
    check_secret_value_overloads<F, V>();
    check_value_bounds<F, V>();
    if constexpr (Secret && has_secret_value_encoded_size<F, V>) {
        return value_codec<F, V>::encoded_size(secret_tag{}, format_value, held_value);
    } else {
        return value_codec<F, V>::encoded_size(format_value, held_value);
    }
}

/**
 Writes the encoding of `held_value` into `output_span`, the span of the value codec's `output`:
 its secret overload in a secret operation when it has one (R7), its `encode` otherwise.
*/
template <bool Secret, class F, class V>
[[nodiscard]] constexpr result<std::size_t> value_encode(
    F const& format_value, V const& held_value,
    value_output_span<F, V> output_span) noexcept(value_encode_is_noexcept<Secret, F, V>()) {
    check_secret_value_overloads<F, V>();
    check_value_bounds<F, V>();
    // Zero can mean a sizing error. Let the ordinary encoder report it.
    if constexpr (!Secret && requires {
                      {
                          value_codec<F, V>::encode_preflighted(format_value, held_value,
                                                                output_span)
                      } -> std::same_as<result<std::size_t>>;
                  }) {
        static_assert(
            !value_encode_is_noexcept<Secret, F, V>() ||
            noexcept(value_codec<F, V>::encode_preflighted(format_value, held_value, output_span)));
        if (!output_span.empty()) {
            return value_codec<F, V>::encode_preflighted(format_value, held_value, output_span);
        }
    }
    if constexpr (Secret && has_secret_value_encode<F, V>) {
        return value_codec<F, V>::encode(secret_tag{}, format_value, held_value, output_span);
    } else {
        return value_codec<F, V>::encode(format_value, held_value, output_span);
    }
}

/** Check the same input budget for owning, in-place and composed value decoding. */
template <class F, class V, class View>
[[nodiscard]] constexpr bool exceeds_decode_bound(View const& input_view) noexcept {
    check_value_bounds<F, V>();
    if constexpr (has_decode_input_bound<value_codec<F, V>> &&
                  view_bound_v<View> > value_decode_bound<F, V>()) {
        return input_view.size() > value_decode_bound<F, V>();
    } else {
        return false;
    }
}

/**
 The value `input_view` decodes to: the value codec's secret overload in a secret operation when it
 has one (R7), its `decode` otherwise. `input_view` is the bytes or the characters as the core
 gives them, a @ref bounded_bytes or a @ref bounded_text when their type states a bound.

 It handles the owning typed decode of bytes and of text and `over`'s
 call of its inner value codec, so that the value codec's decode bound is enforced on every path
 (owner decision 29): an input longer than the value codec's `max_decode_input_size` is
 @ref error::input_too_long, the value codec not called; a view whose bound is known at compile
 time and at most the decode bound skips the check. A secret refusal is made inside the caller's
 timing guard and reads the input's length alone.
*/
template <bool Secret, class V, class F, class View>
[[nodiscard]] constexpr result<V> value_decode(F const& format_value, View input_view) noexcept(
    value_decode_is_noexcept<Secret, F, V, View>()) {
    check_secret_value_overloads<F, V>();
    if (exceeds_decode_bound<F, V>(input_view)) {
        return make_error_code(error::input_too_long);
    }
    if constexpr (Secret && has_secret_value_decode<F, V>) {
        return value_codec<F, V>::decode(secret_tag{}, format_value, input_view);
    } else {
        return value_codec<F, V>::decode(format_value, input_view);
    }
}

/**
 Whether the elements a secret transformer holds in its own storage are wiped by
 `secure::erase_secret`, which writes them as bytes: trivially copyable ones (D21). A public
 transformer wipes nothing, and holds elements of any type.
*/
template <bool Secret, class Element>
inline constexpr bool wipeable_elements_v = !Secret || std::is_trivially_copyable_v<Element>;

/**
 Wipes `wiped` by `secure::erase_secret` when it goes, when `Engaged`: the scope guard of a secret
 operation's temporary, which wipes it also when the operation returns early or an allocation
 throws (owner decision 24).

 @tparam Engaged Whether the operation is secret; a public one wipes nothing.
 @tparam Element The temporary's element type.
*/
template <bool Engaged, class Element>
class temporary_wipe {
public:
    /** Wipes `wiped`, when `Engaged`, at the end of the scope. */
    explicit temporary_wipe(std::span<Element> wiped) noexcept : wiped_(wiped) {}

    /** Not copyable: one guard for one temporary. */
    temporary_wipe(temporary_wipe const&) = delete;
    /** Not copyable: one guard for one temporary. */
    temporary_wipe& operator=(temporary_wipe const&) = delete;
    /** Not movable: the guard is the scope's. */
    temporary_wipe(temporary_wipe&&) = delete;
    /** Not movable: the guard is the scope's. */
    temporary_wipe& operator=(temporary_wipe&&) = delete;

    /** Wipes the temporary, when `Engaged`. */
    ~temporary_wipe() {
        if constexpr (Engaged) {
            secure::erase_secret(wiped_);
        }
    }

private:
    std::span<Element> wiped_;
};

}  // namespace detail

}  // namespace webcpp::codecs

#endif  // WEBCPP_CODECS_DETAIL_CORE_SECRECY_HPP
