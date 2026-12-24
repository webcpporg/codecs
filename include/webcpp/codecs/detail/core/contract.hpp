// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

/**
 The format contract of webcpp::codecs: the two specialization points `codec` and `value_codec`,
 the concepts that say which pairs convert, the inputs the core reads, and the refusal of a pair
 that does not convert.
*/
#ifndef WEBCPP_CODECS_DETAIL_CORE_CONTRACT_HPP
#define WEBCPP_CODECS_DETAIL_CORE_CONTRACT_HPP

#include <webcpp/codecs/config.hpp>

#include <webcpp/codecs/detail/core/error.hpp>
#include <webcpp/codecs/detail/core/size_maximum.hpp>

#include <algorithm>
#include <array>
#include <concepts>
#include <cstddef>
#include <cstdint>
#include <iterator>
#include <limits>
#include <optional>
#include <ranges>
#include <span>
#include <string>
#include <string_view>
#include <type_traits>
#include <vector>

namespace webcpp::codecs {

/**
 The conversion of a format between bytes and text: declared by the core, never defined, and
 specialized by each format's header for its format's type.

 A specialization has six functions and one constant, every function `noexcept`, and every
 public operation of codecs is written over them alone:

 @code
 template <> struct codec<formats::hex_t> {
     // Whether encode and decode run in a time that does not depend on the data.
     static constexpr bool constant_time = true;
     // A bound on the text of input_size bytes, over every option of the format,
     // SIZE_MAX when it does not fit in std::size_t.
     static constexpr std::size_t max_encoded_size(std::size_t input_size) noexcept;
     // A bound on the bytes of text_size characters, SIZE_MAX when it does not fit.
     static constexpr std::size_t max_decoded_size(std::size_t text_size) noexcept;
     // The exact size of the text the format writes for input.
     static constexpr std::size_t encoded_size(formats::hex_t const& format_value,
                                               std::span<std::uint8_t const> input_bytes) noexcept;
     // The exact size of the bytes text decodes to, the whole text checked.
     static result<std::size_t> decoded_size(formats::hex_t const& format_value,
                                             std::string_view text_value) noexcept;
     static result<std::size_t> encode(formats::hex_t const& format_value,
                                       std::span<std::uint8_t const> input_bytes,
                                       std::span<char> output_buffer) noexcept;
     static result<std::size_t> decode(formats::hex_t const& format_value,
                                       std::string_view text_value,
                                       std::span<std::uint8_t> output_buffer) noexcept;
 };
 @endcode

 The bounds saturate at `SIZE_MAX`, which means "does not fit": an input whose bound saturates is
 refused with @ref error::input_too_long before it is read. When a data error is found, the one
 with the lowest value of @ref error is reported. A size without an error channel (`encoded_size`
 here, the core's `codecs::encoded_size`, a transformer's `output_size`) keeps one rule for an
 input the encode refuses: `SIZE_MAX` when it is refused for its size, 0 when it is refused for a
 fault of the configuration or of the encode.

 Three kinds of function are optional. A format whose arithmetic differs when the operation is
 secret (base58's) also has overloads of `encoded_size`, `decoded_size`, `encode` or `decode` that
 take `detail::secret_tag` first, which the core calls in a secret operation (ruling R7). A format
 that has a configuration (a human-readable part, a label, an option) also has the function that
 checks it:

 @code
     // The fault of format_value's configuration, std::nullopt when it has none.
     static constexpr std::optional<error> configuration_fault(
         formats::bech32_t const& format_value) noexcept;
 @endcode

 The core calls it first in every form, before any size check and any data, and returns its
 error unchanged, so that a fault of the configuration wins over every data error; a stream
 transformer reports it from its first call, whatever it is, and from every call after, and gives
 its links nothing. The other functions of the codec are called only for a format whose
 configuration has no fault, and check nothing of it. A codec without the function is of a format
 that has no configuration. One of another signature (another parameter, another result, not
 `noexcept`, not `static`) stops the build.

 A format whose encode refuses an input that its decode has nothing to say of (bech32's missing
 human-readable part, its text past the instance's longest and a word above 31 in words mode, the
 armor's missing label) also has the function that finds it, so that a token is never prepared
 nor a result made for an encode that then fails:

 @code
     // The fault an encode of input_bytes has, std::nullopt when it has none.
     static constexpr std::optional<error> encode_fault(
         formats::bech32_t const& format_value, std::span<std::uint8_t const> input_bytes) noexcept;
 @endcode

 The core calls it in every encode form after `configuration_fault` and before its own size check
 and any `prepare`, and returns its error unchanged: a fault of the format that its encode alone
 has thus wins over the size fault whatever the input's size. It may read the input, of any size:
 one that reads it checks the size first (bech32 refuses a text past its longest before it reads a
 word), and one that reads secret bytes does so in constant time, the verdict declassified once.
 The codec's `encode` is then called only for an input without such a fault, and may check it
 again. One of another signature stops the build, as for `configuration_fault`.

 Each function takes the parameter types written above, which D3 names:
 `std::span<std::uint8_t const>` for the bytes read, `std::string_view` for the text read,
 `std::span<char>` and `std::span<std::uint8_t>` for the output, never a deduced template
 parameter. The core gives the bytes or the text of an input whose type states its size
 (`std::array`, `text<N>`) as a `detail::bounded_bytes<N>` or a `detail::bounded_text<N>`, a view
 that converts to those types implicitly and `noexcept`, so that a codec's `noexcept` reaches the
 operation; the view is no range, and a function template that deduced its parameter would get the
 view and could not read it. `over` is the one codec that takes the views, to read the bound they
 state.

 @tparam Format The format's type.
*/
template <class Format>
struct codec;

/**
 The conversion of a format between a typed value and its encoding: declared by the core, never
 defined, and specialized by the library that owns the format or the type, in the header that
 defines the pair.

 A specialization states the kind of its encoding and has the functions of the directions it
 converts, encoding only, decoding only, or both:

 @code
 template <> struct value_codec<crypto::formats::pkcs8_t, crypto::curves::p256::keypair> {
     static constexpr codecs::output_kind output = codecs::output_kind::bytes;
     static constexpr bool secret = true;                  // optional; false when absent
     static constexpr std::size_t max_encoded_size = 138;  // optional; a fixed result when present
     // optional; the longest input decode accepts
     static constexpr std::size_t max_decode_input_size = 138;
     static std::size_t encoded_size(crypto::formats::pkcs8_t const& format_value,
                                     crypto::curves::p256::keypair const& held_value) noexcept;
     static result<std::size_t> encode(crypto::formats::pkcs8_t const& format_value,
                                       crypto::curves::p256::keypair const& held_value,
                                       std::span<std::uint8_t> output_buffer) noexcept;
     static result<crypto::curves::p256::keypair> decode(
         crypto::formats::pkcs8_t const& format_value,
         std::span<std::uint8_t const> input_bytes) noexcept;
 };
 @endcode

 `max_decode_input_size`, optional, is the longest input `decode` accepts, in the elements it reads
 (bytes, or characters for a value codec of text): its acceptance contract, which the core
 enforces on every path of a decode, the typed `decode<Value>` and `over`'s call of the value
 codec alike, by refusing a longer input with @ref error::input_too_long before the value codec is
 called, after the format's configuration fault; an input of exactly the bound reaches it, and a
 bound below the longest valid input refuses that input everywhere. A value codec that states both
 bounds with `max_decode_input_size` below `max_encoded_size` stops the build: its decode would
 refuse its own longest encoding.

 A value codec may set `static constexpr bool requires_counted_input = true` to exclude
 built-in character arrays from typed `decode` and `decode_into`. Such an array would otherwise
 stop at the first zero byte. Pass an explicitly sized string view or span to preserve all bytes.
 The default follows the usual string literal rule.

 A value codec of bytes may provide `encode_append(format, value, target)` for an ordinary
 one-pass write into a `std::vector<std::uint8_t, A>&`. It appends only, preserving the
 prefix even on failure. It returns `result<std::size_t>` with the number of bytes appended
 or the usual error, including @ref error::input_too_long on size refusal. The core restores the
 previous size on failure or exception. This hook must not depend on a previous size query.

 A value codec may provide `encode_preflighted` with the same arguments, result, errors and
 nonthrowing guarantee as `encode`. For ordinary operations, after successfully checking the
 exact size of an unchanged value and format, the core can supply a nonempty span of exactly
 that size to this function. Empty output and secret operations retain the usual dispatch.
 Direct calls to `encode` still require no prior sizing.

 A value codec that publishes conversion diagnostics may additionally provide
 `encode_for_size` with the same parameters, result and nonthrowing contract as `encode`.
 It writes identical bytes/errors into explicit intermediate storage without publishing
 conversion state. Exact size calculations through `over` use this optional operation and
 propagate it through nested compositions; absent it, existing codecs retain their `encode`.
 A codec providing both an ordinary `encode_for_size` and a distinct `secret_tag` encoder must
 provide the corresponding tagged `encode_for_size` when secret sizing is instantiated.
 This preserves secret arithmetic without publishing diagnostics. Codecs with no sizing hook
 retain their existing behavior. Public operation entry is independent of this size-only write.

 A value codec whose `output` is @ref output_kind::text writes a `std::span<char>` and reads a
 `std::string_view`. The errors it returns, of any category, reach the caller unchanged. Its
 `decode` takes `std::span<std::uint8_t const>` or `std::string_view`, not a deduced parameter, as
 a codec's functions do: the core may give it a `detail::bounded_bytes<N>` or a
 `detail::bounded_text<N>`, which converts to them. Its `encoded_size`, `encode` and `decode` may
 also have overloads that take `detail::secret_tag` first, which the core calls in a secret
 operation (ruling R7), as for a codec.

 @tparam Format The format's type.
 @tparam Value The value's type.
*/
template <class Format, class Value>
struct value_codec;

/**
 Observes the start of one public encode/decode operation without reading its input.

 A specialization supplies static void begin(Format const&) noexcept. The public operation
 invokes it once before configuration checks, capacity checks, token preparation or allocation.
 Internal counting/writing phases and standalone size queries never invoke it.

 @tparam Format The concrete configured format.
*/
template <class Format>
struct operation_entry {
    /** Starts an operation; the default format has no operation-local collector.
     @param format_value The selected configured format.
    */
    static void begin(Format const& format_value) noexcept { static_cast<void>(format_value); }
};

namespace detail {
/** Invokes the public hook only when its declared nonthrowing contract is satisfied. */
template <class Format>
void enter_operation(Format const& format_value) noexcept {
    static_assert(noexcept(operation_entry<Format>::begin(format_value)),
                  "webcpp::codecs: operation_entry::begin must be noexcept");
    operation_entry<Format>::begin(format_value);
}
}  // namespace detail

/**
 A list of formats, by type: what a @ref value_formats declaration states, and what a refusal of a
 format the type does not have prints, in its failed requirement's template arguments.

 @tparam Formats The formats' types.
*/
template <class... Formats>
struct format_list {};

/** The direction of a conversion, for a reason of a @ref value_formats that holds in one alone. */
enum class direction : unsigned char {
    /** From the value to its encoding. */
    encode,
    /** From the encoding to the value. */
    decode,
};

/**
 The formats a value type has, declared by the library that owns the type: declared by the core,
 never defined, as @ref value_codec is, and specialized for a type, fully or by a partial
 specialization constrained by a concept (a library's family of types at once).

 A value codec is one pair; the declaration is the type's whole list, so that a refusal says what
 the type has, and the place of a library's reasons, so that a refusal says why in the library's
 words:

 @code
 template <> struct value_formats<toy::point> {
     // Required: the formats the type has, printed by a refusal.
     using formats = codecs::format_list<toy::raw_t, toy::spki_t>;

     // Optional: whether the type has Format, for a list that names a family;
     // by default, Format is one of formats.
     template <class Format>
     static constexpr bool has_format =
         std::same_as<Format, toy::raw_t> || std::same_as<Format, toy::spki_t>;

     // Optional, together: whether the pair has a reason of its own in Direction,
     // and the library's sentence, a static_assert false for those pairs alone.
     template <class Format, codecs::direction Direction>
     static constexpr bool has_reason =
         std::same_as<Format, toy::raw_t> && Direction == codecs::direction::decode;
     template <class Format, codecs::direction Direction>
     static constexpr void refuse() noexcept {
         static_assert(!has_reason<Format, Direction>, "toy: a point decodes from its spki form");
     }
 };
 @endcode

 For a declared `Value`, the pair of `Format` and `Value` converts in a direction exactly when it
 has no reason of its own in that direction (`has_reason` false or absent); the type has the
 format (`has_format<Format>`, by default `Format` in `formats`), or `Format` is
 `over<Outer, Inner, Allocator>` and the pair of `Inner` and `Value` converts in that direction
 (a declared type composes under any outer codec, unless a reason refuses the composition); and a
 value codec of the pair converts in that direction. @ref encodable and @ref decodable are true
 exactly then for encoding and owning decoding. The operations `encode`, `encoded_size`, the typed
 `decode<Value>` and @ref check_conversion refuse any other pair with one error, the first
 that applies: the declaration's `refuse<Format, Direction>()`; for a format the type does not
 have, codecs' assertion whose requirement,
 `webcpp::codecs::detail::format_listed<Format, Value, List>`, prints the declaration's `formats`
 as `List`; for a format the type has and no value codec of the pair converts, codecs' assertion
 that the type lists the format and no value codec of the pair encodes it (or decodes it). A
 composition the type does not have is refused as its inner link is, after any reason given for
 the composition itself.

 A direct `decode_into` applies the same declaration in the decode direction to its own hook.
 It requires no owning decode and leaves overload resolution when the declaration refuses it.

 The members' shapes are fixed: `has_format` takes the format alone, and `has_reason` and
 `refuse` take the format and then the direction, as above; a member of another shape is not
 found, and the type is read as not stating it. `refuse<Format, Direction>()` must stop the build
 for every pair whose `has_reason` is true, its sentence the build's one error: codecs calls it
 instead of converting, and an operation it does not stop returns an error, never a value. A type
 with no declaration converts and is refused as before: the declaration governs a value codec's
 pairs only, never the bytes a `codec` encodes or decodes. A pair that has a value codec is a value
 codec's pair even when the type is also a byte input or a byte result: its declaration governs it,
 and the pair is never converted as bytes instead.

 @tparam Value The value's type.
*/
template <class Value>
struct value_formats;

/** The fixed text result: `N` characters in place and a size (defined in results.hpp). */
template <std::size_t N>
class text;

/** The fixed bytes result: `N` bytes in place and a size (defined in results.hpp). */
template <std::size_t N>
class bytes;

/**
 Lets a library's fixed type be the target of a typed decode.

 A specialization has `static constexpr std::size_t size` and
 `static std::span<std::uint8_t, size> writable(T&) noexcept`, and the decode fills exactly `size`
 bytes. Declared by the core, never defined.

 @tparam T The library's fixed type.
*/
template <class T>
struct fixed_byte_storage;

/** What a value codec's encoding is made of. */
enum class output_kind : unsigned char {
    /** Bytes: the encoding is written to a `std::span<std::uint8_t>`. */
    bytes = 1,
    /** Text: the encoding is written to a `std::span<char>`. */
    text = 2,
};

/**
 A format: a copyable type with a constant `name` that converts to `std::string_view`, passed by
 value as the first argument of every operation.

 @tparam F The type to check.
*/
template <class F>
concept format = std::copyable<F> && requires {
    { F::name } -> std::convertible_to<std::string_view>;
};

namespace detail {

/** An element type of one byte: `std::uint8_t`, `unsigned char`, `char` or `std::byte`. */
template <class T>
concept byte_element =
    std::same_as<std::remove_cv_t<T>, std::uint8_t> ||
    std::same_as<std::remove_cv_t<T>, unsigned char> || std::same_as<std::remove_cv_t<T>, char> ||
    std::same_as<std::remove_cv_t<T>, std::byte>;

/** A contiguous sized range of byte elements. */
template <class T>
concept byte_range =
    std::ranges::contiguous_range<T const&> && std::ranges::sized_range<T const&> &&
    byte_element<std::ranges::range_value_t<T const&>>;

/** Whether `T` is `text<N>` or `bytes<N>`, the fixed results, which are inputs too. */
template <class T>
struct fixed_result_type : std::false_type {};

/** A `text<N>`. */
template <std::size_t N>
struct fixed_result_type<text<N>> : std::true_type {};

/** A `bytes<N>`. */
template <std::size_t N>
struct fixed_result_type<bytes<N>> : std::true_type {};

/** A type of a constant `size()` that converts to a span of that many bytes: `secure::secret`. */
template <class T>
concept static_byte_view = requires { typename std::integral_constant<std::size_t, T::size()>; } &&
                           std::convertible_to<T const&, std::span<std::uint8_t const, T::size()>>;

/**
 A byte input: a contiguous sized range of `std::uint8_t`, `unsigned char`, `char` or `std::byte`
 (a string literal is read as a `std::string_view`, B5), a type with a static constexpr `size()`
 that converts to `std::span<std::uint8_t const, size()>` (`secure::secret`), or a fixed result
 (`text<N>`, `bytes<N>`), which is read through its `view()`.
*/
template <class T>
concept byte_input =
    byte_range<std::remove_cvref_t<T>> || static_byte_view<std::remove_cvref_t<T>> ||
    fixed_result_type<std::remove_cvref_t<T>>::value;

/** A contiguous sized range of `char`. */
template <class T>
concept char_range =
    std::ranges::contiguous_range<T const&> && std::ranges::sized_range<T const&> &&
    std::same_as<std::remove_cv_t<std::ranges::range_value_t<T const&>>, char>;

/**
 A text input: anything a `std::string_view` is made from, a contiguous sized range of `char`
 included (D7).
*/
template <class T>
concept text_input =
    std::convertible_to<T const&, std::string_view> || char_range<std::remove_cvref_t<T>>;

/** The size of an input known at compile time, else `std::dynamic_extent`. */
template <class T>
struct static_input_size : std::integral_constant<std::size_t, std::dynamic_extent> {};

/** A `std::array` of bytes: its size. */
template <class Element, std::size_t N>
    requires byte_element<Element>
struct static_input_size<std::array<Element, N>> : std::integral_constant<std::size_t, N> {};

/** An array of bytes other than `char`: its size; a `char` array is read as a text (B5). */
template <class Element, std::size_t N>
    requires(byte_element<Element> && !std::same_as<std::remove_cv_t<Element>, char>)
// NOLINTNEXTLINE(modernize-avoid-c-arrays): an array of bytes is one of the inputs (D7)
struct static_input_size<Element[N]> : std::integral_constant<std::size_t, N> {};

/** A span of bytes of a static extent: its extent. */
template <class Element, std::size_t N>
    requires(byte_element<Element> && N != std::dynamic_extent)
struct static_input_size<std::span<Element, N>> : std::integral_constant<std::size_t, N> {};

/** A type of a constant size that converts to a span of that many bytes: its size. */
template <static_byte_view T>
struct static_input_size<T> : std::integral_constant<std::size_t, T::size()> {};

/** A `text<N>`: its capacity. */
template <std::size_t N>
struct static_input_size<text<N>> : std::integral_constant<std::size_t, N> {};

/** A `bytes<N>`: its capacity. */
template <std::size_t N>
struct static_input_size<bytes<N>> : std::integral_constant<std::size_t, N> {};

}  // namespace detail

/**
 The size of an input of type `T` when it is known at compile time, else `std::dynamic_extent`.

 It is known for a `std::array` and a `std::span` of a static extent of byte elements, an array of
 `std::uint8_t`, `unsigned char` or `std::byte`, `text<N>` and `bytes<N>` (their capacity), and a
 type with a static constexpr `size()` that converts to `std::span<std::uint8_t const, size()>`,
 as `secure::secret<N>` does. An array of
 `char`, a string literal, is read as a `std::string_view` and its size is not static (B5).

 @tparam T The input's type; a reference and `const` are ignored.
*/
template <class T>
inline constexpr std::size_t static_input_size_v =
    detail::static_input_size<std::remove_cvref_t<T>>::value;

namespace detail {

/** Whether `codec<F>` is specialized. */
template <class F>
concept has_codec = requires { sizeof(codec<F>); };

/**
 An argument that converts to any type, which a probe passes where the core's own argument might
 not convert to a parameter: unevaluated, never defined.
*/
struct any_argument {
    /** Converts to any type, a reference to `const` included. */
    template <class T>
    // The probe's argument converts to anything, which is its purpose.
    // NOLINTNEXTLINE(google-explicit-constructor,hicpp-explicit-conversions,misc-explicit-constructor)
    operator T() const noexcept;
};

/**
 Whether `codec<F>` names a `configuration_fault` of one argument that an object of the codec
 calls, static or not, of any parameter and any result: a non-static one, which the core's call
 `codec<F>::configuration_fault(format_value)` cannot reach, is found too, so that it cannot be
 passed over.
*/
template <class F>
concept names_configuration_fault =
    requires(codec<F>& codec_object) { codec_object.configuration_fault(any_argument{}); };

/**
 Whether `codec<F>` has a static `configuration_fault` of one argument, of any parameter and any
 result: one the core's argument does not convert to is found too, so that it cannot be passed
 over.
*/
template <class F>
concept takes_configuration_fault = requires { codec<F>::configuration_fault(any_argument{}); };

/**
 Whether `codec<F>` has the `configuration_fault` of the contract: it takes the format, is
 `noexcept`, and gives a `std::optional<error>`.
*/
template <class F>
concept has_configuration_fault = requires(F const& format_value) {
    { codec<F>::configuration_fault(format_value) } noexcept -> std::same_as<std::optional<error>>;
};

/**
 Stops the build when `codec<F>` has a `configuration_fault` of another signature than the
 contract's, or one that is not static: it would otherwise be passed over, and a fault of the
 configuration never reported.
*/
template <class F>
constexpr void check_configuration_fault() noexcept {
    // Qualified, so that the compiler's message names the requirement as the core's. A non-static
    // hook is refused by the first check alone: the second asks for the static form only.
    static_assert(!webcpp::codecs::detail::names_configuration_fault<F> ||
                      webcpp::codecs::detail::takes_configuration_fault<F>,
                  "webcpp::codecs: a codec's configuration_fault is a static member function, "
                  "called as codec<Format>::configuration_fault(format_value)");
    static_assert(!webcpp::codecs::detail::takes_configuration_fault<F> ||
                      webcpp::codecs::detail::has_configuration_fault<F>,
                  "webcpp::codecs: a codec's configuration_fault takes the format by reference to "
                  "const, is noexcept and returns std::optional<webcpp::codecs::error>");
}

/**
 How the core asks a format for the fault of its configuration: `codec<F>::configuration_fault`
 where the codec has it, else none. `over` specializes it for every chain, a chain of a value
 codec's link included, as its links' faults (over.hpp).

 @tparam F The format's type.
*/
template <class F>
struct configuration_probe {
    /**
     The fault of `format_value`'s configuration.

     @param format_value The format.
     @return The fault, or `std::nullopt` when the format's configuration has none or the format
     has no configuration.
    */
    [[nodiscard]] static constexpr std::optional<error> fault(
        [[maybe_unused]] F const& format_value) noexcept {
        // One return a branch, so that no return is unreachable (MSVC's C4702 at /W4).
        if constexpr (has_codec<F>) {
            check_configuration_fault<F>();
            if constexpr (has_configuration_fault<F>) {
                return codec<F>::configuration_fault(format_value);
            } else {
                return std::nullopt;
            }
        } else {
            return std::nullopt;
        }
    }
};

/**
 The fault of `format_value`'s configuration, which every form of the core checks first, before
 any size check and any data, so that it wins over every data error (B23).
*/
template <class F>
[[nodiscard]] constexpr std::optional<error> configuration_fault_of(
    F const& format_value) noexcept {
    return configuration_probe<F>::fault(format_value);
}

/**
 Whether `codec<F>` names an `encode_fault` of two arguments that an object of the codec calls,
 static or not, of any parameters and any result, as @ref names_configuration_fault finds a
 `configuration_fault`, so that a non-static one cannot be passed over.
*/
template <class F>
concept names_encode_fault =
    requires(codec<F>& codec_object) { codec_object.encode_fault(any_argument{}, any_argument{}); };

/**
 Whether `codec<F>` has a static `encode_fault` of two arguments, of any parameters and any result.
*/
template <class F>
concept takes_encode_fault = requires { codec<F>::encode_fault(any_argument{}, any_argument{}); };

/**
 Whether `codec<F>` has the `encode_fault` of the contract: it takes the format and the bytes, is
 `noexcept`, and gives a `std::optional<error>`.
*/
template <class F>
concept has_encode_fault =
    requires(F const& format_value, std::span<std::uint8_t const> input_bytes) {
        {
            codec<F>::encode_fault(format_value, input_bytes)
        } noexcept -> std::same_as<std::optional<error>>;
    };

/**
 Stops the build when `codec<F>` has an `encode_fault` of another signature than the contract's,
 or one that is not static: it would otherwise be passed over, and a token prepared for an encode
 that then fails.
*/
template <class F>
constexpr void check_encode_fault() noexcept {
    // Qualified, so that the compiler's message names the requirement as the core's.
    static_assert(!webcpp::codecs::detail::names_encode_fault<F> ||
                      webcpp::codecs::detail::takes_encode_fault<F>,
                  "webcpp::codecs: a codec's encode_fault is a static member function, called as "
                  "codec<Format>::encode_fault(format_value, input_bytes)");
    static_assert(!webcpp::codecs::detail::takes_encode_fault<F> ||
                      webcpp::codecs::detail::has_encode_fault<F>,
                  "webcpp::codecs: a codec's encode_fault takes the format by reference to const "
                  "and the bytes as std::span<const std::uint8_t>, is noexcept and returns "
                  "std::optional<webcpp::codecs::error>");
}

/**
 How the core asks a format whether it refuses to encode an input: `codec<F>::encode_fault` where
 the codec has it, else none. `over` specializes it for every chain, as its links' faults
 (over.hpp).

 @tparam F The format's type.
*/
template <class F>
struct encode_probe {
    /**
     The fault an encode of the bytes `input_view` in `format_value` has.

     @tparam Secret Whether the operation is secret.
     @tparam View The view of the bytes the core gives a codec.
     @param format_value The format, whose configuration has no fault.
     @param input_view The bytes.
     @return The fault, or `std::nullopt`.
    */
    template <bool Secret, class View>
    [[nodiscard]] static constexpr std::optional<error> fault(
        [[maybe_unused]] F const& format_value, [[maybe_unused]] View input_view) noexcept {
        // One return a branch, so that no return is unreachable (MSVC's C4702 at /W4).
        if constexpr (has_codec<F>) {
            check_encode_fault<F>();
            if constexpr (has_encode_fault<F>) {
                return codec<F>::encode_fault(
                    format_value, static_cast<std::span<std::uint8_t const>>(input_view));
            } else {
                return std::nullopt;
            }
        } else {
            return std::nullopt;
        }
    }

    /**
     The fault an encode of the value `held_value` in `format_value` has, which a value codec
     reports from its own `encode`: none, but for a chain (over.hpp).

     @tparam Secret Whether the operation is secret.
     @return `std::nullopt`.
    */
    template <bool Secret, class Value>
    [[nodiscard]] static constexpr std::optional<error> value_fault(
        F const& /*format_value*/, Value const& /*held_value*/) noexcept {
        return std::nullopt;
    }
};

/** Whether `T` is a byte result the core builds: a string, a vector or an array of bytes. */
template <class T>
struct byte_result_type : std::false_type {};

/** A string of `char`, whatever its traits and allocator. */
template <class Traits, class Allocator>
struct byte_result_type<std::basic_string<char, Traits, Allocator>> : std::true_type {};

/** A vector of `std::uint8_t`, whatever its allocator. */
template <class Allocator>
struct byte_result_type<std::vector<std::uint8_t, Allocator>> : std::true_type {};

/** An array of `N` bytes, which a decode fills exactly. */
template <std::size_t N>
struct byte_result_type<std::array<std::uint8_t, N>> : std::true_type {};

/** A `bytes<N>`: a decode fills up to `N` bytes. */
template <std::size_t N>
struct byte_result_type<bytes<N>> : std::true_type {};

/** Whether `fixed_byte_storage<T>` is specialized. */
template <class T>
concept fixed_target = requires { sizeof(fixed_byte_storage<T>); };

/** A library's fixed type, a decode fills exactly its size. */
template <class T>
    requires fixed_target<T>
struct byte_result_type<T> : std::true_type {};

/** A byte result the core builds from a decode (D5); later parts add their own types. */
template <class T>
concept byte_result = byte_result_type<std::remove_cvref_t<T>>::value;

/** The span a value codec of `Format` and `Value` encodes into, by its `output`. */
template <class Format, class Value>
using value_output_span =
    std::conditional_t<value_codec<Format, Value>::output == output_kind::bytes,
                       std::span<std::uint8_t>, std::span<char>>;

/** The input a value codec of `Format` and `Value` decodes from, by its `output`. */
template <class Format, class Value>
using value_input_view =
    std::conditional_t<value_codec<Format, Value>::output == output_kind::bytes,
                       std::span<std::uint8_t const>, std::string_view>;

/** Whether `Codec`, a value codec, states `max_encoded_size`: its result is a fixed one. */
template <class Codec>
concept has_encoded_bound = requires {
    { Codec::max_encoded_size } -> std::convertible_to<std::size_t>;
};

/** Whether `Codec`, a value codec, states `max_decode_input_size`: the longest input it decodes. */
template <class Codec>
concept has_decode_input_bound = requires {
    { Codec::max_decode_input_size } -> std::convertible_to<std::size_t>;
};

/**
 The decode bound `value_codec<F, V>` states, its `max_decode_input_size`, or
 `std::dynamic_extent` (equal to `SIZE_MAX`, which bounds nothing) when it states none.
*/
template <class F, class V>
[[nodiscard]] consteval std::size_t value_decode_bound() noexcept {
    if constexpr (has_decode_input_bound<value_codec<F, V>>) {
        return value_codec<F, V>::max_decode_input_size;
    } else {
        return std::dynamic_extent;
    }
}

/** Whether `value_codec<F, V>` is specialized with `output`, `encoded_size` and `encode`. */
template <class V, class F>
concept value_encodable =
    requires { sizeof(value_codec<F, std::remove_cvref_t<V>>); } &&
    requires(F const& format_value, std::remove_cvref_t<V> const& held_value,
             value_output_span<F, std::remove_cvref_t<V>> output_span) {
        {
            value_codec<F, std::remove_cvref_t<V>>::encoded_size(format_value, held_value)
        } -> std::same_as<std::size_t>;
        {
            value_codec<F, std::remove_cvref_t<V>>::encode(format_value, held_value, output_span)
        } -> std::same_as<result<std::size_t>>;
    };

/** Whether `value_codec<F, V>` is specialized with `output` and `decode`. */
template <class V, class F>
concept value_decodable = requires {
    sizeof(value_codec<F, std::remove_cvref_t<V>>);
} && requires(F const& format_value, value_input_view<F, std::remove_cvref_t<V>> input_view) {
    {
        value_codec<F, std::remove_cvref_t<V>>::decode(format_value, input_view)
    } -> std::same_as<result<std::remove_cvref_t<V>>>;
};

/** Whether `value_formats<V>` is specialized for `V` (its cv and reference removed): declared. */
template <class Value>
inline constexpr bool declared_v = requires { sizeof(value_formats<std::remove_cvref_t<Value>>); };

/**
 The requirement of the refusal of a format a declared type does not have: false for every pair,
 so that its static assertion prints the format's type, the value's type and `List`, the
 declaration's @ref format_list.
*/
template <class Format, class Value, class List>
inline constexpr bool format_listed = false;

/** Whether `Format` is one of the formats of `List`, a @ref format_list. */
template <class Format, class List>
inline constexpr bool in_format_list = false;

/** One of the formats of a @ref format_list. */
template <class Format, class... Formats>
inline constexpr bool in_format_list<Format, format_list<Formats...>> =
    (std::same_as<Format, Formats> || ...);

/**
 The inner link of a composition, `over<Outer, Inner, Allocator>` (its `type`, specialized in
 over.hpp), and nothing for another format.
*/
template <class Format>
struct composition_inner {};

/** Whether `Format` is a composition, `over<Outer, Inner, Allocator>`. */
template <class Format>
concept composition = requires { typename composition_inner<Format>::type; };

/** Whether a value codec of `Format` and `Value` converts in `Direction`, as the genesis says. */
template <direction Direction, class Value, class Format>
[[nodiscard]] consteval bool value_converts() noexcept {
    if constexpr (Direction == direction::encode) {
        return value_encodable<Value, Format>;
    } else {
        return value_decodable<Value, Format>;
    }
}

/**
 Whether `Declaration`, a @ref value_formats, states `has_format<Format>`. A partial specialization
 over `std::void_t`, where MSVC 14.3 finds no member variable template through a requires
 expression.
*/
template <class Declaration, class Format, class = void>
inline constexpr bool states_has_format = false;

/** A declaration that states `has_format<Format>`. */
template <class Declaration, class Format>
inline constexpr bool states_has_format<
    Declaration, Format,
    std::void_t<std::bool_constant<static_cast<bool>(Declaration::template has_format<Format>)>>> =
    true;

/** Whether `Declaration`, a @ref value_formats, states `has_reason<Format, Direction>`. */
template <class Declaration, class Format, direction Direction, class = void>
inline constexpr bool states_has_reason = false;

/** A declaration that states `has_reason<Format, Direction>`. */
template <class Declaration, class Format, direction Direction>
inline constexpr bool
    states_has_reason<Declaration, Format, Direction,
                      std::void_t<std::bool_constant<static_cast<bool>(
                          Declaration::template has_reason<Format, Direction>)>>> = true;

/**
 Whether `Value`'s declaration has `Format`: its `has_format<Format>` when it has one, else
 `Format` in its `formats`.
*/
template <class Format, class Value>
[[nodiscard]] consteval bool declared_format() noexcept {
    using declaration = value_formats<Value>;
    if constexpr (states_has_format<declaration, Format>) {
        return static_cast<bool>(declaration::template has_format<Format>);
    } else {
        return in_format_list<Format, typename declaration::formats>;
    }
}

/** Whether `Value`'s declaration gives the pair of `Format` a reason of its own in `Direction`. */
template <direction Direction, class Format, class Value>
[[nodiscard]] consteval bool declared_reason() noexcept {
    using declaration = value_formats<Value>;
    if constexpr (states_has_reason<declaration, Format, Direction>) {
        return static_cast<bool>(declaration::template has_reason<Format, Direction>);
    } else {
        return false;
    }
}

template <direction Direction, class Format, class Value>
[[nodiscard]] consteval bool pair_converts() noexcept;

/**
 Whether a declared `Value` has `Format` in `Direction` (design D9's second condition): the
 declaration has the format, or the format is a composition whose inner link's pair converts.
*/
template <direction Direction, class Format, class Value>
[[nodiscard]] consteval bool declared_or_composed() noexcept {
    if constexpr (declared_format<Format, Value>()) {
        return true;
    } else if constexpr (composition<Format>) {
        using inner_type = composition_inner<Format>::type;
        return pair_converts<Direction, inner_type, Value>();
    } else {
        return false;
    }
}

/** Declaration policy for the unqualified value type. Owning and direct operations
    each check their own hook after consulting the same declaration. */
template <direction Direction, class Format, class Value>
concept declaration_allows =
    !declared_v<Value> || (!declared_reason<Direction, Format, Value>() &&
                           declared_or_composed<Direction, Format, Value>());

/** Whether a value codec can encode or perform an owning decode (design D9). */
template <direction Direction, class Format, class Value>
[[nodiscard]] consteval bool pair_converts() noexcept {
    using value_type = std::remove_cvref_t<Value>;
    // A denied inner link must not instantiate its codec or deduce a hook's return type.
    if constexpr (declaration_allows<Direction, Format, value_type>) {
        return value_converts<Direction, value_type, Format>();
    } else {
        return false;
    }
}

}  // namespace detail

/**
 Whether a value of type `V` encodes in the format `F`: `V` is a byte input, `codec<F>` is
 specialized and no value codec of the pair encodes it, or `value_codec<F, V>` is specialized with
 `encode` and `encoded_size` and, when `V` declares its formats (@ref value_formats), the pair
 converts by that declaration, so that the concept is true exactly where `encode` builds.

 A pair with a value codec is the value codec's, a byte input's included: its declaration governs
 it.

 A byte input is a contiguous sized range of `std::uint8_t`, `unsigned char`, `char` or
 `std::byte`, a type with a static constexpr `size()` that converts to
 `std::span<std::uint8_t const, size()>`, as `secure::secret<N>`, or a fixed result (`text<N>`,
 `bytes<N>`), which is read through its `view()`.

 @tparam V The value's type.
 @tparam F The format's type.
*/
template <class V, class F>
concept encodable =
    format<F> &&
    ((detail::byte_input<V> && detail::has_codec<F> && !detail::value_encodable<V, F>) ||
     detail::pair_converts<direction::encode, F, V>());

/**
 Whether a value of type `V` decodes from the format `F`: `V` is a byte result the core builds
 (`std::string`, `std::vector<std::uint8_t>`, `std::array<std::uint8_t, N>`, `bytes<N>`, or a
 library's fixed type with a `fixed_byte_storage`), `codec<F>` is specialized and no value codec of
 the pair decodes it, or `value_codec<F, V>` is specialized with `decode` and, when `V` declares its
 formats (@ref value_formats), the pair converts by that declaration, so that the concept is true
 exactly where the typed `decode<V>` builds.

 A pair with a value codec is the value codec's, a byte result's included: its declaration governs
 it.

 @tparam V The value's type.
 @tparam F The format's type.
*/
template <class V, class F>
concept decodable =
    format<F> &&
    ((detail::byte_result<V> && detail::has_codec<F> && !detail::value_decodable<V, F>) ||
     detail::pair_converts<direction::decode, F, V>());

namespace detail {

/**
 The requirement of a refusal: false for every pair, so that a refusal's static assertion, which
 names it, prints the value's type and the format's type (ruling R2).
*/
template <class Value, class Format>
inline constexpr bool converts = false;

/**
 The bytes a decode writes, as a refusal names them: a type that prints alike on every target,
 where a span would print its extent and a vector its allocator.
*/
struct decoded_bytes {};

/**
 Stops the build: the format `Format` does not convert the type `Value` in the direction of the
 operation that calls this, which has found that the pair is not `encodable` or not `decodable`.
*/
template <class Value, class Format>
constexpr void refuse() noexcept {
    // Qualified, so that the compiler's message names the requirement as the core's.
    static_assert(webcpp::codecs::detail::converts<Value, Format>,
                  "webcpp::codecs: this format does not convert this type; include the format's "
                  "header, or specialize webcpp::codecs::value_codec for the format and the type");
}

/**
 Stops the build: the pair of `Format` and `Value` does not convert in `Direction`, with one error,
 the first of design D10 that applies. For a declared `Value`: the declaration's
 `refuse<Format, Direction>()`, the library's sentence; else, for a format the type does not have,
 the assertion whose requirement, `format_listed`, prints the declaration's list; else, for a
 format it has, the assertion that no value codec of the pair converts in `Direction`; for a
 composition it does not have, its inner link's refusal. For a type with no declaration, the
 genesis' @ref refuse. Called only for a pair that does not convert.
*/
template <direction Direction, class Value, class Format>
constexpr void refuse_conversion() noexcept {
    using value_type = std::remove_cvref_t<Value>;
    if constexpr (!declared_v<value_type>) {
        refuse<Value, Format>();
    } else if constexpr (declared_reason<Direction, Format, value_type>()) {
        value_formats<value_type>::template refuse<Format, Direction>();
    } else if constexpr (declared_format<Format, value_type>()) {
        // Qualified, so that the compiler's message names the requirement as the core's.
        if constexpr (Direction == direction::encode) {
            static_assert(webcpp::codecs::detail::converts<value_type, Format>,
                          "webcpp::codecs: this type lists the format, and no value_codec of the "
                          "pair encodes it");
        } else {
            static_assert(webcpp::codecs::detail::converts<value_type, Format>,
                          "webcpp::codecs: this type lists the format, and no value_codec of the "
                          "pair decodes it");
        }
    } else if constexpr (composition<Format>) {
        using inner_type = composition_inner<Format>::type;
        if constexpr (!pair_converts<Direction, inner_type, value_type>()) {
            refuse_conversion<Direction, value_type, inner_type>();
        } else {
            // The inner link converts and the chain has no value codec (an outer link with no
            // codec): the genesis' refusal of the chain.
            refuse<Value, Format>();
        }
    } else {
        // Qualified, so that the compiler's message names the requirement as the core's.
        static_assert(
            webcpp::codecs::detail::format_listed<Format, value_type,
                                                  typename value_formats<value_type>::formats>,
            "webcpp::codecs: this type has no such format; the formats it has are the "
            "format_list named in this assertion");
    }
}

/** Whether the pair of `Format` and `Value` converts in `Direction`, as the concepts say. */
template <direction Direction, class Value, class Format>
[[nodiscard]] consteval bool converts_in() noexcept {
    if constexpr (Direction == direction::encode) {
        return encodable<Value, Format>;
    } else {
        return decodable<Value, Format>;
    }
}

/**
 Whether a declared `Value` refuses the pair of `Format` in `Direction`: the operations of codecs
 take such a pair (a buffer form among them, which would otherwise drop it from overload
 resolution) and refuse it in their body with @ref refuse_conversion, their declaration and
 exception specification well-formed, so that the refusal is the build's only error.
*/
template <direction Direction, class Value, class Format>
concept declaration_refuses = declared_v<Value> && !converts_in<Direction, Value, Format>();

/**
 Stops the build: a typed decode gave a value codec whose `output` is `Output` an input it does
 not read, a byte input to a value codec of text or a text to one of bytes (ruling R25); the
 requirement names the input's type and the format's type.
*/
template <class Input, class Format, output_kind Output>
constexpr void refuse_input() noexcept {
    // Qualified, so that the compiler's message names the requirement as the core's.
    if constexpr (Output == output_kind::bytes) {
        static_assert(webcpp::codecs::detail::converts<Input, Format>,
                      "webcpp::codecs: this value codec decodes from bytes: a "
                      "std::span<std::uint8_t const>, or a byte input");
    } else {
        static_assert(webcpp::codecs::detail::converts<Input, Format>,
                      "webcpp::codecs: this value codec decodes from text: a std::string_view, or "
                      "a contiguous sized range of char");
    }
}

}  // namespace detail

/**
 Checks, for a library's own entry point that converts a value and is not one of codecs' verbs (a
 decode that takes a memory resource), that the pair of `Format` and `Value` converts in
 `Direction`, with the refusal codecs' verbs have.

 It does nothing for a pair that converts in `Direction` (@ref encodable or @ref decodable), and
 stops the build for any other with one error, as `encode` and `decode` do: for a type that
 declares its formats (@ref value_formats), the declaration's reason, else the list's assertion,
 else the assertion that no value codec of the pair converts; for a type with no declaration, the
 assertion that the format does not convert this type.

 @tparam Direction The direction of the conversion.
 @tparam Value The value's type.
 @tparam Format The format's type.
*/
template <direction Direction, class Value, class Format>
constexpr void check_conversion() noexcept {
    if constexpr (!detail::converts_in<Direction, Value, Format>()) {
        detail::refuse_conversion<Direction, Value, Format>();
    }
}

namespace detail {

/**
 The requirement of a token's refusal: false for every pair, so that its static assertion, which
 names it, prints the token's type and the format's type.
*/
template <class Token, class Format>
inline constexpr bool token_accepted = false;

/**
 Stops the build: `Token` does not receive the result of the operation that calls this, which is
 an encode of bytes (a token of text is needed) or a decode (a token of bytes).
*/
template <class Token, class Format>
constexpr void refuse_token() noexcept {
    // Qualified, so that the compiler's message names the requirement as the core's.
    static_assert(webcpp::codecs::detail::token_accepted<Token, Format>,
                  "webcpp::codecs: this token does not take the result of this operation; give "
                  "encode a token whose prepare returns a char*, decode a token whose prepare "
                  "returns a pointer to a one-byte element, or a tag of webcpp::codecs::tokens");
}

/** The requirement of an allocator's refusal: false for every pair. */
template <class Value, class Allocator>
inline constexpr bool allocator_accepted = false;

/**
 Stops the build: `Value` is no string or vector of bytes, public or secret, that `Allocator`
 constructs, the only results that take an allocator.
*/
template <class Value, class Allocator>
constexpr void refuse_allocator() noexcept {
    // Qualified, so that the compiler's message names the requirement as the core's.
    static_assert(webcpp::codecs::detail::allocator_accepted<Value, Allocator>,
                  "webcpp::codecs: only a string or a vector of bytes, a std::basic_string<char>, "
                  "a std::vector<std::uint8_t> or a secret one, takes an allocator, and the "
                  "allocator must construct it");
}

/**
 The bytes of an input whose size is known at compile time to be at most `Bound`
 (see `static_input_size_v`), a view that converts to the `std::span` every codec takes, and a type
 a codec that holds an intermediate of that size in place (`over`) reads the bound from. The core
 gives a codec this type when the input's type states a bound, and a plain `std::span` otherwise.
 It is no range, so that the conversion to a `std::span` is its own, `noexcept`, and not the
 span's range constructor, which is not.

 @tparam Bound The most bytes.
*/
template <std::size_t Bound>
class bounded_bytes {
public:
    /** The most bytes, known at compile time. */
    static constexpr std::size_t bound = Bound;

    /** Views `viewed_bytes`, which the caller knows to hold at most `Bound` bytes. */
    explicit constexpr bounded_bytes(std::span<std::uint8_t const> viewed_bytes) noexcept
        : view_(viewed_bytes) {}

    /** The bytes, as the `std::span` a codec takes. */
    // A view converts to the span it holds, which is its purpose.
    // NOLINTNEXTLINE(google-explicit-constructor,hicpp-explicit-conversions,misc-explicit-constructor)
    constexpr operator std::span<std::uint8_t const>() const noexcept { return view_; }

    /** The number of bytes. */
    [[nodiscard]] constexpr std::size_t size() const noexcept { return view_.size(); }

private:
    std::span<std::uint8_t const> view_;
};

/**
 The characters of a text whose size is known at compile time to be at most `Bound`, as
 @ref bounded_bytes is for bytes: a view that converts to the `std::string_view` every codec takes.

 @tparam Bound The most characters.
*/
template <std::size_t Bound>
class bounded_text {
public:
    /** The most characters, known at compile time. */
    static constexpr std::size_t bound = Bound;

    /** Views `viewed_characters`, which the caller knows to hold at most `Bound` characters. */
    explicit constexpr bounded_text(std::string_view viewed_characters) noexcept
        : view_(viewed_characters) {}

    /** The characters, as the `std::string_view` a codec takes. */
    // A view converts to the string view it holds, which is its purpose.
    // NOLINTNEXTLINE(google-explicit-constructor,hicpp-explicit-conversions,misc-explicit-constructor)
    constexpr operator std::string_view() const noexcept { return view_; }

    /** The number of characters. */
    [[nodiscard]] constexpr std::size_t size() const noexcept { return view_.size(); }

private:
    std::string_view view_;
};

/** The bound a view of bytes or characters states at compile time, else `std::dynamic_extent`. */
template <class View>
inline constexpr std::size_t view_bound_v = std::dynamic_extent;

/** The bound of a `bounded_bytes`. */
template <std::size_t Bound>
inline constexpr std::size_t view_bound_v<bounded_bytes<Bound>> = Bound;

/** The bound of a `bounded_text`. */
template <std::size_t Bound>
inline constexpr std::size_t view_bound_v<bounded_text<Bound>> = Bound;

/** Whether `T` is a @ref bounded_bytes. */
template <class T>
inline constexpr bool is_bounded_bytes = false;

/** A @ref bounded_bytes. */
template <std::size_t Bound>
inline constexpr bool is_bounded_bytes<bounded_bytes<Bound>> = true;

/** Whether `T` is a @ref bounded_text. */
template <class T>
inline constexpr bool is_bounded_text = false;

/** A @ref bounded_text. */
template <std::size_t Bound>
inline constexpr bool is_bounded_text<bounded_text<Bound>> = true;

/** A view of bytes that is a `std::span` or a `bounded_bytes`. */
template <class View>
concept byte_view = std::same_as<View, std::span<std::uint8_t const>> || is_bounded_bytes<View>;

/** A view of characters that is a `std::string_view` or a `bounded_text`. */
template <class View>
concept character_view = std::same_as<View, std::string_view> || is_bounded_text<View>;

/**
 The characters of a text input; an array of `char` is read up to its first zero and never past
 its end, as a string literal is read as a `std::string_view` (B5), and another range of `char`
 whole.
*/
template <text_input Text>
[[nodiscard]] constexpr std::string_view text_view(Text const& text_value) noexcept {
    if constexpr (std::is_array_v<Text>) {
        auto const characters_end = std::ranges::find(text_value, '\0');
        auto const character_count = static_cast<std::size_t>(
            std::ranges::distance(std::ranges::begin(text_value), characters_end));
        return {std::ranges::data(text_value), character_count};
    } else if constexpr (std::convertible_to<Text const&, std::string_view>) {
        return text_value;
    } else {
        return {std::ranges::data(text_value), std::ranges::size(text_value)};
    }
}

/**
 The bytes of a byte input; a text input among them (a `std::string`, a string literal) is read as
 its `std::string_view`.
*/
template <byte_input Input>
[[nodiscard]] constexpr std::span<std::uint8_t const> input_bytes(
    Input const& input_value) noexcept {
    if constexpr (text_input<Input>) {
        std::string_view const input_characters = text_view(input_value);
        // A char is read through an unsigned char, which may alias any object.
        return {reinterpret_cast<std::uint8_t const*>(input_characters.data()),
                input_characters.size()};
    } else if constexpr (static_byte_view<Input>) {
        return std::span<std::uint8_t const, Input::size()>{input_value};
    } else if constexpr (fixed_result_type<Input>::value) {
        return input_value.view();
    } else if constexpr (std::same_as<std::remove_cv_t<std::ranges::range_value_t<Input const&>>,
                                      std::uint8_t>) {
        return {std::ranges::data(input_value), std::ranges::size(input_value)};
    } else {
        // A std::byte is read through an unsigned char, which may alias any object.
        auto const* const first_byte =
            reinterpret_cast<std::uint8_t const*>(std::ranges::data(input_value));
        return {first_byte, std::ranges::size(input_value)};
    }
}

/**
 The view of the bytes of an input a codec is given: a @ref bounded_bytes of the input's bound when
 its type states one (@ref static_input_size_v), else a `std::span`.
*/
template <class Input>
using input_view_t =
    std::conditional_t<static_input_size_v<Input> == std::dynamic_extent,
                       std::span<std::uint8_t const>, bounded_bytes<static_input_size_v<Input>>>;

/** The view of the characters of a text a codec is given, as @ref input_view_t gives it. */
template <class Text>
using text_view_t = std::conditional_t<static_input_size_v<Text> == std::dynamic_extent,
                                       std::string_view, bounded_text<static_input_size_v<Text>>>;

/** The bytes of a byte input, as the view a codec is given (@ref input_view_t). */
template <byte_input Input>
[[nodiscard]] constexpr input_view_t<Input> bounded_input_bytes(Input const& input_value) noexcept {
    return input_view_t<Input>{input_bytes(input_value)};
}

/** The characters of a text input, as the view a codec is given (@ref text_view_t). */
template <text_input Text>
[[nodiscard]] constexpr text_view_t<Text> bounded_text_view(Text const& text_value) noexcept {
    return text_view_t<Text>{text_view(text_value)};
}

/**
 The fault an encode of `input_value` in `format_value` has, which every encode form checks after
 the configuration's and before the size check, so that a fault of the format that its encode
 alone has (bech32's missing human-readable part, the armor's missing label) wins over the size
 fault whatever the input's size, and before any token is prepared or any result made (D3).

 @tparam Secret Whether the operation is secret.
 @param format_value The format, whose configuration has no fault.
 @param input_value The bytes, or the value, to encode.
 @return The fault, or `std::nullopt`.
*/
template <bool Secret, class F, class Input>
[[nodiscard]] constexpr std::optional<error> encode_fault_of(
    [[maybe_unused]] F const& format_value, [[maybe_unused]] Input const& input_value) noexcept {
    if constexpr (value_encodable<Input, F>) {
        return encode_probe<F>::template value_fault<Secret>(format_value, input_value);
    } else if constexpr (byte_input<Input> && has_codec<F>) {
        return encode_probe<F>::template fault<Secret>(format_value,
                                                       bounded_input_bytes(input_value));
    } else {
        return std::nullopt;
    }
}

/**
 The size a function without an error channel gives for an input whose encode is refused, the one
 rule of every size: `SIZE_MAX` for a refusal for its size (@ref error::input_too_long), 0 for any
 other refusal, a fault of the configuration or of the encode.

 @param refusal The error the encode would return.
 @return `SIZE_MAX`, or 0.
*/
[[nodiscard]] constexpr std::size_t refused_size(error refusal) noexcept {
    return refusal == error::input_too_long ? detail::size_maximum : 0;
}

}  // namespace detail

}  // namespace webcpp::codecs

#endif  // WEBCPP_CODECS_DETAIL_CORE_CONTRACT_HPP
