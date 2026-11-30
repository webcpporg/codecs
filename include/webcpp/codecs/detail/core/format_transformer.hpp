// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

/**
 The formats as transformers (D20): `encoder(format)` and `decoder(format)`, a format's one-shot
 transformer always and its stream transformer where the format's header specializes
 `stream_codec`; the options of a stream; and the stream of `over`, a pipe of its links' streams.
*/
#ifndef WEBCPP_CODECS_DETAIL_CORE_FORMAT_TRANSFORMER_HPP
#define WEBCPP_CODECS_DETAIL_CORE_FORMAT_TRANSFORMER_HPP

#include <webcpp/codecs/config.hpp>

#include <webcpp/codecs/detail/core/contract.hpp>
#include <webcpp/codecs/detail/core/error.hpp>
#include <webcpp/codecs/detail/core/over.hpp>
#include <webcpp/codecs/detail/core/pipe.hpp>
#include <webcpp/codecs/detail/core/secrecy.hpp>
#include <webcpp/codecs/detail/core/size_maximum.hpp>
#include <webcpp/codecs/detail/core/sizes.hpp>
#include <webcpp/codecs/detail/core/transformer.hpp>
#include <webcpp/secure/timing_guard.hpp>

#include <concepts>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <optional>
#include <span>
#include <string_view>
#include <type_traits>
#include <utility>

namespace webcpp::codecs {

/**
 The options of a format's stream transformer, a structural type that `stream_codec`'s `encoder`
 and `decoder` templates take (B37).

 `encoder(format, codecs::secret_operation)` and `decoder(format, codecs::secret_operation)` set
 `secret`; `decoder(format, codecs::capacity<N>)` sets `capacity`, the hold of a decoder that holds
 its input (bech32's, in characters, B47), which is 1 or more: `codecs::capacity<0>` stops the
 build, as 0 here is the decoder's default.
*/
struct stream_options {
    /** Whether the stream is secret: its state wiped, its calls under secure's timing guard. */
    bool secret = false;
    /** The hold of a decoder that holds its input; 0 for the decoder's default. */
    std::size_t capacity = 0;
};

/**
 The stream conversion of a format between bytes and text: declared by the core, never defined,
 and specialized by a format's header when the format streams natively, as `codec` is (D20).

 A specialization has two class templates over the stream's options:

 @code
 template <> struct stream_codec<formats::hex_t> {
     template <stream_options Options> class encoder;  // std::uint8_t to char
     template <stream_options Options> class decoder;  // char to std::uint8_t
 };
 @endcode

 Each is a `stream_transformer` constructed from the format's value (`formats::hex_t const&`),
 with `input_type` and `output_type` as written above and every call `noexcept`. It keeps the
 format's minimal pending state and nothing else, and reads the caller's input and writes the
 caller's output as the protocol says (D18). A fault of the format's configuration is not the
 stream codec's to find: the transformer asks the codec's `configuration_fault` when it is made and
 reports the fault from its first call, whatever it is, and from every call after, never calling
 the stream codec's encoder or decoder, which may be made from such a format and check nothing of
 it. The error rules every stream codec keeps (D18, B23, B44): a fault of the data is reported
 once, after `flush`, by the first call that has processed the whole input (`flush` itself when
 nothing is still borrowed, otherwise the `receive` that reaches the end), and it is the error the
 one-shot form reports for the same whole input; that call writes nothing, the verdict running
 over everything still borrowed before the tail is written; after an error every call returns it
 until `reset`. A moved-from encoder or decoder is in the state `reset` leaves.

 With `Options.secret` (D21) the stream codec's encoder and decoder wipe their own pending state
 (the carries, the error mask, a hold) by `secure::erase_secret` on `reset`, on destruction and in
 the moved-from object on a move, and need not be copyable; the core's class holds the engaged
 `secure::timing_guard` around each of their calls, is move-only, and runs the format's secret
 arithmetic in its one-shot form (ruling R7).

 A decoder that holds its input until its verdict (bech32's) declares
 `static constexpr bool holds = true` and holds `Options.capacity` elements, or its default when it
 is 0; `decoder(format, codecs::capacity<N>)` of any other format stops the build. The stream codec
 may publish `static constexpr std::size_t maximum_hold`, the longest hold: a larger `N` stops the
 build before the decoder type is named (a format without it has no limit). A decoder that
 gives a part of its input after a successful `flush` has `human_readable_part()` or `label()`,
 which `format_decoder` forwards (B39).

 @tparam Format The format's type.
*/
template <class Format>
struct stream_codec;

namespace detail {

/** The options of a public stream, whose decoder holds its default. */
inline constexpr stream_options public_stream{};

/** The options of a secret stream, whose decoder holds its default. */
inline constexpr stream_options secret_stream{.secret = true};

/** Whether `stream_codec<F>` is specialized: the format streams natively. */
template <class F>
concept has_stream_codec = requires { sizeof(stream_codec<F>); };

/**
 The stream state of a format that does not stream natively: nothing, made from the format's
 value as a stream codec's state is.
*/
struct no_stream {
    /** Nothing to make from `format_value`. */
    template <class Format>
    explicit constexpr no_stream(Format const& /*format_value*/) noexcept {}
};

/** The stream encoder of `F` with `Options`, or @ref no_stream when `F` has no stream codec. */
template <class F, stream_options Options>
struct stream_encoder_of {
    /** No stream. */
    using type = no_stream;
};

/** The stream encoder of a format that streams natively. */
template <class F, stream_options Options>
    requires has_stream_codec<F>
struct stream_encoder_of<F, Options> {
    /** The format's stream encoder. */
    using type = stream_codec<F>::template encoder<Options>;
};

/** The stream decoder of `F` with `Options`, or @ref no_stream when `F` has no stream codec. */
template <class F, stream_options Options>
struct stream_decoder_of {
    /** No stream. */
    using type = no_stream;
};

/** The stream decoder of a format that streams natively. */
template <class F, stream_options Options>
    requires has_stream_codec<F>
struct stream_decoder_of<F, Options> {
    /** The format's stream decoder. */
    using type = stream_codec<F>::template decoder<Options>;
};

/** Whether `Stream`, a stream codec's encoder or decoder, reads `Input` and writes `Output`. */
template <class Stream, class Input, class Output>
concept stream_of =
    stream_transformer<Stream> && std::same_as<typename Stream::input_type, Input> &&
    std::same_as<typename Stream::output_type, Output>;

/** Whether a stream decoder holds its input until its verdict, as bech32's does (B47). */
template <class Decoder>
concept holding_decoder = requires { requires static_cast<bool>(Decoder::holds); };

/**
 The longest hold a format's stream decoder accepts: its stream codec's `maximum_hold` (bech32's
 `MaximumLength`), or no limit (`SIZE_MAX`) for a format whose stream codec does not publish one.
 It is read from the stream codec, never from the decoder, so that checking a hold names no
 decoder type.
*/
template <class F>
inline constexpr std::size_t hold_limit = detail::size_maximum;

/** The hold limit of a format whose stream codec publishes `maximum_hold`. */
template <class F>
    requires has_stream_codec<F> && requires { stream_codec<F>::maximum_hold; }
inline constexpr std::size_t hold_limit<F> = stream_codec<F>::maximum_hold;

/** Whether a hold of `N` is within `F`'s limit; the requirement of @ref refuse_hold_above_maximum.
 */
template <class F, std::size_t N>
inline constexpr bool hold_within_maximum = N <= hold_limit<F>;

/** Whether a stream decoder gives the human-readable part it read, after `flush` (B39). */
template <class Decoder>
concept gives_human_readable_part =
    requires(Decoder const& stream_decoder) { stream_decoder.human_readable_part(); };

/** Whether a stream decoder gives the label it read, after `flush` (B39). */
template <class Decoder>
concept gives_label = requires(Decoder const& stream_decoder) { stream_decoder.label(); };

/** Whether `human_readable_part()` of a stream decoder cannot throw. */
template <class Decoder>
concept nothrow_human_readable_part = requires(Decoder const& stream_decoder) {
    { stream_decoder.human_readable_part() } noexcept;
};

/** Whether `label()` of a stream decoder cannot throw. */
template <class Decoder>
concept nothrow_label = requires(Decoder const& stream_decoder) {
    { stream_decoder.label() } noexcept;
};

/**
 Stops the build: `F` has no `codec`, so it is a value codec's format, whose typed values are
 converted whole and never streamed (D20).
*/
template <class F>
constexpr void refuse_value_format() noexcept {
    static_assert(has_codec<F>,
                  "webcpp::codecs: a value codec's format has no transformer; typed values are "
                  "converted whole by codecs::encode and codecs::decode");
}

/** The requirement of the refusal of a hold of 0: false for the `N` it is asked for, 0. */
template <std::size_t N>
inline constexpr bool hold_of_one_or_more = N != 0;

/**
 Stops the build: `codecs::capacity<0>` was given to a decoder, whose hold is 1 or more; 0 in
 @ref stream_options is the decoder's default, which `decoder(format)` gives. `Tags` are the tags
 of the call, so that each overload that takes a capacity refuses in its own instantiation.
*/
template <std::size_t N, class... Tags>
constexpr void refuse_hold_of_zero() noexcept {
    // Qualified, so that the compiler's message names the requirement as the core's.
    static_assert(webcpp::codecs::detail::hold_of_one_or_more<N>,
                  "webcpp::codecs: codecs::capacity<N> sets the hold of a decoder that holds its "
                  "input, and a hold is 1 or more; for the decoder's default hold, call "
                  "codecs::decoder(format) without a capacity");
}

/**
 Stops the build: `codecs::capacity<N>` asks a hold above the format's `maximum_hold`. It is
 checked before anything names the decoder type, so the message is the call's only error. `Tags`
 are the tags of the call, so that each overload refuses in its own instantiation.
*/
template <class F, std::size_t N, class... Tags>
constexpr void refuse_hold_above_maximum() noexcept {
    // Qualified, so that the compiler's message names the requirement as the core's.
    static_assert(webcpp::codecs::detail::hold_within_maximum<F, N>,
                  "webcpp::codecs: codecs::capacity<N> asks a hold above the format's "
                  "maximum_hold, the longest its stream decoder holds; give a capacity of at "
                  "most maximum_hold, or a format whose maximum_hold is larger");
}

/**
 Stops the build: `codecs::capacity<N>` was given to the decoder of a format whose stream decoder
 holds nothing (`Decoder`, or @ref no_stream for a format that does not stream natively).
*/
template <class Decoder>
constexpr void refuse_hold() noexcept {
    static_assert(holding_decoder<Decoder>,
                  "webcpp::codecs: codecs::capacity<N> sets the hold of a decoder that holds its "
                  "input, as bech32's; this format's decoder holds nothing");
}

}  // namespace detail

/**
 The transformer of a format's encoding, bytes to text (D20): a one-shot transformer always, and a
 stream transformer when the format's header specializes @ref stream_codec.

 It is made by `codecs::encoder(format)`.

 `transform(input, output)` is the buffer form of `codecs::encode`: a fault of the encode (its
 codec's `encode_fault`), an input whose encoding does not fit in `std::size_t`
 (@ref error::input_too_long) and an output shorter than the exact size
 (@ref error::output_too_small), all with nothing written, and then `codec<Format>::encode` writes
 the text at the start of `output`. `max_output_size` is `codec<Format>::max_encoded_size` and
 `output_size(input)` its `encoded_size`, which `buffered` and `each` read: `SIZE_MAX` for an
 input refused for its size, 0 for one refused for a fault of the configuration or of the encode.
 With `Options.secret` the format's secret arithmetic runs where it has one (ruling R7), so that
 `codecs::buffered(codecs::encoder(format, codecs::secret_operation))` runs it at `flush`.

 The stream members, `send`, `receive`, `flush` and `reset`, exist when `stream_codec<Format>` is
 specialized and forward to its `encoder<Options>`, which keeps the protocol (D18) and its error
 rules. A fault of the format's configuration (its codec's `configuration_fault`, asked when the
 encoder is made) comes first in every form: `transform` returns it, `output_size` is 0, and
 `send`, `receive` and `flush` return it from the first call, whatever it is, and from every call
 after, also after `reset`, giving the stream encoder nothing (B23). A move copies the format and
 moves the stream state, whose own move leaves the moved-from state as `reset` does, so that the
 moved-from encoder converts a new input from the start (Review Focus 5). A format whose stream is
 a pipe, `over`, adds a precondition: the encoder is not moved between a `receive` that reports
 `flow::output_pending` and the next call that reports `flow::needs_input` or `flow::finished`,
 unless it has reported an error, since its second link then borrows the pipe's intermediate
 (@ref piped). It is copyable when the stream state is and the encoder is public.

 With `Options.secret`, made by `codecs::encoder(format, codecs::secret_operation)`, it is secret
 (`codecs::is_secret_v`, D21): it is move-only, each of its calls, `transform`, `output_size` and
 the four stream calls, holds an engaged `secure::timing_guard`, which nests with the guards of a
 composition that holds it, and the stream encoder wipes its own pending state on `reset`, on
 destruction and in the moved-from encoder.

 It is constant time when `codec<Format>` is, and `noexcept` in every call but the ones that
 allocate (`over`'s encode with a heap intermediate, owner decision 24).

 @tparam Format The format's type, which has a `codec`.
 @tparam Options The stream's options.
*/
template <class Format, stream_options Options>
class format_encoder {
    static_assert(detail::has_codec<Format>,
                  "webcpp::codecs: a value codec's format has no transformer; typed values are "
                  "converted whole by codecs::encode and codecs::decode");

    /** The format's stream encoder, or nothing. */
    using stream_type = detail::stream_encoder_of<Format, Options>::type;

    /** Whether the format streams natively. */
    static constexpr bool streams = detail::has_stream_codec<Format>;

    static_assert(!streams || detail::stream_of<stream_type, std::uint8_t, char>,
                  "webcpp::codecs: stream_codec<Format>::encoder<Options> is a stream_transformer "
                  "of std::uint8_t to char");

    /** Whether the calls of the stream encoder cannot throw. */
    static constexpr bool nothrow_stream = detail::nothrow_stream_calls<stream_type>;

    /** Whether a move cannot throw: the format's copy and the stream state's move. */
    static constexpr bool nothrow_move = std::is_nothrow_copy_constructible_v<Format> &&
                                         std::is_nothrow_move_constructible_v<stream_type>;

    /** Whether a move assignment cannot throw. */
    static constexpr bool nothrow_move_assignment =
        std::is_nothrow_copy_assignable_v<Format> && std::is_nothrow_move_assignable_v<stream_type>;

    /** Whether the transformer is secret (D21). */
    static constexpr bool secret = Options.secret;

public:
    /** The bytes the encoder reads. */
    using input_type = std::uint8_t;
    /** The characters the encoder writes. */
    using output_type = char;

    /** The encoder runs in a time that does not depend on its data when the format's codec does. */
    static constexpr bool constant_time = codec<Format>::constant_time;

    /**
     Makes the encoder of `format_value`, in `flow::needs_input`.

     @param format_value The format.
    */
    explicit format_encoder(Format format_value) noexcept(
        std::is_nothrow_move_constructible_v<Format> &&
        std::is_nothrow_constructible_v<stream_type, Format const&>)
        : format_(std::move(format_value)),
          configuration_fault_(detail::configuration_fault_of(format_)),
          stream_(format_) {}

    /**
     Copies `other`'s format and stream state, when the stream state is copyable; a secret encoder
     is not copyable (D21).

     @param other The encoder copied.
    */
    format_encoder(format_encoder const& other)
        requires(!secret)
    = default;

    /**
     Copies `other`'s format and stream state, when the stream state is copyable; a secret encoder
     is not copyable (D21).

     @param other The encoder copied.
     @return This encoder.
    */
    format_encoder& operator=(format_encoder const& other)
        requires(!secret)
    = default;

    /**
     Copies `other`'s format and takes its stream state, which leaves `other` as `reset` does.

     @param other The encoder moved from, which keeps its format.
    */
    // The format is copied, so that the moved-from encoder still converts (Review Focus 5).
    // NOLINTBEGIN(performance-move-constructor-init,cert-oop11-cpp)
    format_encoder(format_encoder&& other) noexcept(nothrow_move)
        : format_(other.format_),
          configuration_fault_(other.configuration_fault_),
          stream_(std::move(other.stream_)) {}

    // NOLINTEND(performance-move-constructor-init,cert-oop11-cpp)

    /**
     Copies `other`'s format and takes its stream state, which leaves `other` as `reset` does.

     @param other The encoder moved from, which keeps its format.
     @return This encoder.
    */
    format_encoder& operator=(format_encoder&& other) noexcept(nothrow_move_assignment) {
        if (this != &other) {
            format_ = other.format_;
            configuration_fault_ = other.configuration_fault_;
            stream_ = std::move(other.stream_);
        }
        return *this;
    }

    /** Destroys the encoder. */
    ~format_encoder() = default;

    /**
     A bound on the characters of `input_size` bytes: `codec<Format>::max_encoded_size`.

     @param input_size The bytes of an input.
     @return The bound, `SIZE_MAX` when it does not fit.
    */
    [[nodiscard]] static constexpr std::size_t max_output_size(std::size_t input_size) noexcept {
        return codec<Format>::max_encoded_size(input_size);
    }

    /**
     The exact size of the text `transform` writes for `input`: `codec<Format>::encoded_size`, with
     the one rule of every size for an input `transform` refuses before it writes: `SIZE_MAX` for
     an input refused for its size (its encoding does not fit, bech32's text past its longest), 0
     for one refused for a fault of the format's configuration or of the encode (its codec's
     `encode_fault`).

     @param input The bytes.
     @return The characters, `SIZE_MAX` or 0 for a refused input.
    */
    [[nodiscard]] std::size_t output_size(std::span<std::uint8_t const> input) const
        noexcept(detail::codec_encoded_size_is_noexcept<Options.secret, Format,
                                                        std::span<std::uint8_t const>>()) {
        secure::timing_guard const timing_scope{secret};
        if (configuration_fault_) {
            return 0;
        }
        return detail::checked_encoded_size<Options.secret>(format_, input);
    }

    /**
     Writes the text of `input` at the start of `output`, or nothing and the error.

     @param input The bytes.
     @param output The buffer the text is written to.
     @return The characters written, or the error.
    */
    [[nodiscard]] result<std::size_t> transform(std::span<std::uint8_t const> input,
                                                std::span<char> output) const
        noexcept(detail::encode_calls_are_noexcept<Format, std::span<std::uint8_t const>,
                                                   Options.secret>()) {
        secure::timing_guard const timing_scope{secret};
        return detail::encode_into_buffer<Options.secret>(format_, input, output);
    }

    /**
     Gives `input` to the stream encoder, which borrows it as the protocol says; returns the fault
     of the format's configuration instead, when it has one.

     @param input The bytes to encode.
     @return The bytes accepted and the state after, or the error.
    */
    [[nodiscard]] result<step> send(std::span<std::uint8_t const> input) noexcept(nothrow_stream)
        requires streams
    {
        secure::timing_guard const timing_scope{secret};
        if (configuration_fault_) {
            return *configuration_fault_;
        }
        return stream_.send(input);
    }

    /**
     Writes the stream's text into `output`.

     @param output The span to write into.
     @return The characters written and the state after, or the error.
    */
    [[nodiscard]] result<step> receive(std::span<char> output) noexcept(nothrow_stream)
        requires streams
    {
        secure::timing_guard const timing_scope{secret};
        if (configuration_fault_) {
            return *configuration_fault_;
        }
        return stream_.receive(output);
    }

    /**
     Ends the stream's input.

     @return `flow::output_pending` while text remains, `flow::finished` when none does, or the
     error.
    */
    [[nodiscard]] result<flow> flush() noexcept(nothrow_stream)
        requires streams
    {
        secure::timing_guard const timing_scope{secret};
        if (configuration_fault_) {
            return *configuration_fault_;
        }
        return stream_.flush();
    }

    /**
     Returns the stream to `flow::needs_input`, with nothing borrowed or pending and no error; a
     fault of the format's configuration stays, as the format does.
    */
    void reset() noexcept
        requires streams
    {
        secure::timing_guard const timing_scope{secret};
        stream_.reset();
    }

private:
    friend struct detail::transformer_configuration_probe<format_encoder>;

    /** The format. */
    Format format_;
    /** The fault of the format's configuration, which every stream call returns. */
    std::optional<error> configuration_fault_;
    /** The stream encoder's state, made from the format. */
    stream_type stream_;
};

/**
 The transformer of a format's decoding, text to bytes (D20): a one-shot transformer always, and a
 stream transformer when the format's header specializes @ref stream_codec.

 It is made by `codecs::decoder(format)`.

 `transform(input, output)` is the buffer form of `codecs::decode`: a text whose bytes do not fit
 in `std::size_t` is @ref error::input_too_long, then the whole text is checked and its data error
 with the lowest value returned, then an output shorter than the exact size is
 @ref error::output_too_small, all with nothing written, and then `codec<Format>::decode` writes
 the bytes at the start of `output`. `max_output_size` is `codec<Format>::max_decoded_size` and
 `output_size(input)` its `decoded_size`, 0 for a text it refuses. With `Options.secret` the
 format's secret arithmetic runs where it has one (ruling R7).

 The stream members, `send`, `receive`, `flush` and `reset`, exist when `stream_codec<Format>` is
 specialized and forward to its `decoder<Options>`, which keeps the protocol (D18) and its error
 rules; `human_readable_part()` and `label()` exist when that decoder has them (B39). A fault of
 the format's configuration comes first in every form, as for @ref format_encoder, so that
 `transform` returns it, `output_size` is 0, and the stream calls return it from the first, whatever
 it is, and from every call after, also after `reset`, giving the stream decoder nothing (B23). A
 move copies the format and moves the stream state, so that the moved-from decoder converts a new
 input from the start (Review Focus 5). A format whose stream is a pipe, `over`, adds a
 precondition: the decoder is not moved between a `receive` that reports `flow::output_pending` and
 the next call that reports `flow::needs_input` or `flow::finished`, unless it has reported an
 error, since its second link then borrows the pipe's intermediate (@ref piped). It is copyable
 when the stream state is and the decoder is public.

 With `Options.secret`, made by `codecs::decoder(format, codecs::secret_operation)`, it is secret
 (`codecs::is_secret_v`, D21): it is move-only, each of its calls, `transform`, `output_size` and
 the four stream calls, holds an engaged `secure::timing_guard`, which nests with the guards of a
 composition that holds it, and the stream decoder wipes its own pending state (its carries, its
 error mask, its hold) on `reset`, on destruction and in the moved-from decoder.

 It is constant time when `codec<Format>` is, and `noexcept` in every call but the ones that
 allocate (`over`'s decode with a heap intermediate, owner decision 24).

 @tparam Format The format's type, which has a `codec`.
 @tparam Options The stream's options.
*/
template <class Format, stream_options Options>
class format_decoder {
    static_assert(detail::has_codec<Format>,
                  "webcpp::codecs: a value codec's format has no transformer; typed values are "
                  "converted whole by codecs::encode and codecs::decode");

    /** The format's stream decoder, or nothing. */
    using stream_type = detail::stream_decoder_of<Format, Options>::type;

    /** Whether the format streams natively. */
    static constexpr bool streams = detail::has_stream_codec<Format>;

    static_assert(!streams || detail::stream_of<stream_type, char, std::uint8_t>,
                  "webcpp::codecs: stream_codec<Format>::decoder<Options> is a stream_transformer "
                  "of char to std::uint8_t");

    /** Whether the calls of the stream decoder cannot throw. */
    static constexpr bool nothrow_stream = detail::nothrow_stream_calls<stream_type>;

    /** Whether a move cannot throw: the format's copy and the stream state's move. */
    static constexpr bool nothrow_move = std::is_nothrow_copy_constructible_v<Format> &&
                                         std::is_nothrow_move_constructible_v<stream_type>;

    /** Whether a move assignment cannot throw. */
    static constexpr bool nothrow_move_assignment =
        std::is_nothrow_copy_assignable_v<Format> && std::is_nothrow_move_assignable_v<stream_type>;

    /** Whether the transformer is secret (D21). */
    static constexpr bool secret = Options.secret;

public:
    /** The characters the decoder reads. */
    using input_type = char;
    /** The bytes the decoder writes. */
    using output_type = std::uint8_t;

    /** The decoder runs in a time that does not depend on its data when the format's codec does. */
    static constexpr bool constant_time = codec<Format>::constant_time;

    /**
     Makes the decoder of `format_value`, in `flow::needs_input`.

     @param format_value The format.
    */
    explicit format_decoder(Format format_value) noexcept(
        std::is_nothrow_move_constructible_v<Format> &&
        std::is_nothrow_constructible_v<stream_type, Format const&>)
        : format_(std::move(format_value)),
          configuration_fault_(detail::configuration_fault_of(format_)),
          stream_(format_) {}

    /**
     Copies `other`'s format and stream state, when the stream state is copyable; a secret decoder
     is not copyable (D21).

     @param other The decoder copied.
    */
    format_decoder(format_decoder const& other)
        requires(!secret)
    = default;

    /**
     Copies `other`'s format and stream state, when the stream state is copyable; a secret decoder
     is not copyable (D21).

     @param other The decoder copied.
     @return This decoder.
    */
    format_decoder& operator=(format_decoder const& other)
        requires(!secret)
    = default;

    /**
     Copies `other`'s format and takes its stream state, which leaves `other` as `reset` does.

     @param other The decoder moved from, which keeps its format.
    */
    // The format is copied, so that the moved-from decoder still converts (Review Focus 5).
    // NOLINTBEGIN(performance-move-constructor-init,cert-oop11-cpp)
    format_decoder(format_decoder&& other) noexcept(nothrow_move)
        : format_(other.format_),
          configuration_fault_(other.configuration_fault_),
          stream_(std::move(other.stream_)) {}

    // NOLINTEND(performance-move-constructor-init,cert-oop11-cpp)

    /**
     Copies `other`'s format and takes its stream state, which leaves `other` as `reset` does.

     @param other The decoder moved from, which keeps its format.
     @return This decoder.
    */
    format_decoder& operator=(format_decoder&& other) noexcept(nothrow_move_assignment) {
        if (this != &other) {
            format_ = other.format_;
            configuration_fault_ = other.configuration_fault_;
            stream_ = std::move(other.stream_);
        }
        return *this;
    }

    /** Destroys the decoder. */
    ~format_decoder() = default;

    /**
     A bound on the bytes of `input_size` characters: `codec<Format>::max_decoded_size`.

     @param input_size The characters of a text.
     @return The bound, `SIZE_MAX` when it does not fit.
    */
    [[nodiscard]] static constexpr std::size_t max_output_size(std::size_t input_size) noexcept {
        return codec<Format>::max_decoded_size(input_size);
    }

    /**
     The exact size of the bytes `transform` writes for `input`: `codec<Format>::decoded_size`, or
     0 for a text `transform` refuses, which writes nothing: a fault of the format's
     configuration, a text whose bytes do not fit, or a text of a data error.

     @param input The text.
     @return The bytes.
    */
    [[nodiscard]] std::size_t output_size(std::span<char const> input) const noexcept(
        detail::codec_decoded_size_is_noexcept<Options.secret, Format, std::string_view>()) {
        secure::timing_guard const timing_scope{secret};
        std::string_view const text_characters{input.data(), input.size()};
        if (configuration_fault_ || detail::text_size_fault(format_, text_characters.size())) {
            return 0;
        }
        auto const byte_count =
            detail::codec_decoded_size<Options.secret>(format_, text_characters);
        return byte_count ? byte_count.unsafe_value() : 0;
    }

    /**
     Writes the bytes of `input` at the start of `output`, or nothing and the error.

     @param input The text.
     @param output The buffer the bytes are written to.
     @return The bytes written, or the error.
    */
    [[nodiscard]] result<std::size_t> transform(std::span<char const> input,
                                                std::span<std::uint8_t> output) const
        noexcept(detail::decode_calls_are_noexcept<Format, std::string_view, Options.secret>()) {
        secure::timing_guard const timing_scope{secret};
        return detail::decode_into_buffer<Options.secret>(
            format_, std::string_view{input.data(), input.size()}, output);
    }

    /**
     Gives `input` to the stream decoder, which borrows it as the protocol says; returns the fault
     of the format's configuration instead, when it has one.

     @param input The characters to decode.
     @return The characters accepted and the state after, or the error.
    */
    [[nodiscard]] result<step> send(std::span<char const> input) noexcept(nothrow_stream)
        requires streams
    {
        secure::timing_guard const timing_scope{secret};
        if (configuration_fault_) {
            return *configuration_fault_;
        }
        return stream_.send(input);
    }

    /**
     Writes the stream's bytes into `output`.

     @param output The span to write into.
     @return The bytes written and the state after, or the error.
    */
    [[nodiscard]] result<step> receive(std::span<std::uint8_t> output) noexcept(nothrow_stream)
        requires streams
    {
        secure::timing_guard const timing_scope{secret};
        if (configuration_fault_) {
            return *configuration_fault_;
        }
        return stream_.receive(output);
    }

    /**
     Ends the stream's input.

     @return `flow::output_pending` while bytes remain, `flow::finished` when none do, or the
     error.
    */
    [[nodiscard]] result<flow> flush() noexcept(nothrow_stream)
        requires streams
    {
        secure::timing_guard const timing_scope{secret};
        if (configuration_fault_) {
            return *configuration_fault_;
        }
        return stream_.flush();
    }

    /**
     Returns the stream to `flow::needs_input`, with nothing borrowed or pending and no error; a
     fault of the format's configuration stays, as the format does.
    */
    void reset() noexcept
        requires streams
    {
        secure::timing_guard const timing_scope{secret};
        stream_.reset();
    }

    /**
     The human-readable part the stream read, after a successful `flush`, as the stream decoder
     gives it (B39).

     @return The stream decoder's human-readable part.
    */
    [[nodiscard]] decltype(auto) human_readable_part() const
        noexcept(detail::nothrow_human_readable_part<stream_type>)
        requires detail::gives_human_readable_part<stream_type>
    {
        return stream_.human_readable_part();
    }

    /**
     The label the stream read, after a successful `flush`, as the stream decoder gives it (B39).

     @return The stream decoder's label.
    */
    [[nodiscard]] decltype(auto) label() const noexcept(detail::nothrow_label<stream_type>)
        requires detail::gives_label<stream_type>
    {
        return stream_.label();
    }

private:
    friend struct detail::transformer_configuration_probe<format_decoder>;

    /** The format. */
    Format format_;
    /** The fault of the format's configuration, which every stream call returns. */
    std::optional<error> configuration_fault_;
    /** The stream decoder's state, made from the format. */
    stream_type stream_;
};

// The reference's check (tools/doc/doc_comments.py) keys the partial specializations of one
// template by its name, so that every @tparam of them must name a parameter of the first: these
// state their parameters in their text.

/**
 A format's encoder is secret when its options say so, `Options.secret`, as
 `codecs::encoder(format, codecs::secret_operation)` makes it (D21).
*/
template <class Format, stream_options Options>
struct is_secret<format_encoder<Format, Options>> : std::bool_constant<Options.secret> {};

/**
 A format's decoder is secret when its options say so, `Options.secret`, as
 `codecs::decoder(format, codecs::secret_operation)` makes it (D21).
*/
template <class Format, stream_options Options>
struct is_secret<format_decoder<Format, Options>> : std::bool_constant<Options.secret> {};

namespace detail {

/**
 A format's encoder gives the fault of its format's configuration, which it asked when it was
 made, to the composition that holds it, as `Format` with `Options`.
*/
template <class Format, stream_options Options>
struct transformer_configuration_probe<format_encoder<Format, Options>> {
    /**
     The fault of the encoder's format's configuration.

     @param transformer The encoder.
     @return The fault, or `std::nullopt`.
    */
    [[nodiscard]] static std::optional<error> fault(
        format_encoder<Format, Options> const& transformer) noexcept {
        return transformer.configuration_fault_;
    }
};

/**
 A format's decoder gives the fault of its format's configuration, as the encoder does, as
 `Format` with `Options`.
*/
template <class Format, stream_options Options>
struct transformer_configuration_probe<format_decoder<Format, Options>> {
    /**
     The fault of the decoder's format's configuration.

     @param transformer The decoder.
     @return The fault, or `std::nullopt`.
    */
    [[nodiscard]] static std::optional<error> fault(
        format_decoder<Format, Options> const& transformer) noexcept {
        return transformer.configuration_fault_;
    }
};

}  // namespace detail

/**
 The stream of `over<Outer, Inner, Allocator>` when both links stream natively: the encoder is a
 pipe of the inner link's encoder and then the outer link's, the decoder a pipe of the outer link's
 decoder and then the inner link's, each with an intermediate in place of the default capacity
 (D11, B43).

 A fault of a link's configuration, the outer link's first, is the chain's own (its codec's
 `configuration_fault`): the chain's transformer reports it from its first call and never calls
 the pipe, so that it comes before any data of either link. The pipe's rules are the stream's: the
 first error of either link is the chain's, a call that reports it writes nothing, and a move
 leaves the moved-from stream as `reset` does; the chain's stream must not be moved while the
 second link borrows the intermediate, between a `receive` that reports `flow::output_pending` and
 the next call that reports `flow::needs_input` or `flow::finished`, unless it has reported an
 error (@ref piped).

 @tparam Outer The outer link's type.
 @tparam Inner The inner link's type.
 @tparam Allocator The allocator's type, which the stream does not use.
*/
template <class Outer, class Inner, class Allocator>
    requires(detail::has_stream_codec<Outer> && detail::has_stream_codec<Inner>)
struct stream_codec<over<Outer, Inner, Allocator>> {
    /**
     The chain's stream encoder: the inner link's encoder, then the outer link's.

     @tparam Options The stream's options, which both links take.
    */
    template <stream_options Options>
    class encoder : public piped<format_encoder<Inner, Options>, format_encoder<Outer, Options>,
                                 default_capacity_v<char>> {
        /** The pipe of the two links. */
        using links = piped<format_encoder<Inner, Options>, format_encoder<Outer, Options>,
                            default_capacity_v<char>>;

    public:
        /**
         Makes the pipe of the encoders of `chain`'s links.

         @param chain The chain.
        */
        explicit encoder(over<Outer, Inner, Allocator> const& chain) noexcept(
            std::is_nothrow_constructible_v<format_encoder<Inner, Options>, Inner const&> &&
            std::is_nothrow_constructible_v<format_encoder<Outer, Options>, Outer const&> &&
            std::is_nothrow_constructible_v<links, format_encoder<Inner, Options>,
                                            format_encoder<Outer, Options>>)
            : links(format_encoder<Inner, Options>{chain.inner},
                    format_encoder<Outer, Options>{chain.outer}) {}
    };

    /**
     The chain's stream decoder: the outer link's decoder, then the inner link's.

     @tparam Options The stream's options, which both links take.
    */
    template <stream_options Options>
    class decoder : public piped<format_decoder<Outer, Options>, format_decoder<Inner, Options>,
                                 default_capacity_v<std::uint8_t>> {
        /** The pipe of the two links. */
        using links = piped<format_decoder<Outer, Options>, format_decoder<Inner, Options>,
                            default_capacity_v<std::uint8_t>>;

    public:
        /**
         Makes the pipe of the decoders of `chain`'s links.

         @param chain The chain.
        */
        explicit decoder(over<Outer, Inner, Allocator> const& chain) noexcept(
            std::is_nothrow_constructible_v<format_decoder<Outer, Options>, Outer const&> &&
            std::is_nothrow_constructible_v<format_decoder<Inner, Options>, Inner const&> &&
            std::is_nothrow_constructible_v<links, format_decoder<Outer, Options>,
                                            format_decoder<Inner, Options>>)
            : links(format_decoder<Outer, Options>{chain.outer},
                    format_decoder<Inner, Options>{chain.inner}) {}
    };
};

namespace detail {

/** Whether making the encoder of `F` with `Options` cannot throw; true when it is refused. */
template <class F, stream_options Options>
constexpr bool nothrow_encoder() noexcept {
    if constexpr (has_codec<F>) {
        return std::is_nothrow_constructible_v<format_encoder<F, Options>, F const&>;
    } else {
        return true;
    }
}

/**
 Whether making the decoder of `F` with `Options` cannot throw; true when it is refused (a value
 codec's format, a hold above the format's maximum).
*/
template <class F, stream_options Options>
constexpr bool nothrow_decoder() noexcept {
    if constexpr (has_codec<F> && hold_within_maximum<F, Options.capacity>) {
        return std::is_nothrow_constructible_v<format_decoder<F, Options>, F const&>;
    } else {
        return true;
    }
}

/**
 The encoder of `format_value` with `Options`, or the refusal of a value codec's format.
*/
template <stream_options Options, class F>
[[nodiscard]] auto make_encoder(F const& format_value) noexcept(nothrow_encoder<F, Options>()) {
    if constexpr (!has_codec<F>) {
        refuse_value_format<F>();
    } else {
        return format_encoder<F, Options>{format_value};
    }
}

/**
 The decoder of `format_value` with `Options`, or the refusal of a value codec's format, or, when
 the call named a capacity (`Held`), of a format whose decoder holds nothing.
*/
template <stream_options Options, bool Held, class F>
[[nodiscard]] auto make_decoder(F const& format_value) noexcept(nothrow_decoder<F, Options>()) {
    if constexpr (!has_codec<F>) {
        refuse_value_format<F>();
    } else if constexpr (Held && !holding_decoder<typename stream_decoder_of<F, Options>::type>) {
        refuse_hold<typename stream_decoder_of<F, Options>::type>();
    } else {
        return format_decoder<F, Options>{format_value};
    }
}

}  // namespace detail

/**
 The transformer of `format`'s encoding, bytes to text (D20): a @ref format_encoder, a one-shot
 transformer always and a stream transformer when the format streams natively.

 `encoder(over{outer, inner})` streams through a pipe of the links' encoders when both stream
 natively (B43). A value codec's format has no transformer: typed values are converted whole, and
 the call stops the build with a message that says so.

 @tparam F The format's type.
 @param format_value The format.
 @return The format's encoder.
*/
template <format F>
[[nodiscard]] auto encoder(F const& format_value) noexcept(
    detail::nothrow_encoder<F, detail::public_stream>()) {
    return detail::make_encoder<detail::public_stream>(format_value);
}

/**
 The secret transformer of `format`'s encoding (D20, D21): as `encoder(format)`, its stream secret
 and the format's secret arithmetic run where it has one (ruling R7).

 @tparam F The format's type.
 @param format_value The format.
 @return The format's secret encoder.
*/
template <format F>
[[nodiscard]] auto encoder(F const& format_value, secret_operation_t /*secret*/) noexcept(
    detail::nothrow_encoder<F, detail::secret_stream>()) {
    return detail::make_encoder<detail::secret_stream>(format_value);
}

/**
 The transformer of `format`'s decoding, text to bytes (D20): a @ref format_decoder, a one-shot
 transformer always and a stream transformer when the format streams natively.

 `decoder(over{outer, inner})` streams through a pipe of the outer link's decoder and then the
 inner link's when both stream natively (B43). A value codec's format has no transformer, and the
 call stops the build with a message that says so.

 @tparam F The format's type.
 @param format_value The format.
 @return The format's decoder.
*/
template <format F>
[[nodiscard]] auto decoder(F const& format_value) noexcept(
    detail::nothrow_decoder<F, detail::public_stream>()) {
    return detail::make_decoder<detail::public_stream, false>(format_value);
}

/**
 The secret transformer of `format`'s decoding (D20, D21): as `decoder(format)`, its stream secret
 and the format's secret arithmetic run where it has one (ruling R7).

 @tparam F The format's type.
 @param format_value The format.
 @return The format's secret decoder.
*/
template <format F>
[[nodiscard]] auto decoder(F const& format_value, secret_operation_t /*secret*/) noexcept(
    detail::nothrow_decoder<F, detail::secret_stream>()) {
    return detail::make_decoder<detail::secret_stream, false>(format_value);
}

/**
 The transformer of `format`'s decoding whose stream decoder holds `N` elements of its input
 (bech32's, in characters, B47).

 A format whose decoder holds nothing stops the build with a message that says so, and so does
 `codecs::capacity<0>`: a hold is 1 or more, and so does a hold above the format's `maximum_hold`
 (bech32's `MaximumLength`), checked before the decoder type is named.

 @tparam F The format's type.
 @tparam N The hold, 1 or more.
 @param format_value The format.
 @return The format's decoder, of the hold `N`.
*/
template <format F, std::size_t N>
[[nodiscard]] auto decoder(F const& format_value, capacity_t<N> /*hold*/) noexcept(
    detail::nothrow_decoder<F, stream_options{.capacity = N}>()) {
    if constexpr (N == 0) {
        detail::refuse_hold_of_zero<N, capacity_t<N>>();
    } else if constexpr (!detail::hold_within_maximum<F, N>) {
        detail::refuse_hold_above_maximum<F, N, capacity_t<N>>();
    } else {
        return detail::make_decoder<stream_options{.capacity = N}, true>(format_value);
    }
}

/**
 The secret transformer of `format`'s decoding whose stream decoder holds `N` elements of its
 input, as `decoder(format, codecs::capacity<N>)` with `codecs::secret_operation`.

 @tparam F The format's type.
 @tparam N The hold, 1 or more.
 @param format_value The format.
 @return The format's secret decoder, of the hold `N`.
*/
template <format F, std::size_t N>
[[nodiscard]] auto
decoder(F const& format_value, secret_operation_t /*secret*/, capacity_t<N> /*hold*/) noexcept(
    detail::nothrow_decoder<F, stream_options{.secret = true, .capacity = N}>()) {
    if constexpr (N == 0) {
        detail::refuse_hold_of_zero<N, secret_operation_t, capacity_t<N>>();
    } else if constexpr (!detail::hold_within_maximum<F, N>) {
        detail::refuse_hold_above_maximum<F, N, secret_operation_t, capacity_t<N>>();
    } else {
        return detail::make_decoder<stream_options{.secret = true, .capacity = N}, true>(
            format_value);
    }
}

/**
 The secret transformer of `format`'s decoding whose stream decoder holds `N` elements of its
 input: the tags in the other order.

 @tparam F The format's type.
 @tparam N The hold, 1 or more.
 @param format_value The format.
 @return The format's secret decoder, of the hold `N`.
*/
template <format F, std::size_t N>
[[nodiscard]] auto
decoder(F const& format_value, capacity_t<N> /*hold*/, secret_operation_t /*secret*/) noexcept(
    detail::nothrow_decoder<F, stream_options{.secret = true, .capacity = N}>()) {
    if constexpr (N == 0) {
        detail::refuse_hold_of_zero<N, capacity_t<N>, secret_operation_t>();
    } else if constexpr (!detail::hold_within_maximum<F, N>) {
        detail::refuse_hold_above_maximum<F, N, capacity_t<N>, secret_operation_t>();
    } else {
        return detail::make_decoder<stream_options{.secret = true, .capacity = N}, true>(
            format_value);
    }
}

}  // namespace webcpp::codecs

#endif  // WEBCPP_CODECS_DETAIL_CORE_FORMAT_TRANSFORMER_HPP
