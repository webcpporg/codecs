// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The checks of the own lane fuzz (D15, the spec's "Tests: vectors, fuzzing and lanes"), which
// every target's LLVMFuzzerTestOneInput calls. A target's input is a split seed, its first
// split_seed_size bytes, and a text, the bytes after them; the seed starts a xorshift stream that
// draws each chunk the stream decoder is sent and each span its output is received into, so that
// the splits are the fuzzer's to choose, whatever the text holds. check_decoder decodes the text
// through the format's buffer form, with no heap counted, and through its public and its secret
// stream decoders, each split as the seed draws, and asserts that the three give the same bytes or
// the same error; what decodes is
// encoded again, with no heap counted, and decodes back to the same bytes, and its text equals the
// input where the format's decode is canonical (pre-flight F8), encoded in the format a policy of
// the target gives for the text (same_encoding: the format itself; bech32's: the human-readable
// part its parts decode returned; the armor's: the label its parts decode returned, its lines
// compared as the format writes them). Then the text's bytes, read as bytes and cut or masked by
// the policy into data the format encodes, are encoded, and their valid text goes through the same
// checks, which must decode it to those bytes: every input reaches a valid text, whatever share of
// the fuzzer's texts decode (a checksummed format's almost never do). A mismatch prints what failed
// and ends the program by a trap, which libFuzzer reports with the input and the replay with the
// test's failure.
//
// The heap is counted by fuzz_allocations, which this header declares and each program defines
// once (pre-flight F7): the replay, on every lane, through support/counting.hpp's replaced
// allocation functions (support/fuzz_replay_main.cpp), and the libFuzzer build, whose sanitizer
// owns the allocator, through the sanitizer's malloc hooks (libfuzzer_hooks.cpp).

#ifndef WEBCPP_CODECS_TEST_FUZZ_TARGET_HPP
#define WEBCPP_CODECS_TEST_FUZZ_TARGET_HPP

#include <webcpp/codecs.hpp>

#include <boost/system/error_code.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

/**
 The fuzz target, libFuzzer's entry point, which each `<format>_fuzz.cpp` defines and the replay
 calls (support/fuzz_replay_main.cpp).

 @param data The input's first byte.
 @param size The input's size.
 @return 0, as libFuzzer asks.
*/
// NOLINTNEXTLINE(readability-identifier-naming): libFuzzer's name for the target
extern "C" int LLVMFuzzerTestOneInput(std::uint8_t const* data, std::size_t size);

namespace webcpp::codecs::test {

/**
 The allocations counted so far, through the global operator new and the C library, by the
 program's one definition: support/fuzz_replay_main.cpp's or libfuzzer_hooks.cpp's.

 @return The count, which only grows.
*/
std::size_t fuzz_allocations() noexcept;

/**
 The bytes at an input's start that seed its stream splits; the input's text is the bytes after
 them. An input of fewer bytes is a seed alone, its missing bytes zero, and an empty text.
*/
inline constexpr std::size_t split_seed_size = 4;

/** What a text that decodes must give when its bytes are encoded again (pre-flight F8). */
enum class round_trip : unsigned char {
    /** The text itself: the format writes the one text that decodes to its bytes. */
    same_text = 1,
    /** The text with its letters in one case: decode takes either case, encode writes one. */
    same_text_any_case = 2,
    /**
     A text that decodes to the same bytes, and no more: a decode that takes texts the format
     does not write (`over{hex, hex}` takes an inner text in upper case, which no fold of the
     outer text's case writes again).
    */
    same_bytes = 3,
    /**
     The text with each line ended by a line feed alone and its last line by one: decode takes a
     carriage return before each line feed and no final line ending, encode writes neither (the
     armor).
    */
    same_lines = 4,
};

/**
 How a target makes its texts, by default: the format that decodes a text encodes its bytes back,
 and every byte string is the data of a text. A format whose encode needs what its decode accepts
 from the text (bech32's human-readable part, the armor's label) or that encodes only some byte
 strings (bech32's words, its maximum length) has a policy of its own with the same three members.

 @tparam Format The format.
*/
template <class Format>
struct same_encoding {
    /** The format. */
    Format format;

    /**
     The format that encodes the bytes of a text that decoded.

     @param text The text.
     @return The format itself.
    */
    [[nodiscard]] Format reencoding(std::string_view text) const noexcept {
        static_cast<void>(text);
        return format;
    }

    /**
     The format that encodes an input's bytes into a valid text.

     @return The format itself.
    */
    [[nodiscard]] Format generating() const noexcept { return format; }

    /**
     The bytes of a valid text made from an input's bytes.

     @param input_bytes The input's bytes.
     @param storage A buffer the policy may write the bytes into.
     @return The bytes themselves.
    */
    [[nodiscard]] std::span<std::uint8_t const> valid_bytes(
        std::span<std::uint8_t const> input_bytes, std::vector<std::uint8_t>& storage) const {
        static_cast<void>(storage);
        return input_bytes;
    }
};

namespace fuzz_detail {

/** The value a buffer holds before a call, to see what the call wrote. */
inline constexpr std::uint8_t untouched_byte = 0x5a;
/** The value a text buffer holds before a call, to see what the call wrote. */
inline constexpr char untouched_character = '~';
/** The most characters a chunk of the stream holds. */
inline constexpr std::size_t longest_chunk = 16;
/** The most bytes a span the stream is received into holds. */
inline constexpr std::size_t longest_span = 16;
/** Calls in a row that move nothing, after which a stream that never ends is reported. */
inline constexpr int most_idle_calls = 1024;

/**
 Prints what failed and ends the program, by a trap where the compiler has one.

 @param what The check that failed.
*/
[[noreturn]] inline void mismatch(char const* what) noexcept {
    // The program ends here: a failure to print changes nothing of that.
    static_cast<void>(std::fprintf(stderr, "fuzz: %s\n", what));
    static_cast<void>(std::fflush(stderr));
#if defined(__GNUC__) || defined(__clang__)
    __builtin_trap();
#else
    std::abort();
#endif
}

/**
 Ends the program, naming `what`, unless `holds`.

 @param holds The check's verdict.
 @param what The check.
*/
inline void expect(bool holds, char const* what) noexcept {
    if (!holds) {
        mismatch(what);
    }
}

/** Marsaglia's xorshift64, its shifts 13, 7 and 17: a stream every lane computes alike. */
class xorshift {
public:
    /**
     Constructs the stream from `seed`, which is not zero.

     @param seed The first state.
    */
    explicit xorshift(std::uint64_t seed) noexcept : state_(seed) {}

    /**
     The next value of the stream.

     @return The value.
    */
    std::uint64_t next() noexcept {
        state_ ^= state_ << 13U;
        state_ ^= state_ >> 7U;
        state_ ^= state_ << 17U;
        return state_;
    }

    /**
     A value of the stream below `bound`, by its remainder, through no distribution.

     @param bound The bound, not zero.
     @return The value.
    */
    std::size_t below(std::size_t bound) noexcept {
        return static_cast<std::size_t>(next() % bound);
    }

    /**
     A byte of the stream.

     @return The byte.
    */
    std::uint8_t byte() noexcept { return static_cast<std::uint8_t>(next()); }

private:
    std::uint64_t state_;
};

/**
 The splits of a stream, drawn from a xorshift stream that an input's split seed starts: each
 chunk, an empty send or 1 to `longest_chunk` characters, and each span, 1 to `longest_span`
 bytes, so that every split is reached by some seed, whatever the text.
*/
class splits {
public:
    /**
     Starts the draws from `seed`, its bytes read in little-endian order.

     @param seed The input's split seed, `split_seed_size` bytes or fewer.
    */
    explicit splits(std::span<std::uint8_t const> seed) noexcept : draws_(start(seed)) {}

    /**
     The next chunk's size.

     @return 0 for an empty send, else the characters to send, 1 to `longest_chunk`.
    */
    std::size_t chunk() noexcept { return draws_.below(longest_chunk + 1); }

    /**
     The next span's size.

     @return The bytes to receive into, 1 to `longest_span`.
    */
    std::size_t span() noexcept { return draws_.below(longest_span) + 1; }

private:
    /**
     The xorshift state of `seed`: its value, under 2^32, mixed with a constant whose high bits
     are set, so that the state is never zero.

     @param seed The split seed.
     @return The state.
    */
    static std::uint64_t start(std::span<std::uint8_t const> seed) noexcept {
        std::uint64_t value = 0;
        for (std::size_t index = 0; index < seed.size(); ++index) {
            value |= std::uint64_t{seed[index]} << (8U * index);
        }
        return value ^ 0x9e37'79b9'7f4a'7c15U;
    }

    xorshift draws_;
};

/**
 Whether every element of `elements` is `untouched`.

 @param elements The elements a call may have written.
 @param untouched The value they held before it.
 @return Whether the call wrote none of them.
*/
template <class Element>
[[nodiscard]] bool all_untouched(std::span<Element const> elements, Element untouched) noexcept {
    return std::ranges::all_of(elements,
                               [untouched](Element element) { return element == untouched; });
}

/**
 `character` with an ASCII capital letter folded to small.

 @param character The character.
 @return The character folded.
*/
[[nodiscard]] constexpr char folded(char character) noexcept {
    if (character >= 'A' && character <= 'Z') {
        return static_cast<char>(character - 'A' + 'a');
    }
    return character;
}

/**
 Whether a text encode wrote equals the original text with their ASCII letters folded to one case.

 @param encoded The text encode wrote.
 @param original The text that decoded.
 @return Whether they are equal but for case.
*/
[[nodiscard]] inline bool same_any_case(std::string_view encoded,
                                        std::string_view original) noexcept {
    return std::ranges::equal(
        encoded, original, [](char first, char second) { return folded(first) == folded(second); });
}

/**
 `text` with each carriage return before a line feed removed, and a line feed added at its end when
 it has none: the lines as the armor writes them.

 @param text A text whose carriage returns are each before a line feed.
 @return The text normalised.
*/
[[nodiscard]] inline std::string written_lines(std::string_view text) {
    std::string lines;
    for (std::size_t index = 0; index < text.size(); ++index) {
        if (text[index] == '\r' && index + 1 < text.size() && text[index + 1] == '\n') {
            continue;
        }
        lines += text[index];
    }
    if (!lines.ends_with('\n')) {
        lines += '\n';
    }
    return lines;
}

/**
 Receives from `decoder` into spans of `span_size` bytes, appending to `output`, until it reports
 another state than `flow::output_pending`; a receive that fails must have written nothing (B44).

 @param decoder The stream decoder.
 @param span_size The span's size, 1 to `longest_span`.
 @param output The bytes received so far.
 @return The state the last receive reported, or its error.
*/
template <class Decoder>
[[nodiscard]] result<flow> receive_pending(Decoder& decoder, std::size_t span_size,
                                           std::vector<std::uint8_t>& output) {
    std::array<std::uint8_t, longest_span> span_buffer{};
    std::span<std::uint8_t> const span = std::span{span_buffer}.first(span_size);
    int idle_calls = 0;
    for (;;) {
        std::ranges::fill(span, untouched_byte);
        auto const received = decoder.receive(span);
        if (!received) {
            expect(all_untouched<std::uint8_t>(span, untouched_byte), "a failing receive wrote");
            return received.error();
        }
        expect(received->count <= span.size(), "a receive wrote past its span");
        output.insert(output.end(), span.begin(),
                      span.begin() + static_cast<std::ptrdiff_t>(received->count));
        if (received->flow != flow::output_pending) {
            return received->flow;
        }
        idle_calls = received->count == 0 ? idle_calls + 1 : 0;
        expect(idle_calls < most_idle_calls, "receive keeps output pending and writes nothing");
    }
}

/**
 Checks that `decoder`, after its first error, returns that error from every call until `reset`.

 @param decoder The stream decoder.
 @param first_error The error it returned.
*/
template <class Decoder>
void expect_error_kept(Decoder& decoder, boost::system::error_code first_error) {
    std::array<char, 1> const more{'0'};
    auto const sent = decoder.send(std::span{more});
    expect(!sent && sent.error() == first_error,
           "a send after the stream's error does not return it");
    std::array<std::uint8_t, 1> span_buffer{untouched_byte};
    auto const received = decoder.receive(std::span{span_buffer});
    expect(!received && received.error() == first_error && span_buffer[0] == untouched_byte,
           "a receive after the stream's error does not return it");
    auto const flushed = decoder.flush();
    expect(!flushed && flushed.error() == first_error,
           "a flush after the stream's error does not return it");
}

/**
 Streams `text` through `decoder`, from the state `reset` leaves, split as `draws` chooses: each
 chunk is an empty send, which must accept nothing, or the next 1 to 16 characters, received in
 spans of 1 to 16 bytes, both drawn for each chunk, and the span of the output pending after flush
 drawn last. Each chunk is copied into one buffer, sent, received until the decoder needs input
 again, and the buffer is then overwritten, so that a decoder that keeps a view of its input past
 the protocol's bound reads other characters (D18). No call fails before flush, since a fault of
 the data is reported after it; the first error after it is returned, and every call returns it
 until `reset`.

 @param decoder The stream decoder.
 @param text The text.
 @param draws The splits.
 @return Every byte received, or the stream's error.
*/
template <class Decoder>
[[nodiscard]] result<std::vector<std::uint8_t>> stream_decode(Decoder& decoder,
                                                              std::string_view text,
                                                              splits& draws) {
    std::vector<std::uint8_t> output;
    std::array<char, longest_chunk> chunk_buffer{};
    std::size_t position = 0;
    while (position < text.size()) {
        std::size_t const chunk_size = std::min(draws.chunk(), text.size() - position);
        std::size_t const span_size = draws.span();
        if (chunk_size == 0) {
            auto const empty = decoder.send(std::span<char const>{});
            expect(empty.has_value() && empty->count == 0, "an empty send failed or accepted");
            auto const state = receive_pending(decoder, span_size, output);
            expect(state.has_value() && state.value() == flow::needs_input,
                   "an empty send left the stream other than needing input");
            continue;
        }
        std::ranges::copy(text.substr(position, chunk_size), chunk_buffer.begin());
        std::span<char const> const chunk = std::span{chunk_buffer}.first(chunk_size);
        std::size_t sent = 0;
        int idle_calls = 0;
        while (sent < chunk.size()) {
            auto const accepted = decoder.send(chunk.subspan(sent));
            expect(accepted.has_value(), "a send failed before flush");
            sent += accepted->count;
            auto const state = receive_pending(decoder, span_size, output);
            expect(state.has_value(), "a receive failed before flush");
            expect(state.value() == flow::needs_input, "the stream ended before flush");
            idle_calls = accepted->count == 0 ? idle_calls + 1 : 0;
            expect(idle_calls < most_idle_calls, "send accepts nothing and needs input");
        }
        std::ranges::fill(chunk_buffer, untouched_character);
        position += chunk_size;
    }
    auto const flushed = decoder.flush();
    if (!flushed) {
        expect_error_kept(decoder, flushed.error());
        return flushed.error();
    }
    if (flushed.value() == flow::output_pending) {
        auto const state = receive_pending(decoder, draws.span(), output);
        if (!state) {
            expect_error_kept(decoder, state.error());
            return state.error();
        }
        expect(state.value() == flow::finished, "the stream did not finish after flush");
    } else {
        expect(flushed.value() == flow::finished, "flush left the stream needing input");
    }
    return output;
}

/**
 Encodes `bytes` in `format` into a buffer of their exact size and one character more, with no
 heap counted, and checks that it wrote that size and nothing past it.

 @param format The format.
 @param bytes The bytes to encode.
 @return The text, in a buffer of its exact size, so that a read past it is the sanitizer's to
 see.
*/
template <class Format>
[[nodiscard]] std::vector<char> encode_counted(Format const& format,
                                               std::span<std::uint8_t const> bytes) {
    std::size_t const before = fuzz_allocations();
    std::size_t const size = codecs::encoded_size(format, bytes);
    expect(fuzz_allocations() == before, "encoded_size allocated");
    std::vector<char> encoded(size + 1, untouched_character);
    std::size_t const counted_from = fuzz_allocations();
    auto const written = codecs::encode(format, bytes, std::span{encoded});
    expect(fuzz_allocations() == counted_from, "the buffer form of encode allocated");
    expect(written.has_value() && written.value() == size,
           "the bytes do not encode to their exact size");
    expect(encoded[size] == untouched_character, "encode wrote past its size");
    return {encoded.begin(), encoded.begin() + static_cast<std::ptrdiff_t>(size)};
}

/**
 Decodes `text` in `format` into a buffer of its bound and one byte more, with no heap counted,
 and checks that it wrote nothing past its count, and nothing at all when it fails.

 @param format The format.
 @param text The text.
 @param output The buffer, made here; the bytes decoded are its first ones.
 @return The bytes written, or the error.
*/
template <class Format>
[[nodiscard]] result<std::size_t> decode_counted(Format const& format, std::string_view text,
                                                 std::vector<std::uint8_t>& output) {
    std::size_t const before = fuzz_allocations();
    std::size_t const bound = codecs::max_decoded_size(format, text);
    expect(fuzz_allocations() == before, "max_decoded_size allocated");
    output.assign(bound + 1, untouched_byte);
    std::size_t const counted_from = fuzz_allocations();
    auto const written = codecs::decode(format, text, std::span{output});
    expect(fuzz_allocations() == counted_from, "the buffer form of decode allocated");
    std::size_t const count = written.has_value() ? written.value() : 0;
    expect(count <= bound, "decode wrote past its bound");
    expect(all_untouched<std::uint8_t>(std::span{output}.subspan(count), untouched_byte),
           "decode wrote past its count, or wrote and failed");
    return written;
}

/**
 Decodes `text` in `format`, one-shot through the buffer form, with no heap counted, and through
 `decoder` and `secret_decoder`, streams split alike as `draws` chooses; checks that the three give
 the same bytes, or the same error. A text that decodes is encoded again, in the format `encoding`
 gives for it, with no heap counted: its bytes decode back to themselves, and its text is `text` as
 `expected` says.

 @param format The format.
 @param decoder The format's stream decoder, in the state `reset` leaves.
 @param secret_decoder The format's secret stream decoder, in the state `reset` leaves.
 @param text The text.
 @param draws The splits of the stream.
 @param expected What the bytes of a text that decodes encode to.
 @param encoding How the target makes its texts.
 @return The bytes decoded, or the error.
*/
template <class Format, class Decoder, class SecretDecoder, class Encoding>
[[nodiscard]] result<std::vector<std::uint8_t>> check_text(Format const& format, Decoder& decoder,
                                                           SecretDecoder& secret_decoder,
                                                           std::string_view text, splits& draws,
                                                           round_trip expected,
                                                           Encoding const& encoding) {
    std::vector<std::uint8_t> decoded;
    auto const written = decode_counted(format, text, decoded);
    splits secret_draws = draws;
    auto streamed = stream_decode(decoder, text, draws);
    auto const secretly_streamed = stream_decode(secret_decoder, text, secret_draws);
    if (!written) {
        expect(!streamed && streamed.error() == written.error(),
               "the stream's verdict differs from the one-shot form's error");
        expect(!secretly_streamed && secretly_streamed.error() == written.error(),
               "the secret stream's verdict differs from the one-shot form's error");
        return written.error();
    }
    std::span<std::uint8_t const> const bytes = std::span{decoded}.first(written.value());
    expect(streamed.has_value() && std::ranges::equal(streamed.value(), bytes),
           "the stream's bytes differ from the one-shot form's");
    expect(secretly_streamed.has_value() && std::ranges::equal(secretly_streamed.value(), bytes),
           "the secret stream's bytes differ from the one-shot form's");
    std::vector<char> const encoded = encode_counted(encoding.reencoding(text), bytes);
    std::string_view const encoded_text{encoded.data(), encoded.size()};
    switch (expected) {
        case round_trip::same_text:
            expect(encoded_text == text, "the decoded bytes encode to another text");
            break;
        case round_trip::same_text_any_case:
            expect(same_any_case(encoded_text, text),
                   "the decoded bytes encode to another text, case folded");
            break;
        case round_trip::same_lines:
            expect(encoded_text == written_lines(text),
                   "the decoded bytes encode to another text, its lines as the format writes them");
            break;
        case round_trip::same_bytes: break;
    }
    std::vector<std::uint8_t> decoded_again;
    auto const written_again = decode_counted(format, encoded_text, decoded_again);
    expect(written_again.has_value() &&
               std::ranges::equal(std::span{decoded_again}.first(written_again.value()), bytes),
           "the encoded text does not decode to the same bytes");
    return streamed;
}

}  // namespace fuzz_detail

/**
 Checks `format`'s decoder on `input`, a split seed and a text (`split_seed_size`), in two passes,
 each through the buffer form, with no heap counted, and through `decoder`, a stream split as the
 seed draws, which must give the same bytes or the same error. The first decodes the text, and a
 text that decodes is encoded again, in the format `encoding.reencoding` gives for it, with no
 heap counted: its bytes decode back to themselves, and its text is the input's as `expected`
 says. The second encodes the text's bytes, read as bytes and made valid by
 `encoding.valid_bytes`, in `encoding.generating()`, with no heap counted, and checks their text
 likewise, which must decode to those bytes and encode back to the same text. Ends the program by
 a trap on a mismatch.

 @param format The format.
 @param decoder The format's stream decoder, as `codecs::decoder(format)` makes it, in the state
 `reset` leaves; reset again between the passes.
 @param secret_decoder The format's secret stream decoder, as
 `codecs::decoder(format, codecs::secret_operation)` makes it, split as `decoder` is, which must
 give the same bytes or the same error; reset again between the passes.
 @param input The fuzzer's input.
 @param expected What the bytes of a text of the input that decodes encode to.
 @param encoding How the target makes its texts: the format that encodes a decoded text's bytes,
 and the format and the bytes of the input's valid text.
*/
template <class Format, class Decoder, class SecretDecoder, class Encoding>
void check_decoder(Format const& format, Decoder decoder, SecretDecoder secret_decoder,
                   std::span<std::uint8_t const> input, round_trip expected,
                   Encoding const& encoding) {
    using fuzz_detail::expect;
    std::size_t const seed_size = std::min(input.size(), split_seed_size);
    std::span<std::uint8_t const> const seed = input.first(seed_size);
    std::span<std::uint8_t const> const text_bytes = input.subspan(seed_size);
    // A byte is read through a char, which may alias any object; the input's own buffer, which
    // ends where the input does, so that a read past it is the sanitizer's to see.
    std::string_view const text{reinterpret_cast<char const*>(text_bytes.data()),
                                text_bytes.size()};
    fuzz_detail::splits text_draws{seed};
    static_cast<void>(fuzz_detail::check_text(format, decoder, secret_decoder, text, text_draws,
                                              expected, encoding));
    decoder.reset();
    secret_decoder.reset();
    std::vector<std::uint8_t> storage;
    std::span<std::uint8_t const> const valid_bytes = encoding.valid_bytes(text_bytes, storage);
    std::vector<char> const valid = fuzz_detail::encode_counted(encoding.generating(), valid_bytes);
    fuzz_detail::splits valid_draws{seed};
    auto const decoded = fuzz_detail::check_text(format, decoder, secret_decoder,
                                                 std::string_view{valid.data(), valid.size()},
                                                 valid_draws, round_trip::same_text, encoding);
    expect(decoded.has_value() && std::ranges::equal(decoded.value(), valid_bytes),
           "the text of the input's bytes does not decode to them");
}

/**
 As the overload above, the format making its own texts (@ref same_encoding).

 @param format The format.
 @param decoder The format's stream decoder, in the state `reset` leaves.
 @param secret_decoder The format's secret stream decoder, in the state `reset` leaves.
 @param input The fuzzer's input.
 @param expected What the bytes of a text of the input that decodes encode to.
*/
template <class Format, class Decoder, class SecretDecoder>
void check_decoder(Format const& format, Decoder decoder, SecretDecoder secret_decoder,
                   std::span<std::uint8_t const> input, round_trip expected) {
    check_decoder(format, std::move(decoder), std::move(secret_decoder), input, expected,
                  same_encoding<Format>{.format = format});
}

/**
 As the overload above, with `codecs::decoder(format)` and
 `codecs::decoder(format, codecs::secret_operation)` as the streams.

 @param format The format.
 @param input The fuzzer's input.
 @param expected What the bytes of a text that decodes encode to.
*/
template <class Format>
void check_decoder(Format const& format, std::span<std::uint8_t const> input, round_trip expected) {
    check_decoder(format, codecs::decoder(format),
                  codecs::decoder(format, codecs::secret_operation), input, expected);
}

}  // namespace webcpp::codecs::test

#endif
