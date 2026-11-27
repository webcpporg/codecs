// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The checks of the own lane fuzz (D15, the spec's "Tests: vectors, fuzzing and lanes"), which
// every target's LLVMFuzzerTestOneInput calls: check_decoder reads the target's input as a text
// and decodes it through the format's buffer form, with no heap counted, and through its stream
// decoder, sent in chunks the input's own bytes choose, and asserts that both give the same bytes
// or the same error; what decodes is encoded again, with no heap counted, and decodes back to the
// same bytes, and its text equals the input where the format's decode is canonical (pre-flight
// F8). A mismatch prints what failed and ends the program by a trap, which libFuzzer reports with
// the input and the replay with the test's failure.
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
#include <string_view>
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
};

namespace fuzz_detail {

/** The value a buffer holds before a call, to see what the call wrote. */
inline constexpr std::uint8_t untouched_byte = 0x5a;
/** The value a text buffer holds before a call, to see what the call wrote. */
inline constexpr char untouched_character = '~';
/** The most characters a chunk of the stream holds; a chunk's size is its byte modulo 16. */
inline constexpr std::size_t chunk_sizes = 16;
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
 Streams `text` through `decoder`, from the state `reset` leaves. The byte of the text at each
 chunk's start chooses the chunk, its value modulo 16 characters (an empty send, then one
 character, when that is 0), and the span its output is received into, its value divided by 16
 plus one bytes: the splits are the fuzzer's, as the spec asks. Each chunk is copied into one
 buffer, sent, received until the decoder needs input again, and the buffer is then overwritten,
 so that a decoder that keeps a view of its input past the protocol's bound reads other
 characters (D18). No call fails before flush, since a fault of the data is reported after it;
 the first error after it is returned, and every call returns it until `reset`.

 @param decoder The stream decoder.
 @param text The text.
 @return Every byte received, or the stream's error.
*/
template <class Decoder>
[[nodiscard]] result<std::vector<std::uint8_t>> stream_decode(Decoder& decoder,
                                                              std::string_view text) {
    std::vector<std::uint8_t> output;
    std::array<char, chunk_sizes> chunk_buffer{};
    std::size_t position = 0;
    while (position < text.size()) {
        auto const chooser = static_cast<std::uint8_t>(text[position]);
        std::size_t const span_size = (std::size_t{chooser} / chunk_sizes) + 1;
        std::size_t chunk_size = std::size_t{chooser} % chunk_sizes;
        if (chunk_size == 0) {
            auto const empty = decoder.send(std::span<char const>{});
            expect(empty.has_value() && empty->count == 0, "an empty send failed or accepted");
            chunk_size = 1;
        }
        chunk_size = std::min(chunk_size, text.size() - position);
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
        // The text's last byte chooses the span, as each chunk's first byte does.
        std::size_t const span_size =
            text.empty() ? 1
                         : (std::size_t{static_cast<std::uint8_t>(text.back())} / chunk_sizes) + 1;
        auto const state = receive_pending(decoder, span_size, output);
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
 Encodes `bytes` in `format` into a buffer of their exact size, with no heap counted, and checks
 that it wrote that size and nothing past it.

 @param format The format.
 @param bytes The bytes a text decoded to.
 @return The text.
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
           "the decoded bytes do not encode to their exact size");
    expect(encoded[size] == untouched_character, "encode wrote past its size");
    encoded.resize(size);
    return encoded;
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
    std::size_t const bound = codecs::max_decoded_size(format, text);
    output.assign(bound + 1, untouched_byte);
    std::size_t const before = fuzz_allocations();
    auto const written = codecs::decode(format, text, std::span{output});
    expect(fuzz_allocations() == before, "the buffer form of decode allocated");
    std::size_t const count = written.has_value() ? written.value() : 0;
    expect(count <= bound, "decode wrote past its bound");
    expect(all_untouched<std::uint8_t>(std::span{output}.subspan(count), untouched_byte),
           "decode wrote past its count, or wrote and failed");
    return written;
}

}  // namespace fuzz_detail

/**
 Decodes `input` as a text in `format`, one-shot through the buffer form, with no heap counted,
 and through `decoder`, a stream split where the input's bytes choose; asserts that both give the
 same bytes, or the same error. A text that decodes is encoded again, with no heap counted: its
 bytes decode back to themselves, and its text is the input as `expected` says. Ends the program
 by a trap on a mismatch.

 @param format The format.
 @param decoder The format's stream decoder, as `codecs::decoder(format)` makes it, in the state
 `reset` leaves.
 @param input The fuzzer's input.
 @param expected What the bytes of a text that decodes encode to.
*/
template <class Format, class Decoder>
void check_decoder(Format const& format, Decoder decoder, std::span<std::uint8_t const> input,
                   round_trip expected) {
    using fuzz_detail::expect;
    // A byte is read through a char, which may alias any object; the input's own buffer, which
    // ends where the input does, so that a read past it is the sanitizer's to see.
    std::string_view const text{reinterpret_cast<char const*>(input.data()), input.size()};
    std::vector<std::uint8_t> decoded;
    auto const written = fuzz_detail::decode_counted(format, text, decoded);
    auto const streamed = fuzz_detail::stream_decode(decoder, text);
    if (!written) {
        expect(!streamed && streamed.error() == written.error(),
               "the stream's verdict differs from the one-shot form's error");
        return;
    }
    std::span<std::uint8_t const> const bytes = std::span{decoded}.first(written.value());
    expect(streamed.has_value() && std::ranges::equal(streamed.value(), bytes),
           "the stream's bytes differ from the one-shot form's");
    std::vector<char> const encoded = fuzz_detail::encode_counted(format, bytes);
    std::string_view const encoded_text{encoded.data(), encoded.size()};
    switch (expected) {
        case round_trip::same_text:
            expect(encoded_text == text, "the decoded bytes encode to another text");
            break;
        case round_trip::same_text_any_case:
            expect(fuzz_detail::same_any_case(encoded_text, text),
                   "the decoded bytes encode to another text, case folded");
            break;
        case round_trip::same_bytes: break;
    }
    std::vector<std::uint8_t> decoded_again;
    auto const written_again = fuzz_detail::decode_counted(format, encoded_text, decoded_again);
    expect(written_again.has_value() &&
               std::ranges::equal(std::span{decoded_again}.first(written_again.value()), bytes),
           "the encoded text does not decode to the same bytes");
}

/**
 As the overload above, with `codecs::decoder(format)` as the stream.

 @param format The format.
 @param input The fuzzer's input.
 @param expected What the bytes of a text that decodes encode to.
*/
template <class Format>
void check_decoder(Format const& format, std::span<std::uint8_t const> input, round_trip expected) {
    check_decoder(format, codecs::decoder(format), input, expected);
}

}  // namespace webcpp::codecs::test

#endif
