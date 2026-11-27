// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The constant-time paths that memcheck (ctgrind_test.cpp) and MemorySanitizer (msan_test.cpp)
// both check, written once against a checker of support/constant_time_marks.hpp, so that the two
// checkers' coverage cannot diverge; secure's test/constant_time/paths.hpp at 951401a is the model
// (pre-flight F27). format_paths runs every format's block, and each format's task adds its own:
// hex's encodes and decodes 64 secret bytes one-shot (the default result), in the buffer form and
// to a secret result (secret_text, secret_bytes and a typed decode into secure::secret<64>), and
// streams them through encoder(hex, secret_operation) and decoder(hex, secret_operation) in chunks
// of 7 elements (a fixed, public size), received into spans of 5, every input marked secret with
// Checker::mark_secret; base64's and base64url's, with the padding written and omitted, the same
// over the same 64 bytes (88 characters with the padding, 86 without: the last group's padding is
// the result's public length) and over invalid texts of the three faults the data can have. A
// branch or an index on a secret is the checker's report, which fails the run. Each output is then
// checked to carry the mark, so that the path is traced, where the checker's shadow follows a
// subtraction's carry (exact_subtraction: memcheck; MemorySanitizer's drops it, secure's
// msan_test.cpp says more), then marked public and checked against the plain value, so that the
// path also computed what it should. A decode's verdict, and an invalid text's error, is the
// library's own branch, after its secure::declassify: Checker::verdict then holds the result's
// success public, as a caller's branch on it needs.
//
// The planted leak, a function of its own that a checker's report names in its first frame (the
// drivers' --in), is compiled only into the planted programs, which run it before every path:
// planted_hex, a hex encode that indexes "0123456789abcdef" by each nibble, under
// WEBCPP_TEST_CODECS_PLANTED_HEX.

#ifndef WEBCPP_TEST_CODECS_CONSTANT_TIME_PATHS_HPP
#define WEBCPP_TEST_CODECS_CONSTANT_TIME_PATHS_HPP

#include "../support/base64_reference.hpp"
#include "../support/constant_time_marks.hpp"

#include <webcpp/codecs.hpp>
#include <webcpp/codecs/base64.hpp>
#include <webcpp/codecs/hex.hpp>
#include <webcpp/secure/secret.hpp>

#include <boost/system/error_code.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <span>
#include <string>
#include <string_view>

namespace webcpp::codecs::test {

/** The bytes of a span of characters, to mark or to read the checker's shadow of. */
inline std::span<std::uint8_t const> bytes_of_characters(std::span<char const> characters) {
    // A char is read through an unsigned char, which may alias any object.
    return {reinterpret_cast<std::uint8_t const*>(characters.data()), characters.size()};
}

/** The bytes of a span of characters, to mark. */
inline std::span<std::uint8_t> writable_bytes_of_characters(std::span<char> characters) {
    return {reinterpret_cast<std::uint8_t*>(characters.data()), characters.size()};
}

/** Counts a failed check, with its name and the form it ran in. */
inline int check(bool passed, char const* what, char const* form = "") {
    if (!passed) {
        std::printf("FAILED: %s%s\n", what, form);
    }
    return passed ? 0 : 1;
}

/**
 * Checks an output: it carries the mark where the checker's shadow follows a subtraction's carry,
 * then, marked public, it equals the plain value.
 */
template <class Checker>
int traced_and_equal(std::span<std::uint8_t const> output, std::span<std::uint8_t const> expected,
                     char const* what, char const* form) {
    int const untraced =
        Checker::exact_subtraction ? check(carries_mark<Checker>(output), what, form) : 0;
    Checker::mark_public(output);
    return untraced + check(std::ranges::equal(output, expected), what, form);
}

/**
 * Holds a result's success public, as the library's own branch on its declassified verdict left
 * it, and returns it.
 */
template <class Checker>
bool public_success(bool succeeded) {
    Checker::verdict(succeeded);
    return succeeded;
}

/** The size of the chunks a stream path sends, a fixed and public size. */
inline constexpr std::size_t chunk_size = 7;
/** The size of the spans a stream path receives into, a fixed and public size. */
inline constexpr std::size_t span_size = 5;

/**
 * Streams `input` through `transformer`: chunks of `chunk_size` elements, each received into
 * spans of `span_size` while output is pending, then `flush` and the rest received. A stream that
 * would never end is stopped with an error of the driver's, which a path's check then fails:
 * `error::output_too_small` when a receive writes nothing while output is pending (`output` is
 * full), `error::invalid_length` when a send accepts nothing in `flow::needs_input`.
 * @return The elements written, or the first error a call returned.
 */
template <class Transformer, class Input, class Output>
result<std::size_t> stream_through(Transformer& transformer, std::span<Input const> input,
                                   std::span<Output> output) {
    std::size_t written = 0;
    auto const receive_pending = [&](flow state) -> result<flow> {
        while (state == flow::output_pending) {
            std::size_t const room = (std::min)(span_size, output.size() - written);
            auto const received = transformer.receive(output.subspan(written, room));
            if (!received) {
                return received.error();
            }
            if (received->count == 0 && received->flow == flow::output_pending) {
                return error::output_too_small;
            }
            written += received->count;
            state = received->flow;
        }
        return state;
    };
    for (std::size_t position = 0; position < input.size();) {
        std::size_t const size = (std::min)(chunk_size, input.size() - position);
        auto const sent = transformer.send(input.subspan(position, size));
        if (!sent) {
            return sent.error();
        }
        auto const drained = receive_pending(sent->flow);
        if (!drained) {
            return drained.error();
        }
        if (sent->count == 0 && *drained == flow::needs_input) {
            return error::invalid_length;
        }
        position += sent->count;
    }
    auto const flushed = transformer.flush();
    if (!flushed) {
        return flushed.error();
    }
    auto const finished = receive_pending(*flushed);
    if (!finished) {
        return finished.error();
    }
    return written;
}

/** 64 bytes in which every nibble appears in both places of a byte. */
inline std::array<std::uint8_t, 64> hex_plain_bytes() {
    std::array<std::uint8_t, 64> plain{};
    for (std::size_t index = 0; index < plain.size(); ++index) {
        plain[index] = static_cast<std::uint8_t>((index * 37U) + 11U);
    }
    return plain;
}

/** The lower-case text of `hex_plain_bytes`, written plainly from public bytes. */
inline std::array<char, 128> hex_plain_text() {
    constexpr std::string_view digits = "0123456789abcdef";
    std::array<std::uint8_t, 64> const plain = hex_plain_bytes();
    std::array<char, 128> text{};
    for (std::size_t index = 0; index < plain.size(); ++index) {
        text[2 * index] = digits[plain[index] >> 4U];
        text[(2 * index) + 1] = digits[plain[index] & 15U];
    }
    return text;
}

/** hex's encode of 64 secret bytes: one-shot, the buffer form, secret_text and the stream. */
template <class Checker>
int hex_encode_paths() {
    namespace formats = codecs::formats;
    std::array<std::uint8_t, 64> const plain = hex_plain_bytes();
    std::array<char, 128> const plain_text = hex_plain_text();
    std::span<std::uint8_t const> const expected = bytes_of_characters(plain_text);
    std::array<std::uint8_t, 64> input = plain;
    Checker::mark_secret(input);
    int failures = 0;

    // One-shot, the default result: text<128>.
    auto const one_shot = codecs::encode(formats::hex, input);
    failures += check(one_shot.has_value(), "hex encode", ", one-shot");
    if (one_shot) {
        failures += traced_and_equal<Checker>(bytes_of_characters(one_shot->view()), expected,
                                              "hex encode", ", one-shot");
    }

    // The buffer form.
    std::array<char, 128> buffer{};
    auto const into_buffer = codecs::encode(formats::hex, input, std::span{buffer});
    failures += check(into_buffer.has_value() && *into_buffer == buffer.size(), "hex encode",
                      ", buffer form");
    failures += traced_and_equal<Checker>(bytes_of_characters(buffer), expected, "hex encode",
                                          ", buffer form");

    // A secret input: secure::secret<64>'s encode is a secret operation, its result secret_text.
    secure::secret<64> key;
    std::ranges::copy(plain, key.writable().begin());
    Checker::mark_secret(key.writable());
    auto const secret_text = codecs::encode(formats::hex, key);
    failures += check(secret_text.has_value(), "hex encode", ", secret_text");
    if (secret_text) {
        failures += traced_and_equal<Checker>(bytes_of_characters(secret_text->view()), expected,
                                              "hex encode", ", secret_text");
    }

    // The stream, secret, in chunks of 7 received into spans of 5.
    auto encoder = codecs::encoder(formats::hex, codecs::secret_operation);
    std::array<char, 128> streamed{};
    auto const stream_written =
        stream_through(encoder, std::span<std::uint8_t const>{input}, std::span<char>{streamed});
    failures += check(stream_written.has_value() && *stream_written == streamed.size(),
                      "hex encode", ", stream");
    failures += traced_and_equal<Checker>(bytes_of_characters(streamed), expected, "hex encode",
                                          ", stream");
    return failures;
}

/**
 * hex's decode of 128 secret characters into 64 bytes: one-shot, the buffer form, secret_bytes, a
 * typed decode into secure::secret<64> and the stream, each verdict held public after the
 * library's declassify.
 */
template <class Checker>
int hex_decode_paths() {
    namespace formats = codecs::formats;
    namespace tokens = codecs::tokens;
    std::array<std::uint8_t, 64> const expected = hex_plain_bytes();
    std::array<char, 128> text = hex_plain_text();
    // Upper case in the second half, so that each of the three ranges a digit is read in is met.
    std::ranges::transform(
        std::span{text}.subspan(64), std::span{text}.subspan(64).begin(), [](char character) {
            return character >= 'a' ? static_cast<char>(character - 'a' + 'A') : character;
        });
    Checker::mark_secret(writable_bytes_of_characters(text));
    int failures = 0;

    // One-shot, the default result: bytes<64>.
    auto const one_shot = codecs::decode(formats::hex, text);
    if (check(public_success<Checker>(one_shot.has_value()), "hex decode", ", one-shot") == 0) {
        failures +=
            traced_and_equal<Checker>(one_shot->view(), expected, "hex decode", ", one-shot");
    } else {
        ++failures;
    }

    // The buffer form.
    std::array<std::uint8_t, 64> buffer{};
    auto const into_buffer =
        codecs::decode(formats::hex, std::string_view{text.data(), text.size()}, std::span{buffer});
    if (check(public_success<Checker>(into_buffer.has_value()), "hex decode", ", buffer form") ==
        0) {
        failures += check(*into_buffer == buffer.size(), "hex decode", ", buffer form");
        failures += traced_and_equal<Checker>(buffer, expected, "hex decode", ", buffer form");
    } else {
        ++failures;
    }

    // A secret result: secret_bytes<64>, and a typed decode into secure::secret<64>.
    auto const secret_bytes = codecs::decode(formats::hex, text, tokens::secret);
    if (check(public_success<Checker>(secret_bytes.has_value()), "hex decode", ", secret_bytes") ==
        0) {
        failures += traced_and_equal<Checker>(secret_bytes->view(), expected, "hex decode",
                                              ", secret_bytes");
    } else {
        ++failures;
    }
    auto const key = codecs::decode<secure::secret<64>>(formats::hex,
                                                        std::string_view{text.data(), text.size()});
    if (check(public_success<Checker>(key.has_value()), "hex decode", ", secure::secret<64>") ==
        0) {
        failures +=
            traced_and_equal<Checker>(key->bytes(), expected, "hex decode", ", secure::secret<64>");
    } else {
        ++failures;
    }

    // The stream, secret, in chunks of 7 received into spans of 5.
    auto decoder = codecs::decoder(formats::hex, codecs::secret_operation);
    std::array<std::uint8_t, 64> streamed{};
    auto const stream_written =
        stream_through(decoder, std::span<char const>{text}, std::span<std::uint8_t>{streamed});
    if (check(public_success<Checker>(stream_written.has_value()), "hex decode", ", stream") == 0) {
        failures += check(*stream_written == streamed.size(), "hex decode", ", stream");
        failures += traced_and_equal<Checker>(streamed, expected, "hex decode", ", stream");
    } else {
        ++failures;
    }
    return failures;
}

/**
 * hex's decode of an invalid text of 128 secret characters, one of them no hex digit: the error
 * mask is accumulated over the whole text and reported once, after the library's declassify, in
 * the buffer form and through the secret stream.
 */
template <class Checker>
int hex_invalid_paths() {
    namespace formats = codecs::formats;
    std::array<char, 128> text = hex_plain_text();
    text[77] = 'g';
    Checker::mark_secret(writable_bytes_of_characters(text));
    std::string_view const invalid{text.data(), text.size()};
    int failures = 0;

    std::array<std::uint8_t, 64> buffer{};
    auto const into_buffer = codecs::decode(formats::hex, invalid, std::span{buffer});
    failures += check(!public_success<Checker>(into_buffer.has_value()) &&
                          into_buffer.error() == error::invalid_character,
                      "hex decode of an invalid text", ", buffer form");

    auto decoder = codecs::decoder(formats::hex, codecs::secret_operation);
    std::array<std::uint8_t, 64> streamed{};
    auto const stream_written =
        stream_through(decoder, std::span<char const>{text}, std::span<std::uint8_t>{streamed});
    failures += check(!public_success<Checker>(stream_written.has_value()) &&
                          stream_written.error() == error::invalid_character,
                      "hex decode of an invalid text", ", stream");
    return failures;
}

/** The configuration of the base64 pair a block runs: the format and its names. */
template <bool Url, bool Padded>
struct base64_configuration {
    /** The characters of the 64 bytes: four a group, the padding written or omitted. */
    static constexpr std::size_t text_size = Padded ? 88 : 86;

    /** The format of the configuration. */
    static auto format() noexcept {
        namespace formats = codecs::formats;
        constexpr auto option = Padded ? formats::padding::written : formats::padding::omitted;
        if constexpr (Url) {
            return formats::base64url(option);
        } else {
            return formats::base64(option);
        }
    }

    /** The configuration's name, for a failed check's line. */
    static constexpr char const* encode_name() noexcept {
        if constexpr (Url && Padded) {
            return "base64url(written) encode";
        } else if constexpr (Url) {
            return "base64url encode";
        } else if constexpr (Padded) {
            return "base64 encode";
        } else {
            return "base64(omitted) encode";
        }
    }

    /** The configuration's name, for a failed check's line. */
    static constexpr char const* decode_name() noexcept {
        if constexpr (Url && Padded) {
            return "base64url(written) decode";
        } else if constexpr (Url) {
            return "base64url decode";
        } else if constexpr (Padded) {
            return "base64 decode";
        } else {
            return "base64(omitted) decode";
        }
    }

    /** The configuration's name for its invalid texts, for a failed check's line. */
    static constexpr char const* invalid_name() noexcept {
        if constexpr (Url && Padded) {
            return "base64url(written) decode of an invalid text";
        } else if constexpr (Url) {
            return "base64url decode of an invalid text";
        } else if constexpr (Padded) {
            return "base64 decode of an invalid text";
        } else {
            return "base64(omitted) decode of an invalid text";
        }
    }

    /** The text of `hex_plain_bytes`, written plainly from public bytes by the reference. */
    static std::array<char, text_size> plain_text() {
        std::string const text = reference_base64_encode(hex_plain_bytes(), Url, Padded);
        std::array<char, text_size> characters{};
        std::ranges::copy(text, characters.begin());
        return characters;
    }
};

/** base64's encode of 64 secret bytes: one-shot, the buffer form, secret_text and the stream. */
template <class Checker, bool Url, bool Padded>
int base64_encode_paths() {
    using configuration = base64_configuration<Url, Padded>;
    constexpr std::size_t text_size = configuration::text_size;
    auto const format = configuration::format();
    char const* const name = configuration::encode_name();
    std::array<std::uint8_t, 64> const plain = hex_plain_bytes();
    std::array<char, text_size> const plain_text = configuration::plain_text();
    std::span<std::uint8_t const> const expected = bytes_of_characters(plain_text);
    std::array<std::uint8_t, 64> input = plain;
    Checker::mark_secret(input);
    int failures = 0;

    // One-shot, the default result: text<88>, of which the first text_size characters are written.
    auto const one_shot = codecs::encode(format, input);
    failures += check(one_shot.has_value() && one_shot->size() == text_size, name, ", one-shot");
    if (one_shot) {
        failures += traced_and_equal<Checker>(bytes_of_characters(one_shot->view()), expected, name,
                                              ", one-shot");
    }

    // The buffer form.
    std::array<char, text_size> buffer{};
    auto const into_buffer = codecs::encode(format, input, std::span{buffer});
    failures +=
        check(into_buffer.has_value() && *into_buffer == buffer.size(), name, ", buffer form");
    failures +=
        traced_and_equal<Checker>(bytes_of_characters(buffer), expected, name, ", buffer form");

    // A secret input: secure::secret<64>'s encode is a secret operation, its result secret_text.
    secure::secret<64> key;
    std::ranges::copy(plain, key.writable().begin());
    Checker::mark_secret(key.writable());
    auto const secret_text = codecs::encode(format, key);
    failures += check(secret_text.has_value(), name, ", secret_text");
    if (secret_text) {
        failures += traced_and_equal<Checker>(bytes_of_characters(secret_text->view()), expected,
                                              name, ", secret_text");
    }

    // The stream, secret, in chunks of 7 received into spans of 5.
    auto encoder = codecs::encoder(format, codecs::secret_operation);
    std::array<char, text_size> streamed{};
    auto const stream_written =
        stream_through(encoder, std::span<std::uint8_t const>{input}, std::span<char>{streamed});
    failures +=
        check(stream_written.has_value() && *stream_written == streamed.size(), name, ", stream");
    failures +=
        traced_and_equal<Checker>(bytes_of_characters(streamed), expected, name, ", stream");
    return failures;
}

/**
 base64's decode of the 64 bytes' secret text: one-shot, the buffer form, secret_bytes, a typed
 decode into secure::secret<64> and the stream, each verdict held public after the library's
 declassify.
*/
template <class Checker, bool Url, bool Padded>
int base64_decode_paths() {
    namespace tokens = codecs::tokens;
    using configuration = base64_configuration<Url, Padded>;
    constexpr std::size_t text_size = configuration::text_size;
    auto const format = configuration::format();
    char const* const name = configuration::decode_name();
    std::array<std::uint8_t, 64> const expected = hex_plain_bytes();
    std::array<char, text_size> text = configuration::plain_text();
    Checker::mark_secret(writable_bytes_of_characters(text));
    int failures = 0;

    // One-shot, the default result: bytes<66>, of which 64 are written.
    auto const one_shot = codecs::decode(format, text);
    if (check(public_success<Checker>(one_shot.has_value()), name, ", one-shot") == 0) {
        failures += check(one_shot->size() == expected.size(), name, ", one-shot");
        failures += traced_and_equal<Checker>(one_shot->view(), expected, name, ", one-shot");
    } else {
        ++failures;
    }

    // The buffer form.
    std::array<std::uint8_t, 64> buffer{};
    auto const into_buffer =
        codecs::decode(format, std::string_view{text.data(), text.size()}, std::span{buffer});
    if (check(public_success<Checker>(into_buffer.has_value()), name, ", buffer form") == 0) {
        failures += check(*into_buffer == buffer.size(), name, ", buffer form");
        failures += traced_and_equal<Checker>(buffer, expected, name, ", buffer form");
    } else {
        ++failures;
    }

    // A secret result: secret_bytes<66>, and a typed decode into secure::secret<64>.
    auto const secret_bytes = codecs::decode(format, text, tokens::secret);
    if (check(public_success<Checker>(secret_bytes.has_value()), name, ", secret_bytes") == 0) {
        failures +=
            traced_and_equal<Checker>(secret_bytes->view(), expected, name, ", secret_bytes");
    } else {
        ++failures;
    }
    auto const key =
        codecs::decode<secure::secret<64>>(format, std::string_view{text.data(), text.size()});
    if (check(public_success<Checker>(key.has_value()), name, ", secure::secret<64>") == 0) {
        failures += traced_and_equal<Checker>(key->bytes(), expected, name, ", secure::secret<64>");
    } else {
        ++failures;
    }

    // The stream, secret, in chunks of 7 received into spans of 5.
    auto decoder = codecs::decoder(format, codecs::secret_operation);
    std::array<std::uint8_t, 64> streamed{};
    auto const stream_written =
        stream_through(decoder, std::span<char const>{text}, std::span<std::uint8_t>{streamed});
    if (check(public_success<Checker>(stream_written.has_value()), name, ", stream") == 0) {
        failures += check(*stream_written == streamed.size(), name, ", stream");
        failures += traced_and_equal<Checker>(streamed, expected, name, ", stream");
    } else {
        ++failures;
    }
    return failures;
}

/**
 base64's decode of the secret text with one fault of the data: a character that is no symbol
 (invalid_character), non-zero trailing bits (invalid_padding) and a `=` out of its place
 (invalid_padding): the verdict is accumulated over the whole text and reported once, after the
 library's declassify, in the buffer form and through the secret stream.
*/
template <class Checker, bool Url, bool Padded>
int base64_invalid_paths() {
    using configuration = base64_configuration<Url, Padded>;
    constexpr std::size_t text_size = configuration::text_size;
    auto const format = configuration::format();
    char const* const name = configuration::invalid_name();
    int failures = 0;
    auto const expect_the_error = [&](std::array<char, text_size> text, error expected) {
        Checker::mark_secret(writable_bytes_of_characters(text));
        std::string_view const invalid{text.data(), text.size()};
        std::array<std::uint8_t, 66> buffer{};
        auto const into_buffer = codecs::decode(format, invalid, std::span{buffer});
        failures += check(
            !public_success<Checker>(into_buffer.has_value()) && into_buffer.error() == expected,
            name, ", buffer form");
        auto decoder = codecs::decoder(format, codecs::secret_operation);
        std::array<std::uint8_t, 66> streamed{};
        auto const stream_written =
            stream_through(decoder, std::span<char const>{text}, std::span<std::uint8_t>{streamed});
        failures += check(!public_success<Checker>(stream_written.has_value()) &&
                              stream_written.error() == expected,
                          name, ", stream");
    };
    std::array<char, text_size> text = configuration::plain_text();
    text[41] = '*';
    expect_the_error(text, error::invalid_character);
    // The last group's second symbol is 'g' (32), whose four low bits are zero: 'h' sets one.
    text = configuration::plain_text();
    text[text_size - (Padded ? 3 : 1)] = 'h';
    expect_the_error(text, error::invalid_padding);
    // A `=` where a symbol is: after the padding of the last group's third place, or in the
    // unpadded text, which has no padding.
    text = configuration::plain_text();
    text[text_size - 1] = Padded ? 'A' : '=';
    expect_the_error(text, error::invalid_padding);
    return failures;
}

/** base64's block in a configuration. */
template <class Checker, bool Url, bool Padded>
int base64_configuration_paths() {
    return base64_encode_paths<Checker, Url, Padded>() +
           base64_decode_paths<Checker, Url, Padded>() +
           base64_invalid_paths<Checker, Url, Padded>();
}

/** Every format's block, on the checker: the number of failed checks. */
template <class Checker>
int format_paths() {
    return hex_encode_paths<Checker>() + hex_decode_paths<Checker>() +
           hex_invalid_paths<Checker>() + base64_configuration_paths<Checker, false, true>() +
           base64_configuration_paths<Checker, false, false>() +
           base64_configuration_paths<Checker, true, false>() +
           base64_configuration_paths<Checker, true, true>();
}

#ifdef WEBCPP_TEST_CODECS_PLANTED_HEX
/**
 * The planted leak: a hex encode of one byte that indexes its digits by each nibble, which the
 * checker must report.
 */
[[gnu::noinline]] inline void planted_hex(std::uint8_t byte, std::span<char, 2> output) {
    constexpr std::string_view digits = "0123456789abcdef";
    // The planted leak: addresses that depend on the secret nibbles.
    output[0] = digits[byte >> 4U];
    output[1] = digits[byte & 15U];
}
#endif

/** The planted leak this program is built with, if any, run on secret bytes. */
template <class Checker>
void run_planted() {
#ifdef WEBCPP_TEST_CODECS_PLANTED_HEX
    std::array<std::uint8_t, 64> input = hex_plain_bytes();
    Checker::mark_secret(input);
    std::array<char, 128> text{};
    for (std::size_t index = 0; index < input.size(); ++index) {
        planted_hex(input[index], std::span<char, 2>{text.data() + (2 * index), 2});
    }
    Checker::mark_public(bytes_of_characters(text));
    static_cast<void>(check(text == hex_plain_text(), "the planted hex"));
#endif
}

}  // namespace webcpp::codecs::test

#endif  // WEBCPP_TEST_CODECS_CONSTANT_TIME_PATHS_HPP
