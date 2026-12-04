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
// Checker::mark_secret; base32's and base32hex's, with the padding written and omitted, the same
// over the same 64 bytes (104 characters with the padding, 103 without: the last group's padding is
// the result's public length) and over invalid texts of the three faults the data can have, and
// z-base-32's by the same paths (103 characters, `=` no symbol of it);
// base64's and base64url's, with the padding written and omitted, the same
// over the same 64 bytes (88 characters with the padding, 86 without: the last group's padding is
// the result's public length) and over invalid texts of the three faults the data can have;
// bech32's, the first 32 of those bytes as bytes (bech32("bc"), 61 characters) and their low five
// bits as words (bech32m("bc").words(), 41 characters), the whole text marked secret, its
// human-readable part included, since the decoder reads every character by masks and declassifies
// the separator's position alone, and over invalid texts of each fault the data and the part can
// have, the encoder's words above 31 among them; base58's, its secret operations alone (base58 is
// constant time when the operation is secret, its public path Bitcoin Core's): 32 bytes, two
// leading zero bytes then 30 of those bytes, encoded from a secure::secret<32> into secret_text and
// the buffer form, from marked bytes through tokens::secret and through
// buffered(encoder(base58, secret_operation)), and their text decoded into a secure::secret<32>,
// through tokens::secret and through buffered(decoder(base58, secret_operation)); the same with the
// tests' checksum (test::base58_with_checksum, its checksum compared inside the guard and its
// verdict declassified); and the decode of a text holding a character outside the alphabet and of
// a text whose checksum does not match; the armor's, the 64 bytes under "PUBLIC KEY" (142
// characters: the boundaries, a line of 64 symbols and one of 24), through armor("PUBLIC KEY") and
// through basic_armor of the same label (D11), encoded one-shot, in the buffer
// form, from a secure::secret<64> and through the secret stream, and their armor decoded
// one-shot, in the buffer form, to secret_bytes, into a secure::secret<64> and through the secret
// stream, its symbols alone marked secret (the armor's structure, its boundaries and line
// endings, is public, B45), and texts of each fault its payload can have; over's, a secret value
// decoded under its value codec's decode bound (test::secret_blob, 16 bytes) through
// over{armor("TEST SECRET"), test::bounded} from a std::string_view, with line feeds and with CRLF
// lines, its payload's symbols secret, and 17 bytes' armor refused with input_too_long on its
// public length, and the same value decoded directly from 16 secret bytes and refused at 17. A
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

#include "../support/armor_reference.hpp"
#include "../support/base32_reference.hpp"
#include "../support/base58_checksum.hpp"
#include "../support/base64_reference.hpp"
#include "../support/bech32_reference.hpp"
#include "../support/bounded_records.hpp"
#include "../support/constant_time_marks.hpp"
#include "../support/zbase32_reference.hpp"

#include <webcpp/codecs.hpp>
#include <webcpp/codecs/armor.hpp>
#include <webcpp/codecs/base32.hpp>
#include <webcpp/codecs/base58.hpp>
#include <webcpp/codecs/base64.hpp>
#include <webcpp/codecs/bech32.hpp>
#include <webcpp/codecs/hex.hpp>
#include <webcpp/codecs/zbase32.hpp>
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

/** The configuration of the base32 pair a block runs: the format and its names. */
template <bool Hex, bool Padded>
struct base32_configuration {
    /** The characters of the 64 bytes: eight a group, the padding written or omitted. */
    static constexpr std::size_t text_size = Padded ? 104 : 103;

    /** The symbol of the value 1, which sets a trailing bit in the last group's seventh place. */
    static constexpr char symbol_of_one = 'B';

    /** Where a `=` is out of place: the last group's second place, or the unpadded text's last. */
    static constexpr std::size_t misplaced_padding_place = Padded ? 97 : text_size - 1;

    /** The error of a `=` out of place. */
    static constexpr error misplaced_padding_error = error::invalid_padding;

    /** The format of the configuration. */
    static auto format() noexcept {
        namespace formats = codecs::formats;
        constexpr auto option = Padded ? formats::padding::written : formats::padding::omitted;
        if constexpr (Hex) {
            return formats::base32hex(option);
        } else {
            return formats::base32(option);
        }
    }

    /** The configuration's name, for a failed check's line. */
    static constexpr char const* encode_name() noexcept {
        if constexpr (Hex && Padded) {
            return "base32hex encode";
        } else if constexpr (Hex) {
            return "base32hex(omitted) encode";
        } else if constexpr (Padded) {
            return "base32 encode";
        } else {
            return "base32(omitted) encode";
        }
    }

    /** The configuration's name, for a failed check's line. */
    static constexpr char const* decode_name() noexcept {
        if constexpr (Hex && Padded) {
            return "base32hex decode";
        } else if constexpr (Hex) {
            return "base32hex(omitted) decode";
        } else if constexpr (Padded) {
            return "base32 decode";
        } else {
            return "base32(omitted) decode";
        }
    }

    /** The configuration's name for its invalid texts, for a failed check's line. */
    static constexpr char const* invalid_name() noexcept {
        if constexpr (Hex && Padded) {
            return "base32hex decode of an invalid text";
        } else if constexpr (Hex) {
            return "base32hex(omitted) decode of an invalid text";
        } else if constexpr (Padded) {
            return "base32 decode of an invalid text";
        } else {
            return "base32(omitted) decode of an invalid text";
        }
    }

    /** The text of `hex_plain_bytes`, written plainly from public bytes by the reference. */
    static std::array<char, text_size> plain_text() {
        std::string const text = reference_base32_encode(hex_plain_bytes(), Hex, Padded);
        std::array<char, text_size> characters{};
        std::ranges::copy(text, characters.begin());
        return characters;
    }
};

/**
 The configuration of the z-base-32 block (the change zbase32), which base32's paths run: the same
 64 bytes, 103 characters with no padding, its alphabet's symbol of 1, and `=`, which is no symbol
 of it, invalid_character.
*/
struct zbase32_configuration {
    /** The characters of the 64 bytes: eight a group, no padding. */
    static constexpr std::size_t text_size = 103;

    /** The symbol of the value 1, which sets a trailing bit in the last group's seventh place. */
    static constexpr char symbol_of_one = 'b';

    /** Where a `=` is put: the text's last place. */
    static constexpr std::size_t misplaced_padding_place = text_size - 1;

    /** `=` is no symbol of z-base-32 (its design R3). */
    static constexpr error misplaced_padding_error = error::invalid_character;

    /** The format. */
    static auto format() noexcept { return codecs::formats::zbase32; }

    /** The configuration's name, for a failed check's line. */
    static constexpr char const* encode_name() noexcept { return "zbase32 encode"; }

    /** The configuration's name, for a failed check's line. */
    static constexpr char const* decode_name() noexcept { return "zbase32 decode"; }

    /** The configuration's name for its invalid texts, for a failed check's line. */
    static constexpr char const* invalid_name() noexcept {
        return "zbase32 decode of an invalid text";
    }

    /** The text of `hex_plain_bytes`, written plainly from public bytes by the reference. */
    static std::array<char, text_size> plain_text() {
        std::string const text = reference_zbase32_encode(hex_plain_bytes());
        std::array<char, text_size> characters{};
        std::ranges::copy(text, characters.begin());
        return characters;
    }
};

/** base32's encode of 64 secret bytes: one-shot, the buffer form, secret_text and the stream. */
template <class Checker, class Configuration>
int base32_encode_paths() {
    using configuration = Configuration;
    constexpr std::size_t text_size = configuration::text_size;
    auto const format = configuration::format();
    char const* const name = configuration::encode_name();
    std::array<std::uint8_t, 64> const plain = hex_plain_bytes();
    std::array<char, text_size> const plain_text = configuration::plain_text();
    std::span<std::uint8_t const> const expected = bytes_of_characters(plain_text);
    std::array<std::uint8_t, 64> input = plain;
    Checker::mark_secret(input);
    int failures = 0;

    // One-shot, the default result: text<104>, of which the first text_size characters are written.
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
 base32's decode of the 64 bytes' secret text: one-shot, the buffer form, secret_bytes, a typed
 decode into secure::secret<64> and the stream, each verdict held public after the library's
 declassify.
*/
template <class Checker, class Configuration>
int base32_decode_paths() {
    namespace tokens = codecs::tokens;
    using configuration = Configuration;
    constexpr std::size_t text_size = configuration::text_size;
    auto const format = configuration::format();
    char const* const name = configuration::decode_name();
    std::array<std::uint8_t, 64> const expected = hex_plain_bytes();
    std::array<char, text_size> text = configuration::plain_text();
    Checker::mark_secret(writable_bytes_of_characters(text));
    int failures = 0;

    // One-shot, the default result: bytes<65>, of which 64 are written.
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
 base32's decode of the secret text with one fault of the data: a character that is no symbol
 (invalid_character), non-zero trailing bits (invalid_padding) and a `=` out of its place
 (invalid_padding): the verdict is accumulated over the whole text and reported once, after the
 library's declassify, in the buffer form and through the secret stream.
*/
template <class Checker, class Configuration>
int base32_invalid_paths() {
    using configuration = Configuration;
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
    // The last group's seventh symbol holds the last byte's bits and three zero ones: the symbol
    // of 1 sets one.
    text = configuration::plain_text();
    text[102] = configuration::symbol_of_one;
    expect_the_error(text, error::invalid_padding);
    // A `=` where a symbol is: the last group's second place, where no padding starts, or in the
    // unpadded text, which has no padding, its last place; in an alphabet with no padding, `=` is
    // no symbol.
    text = configuration::plain_text();
    text[configuration::misplaced_padding_place] = '=';
    expect_the_error(text, configuration::misplaced_padding_error);
    return failures;
}

/** base32's block in a configuration. */
template <class Checker, class Configuration>
int base32_configuration_paths() {
    return base32_encode_paths<Checker, Configuration>() +
           base32_decode_paths<Checker, Configuration>() +
           base32_invalid_paths<Checker, Configuration>();
}

/** The configuration of a bech32 block: the format, its names and its text. */
template <bool Words>
struct bech32_configuration {
    /** The elements: the first 32 of `hex_plain_bytes`, or their low five bits as words. */
    static std::array<std::uint8_t, 32> elements() {
        std::array<std::uint8_t, 64> const plain = hex_plain_bytes();
        std::array<std::uint8_t, 32> chosen{};
        for (std::size_t index = 0; index < chosen.size(); ++index) {
            chosen[index] = Words ? static_cast<std::uint8_t>(plain[index] & 31U) : plain[index];
        }
        return chosen;
    }

    /** The characters of the text: "bc", `1`, the data's and the checksum's. */
    static constexpr std::size_t text_size = Words ? 41 : 61;

    /** The format of the configuration. */
    static auto format() noexcept {
        namespace formats = codecs::formats;
        if constexpr (Words) {
            return formats::bech32m("bc").words();
        } else {
            return formats::bech32("bc");
        }
    }

    /** The configuration's name, for a failed check's line. */
    static constexpr char const* encode_name() noexcept {
        return Words ? "bech32m words encode" : "bech32 encode";
    }

    /** The configuration's name, for a failed check's line. */
    static constexpr char const* decode_name() noexcept {
        return Words ? "bech32m words decode" : "bech32 decode";
    }

    /** The configuration's name for its invalid texts, for a failed check's line. */
    static constexpr char const* invalid_name() noexcept {
        return Words ? "bech32m words decode of an invalid text"
                     : "bech32 decode of an invalid text";
    }

    /** The text of the elements under `part`, written plainly from public bytes by the reference.
     */
    static std::array<char, text_size> plain_text(std::string_view part = "bc") {
        std::array<std::uint8_t, 32> const chosen = elements();
        std::string const text = reference_bech32_encode(part, chosen, Words, Words);
        std::array<char, text_size> characters{};
        std::ranges::copy(text, characters.begin());
        return characters;
    }
};

/** bech32's encode of 32 secret elements: one-shot, the buffer form, secret_text and the stream. */
template <class Checker, bool Words>
int bech32_encode_paths() {
    using configuration = bech32_configuration<Words>;
    constexpr std::size_t text_size = configuration::text_size;
    auto const format = configuration::format();
    char const* const name = configuration::encode_name();
    std::array<std::uint8_t, 32> const plain = configuration::elements();
    std::array<char, text_size> const plain_text = configuration::plain_text();
    std::span<std::uint8_t const> const expected = bytes_of_characters(plain_text);
    std::array<std::uint8_t, 32> input = plain;
    Checker::mark_secret(input);
    int failures = 0;

    // One-shot, the default result: text<90>.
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

    // A secret input: secure::secret<32>'s encode is a secret operation, its result secret_text.
    secure::secret<32> key;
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
 bech32's decode of the secret text, with no part in the format and with its own: one-shot, the
 buffer form, secret_bytes, a typed decode into secure::secret<32> (bytes) and into the parts, and
 the stream, each verdict held public after the library's declassify.
*/
template <class Checker, bool Words>
int bech32_decode_paths() {
    namespace tokens = codecs::tokens;
    using configuration = bech32_configuration<Words>;
    constexpr std::size_t text_size = configuration::text_size;
    auto const format = configuration::format();
    char const* const name = configuration::decode_name();
    std::array<std::uint8_t, 32> const expected = configuration::elements();
    std::array<char, text_size> text = configuration::plain_text();
    Checker::mark_secret(writable_bytes_of_characters(text));
    std::string_view const marked{text.data(), text.size()};
    int failures = 0;

    // One-shot, the default result: bytes<51> or bytes<82>, of which 32 are written.
    auto const one_shot = codecs::decode(format, text);
    if (check(public_success<Checker>(one_shot.has_value()), name, ", one-shot") == 0) {
        failures += check(one_shot->size() == expected.size(), name, ", one-shot");
        failures += traced_and_equal<Checker>(one_shot->view(), expected, name, ", one-shot");
    } else {
        ++failures;
    }

    // The buffer form, with no part in the format: any is accepted.
    std::array<std::uint8_t, 32> buffer{};
    auto const into_buffer = codecs::decode(decltype(format){}, marked, std::span{buffer});
    if (check(public_success<Checker>(into_buffer.has_value()), name, ", buffer form") == 0) {
        failures += check(*into_buffer == buffer.size(), name, ", buffer form");
        failures += traced_and_equal<Checker>(buffer, expected, name, ", buffer form");
    } else {
        ++failures;
    }

    // A secret result: secret_bytes, and a typed decode into secure::secret<32>.
    auto const secret_bytes = codecs::decode(format, text, tokens::secret);
    if (check(public_success<Checker>(secret_bytes.has_value()), name, ", secret_bytes") == 0) {
        failures +=
            traced_and_equal<Checker>(secret_bytes->view(), expected, name, ", secret_bytes");
    } else {
        ++failures;
    }
    auto const key = codecs::decode<secure::secret<32>>(format, marked);
    if (check(public_success<Checker>(key.has_value()), name, ", secure::secret<32>") == 0) {
        failures += traced_and_equal<Checker>(key->bytes(), expected, name, ", secure::secret<32>");
    } else {
        ++failures;
    }

    // The parts: the human-readable part, small letters of the text's, and the data.
    auto const parts = codecs::decode<typename decltype(format)::parts_type>(format, marked);
    if (check(public_success<Checker>(parts.has_value()), name, ", parts") == 0) {
        failures += traced_and_equal<Checker>(parts->data.view(), expected, name, ", parts");
        std::array<char, 2> const part{'b', 'c'};
        failures +=
            traced_and_equal<Checker>(bytes_of_characters(parts->human_readable_part.view()),
                                      bytes_of_characters(part), name, ", parts' part");
    } else {
        ++failures;
    }

    // The stream, secret, in chunks of 7 received into spans of 5.
    auto decoder = codecs::decoder(format, codecs::secret_operation);
    std::array<std::uint8_t, 32> streamed{};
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
 bech32's decode of the secret text with one fault: a character outside the alphabet
 (invalid_character), a changed checksum (checksum_mismatch), a part other than the format's
 (invalid_prefix), a letter of the other case (mixed_case) and, over bytes, a non-zero padding bit
 (invalid_padding); and the encode of words with one above 31 (invalid_character): each verdict
 accumulated over the whole input and reported once, after the library's declassify, in the
 buffer form and through the secret stream.
*/
template <class Checker, bool Words>
int bech32_invalid_paths() {
    using configuration = bech32_configuration<Words>;
    constexpr std::size_t text_size = configuration::text_size;
    auto const format = configuration::format();
    char const* const name = configuration::invalid_name();
    int failures = 0;
    auto const expect_the_error = [&](std::array<char, text_size> text, error expected) {
        Checker::mark_secret(writable_bytes_of_characters(text));
        std::string_view const invalid{text.data(), text.size()};
        std::array<std::uint8_t, 82> buffer{};
        auto const into_buffer = codecs::decode(format, invalid, std::span{buffer});
        failures += check(
            !public_success<Checker>(into_buffer.has_value()) && into_buffer.error() == expected,
            name, ", buffer form");
        auto decoder = codecs::decoder(format, codecs::secret_operation);
        std::array<std::uint8_t, 82> streamed{};
        auto const stream_written =
            stream_through(decoder, std::span<char const>{text}, std::span<std::uint8_t>{streamed});
        failures += check(!public_success<Checker>(stream_written.has_value()) &&
                              stream_written.error() == expected,
                          name, ", stream");
    };
    std::array<char, text_size> text = configuration::plain_text();
    text[17] = 'b';
    expect_the_error(text, error::invalid_character);
    text = configuration::plain_text();
    text[text_size - 1] = text[text_size - 1] == 'q' ? 'p' : 'q';
    expect_the_error(text, error::checksum_mismatch);
    // The text of another part, whose checksum is its own.
    expect_the_error(configuration::plain_text("bd"), error::invalid_prefix);
    text = configuration::plain_text();
    text[0] = 'B';
    expect_the_error(text, error::mixed_case);
    if constexpr (!Words) {
        // A text of one word more: 53 words are 33 bytes and one padding bit, here set.
        std::array<std::uint8_t, 53> words{};
        std::array<std::uint8_t, 32> const elements = configuration::elements();
        std::ranges::transform(std::span{elements}.first(30), words.begin(), [](std::uint8_t byte) {
            return static_cast<std::uint8_t>(byte & 31U);
        });
        words.back() = 1;
        std::string const padded = reference_bech32_encode("bc", words, false, true);
        std::array<char, 62> padded_text{};
        std::ranges::copy(padded, padded_text.begin());
        Checker::mark_secret(writable_bytes_of_characters(padded_text));
        std::array<std::uint8_t, 51> buffer{};
        auto const into_buffer = codecs::decode(
            format, std::string_view{padded_text.data(), padded_text.size()}, std::span{buffer});
        failures += check(!public_success<Checker>(into_buffer.has_value()) &&
                              into_buffer.error() == error::invalid_padding,
                          name, ", padding");
        auto padded_decoder = codecs::decoder(format, codecs::secret_operation);
        std::array<std::uint8_t, 51> padded_streamed{};
        auto const padded_stream =
            stream_through(padded_decoder, std::span<char const>{padded_text},
                           std::span<std::uint8_t>{padded_streamed});
        failures += check(!public_success<Checker>(padded_stream.has_value()) &&
                              padded_stream.error() == error::invalid_padding,
                          name, ", padding, stream");
    } else {
        std::array<std::uint8_t, 32> input = configuration::elements();
        input[20] = 40;
        Checker::mark_secret(input);
        std::array<char, text_size> encoded{};
        auto const refused = codecs::encode(format, input, std::span{encoded});
        failures += check(!public_success<Checker>(refused.has_value()) &&
                              refused.error() == error::invalid_character,
                          "bech32m words encode of a word above 31", ", buffer form");
        auto encoder = codecs::encoder(format, codecs::secret_operation);
        auto const stream_written =
            stream_through(encoder, std::span<std::uint8_t const>{input}, std::span<char>{encoded});
        failures += check(!public_success<Checker>(stream_written.has_value()) &&
                              stream_written.error() == error::invalid_character,
                          "bech32m words encode of a word above 31", ", stream");
    }
    return failures;
}

/** bech32's block in a configuration. */
template <class Checker, bool Words>
int bech32_configuration_paths() {
    return bech32_encode_paths<Checker, Words>() + bech32_decode_paths<Checker, Words>() +
           bech32_invalid_paths<Checker, Words>();
}

/** base58's 32 bytes: two leading zero bytes, counted by the secret encode's mask scan, then 30. */
inline std::array<std::uint8_t, 32> base58_plain_bytes() {
    std::array<std::uint8_t, 64> const plain = hex_plain_bytes();
    std::array<std::uint8_t, 32> chosen{};
    std::ranges::copy(std::span{plain}.first(30), chosen.begin() + 2);
    return chosen;
}

/** The text of base58's bytes in `format`, written by the public conversion from public bytes. */
template <class Format>
std::string base58_plain_text(Format const& format) {
    return codecs::encode(format, base58_plain_bytes(), codecs::tokens::return_string).value();
}

/**
 * base58's secret encode of 32 secret bytes in `format`: from a secure::secret<32> into
 * secret_text, the exact size and the buffer form, from marked bytes through tokens::secret, and
 * through buffered(encoder(format, secret_operation)), in chunks of 7 received into spans of 5.
 */
template <class Checker, class Format>
int base58_encode_paths(Format const& format, char const* name) {
    namespace tokens = codecs::tokens;
    std::array<std::uint8_t, 32> const plain = base58_plain_bytes();
    std::string const plain_text = base58_plain_text(format);
    std::span<std::uint8_t const> const expected = bytes_of_characters(plain_text);
    int failures = 0;

    // A secret input: secure::secret<32>'s encode is a secret operation, its result secret_text.
    secure::secret<32> key;
    std::ranges::copy(plain, key.writable().begin());
    Checker::mark_secret(key.writable());
    auto const secret_text = codecs::encode(format, key);
    failures += check(secret_text.has_value(), name, ", secret_text");
    if (secret_text) {
        failures += traced_and_equal<Checker>(bytes_of_characters(secret_text->view()), expected,
                                              name, ", secret_text");
    }
    failures +=
        check(codecs::encoded_size(format, key) == plain_text.size(), name, ", the exact size");
    std::array<char, 64> buffer{};
    auto const into_buffer = codecs::encode(format, key, std::span{buffer});
    failures +=
        check(into_buffer.has_value() && *into_buffer == plain_text.size(), name, ", buffer form");
    if (into_buffer) {
        failures +=
            traced_and_equal<Checker>(bytes_of_characters(std::span{buffer}.first(*into_buffer)),
                                      expected, name, ", buffer form");
    }

    // Marked bytes through the secret token.
    std::array<std::uint8_t, 32> input = plain;
    Checker::mark_secret(input);
    auto const through_token = codecs::encode(format, input, tokens::secret);
    failures += check(through_token.has_value(), name, ", tokens::secret");
    if (through_token) {
        failures += traced_and_equal<Checker>(bytes_of_characters(through_token->view()), expected,
                                              name, ", tokens::secret");
    }

    // The stream: buffered over the secret encoder, which runs the secret conversion at flush.
    auto encoder =
        codecs::buffered(codecs::encoder(format, codecs::secret_operation), codecs::capacity<32>);
    std::array<char, 64> streamed{};
    auto const stream_written =
        stream_through(encoder, std::span<std::uint8_t const>{input}, std::span<char>{streamed});
    failures +=
        check(stream_written.has_value() && *stream_written == plain_text.size(), name, ", stream");
    if (stream_written) {
        failures += traced_and_equal<Checker>(
            bytes_of_characters(std::span{streamed}.first(*stream_written)), expected, name,
            ", stream");
    }
    return failures;
}

/**
 * base58's secret decode of the secret text of 32 bytes in `format`: into secure::secret<32>,
 * through tokens::secret and through buffered(decoder(format, secret_operation)), each verdict held
 * public after the library's declassify.
 */
template <class Checker, class Format>
int base58_decode_paths(Format const& format, char const* name) {
    namespace tokens = codecs::tokens;
    std::array<std::uint8_t, 32> const expected = base58_plain_bytes();
    std::string text = base58_plain_text(format);
    Checker::mark_secret(writable_bytes_of_characters(text));
    std::string_view const marked{text};
    int failures = 0;

    auto const key = codecs::decode<secure::secret<32>>(format, marked);
    if (check(public_success<Checker>(key.has_value()), name, ", secure::secret<32>") == 0) {
        failures += traced_and_equal<Checker>(key->bytes(), expected, name, ", secure::secret<32>");
    } else {
        ++failures;
    }
    auto const secret_bytes = codecs::decode(format, marked, tokens::secret);
    if (check(public_success<Checker>(secret_bytes.has_value()), name, ", tokens::secret") == 0) {
        failures += check(secret_bytes->size() == expected.size(), name, ", tokens::secret");
        failures +=
            traced_and_equal<Checker>(secret_bytes->view(), expected, name, ", tokens::secret");
    } else {
        ++failures;
    }

    // The stream: buffered over the secret decoder, which runs the secret conversion at flush.
    auto decoder = codecs::buffered(codecs::decoder(format, codecs::secret_operation),
                                    codecs::capacity<Format::maximum_characters>);
    std::array<std::uint8_t, 32> streamed{};
    auto const stream_written =
        stream_through(decoder, std::span<char const>{text.data(), text.size()},
                       std::span<std::uint8_t>{streamed});
    if (check(public_success<Checker>(stream_written.has_value()), name, ", stream") == 0) {
        failures += check(*stream_written == streamed.size(), name, ", stream");
        failures += traced_and_equal<Checker>(streamed, expected, name, ", stream");
    } else {
        ++failures;
    }
    return failures;
}

/**
 * base58's secret decode of an invalid secret text in `format`, whose fault is `fault`: into
 * secure::secret<32> and through the secret stream, the verdict reported once, after the
 * library's declassify.
 */
template <class Checker, class Format>
int base58_invalid_path(Format const& format, std::string text, error fault, char const* name) {
    Checker::mark_secret(writable_bytes_of_characters(text));
    int failures = 0;
    auto const key = codecs::decode<secure::secret<32>>(format, std::string_view{text});
    failures += check(!public_success<Checker>(key.has_value()) && key.error() == fault, name,
                      ", secure::secret<32>");
    auto decoder = codecs::buffered(codecs::decoder(format, codecs::secret_operation),
                                    codecs::capacity<Format::maximum_characters>);
    std::array<std::uint8_t, 32> streamed{};
    auto const stream_written =
        stream_through(decoder, std::span<char const>{text.data(), text.size()},
                       std::span<std::uint8_t>{streamed});
    failures += check(
        !public_success<Checker>(stream_written.has_value()) && stream_written.error() == fault,
        name, ", stream");
    return failures;
}

/**
 * base58's secret decode of invalid secret texts: a character outside the alphabet in base58's
 * text, invalid_character, and a changed character in the text with the tests' checksum,
 * checksum_mismatch, its checksum compared inside the guard.
 */
template <class Checker>
int base58_invalid_paths() {
    std::string outside = base58_plain_text(codecs::formats::base58);
    outside[20] = '0';
    std::string changed = base58_plain_text(test::base58_with_checksum);
    changed[20] = changed[20] == '2' ? '3' : '2';
    return base58_invalid_path<Checker>(codecs::formats::base58, outside, error::invalid_character,
                                        "base58 decode of a character outside the alphabet") +
           base58_invalid_path<Checker>(test::base58_with_checksum, changed,
                                        error::checksum_mismatch,
                                        "base58 decode of a text whose checksum differs");
}

/** base58's block: its secret operations, without a checksum and with the tests' own. */
template <class Checker>
int base58_paths() {
    return base58_encode_paths<Checker>(codecs::formats::base58, "base58 encode") +
           base58_decode_paths<Checker>(codecs::formats::base58, "base58 decode") +
           base58_encode_paths<Checker>(test::base58_with_checksum,
                                        "base58 encode with a checksum") +
           base58_decode_paths<Checker>(test::base58_with_checksum,
                                        "base58 decode with a checksum") +
           base58_invalid_paths<Checker>();
}

/** The armor's label in its block, public. */
inline constexpr std::string_view armor_label = "PUBLIC KEY";

/** The characters of the armor of `hex_plain_bytes`: 27 and 25 of boundaries, 64 + 24 symbols, 2
 * line feeds. */
inline constexpr std::size_t armor_text_size = 142;

/** The armor of `hex_plain_bytes`, written plainly from public bytes by the reference. */
inline std::array<char, armor_text_size> armor_plain_text() {
    std::string const text = reference_armor_encode(armor_label, hex_plain_bytes());
    std::array<char, armor_text_size> characters{};
    std::ranges::copy(text, characters.begin());
    return characters;
}

/**
 * Marks the symbols of an armor of `armor_plain_text`'s layout secret: the 64 of its first line of
 * payload and the 24 of its second; its boundaries and line endings stay public (B45).
 */
template <class Checker>
void mark_armor_symbols(std::span<char, armor_text_size> text) {
    std::span<std::uint8_t> const bytes = writable_bytes_of_characters(text);
    Checker::mark_secret(bytes.subspan(27, 64));
    Checker::mark_secret(bytes.subspan(27 + 65, 24));
}

/** The armor's label in a type, for formats::basic_armor (D11): `armor_label`. */
struct armor_label_type {
    /** The label. */
    static constexpr std::string_view value = armor_label;
};

/**
 * The armor's encode of 64 secret bytes through `format`, armor(armor_label) or its basic_armor:
 * one-shot, the buffer form, secret_text and the stream.
 */
template <class Checker, class Format>
int armor_encode_paths(Format const& format, char const* const name) {
    std::array<std::uint8_t, 64> const plain = hex_plain_bytes();
    std::array<char, armor_text_size> const plain_text = armor_plain_text();
    std::span<std::uint8_t const> const expected = bytes_of_characters(plain_text);
    std::array<std::uint8_t, 64> input = plain;
    Checker::mark_secret(input);
    int failures = 0;

    // One-shot, the default result: text<250> for armor(armor_label), of which the first 142
    // characters are written, and text<142> for its basic_armor.
    auto const one_shot = codecs::encode(format, input);
    failures +=
        check(one_shot.has_value() && one_shot->size() == armor_text_size, name, ", one-shot");
    if (one_shot) {
        failures += traced_and_equal<Checker>(bytes_of_characters(one_shot->view()), expected, name,
                                              ", one-shot");
    }

    // The buffer form.
    std::array<char, armor_text_size> buffer{};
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
    std::array<char, armor_text_size> streamed{};
    auto const stream_written =
        stream_through(encoder, std::span<std::uint8_t const>{input}, std::span<char>{streamed});
    failures +=
        check(stream_written.has_value() && *stream_written == streamed.size(), name, ", stream");
    failures +=
        traced_and_equal<Checker>(bytes_of_characters(streamed), expected, name, ", stream");
    return failures;
}

/**
 * The armor's decode of the 64 bytes' armor through `format`, its symbols secret: one-shot, the
 * buffer form, secret_bytes, a typed decode into secure::secret<64> and the stream, each verdict
 * held public after the library's declassify.
 */
template <class Checker, class Format>
int armor_decode_paths(Format const& format, char const* const name) {
    namespace tokens = codecs::tokens;
    std::array<std::uint8_t, 64> const expected = hex_plain_bytes();
    int failures = 0;
    std::array<char, armor_text_size> text = armor_plain_text();
    mark_armor_symbols<Checker>(text);
    std::string_view const view{text.data(), text.size()};

    // One-shot, the default result: bytes<106>, of which 64 are written.
    auto const one_shot = codecs::decode(format, text);
    if (check(public_success<Checker>(one_shot.has_value()), name, ", one-shot") == 0) {
        failures += check(one_shot->size() == expected.size(), name, ", one-shot");
        failures += traced_and_equal<Checker>(one_shot->view(), expected, name, ", one-shot");
    } else {
        ++failures;
    }

    // The buffer form.
    std::array<std::uint8_t, 64> buffer{};
    auto const into_buffer = codecs::decode(format, view, std::span{buffer});
    if (check(public_success<Checker>(into_buffer.has_value()), name, ", buffer form") == 0) {
        failures += check(*into_buffer == buffer.size(), name, ", buffer form");
        failures += traced_and_equal<Checker>(buffer, expected, name, ", buffer form");
    } else {
        ++failures;
    }

    // A secret result: secret_bytes, and a typed decode into secure::secret<64>.
    auto const secret_bytes = codecs::decode(format, text, tokens::secret);
    if (check(public_success<Checker>(secret_bytes.has_value()), name, ", secret_bytes") == 0) {
        failures +=
            traced_and_equal<Checker>(secret_bytes->view(), expected, name, ", secret_bytes");
    } else {
        ++failures;
    }
    auto const key = codecs::decode<secure::secret<64>>(format, view);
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
 * The armor's decode of the 64 bytes' armor through `format` with one fault of its payload: a
 * character that is no symbol (invalid_character), non-zero trailing bits (invalid_padding) and a
 * `=` out of its place (invalid_padding): the verdict is accumulated over the whole payload and
 * reported once, after the library's declassify, in the buffer form and through the secret stream.
 */
template <class Checker, class Format>
int armor_invalid_paths(Format const& format, char const* const name) {
    int failures = 0;
    auto const expect_the_error = [&](std::array<char, armor_text_size> text, error expected) {
        mark_armor_symbols<Checker>(text);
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
    // The places of the second line of payload, 24 symbols ending in "==".
    constexpr std::size_t second_line = 27 + 65;
    std::array<char, armor_text_size> text = armor_plain_text();
    text[27 + 41] = '*';
    expect_the_error(text, error::invalid_character);
    // The last group's second symbol 'g' (32), whose four low bits are zero: 'h' sets one.
    text = armor_plain_text();
    text[second_line + 21] = 'h';
    expect_the_error(text, error::invalid_padding);
    // A `=` where a symbol is, before the last group.
    text = armor_plain_text();
    text[second_line + 2] = '=';
    expect_the_error(text, error::invalid_padding);
    // A short line before the last: a line feed where a symbol of the first line is, which the
    // decoder reads by mask (the line fault), with the symbols secret.
    text = armor_plain_text();
    text[27 + 10] = '\n';
    expect_the_error(text, error::invalid_length);
    return failures;
}

/**
 * The armor's block: every path through armor(armor_label), and through basic_armor of the same
 * label beside it (D11, preflight F16); the decode with no label in the format too.
 */
template <class Checker>
int armor_paths() {
    auto const configured = codecs::formats::armor(armor_label);
    codecs::formats::basic_armor<armor_label_type> const typed{};
    return armor_encode_paths<Checker>(configured, "armor encode") +
           armor_encode_paths<Checker>(typed, "basic_armor encode") +
           armor_decode_paths<Checker>(codecs::formats::armor, "armor decode, no label") +
           armor_decode_paths<Checker>(configured, "armor decode") +
           armor_decode_paths<Checker>(typed, "basic_armor decode") +
           armor_invalid_paths<Checker>(configured, "armor decode of an invalid text") +
           armor_invalid_paths<Checker>(typed, "basic_armor decode of an invalid text");
}

/** The label of the armor a secret value is decoded through, public. */
inline constexpr std::string_view over_value_label = "TEST SECRET";

/**
 * The armor of the first `size` bytes of `hex_plain_bytes` under `over_value_label`, written
 * plainly from public bytes by the reference, each line ended by a carriage return and a line
 * feed when `crlf`.
 */
inline std::string over_value_text(std::size_t size, bool crlf) {
    std::array<std::uint8_t, 64> const plain = hex_plain_bytes();
    std::string text = reference_armor_encode(over_value_label, std::span{plain}.first(size));
    if (!crlf) {
        return text;
    }
    std::string lines;
    for (char const character : text) {
        if (character == '\n') {
            lines.push_back('\r');
        }
        lines.push_back(character);
    }
    return lines;
}

/**
 * Marks the payload of an armor of `over_value_text`'s layout secret: the symbols of its one line
 * of payload, after the BEGIN line, up to its line ending; the boundaries and line endings stay
 * public (B45). The layout is read before the mark, from the public text.
 */
template <class Checker>
void mark_over_value_payload(std::string& text) {
    std::size_t const first = text.find('\n') + 1;
    std::size_t const end = text.find_first_of("\r\n", first);
    Checker::mark_secret(writable_bytes_of_characters(std::span{text}.subspan(first, end - first)));
}

/**
 * A secret value decoded through over under its decode bound (design D2, D3):
 * test::secret_blob, whose value codec states a decode bound of 16 bytes, through
 * `over{armor("TEST SECRET"), test::bounded}` from a `std::string_view` of 16 bytes' armor, with
 * line feeds and with CRLF lines, its symbols secret: the intermediate is in place under the bound
 * and the chain is secret (the outer link's secret decode, the intermediate wiped); the result's
 * bytes are traced. 17 bytes' armor is refused with input_too_long on its length, which is public,
 * before the intermediate is made. The same value decoded directly from 16 secret bytes, and 17
 * refused on their length.
 */
template <class Checker>
int over_value_paths() {
    namespace formats = codecs::formats;
    char const* const name = "over value decode";
    std::array<std::uint8_t, 64> const plain = hex_plain_bytes();
    std::span<std::uint8_t const> const expected = std::span{plain}.first(test::secret_blob_bound);
    auto const chain = codecs::over{formats::armor(over_value_label), test::bounded};
    int failures = 0;
    for (bool const crlf : {false, true}) {
        char const* const form = crlf ? ", armor, CRLF lines" : ", armor";
        std::string text = over_value_text(test::secret_blob_bound, crlf);
        mark_over_value_payload<Checker>(text);
        auto const decoded = codecs::decode<test::secret_blob>(chain, std::string_view{text});
        if (check(public_success<Checker>(decoded.has_value()), name, form) == 0) {
            failures += check(decoded->size == test::secret_blob_bound, name, form);
            failures += traced_and_equal<Checker>(decoded->view(), expected, name, form);
        } else {
            ++failures;
        }
        std::string past = over_value_text(test::secret_blob_bound + 1, crlf);
        mark_over_value_payload<Checker>(past);
        auto const refused = codecs::decode<test::secret_blob>(chain, std::string_view{past});
        failures += check(!public_success<Checker>(refused.has_value()) &&
                              refused.error() == error::input_too_long,
                          "over value decode of 17 bytes", form);
    }

    // The value codec directly, its input secret.
    std::array<std::uint8_t, test::secret_blob_bound + 1> input{};
    std::ranges::copy(std::span{plain}.first(input.size()), input.begin());
    Checker::mark_secret(input);
    auto const direct = codecs::decode<test::secret_blob>(
        test::bounded, std::span<std::uint8_t const>{input}.first(test::secret_blob_bound));
    if (check(public_success<Checker>(direct.has_value()), name, ", direct") == 0) {
        failures += check(direct->size == test::secret_blob_bound, name, ", direct");
        failures += traced_and_equal<Checker>(direct->view(), expected, name, ", direct");
    } else {
        ++failures;
    }
    auto const direct_past =
        codecs::decode<test::secret_blob>(test::bounded, std::span<std::uint8_t const>{input});
    failures += check(!public_success<Checker>(direct_past.has_value()) &&
                          direct_past.error() == error::input_too_long,
                      "over value decode of 17 bytes", ", direct");
    return failures;
}

/** Every format's block, on the checker: the number of failed checks. */
template <class Checker>
int format_paths() {
    return hex_encode_paths<Checker>() + hex_decode_paths<Checker>() +
           hex_invalid_paths<Checker>() + base64_configuration_paths<Checker, false, true>() +
           base64_configuration_paths<Checker, false, false>() +
           base64_configuration_paths<Checker, true, false>() +
           base64_configuration_paths<Checker, true, true>() +
           base32_configuration_paths<Checker, base32_configuration<false, true>>() +
           base32_configuration_paths<Checker, base32_configuration<false, false>>() +
           base32_configuration_paths<Checker, base32_configuration<true, true>>() +
           base32_configuration_paths<Checker, base32_configuration<true, false>>() +
           base32_configuration_paths<Checker, zbase32_configuration>() +
           bech32_configuration_paths<Checker, false>() +
           bech32_configuration_paths<Checker, true>() + base58_paths<Checker>() +
           armor_paths<Checker>() + over_value_paths<Checker>();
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
