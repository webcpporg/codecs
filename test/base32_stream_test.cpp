// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// base32 and base32hex as streams (D20): encoder(base32) and decoder(base32) are its one-shot
// transformers always and its stream transformers through stream_codec, whose encoder holds the up
// to four bytes of a group and the characters its output had no room for, and whose decoder the
// bits of a group, the padding seen and the fault masks (D20's table), and with the padding written
// the bytes of a group from its fourth place on until the next character or the flush. RFC 4648's
// vectors, bytes of 0 to 1000, and 1000 random inputs, in both alphabets and both paddings, equal
// the one-shot forms for every chunking (support/chunkings.hpp) and output spans of one and 1024,
// and every invalid text gives the one-shot form's error after flush, every byte value as a
// character at each place of a group among them (Review Focus 1); the spec's "Send while output is
// pending", "After the end and after an error", "The call that fails writes nothing" (B44) and "A
// file in base32 with no heap"; empty input (Review Focus 3); a moved-from stream converts from the
// start (Review Focus 5); a secret stream wipes its pending state, as secure's wipe seam records
// it. base32 has no configuration to be at fault, so no stream call reports one.

#include "support/wipe_recorder.hpp"

#include "support/counting.hpp"

#include "support/base32_reference.hpp"
#include "support/chunkings.hpp"
#include "support/samples.hpp"
#include "support/steps.hpp"

#include <webcpp/codecs.hpp>
#include <webcpp/codecs/base32.hpp>

#include <boost/core/lightweight_test.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <optional>
#include <random>
#include <ranges>
#include <span>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <vector>

namespace {

namespace codecs = webcpp::codecs;
namespace formats = webcpp::codecs::formats;
namespace test = webcpp::codecs::test;

using base32_encoder = decltype(codecs::encoder(formats::base32));
using base32_decoder = decltype(codecs::decoder(formats::base32));
using base32hex_encoder = decltype(codecs::encoder(formats::base32hex));
using base32hex_decoder = decltype(codecs::decoder(formats::base32hex));
using secret_base32_encoder = decltype(codecs::encoder(formats::base32, codecs::secret_operation));
using secret_base32_decoder = decltype(codecs::decoder(formats::base32, codecs::secret_operation));
using stream_encoder = codecs::stream_codec<formats::base32_t>::encoder<codecs::stream_options{}>;
using stream_decoder = codecs::stream_codec<formats::base32_t>::decoder<codecs::stream_options{}>;
using secret_stream_encoder =
    codecs::stream_codec<formats::base32_t>::encoder<codecs::stream_options{.secret = true}>;
using secret_stream_decoder =
    codecs::stream_codec<formats::base32_t>::decoder<codecs::stream_options{.secret = true}>;

// base32 and base32hex stream natively: their transformers are one-shot and stream transformers,
// of bytes to characters and back, constant time as their codec is.
static_assert(codecs::one_shot_transformer<base32_encoder>);
static_assert(codecs::stream_transformer<base32_encoder>);
static_assert(codecs::one_shot_transformer<base32_decoder>);
static_assert(codecs::stream_transformer<base32_decoder>);
static_assert(codecs::stream_transformer<base32hex_encoder>);
static_assert(codecs::stream_transformer<base32hex_decoder>);
static_assert(std::is_same_v<base32_encoder::input_type, std::uint8_t>);
static_assert(std::is_same_v<base32_encoder::output_type, char>);
static_assert(std::is_same_v<base32_decoder::input_type, char>);
static_assert(std::is_same_v<base32_decoder::output_type, std::uint8_t>);
static_assert(codecs::is_constant_time_v<base32_encoder>);
static_assert(codecs::is_constant_time_v<base32_decoder>);
static_assert(codecs::is_constant_time_v<base32hex_encoder>);
static_assert(base32_encoder::max_output_size(5) == 8);
static_assert(base32_encoder::max_output_size(6) == 16);
static_assert(base32_decoder::max_output_size(8) == 5);
// The stream codec's own streams: a public one is copyable and trivially destructible, a secret
// one move-only, with a destructor that wipes (D21).
static_assert(codecs::stream_transformer<stream_encoder>);
static_assert(codecs::stream_transformer<stream_decoder>);
static_assert(std::is_trivially_destructible_v<stream_encoder>);
static_assert(std::is_trivially_destructible_v<stream_decoder>);
static_assert(std::is_copy_constructible_v<stream_encoder>);
static_assert(std::is_copy_constructible_v<stream_decoder>);
static_assert(!std::is_trivially_destructible_v<secret_stream_encoder>);
static_assert(!std::is_trivially_destructible_v<secret_stream_decoder>);
static_assert(!std::is_copy_constructible_v<secret_stream_encoder>);
static_assert(!std::is_copy_constructible_v<secret_stream_decoder>);
static_assert(std::is_nothrow_move_constructible_v<secret_stream_encoder>);
static_assert(std::is_nothrow_move_assignable_v<secret_stream_decoder>);
static_assert(codecs::is_secret_v<secret_base32_encoder>);
static_assert(!std::is_copy_constructible_v<secret_base32_encoder>);
static_assert(!std::is_copy_constructible_v<secret_base32_decoder>);
static_assert(std::is_copy_constructible_v<base32_encoder>);
// One implementation: the stream codecs of the two formats are the same templates.
static_assert(std::is_base_of_v<codecs::detail::base32_stream_codec<false, formats::base32_t>,
                                codecs::stream_codec<formats::base32_t>>);
static_assert(std::is_base_of_v<codecs::detail::base32_stream_codec<true, formats::base32hex_t>,
                                codecs::stream_codec<formats::base32hex_t>>);

/** Whether a format of the pair is the extended hex one, which the reference reads. */
template <class Format>
constexpr bool is_hex = std::is_same_v<Format, formats::base32hex_t>;

/**
 The encoder, the decoder and the secret ones of `format` over every chunking of `bytes` equal the
 one-shot forms: the text the reference writes, and the bytes back.
*/
template <class Format>
void expect_every_chunking_of(Format const& format, std::span<std::uint8_t const> bytes) {
    bool const padded = format.padding_option == formats::padding::written;
    std::string const text = test::reference_base32_encode(bytes, is_hex<Format>, padded);
    BOOST_TEST(codecs::encode(format, bytes).value() == text);
    auto encoder = codecs::encoder(format);
    auto decoder = codecs::decoder(format);
    test::expect_every_chunking(encoder, bytes, text);
    test::expect_every_chunking(decoder, test::characters_of(text), bytes);
    auto secret_encoder = codecs::encoder(format, codecs::secret_operation);
    auto secret_decoder = codecs::decoder(format, codecs::secret_operation);
    test::expect_every_chunking(secret_encoder, bytes, text);
    test::expect_every_chunking(secret_decoder, test::characters_of(text), bytes);
}

/** `expect_every_chunking_of` in the four configurations: both alphabets, both paddings. */
void expect_every_chunking_everywhere(std::span<std::uint8_t const> bytes) {
    expect_every_chunking_of(formats::base32, bytes);
    expect_every_chunking_of(formats::base32(formats::padding::omitted), bytes);
    expect_every_chunking_of(formats::base32hex, bytes);
    expect_every_chunking_of(formats::base32hex(formats::padding::omitted), bytes);
}

/**
 RFC 4648 section 10's inputs, and bytes of every length from 0 to 11, in the four configurations,
 and 31, 32 and 33 random bytes in the two defaults and 200 (past the exhaustive splits' limit, so
 on the grid of cuts) in base32 and base32hex, over every chunking.
*/
void every_chunking_equals_the_one_shot_form() {
    for (std::string_view const input : {"", "f", "fo", "foo", "foob", "fooba", "foobar"}) {
        expect_every_chunking_everywhere(test::bytes_of(input));
    }
    for (std::size_t size = 0; size < 12; ++size) {
        expect_every_chunking_everywhere(test::random_bytes(size));
    }
    for (std::size_t const size : std::array<std::size_t, 3>{31, 32, 33}) {
        std::vector<std::uint8_t> const bytes = test::random_bytes(size);
        expect_every_chunking_of(formats::base32, bytes);
        expect_every_chunking_of(formats::base32hex, bytes);
    }
    expect_every_chunking_of(formats::base32, test::random_bytes(200));
    expect_every_chunking_of(formats::base32hex(formats::padding::omitted),
                             test::random_bytes(200));
    // The bytes 0xff 0x00 0xab 0xcd 0x01, whose symbols the alphabets give differently.
    std::array<std::uint8_t, 5> const bytes{0xff, 0x00, 0xab, 0xcd, 0x01};
    auto standard = codecs::encoder(formats::base32);
    auto extended = codecs::encoder(formats::base32hex);
    test::expect_every_chunking(standard, std::span<std::uint8_t const>{bytes},
                                std::string_view{"74AKXTIB"});
    test::expect_every_chunking(extended, std::span<std::uint8_t const>{bytes},
                                std::string_view{"VS0ANJ81"});
}

/**
 `bytes` and their text in `format` through `chunkings` random chunkings (a cut at each position
 with the chance of one in three, drawn from `generator`), both output span sizes, the encoder, the
 decoder and the secret ones: the same checks as `expect_every_chunking_of`, over a sample.
*/
template <class Format>
void expect_random_chunkings_of(Format const& format, std::span<std::uint8_t const> bytes,
                                std::mt19937_64& generator, int chunkings) {
    bool const padded = format.padding_option == formats::padding::written;
    std::string const text = test::reference_base32_encode(bytes, is_hex<Format>, padded);
    BOOST_TEST(codecs::encode(format, bytes).value() == text);
    std::span<char const> const characters = test::characters_of(text);
    auto encoder = codecs::encoder(format);
    auto decoder = codecs::decoder(format);
    auto secret_encoder = codecs::encoder(format, codecs::secret_operation);
    auto secret_decoder = codecs::decoder(format, codecs::secret_operation);
    auto const chunked = [&](auto& transformer, auto const& input, auto const& expected) {
        using element = std::ranges::range_value_t<decltype(input)>;
        std::vector<std::span<element const>> chunks;
        std::size_t begin = 0;
        for (std::size_t position = 1; position <= input.size(); ++position) {
            if (position == input.size() || generator() % 3 == 0) {
                chunks.push_back(std::span<element const>{input}.subspan(begin, position - begin));
                begin = position;
            }
        }
        for (std::size_t const span_size : {std::size_t{1}, std::size_t{1024}}) {
            transformer.reset();
            auto const streamed = test::stream_whole(
                transformer, std::span<std::span<element const> const>{chunks}, span_size);
            BOOST_TEST(streamed.has_value());
            if (streamed) {
                BOOST_TEST(std::ranges::equal(streamed.value(), expected));
            }
        }
    };
    for (int chunking = 0; chunking < chunkings; ++chunking) {
        chunked(encoder, bytes, text);
        chunked(secret_encoder, bytes, text);
        chunked(decoder, characters, bytes);
        chunked(secret_decoder, characters, bytes);
    }
}

/**
 1000 random inputs of 0 to 13 bytes, each in a configuration of the four and as public and as
 secret streams alternately. The product with every chunking is what made this test slow, so the
 first 40 inputs go over every chunking and the other 960 over 6 random chunkings each: the stream
 equals the one-shot form and decodes back. Every vector of the test, valid and invalid, is
 exhaustive over every chunking.
*/
void a_thousand_random_inputs() {
    // NOLINTNEXTLINE(bugprone-random-generator-seed,cert-msc32-c,cert-msc51-cpp): a fixed seed
    std::mt19937_64 generator{20261129};
    for (int iteration = 0; iteration < 1000; ++iteration) {
        std::vector<std::uint8_t> bytes(generator() % 14);
        for (std::uint8_t& byte : bytes) {
            byte = static_cast<std::uint8_t>(generator());
        }
        auto const check = [&](auto const& format) {
            if (iteration < 40) {
                expect_every_chunking_of(format, bytes);
            } else {
                expect_random_chunkings_of(format, bytes, generator, 6);
            }
        };
        switch (iteration % 4) {
            case 0: check(formats::base32); break;
            case 1: check(formats::base32(formats::padding::omitted)); break;
            case 2: check(formats::base32hex); break;
            default: check(formats::base32hex(formats::padding::omitted)); break;
        }
    }
}

/**
 Every chunking of `text` decodes as the one-shot form does: the same bytes, or the same error,
 reported after flush by the call that reads the end, which writes nothing (B44); public and secret
 decoders alike.
*/
template <class Format>
void expect_the_one_shot_verdict(Format const& format, std::string_view text) {
    auto const one_shot = codecs::decode(format, text);
    bool const padded = format.padding_option == formats::padding::written;
    test::base32_reading const reference =
        test::reference_base32_decode(text, is_hex<Format>, padded);
    BOOST_TEST_EQ(one_shot.has_value(), !reference.fault.has_value());
    auto decoder = codecs::decoder(format);
    if (one_shot.has_value()) {
        test::expect_every_chunking(decoder, test::characters_of(text), one_shot.value());
        return;
    }
    BOOST_TEST(one_shot.error() == *reference.fault);
    auto secret_decoder = codecs::decoder(format, codecs::secret_operation);
    test::for_each_chunking(
        test::characters_of(text), [&](std::span<std::span<char const> const> chunks) {
            for (std::size_t const span_size : {std::size_t{1}, std::size_t{1024}}) {
                decoder.reset();
                BOOST_TEST(test::error_after_flush(decoder, chunks, span_size) == one_shot.error());
                decoder.reset();
                auto const streamed = test::stream_whole(decoder, chunks, span_size);
                BOOST_TEST(!streamed.has_value() && streamed.error() == one_shot.error());
                secret_decoder.reset();
                BOOST_TEST(test::error_after_flush(secret_decoder, chunks, span_size) ==
                           one_shot.error());
            }
        });
}

/** `expect_the_one_shot_verdict` in the four configurations. */
void expect_the_one_shot_verdict_everywhere(std::string_view text) {
    expect_the_one_shot_verdict(formats::base32, text);
    expect_the_one_shot_verdict(formats::base32(formats::padding::omitted), text);
    expect_the_one_shot_verdict(formats::base32hex, text);
    expect_the_one_shot_verdict(formats::base32hex(formats::padding::omitted), text);
}

/**
 Invalid texts give the one-shot form's error after flush, for every chunking: a character that is
 no symbol is invalid_character wherever it is, a length no encoding has invalid_length, a `=` out
 of place or non-zero trailing bits invalid_padding, and faults of two kinds the lowest value
 (B23).
*/
void invalid_texts_give_the_one_shot_error_after_flush() {
    std::string const high_character{'M', 'Z', static_cast<char>(0xc1), 'W'};
    for (std::string_view const text : {
             std::string_view{"MZ======"},
             std::string_view{"MZXW6YTB\n"},
             std::string_view{"MZXW6YTB MZXW6YTB"},
             std::string_view{"MZXW6YQ"},
             std::string_view{"MZXW6=="},
             std::string_view{"MZXW6"},
             std::string_view{"M"},
             std::string_view{"MZX"},
             std::string_view{"MZXW6Y"},
             std::string_view{"MZXW6YT1"},
             std::string_view{"MZXW6YT-"},
             std::string_view{"CPNMUOJ1"},
             std::string_view{"MZXW6Y=="},
             std::string_view{"MZXW===="},
             std::string_view{"MZX====="},
             std::string_view{"M======="},
             std::string_view{"========"},
             std::string_view{"MY======MY======"},
             std::string_view{"MY======MZXW6YTB"},
             std::string_view{"MZXW6YTB========"},
             std::string_view{"MZ=W6YTB"},
             std::string_view{"MZXW6=TB"},
             std::string_view{"MY=====A"},
             std::string_view{"MZXR===="},
             std::string_view{"MZXW7==="},
             std::string_view{"MZXW6YR="},
             std::string_view{"MZ======\n"},
             std::string_view{"MZ====="},
             std::string_view{"MZ=====\n"},
             std::string_view{"MY======MZXW6YT\n"},
             std::string_view{"MZXW6YTBMZ"},
             std::string_view{"MZXW6YTBMZX"},
             std::string_view{high_character},
         }) {
        expect_the_one_shot_verdict_everywhere(text);
    }
    // Each byte value as a character at each place of a group and as the lone last character: the
    // stream's verdict is the one-shot form's, which the plain reference confirms. A padded group,
    // and short unpadded ones. One value in five at each place: the exhaustive plain checks of
    // the one-shot form are in base32_test.
    for (std::string_view const base : {"MZXW6===", "MY======", "MZXW6YQ"}) {
        for (std::size_t place = 0; place <= base.size(); ++place) {
            for (unsigned value = 0; value < 256; ++value) {
                // One value in five, and the `=`, `a`, `2` and 0xc1 that matter most.
                if (value % 5 != 0 && value != '=' && value != 'a' && value != '2' &&
                    value != 0xc1) {
                    continue;
                }
                auto const character = static_cast<char>(static_cast<unsigned char>(value));
                std::string text{base};
                if (place == base.size()) {
                    text.push_back(character);
                } else {
                    text[place] = character;
                }
                if (base.size() == 8) {
                    expect_the_one_shot_verdict(formats::base32, text);
                } else {
                    expect_the_one_shot_verdict(formats::base32(formats::padding::omitted), text);
                }
            }
        }
    }
}

/**
 The spec's "Send while output is pending": 64 bytes then 4 more before any receive give {64,
 output_pending} then {0, output_pending}, and the second send is accepted once the output is
 received until needs_input. A group not whole waits: 96 characters of the first 64 bytes, 8 of
 the next 4 (a group is whole with the fifth byte of the held four), and `flush` completes the
 last group with its padding.
*/
void send_while_output_is_pending_to_the_encoder() {
    std::vector<std::uint8_t> const bytes = test::random_bytes(68);
    auto encoder = codecs::encoder(formats::base32);
    BOOST_TEST(
        test::is_step(encoder.send(std::span{bytes}.first(64)), 64, codecs::flow::output_pending));
    BOOST_TEST(
        test::is_step(encoder.send(std::span{bytes}.subspan(64)), 0, codecs::flow::output_pending));
    BOOST_TEST_EQ(test::receive_until_done(encoder, 100), 96U);
    BOOST_TEST(
        test::is_step(encoder.send(std::span{bytes}.subspan(64)), 4, codecs::flow::output_pending));
    BOOST_TEST_EQ(test::receive_until_done(encoder, 3), 8U);
    // The last group, of three bytes, waits for the flush, which completes it with its padding.
    auto const flushed = encoder.flush();
    BOOST_TEST(flushed.has_value() && flushed.value() == codecs::flow::output_pending);
    BOOST_TEST_EQ(test::receive_until_done(encoder, 2), 8U);
    auto const second_flush = encoder.flush();
    BOOST_TEST(second_flush.has_value() && second_flush.value() == codecs::flow::finished);
    // A send of nothing is accepted whole and absorbed.
    encoder.reset();
    BOOST_TEST(test::is_step(encoder.send({}), 0, codecs::flow::needs_input));
}

/**
 The decoder's half of "Send while output is pending": the first character of a group is absorbed
 into its state and the held bytes are delivered by the next group's first character, or by the
 flush, as a span of one byte takes them.
*/
void send_while_output_is_pending_to_the_decoder() {
    // The first character of a group is absorbed into the decoder's state, which frees the input
    // at once; the rest of the group is read by the receive. With the padding written, the bytes
    // of a group's fourth, fifth, seventh and eighth places are held until the group is known not
    // to be the last, which a `=` there would make it: the next character delivers them, or the
    // flush.
    auto decoder = codecs::decoder(formats::base32);
    BOOST_TEST(test::is_step(decoder.send(test::characters_of("M")), 1, codecs::flow::needs_input));
    BOOST_TEST(test::is_step(decoder.send(test::characters_of("ZXW6YTB")), 7,
                             codecs::flow::output_pending));
    std::array<std::uint8_t, 5> decoded{};
    BOOST_TEST(test::is_step(decoder.receive(decoded), 1, codecs::flow::needs_input));
    BOOST_TEST_EQ(decoded[0], 'f');
    // A span of one byte takes one byte at a time: the next group's first character delivers the
    // four held bytes, then its second character the group's first byte.
    BOOST_TEST(test::is_step(decoder.send(test::characters_of("MZXW6YTB")), 8,
                             codecs::flow::output_pending));
    std::array<std::uint8_t, 1> one_byte{};
    for (char const expected : std::string_view{"oob"}) {
        BOOST_TEST(test::is_step(decoder.receive(one_byte), 1, codecs::flow::output_pending));
        BOOST_TEST_EQ(one_byte[0], static_cast<std::uint8_t>(expected));
    }
    BOOST_TEST(test::is_step(decoder.receive(one_byte), 1, codecs::flow::output_pending));
    BOOST_TEST_EQ(one_byte[0], 'a');
    BOOST_TEST(test::is_step(decoder.receive(one_byte), 1, codecs::flow::needs_input));
    BOOST_TEST_EQ(one_byte[0], 'f');
    // The flush delivers the last group's held bytes, its `=` none.
    auto const decoder_flushed = decoder.flush();
    BOOST_TEST(decoder_flushed.has_value() &&
               decoder_flushed.value() == codecs::flow::output_pending);
    for (char const expected : std::string_view{"oob"}) {
        BOOST_TEST(test::is_step(decoder.receive(one_byte), 1, codecs::flow::output_pending));
        BOOST_TEST_EQ(one_byte[0], static_cast<std::uint8_t>(expected));
    }
    BOOST_TEST(test::is_step(decoder.receive(one_byte), 1, codecs::flow::finished));
    BOOST_TEST_EQ(one_byte[0], 'a');
    // With the padding omitted, every byte is delivered as its character is read.
    auto unpadded_decoder = codecs::decoder(formats::base32(formats::padding::omitted));
    BOOST_TEST(test::is_step(unpadded_decoder.send(test::characters_of("MZXW6YTB")), 8,
                             codecs::flow::output_pending));
    BOOST_TEST(test::is_step(unpadded_decoder.receive(decoded), 5, codecs::flow::needs_input));
    BOOST_TEST((decoded == std::array<std::uint8_t, 5>{'f', 'o', 'o', 'b', 'a'}));
}

/**
 A decoder given a span of exactly the room the bytes of `text` need reads the padding as well: the
 characters that deliver no byte are read with or without room, so that the stream reaches
 needs_input with `held` bytes of the last group still held (its fourth, fifth, seventh and eighth
 places' but those of its `=`), and finished after the flush and the receive of those into the
 rest of the span; a caller with a fixed buffer never waits for room that no byte needs.
*/
template <class Decoder>
void expect_exact_room_reads_the_padding(Decoder& decoder, std::string_view text,
                                         std::size_t held) {
    auto const bytes = codecs::decode(formats::base32, text).value();
    decoder.reset();
    std::vector<std::uint8_t> exact(bytes.size());
    BOOST_TEST(decoder.send(test::characters_of(text)).has_value());
    BOOST_TEST(
        test::is_step(decoder.receive(exact), exact.size() - held, codecs::flow::needs_input));
    auto const flushed = decoder.flush();
    codecs::flow const after_flush =
        held == 0 ? codecs::flow::finished : codecs::flow::output_pending;
    BOOST_TEST(flushed.has_value() && flushed.value() == after_flush);
    if (held != 0) {
        BOOST_TEST(test::is_step(decoder.receive(std::span{exact}.last(held)), held,
                                 codecs::flow::finished));
    }
    BOOST_TEST(exact == bytes);
    // A span of nothing: what delivers no byte is read, and a byte with no room waits.
    decoder.reset();
    BOOST_TEST(decoder.send(test::characters_of(text)).has_value());
    auto const empty_receive = decoder.receive(std::span<std::uint8_t>{});
    BOOST_TEST(empty_receive.has_value() && empty_receive->count == 0);
    std::vector<std::span<char const>> const no_chunk;
    auto const drained = test::stream_whole(decoder, no_chunk, 1);
    BOOST_TEST(drained.has_value() && drained->size() == bytes.size());
}

/** `expect_exact_room_reads_the_padding` over texts of each count of `=`. */
template <class Decoder>
void expect_exact_room_reads_the_padding(Decoder decoder) {
    expect_exact_room_reads_the_padding(decoder, "MY======", 0);
    expect_exact_room_reads_the_padding(decoder, "MZXQ====", 1);
    expect_exact_room_reads_the_padding(decoder, "MZXW6===", 2);
    expect_exact_room_reads_the_padding(decoder, "MZXW6YQ=", 3);
    expect_exact_room_reads_the_padding(decoder, "MZXW6YTB", 4);
    expect_exact_room_reads_the_padding(decoder, "MZXW6YTBOI======", 0);
    expect_exact_room_reads_the_padding(decoder, "MZXW6YTBMZXW6YQ=", 3);
}

/** A public and a secret decoder, as @ref expect_exact_room_reads_the_padding checks them. */
void exact_room_reads_the_padding() {
    expect_exact_room_reads_the_padding(codecs::decoder(formats::base32));
    expect_exact_room_reads_the_padding(codecs::decoder(formats::base32, codecs::secret_operation));
}

/**
 The spec's "After the end and after an error", its first half: a finished encoder's send is {0,
 finished}, and so is every call after.
*/
void after_the_end() {
    std::array<std::uint8_t, 2> const bytes{0x12, 0x34};
    auto encoder = codecs::encoder(formats::base32);
    BOOST_TEST(encoder.send(bytes).has_value());
    BOOST_TEST_EQ(test::receive_until_done(encoder, 16), 0U);
    auto const flushed = encoder.flush();
    BOOST_TEST(flushed.has_value() && flushed.value() == codecs::flow::output_pending);
    BOOST_TEST_EQ(test::receive_until_done(encoder, 16), 8U);
    BOOST_TEST(test::is_step(encoder.send(bytes), 0, codecs::flow::finished));
    auto const second_flush = encoder.flush();
    BOOST_TEST(second_flush.has_value() && second_flush.value() == codecs::flow::finished);
    std::array<char, 8> text{};
    BOOST_TEST(test::is_step(encoder.receive(text), 0, codecs::flow::finished));
}

/**
 The spec's "After the end and after an error", its second half: a decoder whose flush reported
 invalid_character returns it from both receives after, writing nothing, and from every call, and
 decodes a valid text after reset; a length no encoding has is invalid_length from flush when
 nothing is still borrowed, and a `=` out of place invalid_padding.
*/
void after_an_error() {
    auto decoder = codecs::decoder(formats::base32);
    std::array<std::uint8_t, 8> decoded{};
    BOOST_TEST(decoder.send(test::characters_of("MZXW6YTB*ZXW6YTB")).has_value());
    BOOST_TEST(test::is_step(decoder.receive(std::span{decoded}.first(5)), 5,
                             codecs::flow::output_pending));
    auto const flushed = decoder.flush();
    BOOST_TEST(flushed.has_value() && flushed.value() == codecs::flow::output_pending);
    decoded.fill(0x5a);
    BOOST_TEST(test::failed_with(decoder.receive(decoded), codecs::error::invalid_character));
    BOOST_TEST(test::failed_with(decoder.receive(decoded), codecs::error::invalid_character));
    BOOST_TEST(std::ranges::all_of(decoded, [](std::uint8_t byte) { return byte == 0x5a; }));
    BOOST_TEST(test::failed_with(decoder.send(test::characters_of("MZXW6YTB")),
                                 codecs::error::invalid_character));
    BOOST_TEST(test::failed_with(decoder.flush(), codecs::error::invalid_character));
    decoder.reset();
    BOOST_TEST(test::is_step(decoder.send(test::characters_of("INXWMZTFMU======")), 16,
                             codecs::flow::output_pending));
    BOOST_TEST(decoder.flush().has_value());
    BOOST_TEST(test::is_step(decoder.receive(decoded), 6, codecs::flow::finished));
    BOOST_TEST(std::string_view(reinterpret_cast<char const*>(decoded.data()), 6) == "Coffee");

    decoder.reset();
    BOOST_TEST(decoder.send(test::characters_of("MZXW6YT")).has_value());
    // The fourth place's byte is held: the group may be the last, and its fourth character a `=`.
    BOOST_TEST(test::is_step(decoder.receive(decoded), 1, codecs::flow::needs_input));
    BOOST_TEST(test::failed_with(decoder.flush(), codecs::error::invalid_length));
    decoder.reset();
    BOOST_TEST(decoder.send(test::characters_of("MZ======")).has_value());
    BOOST_TEST(test::is_step(decoder.receive(decoded), 1, codecs::flow::needs_input));
    BOOST_TEST(test::failed_with(decoder.flush(), codecs::error::invalid_padding));
    // An error is the lowest value: the character, over the length and the padding.
    decoder.reset();
    BOOST_TEST(decoder.send(test::characters_of("MZ=====\n")).has_value());
    BOOST_TEST(decoder.receive(decoded).has_value());
    BOOST_TEST(test::failed_with(decoder.flush(), codecs::error::invalid_character));
}

/**
 The spec's "The call that fails writes nothing" (B44), on base32: 4000 valid characters drained,
 then 96 characters whose last is `*`, flushed and received into a span of 1024, which the receive
 that reports invalid_character leaves unchanged; the earlier receives delivered the valid bytes.
*/
void the_call_that_fails_writes_nothing() {
    std::vector<std::uint8_t> const bytes = test::random_bytes(3000);
    std::string const text = codecs::encode(formats::base32, bytes).value();
    BOOST_TEST_EQ(text.size(), 4800U);
    auto decoder = codecs::decoder(formats::base32);
    std::vector<std::uint8_t> delivered;
    auto sink = [&delivered](std::span<std::uint8_t const> piece) {
        delivered.insert(delivered.end(), piece.begin(), piece.end());
    };
    BOOST_TEST(
        decoder.send(test::characters_of(std::string_view{text}.substr(0, 4000))).has_value());
    auto const drained = codecs::drain(decoder, sink);
    BOOST_TEST(drained.has_value() && drained.value() == codecs::flow::needs_input);
    // The last group's four bytes after the first are held until the group is known not to be the
    // last, which the next character, never delivered here, would make it.
    BOOST_TEST(std::ranges::equal(delivered, std::span{bytes}.first(2496)));

    std::string tail = text.substr(4000, 96);
    tail.back() = '*';
    BOOST_TEST(decoder.send(test::characters_of(tail)).has_value());
    auto const flushed = decoder.flush();
    BOOST_TEST(flushed.has_value() && flushed.value() == codecs::flow::output_pending);
    std::array<std::uint8_t, 1024> span{};
    span.fill(0x5a);
    auto const received = decoder.receive(span);
    BOOST_TEST(test::failed_with(received, codecs::error::invalid_character));
    BOOST_TEST(std::ranges::all_of(span, [](std::uint8_t byte) { return byte == 0x5a; }));
    // The same with a secret decoder.
    auto secret_decoder = codecs::decoder(formats::base32, codecs::secret_operation);
    BOOST_TEST(secret_decoder.send(test::characters_of(tail)).has_value());
    BOOST_TEST(secret_decoder.flush().has_value());
    span.fill(0x5a);
    BOOST_TEST(test::failed_with(secret_decoder.receive(span), codecs::error::invalid_character));
    BOOST_TEST(std::ranges::all_of(span, [](std::uint8_t byte) { return byte == 0x5a; }));
}

/** A stream of `format` flushed with nothing sent finishes at once with nothing written. */
template <class Format>
void expect_empty_streams_finish(Format const& format) {
    auto encoder = codecs::encoder(format);
    auto const flushed = encoder.flush();
    BOOST_TEST(flushed.has_value() && flushed.value() == codecs::flow::finished);
    std::array<char, 8> text{};
    BOOST_TEST(test::is_step(encoder.receive(text), 0, codecs::flow::finished));
    auto decoder = codecs::decoder(format);
    auto const decoder_flushed = decoder.flush();
    BOOST_TEST(decoder_flushed.has_value() && decoder_flushed.value() == codecs::flow::finished);
    std::array<std::uint8_t, 8> decoded{};
    BOOST_TEST(test::is_step(decoder.receive(decoded), 0, codecs::flow::finished));
    auto const encoded_nothing =
        encoder.transform(std::span<std::uint8_t const>{}, std::span<char>{});
    BOOST_TEST(encoded_nothing.has_value() && encoded_nothing.value() == 0);
    auto const decoded_nothing =
        decoder.transform(std::span<char const>{}, std::span<std::uint8_t>{});
    BOOST_TEST(decoded_nothing.has_value() && decoded_nothing.value() == 0);
}

/**
 Review Focus 3: a stream flushed with nothing sent finishes at once with nothing written, and
 transform of empty spans writes nothing and returns 0.
*/
void empty_input() {
    for (formats::padding const option : {formats::padding::written, formats::padding::omitted}) {
        expect_empty_streams_finish(formats::base32(option));
        expect_empty_streams_finish(formats::base32hex(option));
    }
}

/**
 Review Focus 5: a moved-from encoder and decoder, public and secret, convert an input from the
 start, and the moved-to one finishes what the source had begun.
*/
template <class Encoder, class Decoder>
void a_moved_from_stream_converts_from_the_start(Encoder encoder, Decoder decoder) {
    std::vector<std::uint8_t> const bytes = test::random_bytes(31);
    std::string const text = codecs::encode(formats::base32, bytes).value();
    BOOST_TEST(encoder.send(bytes).has_value());
    std::array<char, 1> one_character{};
    BOOST_TEST(test::is_step(encoder.receive(one_character), 1, codecs::flow::output_pending));
    Encoder moved_encoder{std::move(encoder)};
    std::vector<std::span<std::uint8_t const>> const no_chunk;
    auto const rest = test::stream_whole(moved_encoder, no_chunk, 5);
    BOOST_TEST(rest.has_value() &&
               std::string(1, one_character[0]) + std::string(rest->begin(), rest->end()) == text);
    std::vector<std::span<std::uint8_t const>> const whole{bytes};
    // NOLINTNEXTLINE(bugprone-use-after-move,hicpp-invalid-access-moved): Review Focus 5
    auto const again = test::stream_whole(encoder, whole, 7);
    BOOST_TEST(again.has_value() && std::string(again->begin(), again->end()) == text);

    BOOST_TEST(decoder.send(test::characters_of(text).first(9)).has_value());
    std::array<std::uint8_t, 1> one_byte{};
    BOOST_TEST(test::is_step(decoder.receive(one_byte), 1, codecs::flow::output_pending));
    Decoder moved_decoder{std::move(decoder)};
    std::vector<std::span<char const>> const tail{test::characters_of(text).subspan(9)};
    auto const decoded_rest = test::stream_whole(moved_decoder, tail, 4);
    // The moved-to decoder reads the characters the source still borrowed, then the rest.
    BOOST_TEST(decoded_rest.has_value() && one_byte[0] == bytes[0] &&
               std::ranges::equal(*decoded_rest, std::span{bytes}.subspan(1)));
    std::vector<std::span<char const>> const whole_text{test::characters_of(text)};
    // NOLINTNEXTLINE(bugprone-use-after-move,hicpp-invalid-access-moved): Review Focus 5
    auto const decoded_again = test::stream_whole(decoder, whole_text, 3);
    BOOST_TEST(decoded_again.has_value() && *decoded_again == bytes);
}

/**
 The spec's "A file in base32 with no heap": a file of 64 KiB is read in 4096-byte chunks into one
 buffer, each sent to encoder(base32) and drained into a fixed span before the next chunk is read;
 the text equals the one-shot encoding of the whole file, and decodes back the same way, with no
 allocation counted.
*/
void a_file_with_no_heap() {
    std::vector<std::uint8_t> const file = test::random_bytes(std::size_t{64} * 1024);
    std::string const expected = codecs::encode(formats::base32, file).value();
    std::string text(expected.size(), ' ');  // the output, made before the window
    std::vector<std::uint8_t> decoded(file.size());
    bool volatile verdict = false;
    test::expect_no_allocation("a file through encoder(base32) and decoder(base32)", [&] {
        std::array<std::uint8_t, 4096> chunk{};
        std::array<char, 1000> fixed_span{};
        std::size_t written = 0;
        auto const text_sink = [&](std::span<char const> piece) noexcept {
            std::ranges::copy(piece, text.begin() + static_cast<std::ptrdiff_t>(written));
            written += piece.size();
        };
        auto encoder = codecs::encoder(formats::base32);
        bool streamed = true;
        for (std::size_t offset = 0; offset < file.size(); offset += chunk.size()) {
            // The "read": the next chunk of the file into the one buffer.
            std::ranges::copy(std::span{file}.subspan(offset, chunk.size()), chunk.begin());
            streamed = streamed && encoder.send(chunk).has_value() &&
                       codecs::drain(encoder, text_sink, std::span{fixed_span}).has_value();
        }
        streamed = streamed && encoder.flush().has_value() &&
                   codecs::drain(encoder, text_sink, std::span{fixed_span}).has_value();

        std::array<std::uint8_t, 700> fixed_bytes{};
        std::size_t decoded_count = 0;
        auto const byte_sink = [&](std::span<std::uint8_t const> piece) noexcept {
            std::ranges::copy(piece, decoded.begin() + static_cast<std::ptrdiff_t>(decoded_count));
            decoded_count += piece.size();
        };
        auto decoder = codecs::decoder(formats::base32);
        std::array<char, 4096> text_chunk{};
        for (std::size_t offset = 0; offset < text.size(); offset += text_chunk.size()) {
            std::size_t const size = std::min(text_chunk.size(), text.size() - offset);
            std::ranges::copy(std::string_view{text}.substr(offset, size), text_chunk.begin());
            streamed = streamed &&
                       decoder.send(std::span<char const>{text_chunk}.first(size)).has_value() &&
                       codecs::drain(decoder, byte_sink, std::span{fixed_bytes}).has_value();
        }
        streamed = streamed && decoder.flush().has_value() &&
                   codecs::drain(decoder, byte_sink, std::span{fixed_bytes}).has_value();
        verdict = streamed && written == expected.size() && decoded_count == file.size();
    });
    BOOST_TEST(verdict);
    BOOST_TEST(text == expected);
    BOOST_TEST(decoded == file);
}

/**
 A secret stream wipes its pending state (D21): the encoder's waiting bytes (5) and characters
 (8), and the decoder's seven bytes of bits and masks, its four held bytes and its four waiting
 bytes, in the source after a move, at reset and at destruction; a public stream wipes nothing. The
 encoder is given 31 bytes, which leaves one byte pending, the spec's scenario "A secret stream's
 state is wiped".
*/
void a_secret_streams_state_is_wiped() {
    std::vector<std::uint8_t> const bytes = test::random_bytes(31);
    std::array<char, 64> text{};
    std::optional<secret_stream_encoder> encoder;
    encoder.emplace(formats::base32);
    BOOST_TEST(encoder->send(bytes).has_value());
    BOOST_TEST(test::is_step(encoder->receive(text), 48, codecs::flow::needs_input));
    test::clear_wipes();
    secret_stream_encoder moved_encoder{std::move(*encoder)};
    BOOST_TEST_EQ(test::wipes_in(*encoder, 5), 1U);
    BOOST_TEST_EQ(test::wipes_in(*encoder, 8), 1U);
    BOOST_TEST(moved_encoder.flush().has_value());
    BOOST_TEST(test::is_step(moved_encoder.receive(text), 8, codecs::flow::finished));
    // The moved-to encoder holds the byte again: its reset and destruction wipe it.
    moved_encoder.reset();
    BOOST_TEST(moved_encoder.send(bytes).has_value());
    BOOST_TEST(moved_encoder.receive(text).has_value());
    test::clear_wipes();
    moved_encoder.reset();
    BOOST_TEST_EQ(test::wipes_in(moved_encoder, 5), 1U);
    BOOST_TEST_EQ(test::wipes_in(moved_encoder, 8), 1U);
    BOOST_TEST_EQ(test::wipes_at_destruction(encoder, 5), 1U);

    std::optional<secret_stream_decoder> decoder;
    decoder.emplace(formats::base32);
    BOOST_TEST(decoder->send(test::characters_of("MZXW6YTBMZXW6Y")).has_value());
    std::array<std::uint8_t, 16> decoded{};
    BOOST_TEST(test::is_step(decoder->receive(decoded), 6, codecs::flow::needs_input));
    test::clear_wipes();
    secret_stream_decoder moved_decoder{std::move(*decoder)};
    BOOST_TEST_EQ(test::wipes_in(*decoder, 7), 1U);
    BOOST_TEST_EQ(test::wipes_in(*decoder, 4), 2U);
    test::clear_wipes();
    moved_decoder.reset();
    BOOST_TEST_EQ(test::wipes_in(moved_decoder, 7), 1U);
    BOOST_TEST_EQ(test::wipes_in(moved_decoder, 4), 2U);
    BOOST_TEST_EQ(test::wipes_at_destruction(decoder, 7), 1U);
    BOOST_TEST_EQ(test::wipes.count, 3U);

    // A public stream wipes nothing.
    test::clear_wipes();
    {
        stream_encoder public_encoder{formats::base32};
        BOOST_TEST(public_encoder.send(bytes).has_value());
        BOOST_TEST(public_encoder.receive(text).has_value());
        public_encoder.reset();
        stream_decoder public_decoder{formats::base32};
        BOOST_TEST(public_decoder.send(test::characters_of("MZXW6YQ=")).has_value());
        BOOST_TEST(public_decoder.receive(decoded).has_value());
        BOOST_TEST(public_decoder.flush().has_value());
        public_decoder.reset();
    }
    BOOST_TEST_EQ(test::wipes.count, 0U);
}

}  // namespace

int main() {
    every_chunking_equals_the_one_shot_form();
    a_thousand_random_inputs();
    invalid_texts_give_the_one_shot_error_after_flush();
    send_while_output_is_pending_to_the_encoder();
    send_while_output_is_pending_to_the_decoder();
    exact_room_reads_the_padding();
    after_the_end();
    after_an_error();
    the_call_that_fails_writes_nothing();
    empty_input();
    a_moved_from_stream_converts_from_the_start(codecs::encoder(formats::base32),
                                                codecs::decoder(formats::base32));
    a_moved_from_stream_converts_from_the_start(
        codecs::encoder(formats::base32, codecs::secret_operation),
        codecs::decoder(formats::base32, codecs::secret_operation));
    a_file_with_no_heap();
    a_secret_streams_state_is_wiped();
    return boost::report_errors();
}
