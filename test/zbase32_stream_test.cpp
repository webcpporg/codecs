// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// z-base-32 as a stream (D20, the change zbase32's "The stream equals the one-shot form"):
// encoder(zbase32) and decoder(zbase32) are its one-shot transformers always and its stream
// transformers through stream_codec, base32's over z-base-32's alphabet, which has no padding: the
// decoder delivers each byte as the character that completes it is read and holds none. pkarr's
// key, bytes of 0 to 11, 31 to 33 and 200, and 1000 random inputs equal the one-shot forms for
// every chunking (support/chunkings.hpp), public and secret; every invalid text gives the one-shot
// form's error after flush, each class of fault and every byte value as a character at each place
// of a group among them; empty input; a moved-from stream converts from the start; a secret stream
// wipes its pending state, as secure's wipe seam records it.

#include "support/wipe_recorder.hpp"

#include "support/counting.hpp"

#include "support/chunkings.hpp"
#include "support/samples.hpp"
#include "support/steps.hpp"
#include "support/zbase32_reference.hpp"
#include "zbase32_vectors.hpp"

#include <webcpp/codecs.hpp>
#include <webcpp/codecs/zbase32.hpp>

#include <boost/core/lightweight_test.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <random>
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

using zbase32_encoder = decltype(codecs::encoder(formats::zbase32));
using zbase32_decoder = decltype(codecs::decoder(formats::zbase32));
using stream_encoder = codecs::stream_codec<formats::zbase32_t>::encoder<codecs::stream_options{}>;
using stream_decoder = codecs::stream_codec<formats::zbase32_t>::decoder<codecs::stream_options{}>;
using secret_stream_encoder =
    codecs::stream_codec<formats::zbase32_t>::encoder<codecs::stream_options{.secret = true}>;
using secret_stream_decoder =
    codecs::stream_codec<formats::zbase32_t>::decoder<codecs::stream_options{.secret = true}>;

// z-base-32 streams natively, constant time as its codec is.
static_assert(codecs::one_shot_transformer<zbase32_encoder>);
static_assert(codecs::stream_transformer<zbase32_encoder>);
static_assert(codecs::one_shot_transformer<zbase32_decoder>);
static_assert(codecs::stream_transformer<zbase32_decoder>);
static_assert(std::is_same_v<zbase32_encoder::input_type, std::uint8_t>);
static_assert(std::is_same_v<zbase32_decoder::output_type, std::uint8_t>);
static_assert(codecs::is_constant_time_v<zbase32_encoder>);
static_assert(codecs::is_constant_time_v<zbase32_decoder>);
static_assert(zbase32_encoder::max_output_size(32) == 52);
static_assert(zbase32_decoder::max_output_size(52) == 32);
// A public stream is copyable and trivially destructible, a secret one move-only and wiping (D21).
static_assert(std::is_trivially_destructible_v<stream_encoder>);
static_assert(std::is_trivially_destructible_v<stream_decoder>);
static_assert(!std::is_copy_constructible_v<secret_stream_encoder>);
static_assert(!std::is_copy_constructible_v<secret_stream_decoder>);
static_assert(std::is_nothrow_move_constructible_v<secret_stream_decoder>);
static_assert(
    codecs::is_secret_v<decltype(codecs::decoder(formats::zbase32, codecs::secret_operation))>);
// One implementation: base32's stream codec over z-base-32's alphabet.
static_assert(
    std::is_base_of_v<
        codecs::detail::base32_stream_codec<codecs::detail::zbase32_alphabet, formats::zbase32_t>,
        codecs::stream_codec<formats::zbase32_t>>);

/**
 The encoder, the decoder and the secret ones over every chunking of `bytes` equal the one-shot
 forms: the text the reference writes, and the bytes back.
*/
void expect_every_chunking_of(std::span<std::uint8_t const> bytes) {
    std::string const text = test::reference_zbase32_encode(bytes);
    BOOST_TEST(codecs::encode(formats::zbase32, bytes).value() == text);
    auto encoder = codecs::encoder(formats::zbase32);
    auto decoder = codecs::decoder(formats::zbase32);
    test::expect_every_chunking(encoder, bytes, text);
    test::expect_every_chunking(decoder, test::characters_of(text), bytes);
    auto secret_encoder = codecs::encoder(formats::zbase32, codecs::secret_operation);
    auto secret_decoder = codecs::decoder(formats::zbase32, codecs::secret_operation);
    test::expect_every_chunking(secret_encoder, bytes, text);
    test::expect_every_chunking(secret_decoder, test::characters_of(text), bytes);
}

/** `bytes` through `chunkings` random chunkings, public and secret, both directions. */
void expect_random_chunkings_of(std::span<std::uint8_t const> bytes, std::mt19937_64& generator,
                                int chunkings) {
    std::string const text = test::reference_zbase32_encode(bytes);
    std::span<char const> const characters = test::characters_of(text);
    auto encoder = codecs::encoder(formats::zbase32);
    auto decoder = codecs::decoder(formats::zbase32);
    auto secret_encoder = codecs::encoder(formats::zbase32, codecs::secret_operation);
    auto secret_decoder = codecs::decoder(formats::zbase32, codecs::secret_operation);
    test::expect_random_chunkings(encoder, bytes, text, generator, chunkings);
    test::expect_random_chunkings(secret_encoder, bytes, text, generator, chunkings);
    test::expect_random_chunkings(decoder, characters, bytes, generator, chunkings);
    test::expect_random_chunkings(secret_decoder, characters, bytes, generator, chunkings);
}

/**
 Bytes of every length from 0 to 11, 31 to 33, 200 (past the exhaustive splits' limit, so on the
 grid of cuts), the document's examples and pkarr's key (by its text: the decode of the text, then
 every chunking of its bytes), over every chunking.
*/
void every_chunking_equals_the_one_shot_form() {
    for (std::size_t size = 0; size < 12; ++size) {
        expect_every_chunking_of(test::random_bytes(size));
    }
    for (std::size_t const size : std::array<std::size_t, 4>{31, 32, 33, 200}) {
        expect_every_chunking_of(test::random_bytes(size));
    }
    for (std::string_view const text : {
             test::pkarr_key.text,
             test::zbase32_document_vectors[0].text,
             test::zbase32_document_vectors[1].text,
         }) {
        auto const bytes = codecs::decode(formats::zbase32, text);
        BOOST_TEST(bytes.has_value());
        if (bytes) {
            BOOST_TEST(test::reference_zbase32_encode(bytes.value()) == text);
            expect_every_chunking_of(bytes.value());
        }
    }
}

/**
 1000 random inputs of 0 to 13 bytes: the first 40 over every chunking, the other 960 over 6 random
 chunkings each, public and secret.
*/
void a_thousand_random_inputs() {
    // NOLINTNEXTLINE(bugprone-random-generator-seed,cert-msc32-c,cert-msc51-cpp): a fixed seed
    std::mt19937_64 generator{20261204};
    for (int iteration = 0; iteration < 1000; ++iteration) {
        std::vector<std::uint8_t> bytes(generator() % 14);
        for (std::uint8_t& byte : bytes) {
            byte = static_cast<std::uint8_t>(generator());
        }
        if (iteration < 40) {
            expect_every_chunking_of(bytes);
        } else {
            expect_random_chunkings_of(bytes, generator, 6);
        }
    }
}

/**
 Every chunking of `text` decodes as the one-shot form does, which the plain reference confirms: the
 same bytes, or the same error, reported after flush by the call that reads the end (B44).
*/
void expect_the_one_shot_verdict(std::string_view text) {
    auto const one_shot = codecs::decode(formats::zbase32, text);
    test::zbase32_reading const reference = test::reference_zbase32_decode(text);
    BOOST_TEST_EQ(one_shot.has_value(), !reference.fault.has_value());
    if (!one_shot.has_value()) {
        BOOST_TEST(one_shot.error() == *reference.fault);
    }
    test::expect_the_one_shot_verdict(formats::zbase32, text);
}

/**
 Invalid texts give the one-shot form's error after flush, for every chunking: an upper-case
 letter, `=` or any other character that is no symbol is invalid_character wherever it is, a
 remainder of 1, 3 or 6 invalid_length, non-zero trailing bits invalid_padding, two faults the
 lowest value (B23); then each byte value (one in five, and those that matter most) as a character
 at each place of a group and as the lone last character.
*/
void invalid_texts_give_the_one_shot_error_after_flush() {
    std::string const high_character{'y', 'b', static_cast<char>(0xc1), 'd'};
    for (std::string_view const text : {
             std::string_view{"Ybndrfg8"},
             std::string_view{"yy======"},
             std::string_view{"ybndrfg8="},
             std::string_view{"ybndrfg8\n"},
             std::string_view{"ybndrfg0"},
             std::string_view{"ybndrfgl"},
             std::string_view{"y"},
             std::string_view{"yyy"},
             std::string_view{"yyyyyy"},
             std::string_view{"ybndrfg8y"},
             std::string_view{"yb"},
             std::string_view{"yyyyb"},
             std::string_view{"yyyyyyb"},
             std::string_view{"yb="},
             std::string_view{"ybb"},
             std::string_view{high_character},
             test::pkarr_refused_keys[0].text,
         }) {
        expect_the_one_shot_verdict(text);
    }
    for (std::string_view const base : {"ybndrfg8", "6n9hq", "yyyyyyy"}) {
        for (std::size_t place = 0; place <= base.size(); ++place) {
            for (unsigned value = 0; value < 256; ++value) {
                if (value % 5 != 0 && value != '=' && value != 'Y' && value != 'o' &&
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
                expect_the_one_shot_verdict(text);
            }
        }
    }
}

/**
 A stream flushed with nothing sent finishes at once with nothing written, and transform of empty
 spans writes nothing and returns 0.
*/
void empty_input() {
    auto encoder = codecs::encoder(formats::zbase32);
    auto const flushed = encoder.flush();
    BOOST_TEST(flushed.has_value() && flushed.value() == codecs::flow::finished);
    std::array<char, 8> text{};
    BOOST_TEST(test::is_step(encoder.receive(text), 0, codecs::flow::finished));
    auto decoder = codecs::decoder(formats::zbase32);
    auto const decoder_flushed = decoder.flush();
    BOOST_TEST(decoder_flushed.has_value() && decoder_flushed.value() == codecs::flow::finished);
    std::array<std::uint8_t, 8> decoded{};
    BOOST_TEST(test::is_step(decoder.receive(decoded), 0, codecs::flow::finished));
    auto const encoded_nothing =
        encoder.transform(std::span<std::uint8_t const>{}, std::span<char>{});
    BOOST_TEST(encoded_nothing.has_value() && encoded_nothing.value() == 0);
}

/**
 A moved-from encoder and decoder, public and secret, convert an input from the start, and the
 moved-to one finishes what the source had begun.
*/
template <class Encoder, class Decoder>
void a_moved_from_stream_converts_from_the_start(Encoder encoder, Decoder decoder) {
    std::vector<std::uint8_t> const bytes = test::random_bytes(32);
    std::string const text = codecs::encode(formats::zbase32, bytes).value();
    BOOST_TEST(encoder.send(bytes).has_value());
    std::array<char, 1> one_character{};
    BOOST_TEST(test::is_step(encoder.receive(one_character), 1, codecs::flow::output_pending));
    Encoder moved_encoder{std::move(encoder)};
    std::vector<std::span<std::uint8_t const>> const no_chunk;
    auto const rest = test::stream_whole(moved_encoder, no_chunk, 5);
    BOOST_TEST(rest.has_value() &&
               std::string(1, one_character[0]) + std::string(rest->begin(), rest->end()) == text);
    std::vector<std::span<std::uint8_t const>> const whole{bytes};
    // NOLINTNEXTLINE(bugprone-use-after-move,hicpp-invalid-access-moved): the moved-from state
    auto const again = test::stream_whole(encoder, whole, 7);
    BOOST_TEST(again.has_value() && std::string(again->begin(), again->end()) == text);

    BOOST_TEST(decoder.send(test::characters_of(text).first(9)).has_value());
    std::array<std::uint8_t, 1> one_byte{};
    BOOST_TEST(test::is_step(decoder.receive(one_byte), 1, codecs::flow::output_pending));
    Decoder moved_decoder{std::move(decoder)};
    std::vector<std::span<char const>> const tail{test::characters_of(text).subspan(9)};
    auto const decoded_rest = test::stream_whole(moved_decoder, tail, 4);
    BOOST_TEST(decoded_rest.has_value() && one_byte[0] == bytes[0] &&
               std::ranges::equal(*decoded_rest, std::span{bytes}.subspan(1)));
    std::vector<std::span<char const>> const whole_text{test::characters_of(text)};
    // NOLINTNEXTLINE(bugprone-use-after-move,hicpp-invalid-access-moved): the moved-from state
    auto const decoded_again = test::stream_whole(decoder, whole_text, 3);
    BOOST_TEST(decoded_again.has_value() && *decoded_again == bytes);
}

/**
 A secret stream wipes its pending state (D21): the encoder's waiting bytes (5) and characters (8),
 the decoder's seven bytes of bits and masks and its held and waiting bytes (4 each), in the source
 after a move, at reset and at destruction; a public stream wipes nothing.
*/
void a_secret_streams_state_is_wiped() {
    std::vector<std::uint8_t> const bytes = test::random_bytes(31);
    std::array<char, 64> text{};
    std::optional<secret_stream_encoder> encoder;
    encoder.emplace(formats::zbase32);
    BOOST_TEST(encoder->send(bytes).has_value());
    BOOST_TEST(test::is_step(encoder->receive(text), 48, codecs::flow::needs_input));
    test::clear_wipes();
    secret_stream_encoder moved_encoder{std::move(*encoder)};
    BOOST_TEST_EQ(test::wipes_in(*encoder, 5), 1U);
    BOOST_TEST_EQ(test::wipes_in(*encoder, 8), 1U);
    BOOST_TEST(moved_encoder.flush().has_value());
    // The last byte's two characters: no padding.
    BOOST_TEST(test::is_step(moved_encoder.receive(text), 2, codecs::flow::finished));
    test::clear_wipes();
    moved_encoder.reset();
    BOOST_TEST_EQ(test::wipes_in(moved_encoder, 5), 1U);
    BOOST_TEST_EQ(test::wipes_in(moved_encoder, 8), 1U);
    BOOST_TEST_EQ(test::wipes_at_destruction(encoder, 5), 1U);

    std::optional<secret_stream_decoder> decoder;
    decoder.emplace(formats::zbase32);
    BOOST_TEST(decoder->send(test::characters_of("ybndrfg8ejkmcp")).has_value());
    std::array<std::uint8_t, 16> decoded{};
    BOOST_TEST(test::is_step(decoder->receive(decoded), 8, codecs::flow::needs_input));
    test::clear_wipes();
    secret_stream_decoder moved_decoder{std::move(*decoder)};
    BOOST_TEST_EQ(test::wipes_in(*decoder, 7), 1U);
    BOOST_TEST_EQ(test::wipes_in(*decoder, 4), 2U);
    test::clear_wipes();
    moved_decoder.reset();
    BOOST_TEST_EQ(test::wipes_in(moved_decoder, 7), 1U);
    BOOST_TEST_EQ(test::wipes_in(moved_decoder, 4), 2U);
    BOOST_TEST_EQ(test::wipes_at_destruction(decoder, 7), 1U);

    test::clear_wipes();
    {
        stream_encoder public_encoder{formats::zbase32};
        BOOST_TEST(public_encoder.send(bytes).has_value());
        BOOST_TEST(public_encoder.receive(text).has_value());
        public_encoder.reset();
        stream_decoder public_decoder{formats::zbase32};
        BOOST_TEST(public_decoder.send(test::characters_of("6n9hq")).has_value());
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
    empty_input();
    a_moved_from_stream_converts_from_the_start(codecs::encoder(formats::zbase32),
                                                codecs::decoder(formats::zbase32));
    a_moved_from_stream_converts_from_the_start(
        codecs::encoder(formats::zbase32, codecs::secret_operation),
        codecs::decoder(formats::zbase32, codecs::secret_operation));
    a_secret_streams_state_is_wiped();
    return boost::report_errors();
}
