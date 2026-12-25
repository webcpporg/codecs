// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The armor as a stream (D20): encoder(armor("PUBLIC KEY")) writes the BEGIN boundary with its
// first input, the base64 lines as it goes and the END boundary at flush; decoder(armor) reads the
// BEGIN line, the payload as it comes and the END boundary at flush, and gives the label it read by
// label() after it. RFC 7468's examples and OpenSSL's PEM files of test/data/armor/, their lines
// ended by a line feed, by a carriage return and a line feed, with and without the final one, and
// 1000 random inputs (the first 40 over every chunking, the others over random ones) equal the
// one-shot forms for every chunking (support/chunkings.hpp) and output spans of one and 1024,
// public and secret; every invalid text of the one-shot test's kinds, and every byte value as a
// character at each place of a short text, give the one-shot form's error after flush, writing
// nothing (B44). The spec's scenario "Armor as a stream" (a DER in chunks of 5 bytes); a
// configuration fault by the first call, also after reset (B23), and the encoder of a format with
// no label; the protocol's states; empty input (Review Focus 3); a moved-from stream converts from
// the start (Review Focus 5); a secret stream wipes its pending state, as secure's wipe seam
// records it. The armor whose label is in its type (D11): every chunking of the encoder and decoder
// of basic_armor<public_key_label> equals its one-shot form, invalid texts and another label alike.

#include "support/wipe_recorder.hpp"

#include "support/armor_files.hpp"
#include "support/armor_labels.hpp"
#include "support/armor_reference.hpp"
#include "support/chunkings.hpp"
#include "support/samples.hpp"
#include "support/steps.hpp"

#include <webcpp/codecs.hpp>
#include <webcpp/codecs/armor.hpp>

#include <boost/core/lightweight_test.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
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

using armor_encoder = decltype(codecs::encoder(formats::armor("PUBLIC KEY")));
using armor_decoder = decltype(codecs::decoder(formats::armor));
using secret_armor_encoder = decltype(codecs::encoder(formats::armor, codecs::secret_operation));
using secret_armor_decoder = decltype(codecs::decoder(formats::armor, codecs::secret_operation));
using stream_encoder = codecs::stream_codec<formats::armor_t>::encoder<codecs::stream_options{}>;
using stream_decoder = codecs::stream_codec<formats::armor_t>::decoder<codecs::stream_options{}>;
using secret_stream_encoder =
    codecs::stream_codec<formats::armor_t>::encoder<codecs::stream_options{.secret = true}>;
using secret_stream_decoder =
    codecs::stream_codec<formats::armor_t>::decoder<codecs::stream_options{.secret = true}>;

// The armor streams natively: one-shot and stream transformers, constant time as its codec is.
static_assert(codecs::one_shot_transformer<armor_encoder>);
static_assert(codecs::stream_transformer<armor_encoder>);
static_assert(codecs::one_shot_transformer<armor_decoder>);
static_assert(codecs::stream_transformer<armor_decoder>);
static_assert(std::is_same_v<armor_encoder::input_type, std::uint8_t>);
static_assert(std::is_same_v<armor_encoder::output_type, char>);
static_assert(std::is_same_v<armor_decoder::input_type, char>);
static_assert(std::is_same_v<armor_decoder::output_type, std::uint8_t>);
static_assert(codecs::is_constant_time_v<armor_encoder>);
static_assert(codecs::is_constant_time_v<armor_decoder>);
static_assert(armor_encoder::max_output_size(0) == 160);
static_assert(armor_decoder::max_output_size(52) == 39);
// The decoder gives the label it read (B39).
static_assert(
    std::is_same_v<decltype(std::declval<armor_decoder const&>().label()), std::string_view>);
static_assert(noexcept(std::declval<armor_decoder const&>().label()));
// A public stream is copyable and trivially destructible, a secret one move-only and wiping.
static_assert(std::is_trivially_destructible_v<stream_encoder>);
static_assert(std::is_trivially_destructible_v<stream_decoder>);
static_assert(std::is_copy_constructible_v<stream_decoder>);
static_assert(std::is_copy_constructible_v<armor_decoder>);
static_assert(!std::is_trivially_destructible_v<secret_stream_encoder>);
static_assert(!std::is_trivially_destructible_v<secret_stream_decoder>);
static_assert(!std::is_copy_constructible_v<secret_stream_encoder>);
static_assert(!std::is_copy_constructible_v<secret_stream_decoder>);
static_assert(std::is_nothrow_move_constructible_v<secret_stream_decoder>);
static_assert(std::is_nothrow_move_assignable_v<secret_stream_encoder>);
static_assert(codecs::is_secret_v<secret_armor_encoder>);
static_assert(codecs::is_secret_v<secret_armor_decoder>);

// The armor whose label is in its type (D11) streams as armor_t does: its stream codec's encoder
// and decoder are armor_t's configured with the type's label.
using public_key_armor = formats::basic_armor<test::public_key_label>;
using basic_encoder = decltype(codecs::encoder(public_key_armor{}));
using basic_decoder = decltype(codecs::decoder(public_key_armor{}));
using basic_stream_encoder =
    codecs::stream_codec<public_key_armor>::encoder<codecs::stream_options{}>;
using secret_basic_stream_decoder =
    codecs::stream_codec<public_key_armor>::decoder<codecs::stream_options{.secret = true}>;
static_assert(codecs::stream_transformer<basic_encoder>);
static_assert(codecs::stream_transformer<basic_decoder>);
static_assert(codecs::is_constant_time_v<basic_encoder>);
static_assert(codecs::is_constant_time_v<basic_decoder>);
static_assert(basic_encoder::max_output_size(0) == 52);
static_assert(basic_decoder::max_output_size(52) == 39);
static_assert(std::is_trivially_destructible_v<basic_stream_encoder>);
static_assert(!std::is_trivially_destructible_v<secret_basic_stream_decoder>);
static_assert(!std::is_copy_constructible_v<secret_basic_stream_decoder>);
static_assert(std::is_nothrow_move_constructible_v<secret_basic_stream_decoder>);
static_assert(
    codecs::is_secret_v<decltype(codecs::decoder(public_key_armor{}, codecs::secret_operation))>);

/**
 A valid `text` of `bytes` under `label`, through every chunking of the decoder of a format with no
 label and of one with its label, and of the secret one when `with_secret`, equal to the bytes, the
 label read given by label(); when `text` is what the format writes, the bytes through every
 chunking of the encoder, and of the secret one likewise, equal to it.
*/
void expect_every_chunking_of(std::string_view text, std::span<std::uint8_t const> bytes,
                              std::string_view label, bool with_secret = true) {
    auto decoder = codecs::decoder(formats::armor);
    test::expect_every_chunking(decoder, test::characters_of(text), bytes);
    BOOST_TEST(decoder.label() == label);
    auto labelled = codecs::decoder(formats::armor(label));
    test::expect_every_chunking(labelled, test::characters_of(text), bytes);
    bool const written_form = test::reference_armor_encode(label, bytes) == text;
    auto encoder = codecs::encoder(formats::armor(label));
    if (written_form) {
        test::expect_every_chunking(encoder, bytes, text);
    }
    if (!with_secret) {
        return;
    }
    auto secret_decoder = codecs::decoder(formats::armor, codecs::secret_operation);
    test::expect_every_chunking(secret_decoder, test::characters_of(text), bytes);
    BOOST_TEST(secret_decoder.label() == label);
    if (written_form) {
        auto secret_encoder = codecs::encoder(formats::armor(label), codecs::secret_operation);
        test::expect_every_chunking(secret_encoder, bytes, text);
    }
}

/**
 A valid `text` of `bytes` under `label` through `chunkings` random chunkings of the decoder of a
 format with no label, public and secret, equal to the bytes.
*/
void expect_random_chunkings_of(std::string_view text, std::span<std::uint8_t const> bytes,
                                std::string_view label, std::mt19937_64& generator, int chunkings) {
    auto decoder = codecs::decoder(formats::armor);
    test::expect_random_chunkings(decoder, test::characters_of(text), bytes, generator, chunkings);
    BOOST_TEST(decoder.label() == label);
    auto secret_decoder = codecs::decoder(formats::armor(label), codecs::secret_operation);
    test::expect_random_chunkings(secret_decoder, test::characters_of(text), bytes, generator,
                                  chunkings);
}

/**
 Every file of test/data/armor/ through every chunking, the secret streams over the first three;
 its lines ended by a carriage return and a line feed, and with no final line ending, through 16
 random chunkings.
*/
void every_file_through_every_chunking() {
    // NOLINTNEXTLINE(bugprone-random-generator-seed,cert-msc32-c,cert-msc51-cpp): a fixed seed
    std::mt19937_64 generator{20261130};
    std::vector<test::armor_vector> const vectors = test::read_armor_vectors();
    BOOST_TEST_EQ(vectors.size(), test::armor_files.size());
    for (std::size_t index = 0; index < vectors.size(); ++index) {
        test::armor_vector const& vector = vectors[index];
        expect_every_chunking_of(vector.text, vector.der, vector.file.label, index < 3);
        std::string const crlf = test::with_carriage_returns(vector.text);
        for (std::string_view const variant : {
                 std::string_view{crlf},
                 std::string_view{crlf}.substr(0, crlf.size() - 2),
                 std::string_view{vector.text}.substr(0, vector.text.size() - 1),
             }) {
            expect_random_chunkings_of(variant, vector.der, vector.file.label, generator, 16);
        }
    }
}

/**
 1000 random inputs of 0 to 96 bytes under a label of the grammar: the first 40 through every
 chunking, the others through 4 random chunkings, public and secret, each line ending in turn.
*/
void a_thousand_random_inputs() {
    // NOLINTNEXTLINE(bugprone-random-generator-seed,cert-msc32-c,cert-msc51-cpp): a fixed seed
    std::mt19937_64 generator{20261129};
    constexpr std::array<std::string_view, 4> labels{"PUBLIC KEY", "A", "x-y z", "PRIVATE KEY"};
    for (int iteration = 0; iteration < 1000; ++iteration) {
        std::vector<std::uint8_t> bytes(generator() % 97);
        for (std::uint8_t& byte : bytes) {
            byte = static_cast<std::uint8_t>(generator());
        }
        std::string_view const label = labels[generator() % labels.size()];
        std::string text = test::reference_armor_encode(label, bytes);
        bool const crlf = iteration % 3 == 1;
        if (crlf) {
            text = test::with_carriage_returns(text);
        }
        if (iteration % 5 == 2) {
            text.resize(text.size() - (crlf ? 2 : 1));
        }
        if (iteration < 40) {
            expect_every_chunking_of(text, bytes, label, iteration % 4 == 0);
            continue;
        }
        auto decoder = codecs::decoder(formats::armor);
        test::expect_random_chunkings(decoder, test::characters_of(text),
                                      std::span<std::uint8_t const>{bytes}, generator, 4);
        auto secret_decoder = codecs::decoder(formats::armor(label), codecs::secret_operation);
        test::expect_random_chunkings(secret_decoder, test::characters_of(text),
                                      std::span<std::uint8_t const>{bytes}, generator, 4);
        std::string const written = test::reference_armor_encode(label, bytes);
        auto encoder = codecs::encoder(formats::armor(label));
        test::expect_random_chunkings(encoder, std::span<std::uint8_t const>{bytes},
                                      std::string_view{written}, generator, 4);
        auto secret_encoder = codecs::encoder(formats::armor(label), codecs::secret_operation);
        test::expect_random_chunkings(secret_encoder, std::span<std::uint8_t const>{bytes},
                                      std::string_view{written}, generator, 4);
    }
}

/**
 Every chunking of `text` decodes in `format` as the one-shot form does: the same bytes, or the
 same error, reported after flush by the call that reads the end, which writes nothing (B44);
 public and, when `with_secret`, secret decoders alike.
*/
void expect_the_one_shot_verdict(formats::armor_t const& format, std::string_view text,
                                 bool with_secret = true) {
    test::expect_the_one_shot_verdict(format, text, with_secret, [](auto const& decoder) {
        BOOST_TEST(decoder.label().empty());
    });
}

/**
 `text` decodes in `format` as the one-shot form does, through the stream whole and one character
 at a time, into spans of one and of 1024: the same bytes, or the same error after flush, which the
 call that reports it writes nothing for (B44).
*/
void expect_the_one_shot_verdict_lightly(formats::armor_t const& format, std::string_view text) {
    auto const one_shot = codecs::decode(format, text);
    auto decoder = codecs::decoder(format);
    std::vector<std::span<char const>> const whole{test::characters_of(text)};
    std::vector<std::span<char const>> singles_storage;
    singles_storage.reserve(text.size());
    for (std::size_t index = 0; index < text.size(); ++index) {
        singles_storage.push_back(test::characters_of(text).subspan(index, 1));
    }
    std::vector<std::span<char const>> const& singles = singles_storage;
    for (std::vector<std::span<char const>> const* const chunks : {&whole, &singles}) {
        for (std::size_t const span_size : {std::size_t{1}, std::size_t{1024}}) {
            decoder.reset();
            auto const streamed = test::stream_whole(
                decoder, std::span<std::span<char const> const>{*chunks}, span_size);
            if (one_shot.has_value()) {
                BOOST_TEST(streamed.has_value() && streamed.value() == one_shot.value());
            } else {
                BOOST_TEST(!streamed.has_value() && streamed.error() == one_shot.error());
                decoder.reset();
                BOOST_TEST(test::error_after_flush(decoder,
                                                   std::span<std::span<char const> const>{*chunks},
                                                   span_size) == one_shot.error());
            }
        }
    }
}

/** The one-shot test's invalid texts, around `text`, an armor under "PUBLIC KEY". */
std::vector<std::string> invalid_texts_around(std::string const& text) {
    std::size_t const payload = text.find('\n') + 1;
    std::size_t const end_line = text.rfind("-----END");
    std::string bad_symbol = text;
    bad_symbol[payload + 5] = '*';
    std::string padding_inside = text;
    padding_inside[payload + 3] = '=';
    return {
        std::string{},
        text.substr(0, payload),
        text.substr(0, end_line),
        text.substr(payload),
        "Subject: CN=Atlantis\n" + text,
        text + "Subject: CN=Atlantis\n",
        text + "\n",
        text + text,
        text.substr(0, end_line) + "-----END PRIVATE KEY-----\n",
        text.substr(0, payload + 10) + "A" + text.substr(payload + 10),
        text.substr(0, payload + 10) + "\n" + text.substr(payload + 10),
        text.substr(0, payload + 10) + " " + text.substr(payload + 10),
        text.substr(0, payload) + "Proc-Type: 4,ENCRYPTED\n\n" + text.substr(payload),
        text.substr(0, end_line) + "\n" + text.substr(end_line),
        bad_symbol,
        padding_inside,
        std::string{"-----BEGIN A-----\nZh==\n-----END A-----\n"},
        std::string{"-----BEGIN A-----\nZm9vY\n-----END A-----\n"},
    };
}

/**
 The one-shot test's invalid texts give the one-shot form's error after flush, for every chunking;
 every byte value as a character at each place of a short text and inserted there, the one-shot
 form's bytes or error, whole and one character at a time, and for every chunking two values at
 each place.
*/
void invalid_texts_give_the_one_shot_error_after_flush() {
    std::vector<std::uint8_t> const bytes = test::random_bytes(100);
    std::string const text = test::reference_armor_encode("PUBLIC KEY", bytes);
    auto const format = formats::armor("PUBLIC KEY");
    for (std::string const& invalid : invalid_texts_around(text)) {
        expect_the_one_shot_verdict(format, invalid);
        expect_the_one_shot_verdict_lightly(formats::armor, invalid);
    }
    expect_the_one_shot_verdict(formats::armor("PRIVATE KEY"), text);
    std::string const base = test::reference_armor_encode("A B", std::span{bytes}.first(4));
    for (std::size_t place = 0; place <= base.size(); ++place) {
        for (unsigned value = 0; value < 256; ++value) {
            auto const character = static_cast<char>(static_cast<unsigned char>(value));
            std::string replaced = base;
            if (place == base.size()) {
                replaced.push_back(character);
            } else {
                replaced[place] = character;
            }
            expect_the_one_shot_verdict_lightly(formats::armor, replaced);
            std::string inserted = base;
            inserted.insert(place, 1, character);
            expect_the_one_shot_verdict_lightly(formats::armor("A B"), inserted);
            // Every chunking for two values at each place, public and secret.
            if (value % 128 == place % 128) {
                expect_the_one_shot_verdict(formats::armor, replaced);
            }
        }
    }
}

/**
 The spec's "Armor as a stream": a DER streamed through encoder(armor("PUBLIC KEY")) in chunks of 5
 bytes equals the one-shot armor, byte for byte, and the result streamed through decoder(armor)
 gives the DER and label() "PUBLIC KEY" after flush.
*/
void an_armor_as_a_stream() {
    auto const spki = test::read_armor_data("openssl-p256-spki.der");
    BOOST_TEST(spki.has_value());
    if (!spki) {
        return;
    }
    std::vector<std::uint8_t> const der{spki->begin(), spki->end()};
    std::vector<std::span<std::uint8_t const>> chunks;
    for (std::size_t position = 0; position < der.size(); position += 5) {
        chunks.push_back(
            std::span{der}.subspan(position, std::min<std::size_t>(5, der.size() - position)));
    }
    auto encoder = codecs::encoder(formats::armor("PUBLIC KEY"));
    auto const text =
        test::stream_whole(encoder, std::span<std::span<std::uint8_t const> const>{chunks}, 16);
    auto const one_shot = codecs::encode(formats::armor("PUBLIC KEY"), der);
    BOOST_TEST(text.has_value() && one_shot.has_value() &&
               std::string(text->begin(), text->end()) == one_shot.value());
    BOOST_TEST(one_shot.value() == test::read_armor_data("openssl-p256-spki.pem").value_or(""));
    auto decoder = codecs::decoder(formats::armor);
    std::vector<std::span<char const>> const whole{test::characters_of(one_shot.value())};
    auto const decoded =
        test::stream_whole(decoder, std::span<std::span<char const> const>{whole}, 7);
    BOOST_TEST(decoded.has_value() && decoded.value() == der);
    BOOST_TEST(decoder.label() == "PUBLIC KEY");
}

/**
 A configuration fault by the first call (B23): a label of 65 characters, or outside the grammar,
 is invalid_prefix from the decoder's first call, whatever it is, and every call after, also after
 reset.
*/
void a_configuration_fault_by_the_first_call() {
    std::string const label_65(65, 'A');
    std::string const text = test::reference_armor_encode("A", test::random_bytes(10));
    std::array<std::uint8_t, 8> span{};
    for (formats::armor_t const& faulty : {formats::armor(label_65), formats::armor("A--B")}) {
        auto decoder = codecs::decoder(faulty);
        BOOST_TEST(test::failed_with(decoder.receive(span), codecs::error::invalid_prefix));
        BOOST_TEST(test::failed_with(decoder.send(test::characters_of(text)),
                                     codecs::error::invalid_prefix));
        BOOST_TEST(test::failed_with(decoder.flush(), codecs::error::invalid_prefix));
        decoder.reset();
        BOOST_TEST(test::failed_with(decoder.flush(), codecs::error::invalid_prefix));
        BOOST_TEST(test::failed_with(decoder.transform(test::characters_of(text), span),
                                     codecs::error::invalid_prefix));
        BOOST_TEST_EQ(decoder.output_size(test::characters_of(text)), 0U);
        auto first_flush = codecs::decoder(faulty, codecs::secret_operation);
        BOOST_TEST(test::failed_with(first_flush.flush(), codecs::error::invalid_prefix));
    }
}

/**
 The encoder's configuration fault by its first call (B23), and the encoder of a format with no
 label, which has nothing to write: invalid_prefix from every call, also after reset.
*/
void an_encoders_configuration_fault_by_the_first_call() {
    std::string const label_65(65, 'A');
    std::array<char, 16> characters{};
    std::array<std::uint8_t, 2> const bytes{1, 2};
    for (auto encoder : {
             codecs::encoder(formats::armor(label_65)),
             codecs::encoder(formats::armor),
             codecs::encoder(formats::armor("A--B")),
         }) {
        BOOST_TEST(test::failed_with(encoder.send(bytes), codecs::error::invalid_prefix));
        BOOST_TEST(test::failed_with(encoder.receive(characters), codecs::error::invalid_prefix));
        BOOST_TEST(test::failed_with(encoder.flush(), codecs::error::invalid_prefix));
        encoder.reset();
        BOOST_TEST(test::failed_with(encoder.flush(), codecs::error::invalid_prefix));
        BOOST_TEST(
            test::failed_with(encoder.transform(bytes, characters), codecs::error::invalid_prefix));
        BOOST_TEST_EQ(encoder.output_size(bytes), 0U);
    }
    auto no_label = codecs::encoder(formats::armor, codecs::secret_operation);
    BOOST_TEST(test::failed_with(no_label.receive(characters), codecs::error::invalid_prefix));
    stream_encoder direct{formats::armor};
    BOOST_TEST(test::failed_with(direct.send(bytes), codecs::error::invalid_prefix));
}

/**
 The encoder's protocol: the BEGIN boundary is written with the first input, not before; a send
 while output is pending accepts nothing; a line feed every 64 characters; a finished encoder's
 send is {0, finished}.
*/
void the_encoders_protocol() {
    auto encoder = codecs::encoder(formats::armor("A"));
    std::array<char, 4> four{};
    BOOST_TEST(test::is_step(encoder.receive(four), 0, codecs::flow::needs_input));
    BOOST_TEST(test::is_step(encoder.send({}), 0, codecs::flow::needs_input));
    BOOST_TEST(test::is_step(encoder.receive(four), 0, codecs::flow::needs_input));
    std::vector<std::uint8_t> const bytes = test::random_bytes(50);
    BOOST_TEST(test::is_step(encoder.send(bytes), 50, codecs::flow::output_pending));
    BOOST_TEST(test::is_step(encoder.send(bytes), 0, codecs::flow::output_pending));
    BOOST_TEST(test::is_step(encoder.receive(four), 4, codecs::flow::output_pending));
    BOOST_TEST(std::string_view(four.data(), 4) == "----");
    std::array<char, 200> rest{};
    // The BEGIN line's 14 other characters and a line of 64, the 48 bytes of the line; its line
    // feed comes with what follows it, and the 49th and 50th bytes wait for a third or flush.
    auto const received = encoder.receive(rest);
    BOOST_TEST(test::is_step(received, 14 + 64, codecs::flow::needs_input));
    std::size_t const before_flush = received.has_value() ? received->count : 0;
    auto const flushed = encoder.flush();
    BOOST_TEST(flushed.has_value() && flushed.value() == codecs::flow::output_pending);
    auto const tail = encoder.receive(std::span{rest}.subspan(before_flush));
    BOOST_TEST(tail.has_value() && tail->flow == codecs::flow::finished);
    std::string const text = std::string(four.data(), 4) +
                             std::string(rest.data(), before_flush + (tail ? tail->count : 0));
    BOOST_TEST(text == codecs::encode(formats::armor("A"), bytes).value());
    BOOST_TEST(test::is_step(encoder.send(bytes), 0, codecs::flow::finished));
    BOOST_TEST(test::is_step(encoder.receive(rest), 0, codecs::flow::finished));
}

/**
 The decoder's protocol: nothing is delivered before 82 characters follow the BEGIN line (the
 window that holds the END boundary), then a byte as each group's place gives it; the label is
 empty before a successful flush; a send after flush accepts nothing; after an error every call
 returns it until reset.
*/
void the_decoders_protocol() {
    std::vector<std::uint8_t> const bytes = test::random_bytes(90);
    std::string const text = test::reference_armor_encode("A", bytes);
    std::size_t const payload = text.find('\n') + 1;
    auto decoder = codecs::decoder(formats::armor("A"));
    std::array<std::uint8_t, 128> span{};
    BOOST_TEST(test::is_step(decoder.send(test::characters_of(text).first(payload + 82)),
                             payload + 82, codecs::flow::output_pending));
    BOOST_TEST(test::is_step(decoder.receive(span), 0, codecs::flow::needs_input));
    BOOST_TEST(decoder.label().empty());
    BOOST_TEST(test::is_step(decoder.send(test::characters_of(text).subspan(payload + 82, 2)), 2,
                             codecs::flow::output_pending));
    // The first two characters of the payload leave the window: one byte, at the second.
    BOOST_TEST(test::is_step(decoder.receive(span), 1, codecs::flow::needs_input));
    BOOST_TEST_EQ(span[0], bytes[0]);
    BOOST_TEST(decoder.send(test::characters_of(text).subspan(payload + 84)).has_value());
    std::size_t delivered = 1 + test::receive_until_done(decoder, 3);
    auto const flushed = decoder.flush();
    BOOST_TEST(flushed.has_value() && flushed.value() == codecs::flow::output_pending);
    BOOST_TEST(decoder.label() == "A");
    delivered += test::receive_until_done(decoder, 5);
    BOOST_TEST_EQ(delivered, bytes.size());
    BOOST_TEST(test::is_step(decoder.send(test::characters_of("x")), 0, codecs::flow::finished));
    BOOST_TEST(test::is_step(decoder.receive(span), 0, codecs::flow::finished));

    decoder.reset();
    BOOST_TEST(decoder.label().empty());
    auto const extended = text + "x";
    BOOST_TEST(decoder.send(test::characters_of(extended)).has_value());
    BOOST_TEST(test::is_flow(decoder.flush(), codecs::flow::output_pending));
    span.fill(0x5a);
    BOOST_TEST(test::failed_with(decoder.receive(span), codecs::error::invalid_prefix));
    BOOST_TEST(std::ranges::all_of(span, [](std::uint8_t byte) { return byte == 0x5a; }));
    BOOST_TEST(
        test::failed_with(decoder.send(test::characters_of("x")), codecs::error::invalid_prefix));
    BOOST_TEST(test::failed_with(decoder.flush(), codecs::error::invalid_prefix));
    BOOST_TEST(decoder.label().empty());
    decoder.reset();
    std::vector<std::span<char const>> const whole{test::characters_of(text)};
    auto const again =
        test::stream_whole(decoder, std::span<std::span<char const> const>{whole}, 1);
    BOOST_TEST(again.has_value() && again.value() == bytes);
}

/**
 Review Focus 3: an encoder flushed with nothing sent writes the two boundary lines; a decoder
 flushed with nothing sent has no BEGIN line, invalid_prefix; the two boundary lines decode to no
 bytes, flush finishing at once; transform of empty spans gives the one-shot forms' errors.
*/
void empty_input() {
    std::string_view const empty_armor = "-----BEGIN A-----\n-----END A-----\n";
    auto encoder = codecs::encoder(formats::armor("A"));
    std::vector<std::span<std::uint8_t const>> const no_chunk;
    auto const encoded = test::stream_whole(encoder, no_chunk, 1);
    BOOST_TEST(encoded.has_value() && std::string(encoded->begin(), encoded->end()) == empty_armor);
    auto decoder = codecs::decoder(formats::armor("A"));
    BOOST_TEST(test::failed_with(decoder.flush(), codecs::error::invalid_prefix));
    BOOST_TEST(
        test::failed_with(encoder.transform(std::span<std::uint8_t const>{}, std::span<char>{}),
                          codecs::error::output_too_small));
    BOOST_TEST(
        test::failed_with(decoder.transform(std::span<char const>{}, std::span<std::uint8_t>{}),
                          codecs::error::invalid_prefix));
    decoder.reset();
    BOOST_TEST(decoder.send(test::characters_of(empty_armor)).has_value());
    BOOST_TEST(test::receive_until_done(decoder, 4) == 0);
    BOOST_TEST(test::is_flow(decoder.flush(), codecs::flow::finished));
    std::array<std::uint8_t, 1> one{};
    BOOST_TEST(test::is_step(decoder.receive(one), 0, codecs::flow::finished));
    BOOST_TEST(decoder.label() == "A");
}

/**
 Review Focus 5: a moved-from encoder and decoder, public and secret, convert an input from the
 start, and the moved-to one finishes what the source had begun.
*/
template <class Encoder, class Decoder>
void a_moved_from_stream_converts_from_the_start(Encoder encoder, Decoder decoder) {
    std::vector<std::uint8_t> const bytes = test::random_bytes(130);
    std::string const text = codecs::encode(formats::armor("A"), bytes).value();
    BOOST_TEST(encoder.send(bytes).has_value());
    std::array<char, 30> thirty{};
    BOOST_TEST(test::is_step(encoder.receive(thirty), 30, codecs::flow::output_pending));
    Encoder moved_encoder{std::move(encoder)};
    std::vector<std::span<std::uint8_t const>> const no_chunk;
    auto const rest = test::stream_whole(moved_encoder, no_chunk, 3);
    BOOST_TEST(rest.has_value() &&
               std::string(thirty.data(), 30) + std::string(rest->begin(), rest->end()) == text);
    std::vector<std::span<std::uint8_t const>> const whole{bytes};
    // NOLINTNEXTLINE(bugprone-use-after-move,hicpp-invalid-access-moved): Review Focus 5
    auto const again = test::stream_whole(encoder, whole, 7);
    BOOST_TEST(again.has_value() && std::string(again->begin(), again->end()) == text);

    std::array<std::uint8_t, 200> first{};
    BOOST_TEST(decoder.send(test::characters_of(text).first(150)).has_value());
    std::size_t const before = decoder.receive(first).value().count;
    Decoder moved_decoder{std::move(decoder)};
    std::vector<std::span<char const>> const tail{test::characters_of(text).subspan(150)};
    auto const decoded_rest = test::stream_whole(moved_decoder, tail, 4);
    BOOST_TEST(decoded_rest.has_value());
    if (decoded_rest) {
        std::vector<std::uint8_t> joined(first.begin(),
                                         first.begin() + static_cast<std::ptrdiff_t>(before));
        joined.insert(joined.end(), decoded_rest->begin(), decoded_rest->end());
        BOOST_TEST(joined == bytes);
    }
    BOOST_TEST(moved_decoder.label() == "A");
    std::vector<std::span<char const>> const whole_text{test::characters_of(text)};
    // NOLINTNEXTLINE(bugprone-use-after-move,hicpp-invalid-access-moved): Review Focus 5
    auto const decoded_again = test::stream_whole(decoder, whole_text, 3);
    BOOST_TEST(decoded_again.has_value() && *decoded_again == bytes);
}

/**
 A secret stream wipes its pending state (D21): the encoder's 3 bytes of a group and 4 characters,
 and the decoder's window and masks (84 bytes), base64's state (6 bytes) and its held and waiting
 bytes (2 each), in the source after a move, at reset and at destruction; a public stream wipes
 nothing.
*/
void a_secret_streams_state_is_wiped() {
    std::vector<std::uint8_t> const bytes = test::random_bytes(130);
    std::string const text = codecs::encode(formats::armor("A"), bytes).value();
    std::array<char, 90> characters{};
    std::optional<secret_stream_encoder> encoder;
    encoder.emplace(formats::armor("A"));
    BOOST_TEST(encoder->send(bytes).has_value());
    BOOST_TEST(encoder->receive(std::span{characters}.first(30)).has_value());
    test::clear_wipes();
    secret_stream_encoder moved_encoder{std::move(*encoder)};
    BOOST_TEST_EQ(test::wipes_in(*encoder, 3), 1U);
    BOOST_TEST_EQ(test::wipes_in(*encoder, 4), 1U);
    test::clear_wipes();
    moved_encoder.reset();
    BOOST_TEST_EQ(test::wipes_in(moved_encoder, 3), 1U);
    BOOST_TEST_EQ(test::wipes_in(moved_encoder, 4), 1U);
    BOOST_TEST_EQ(test::wipes_at_destruction(encoder, 4), 1U);

    std::optional<secret_stream_decoder> decoder;
    decoder.emplace(formats::armor("A"));
    BOOST_TEST(decoder->send(test::characters_of(text)).has_value());
    BOOST_TEST(decoder->flush().has_value());
    test::clear_wipes();
    secret_stream_decoder moved_decoder{std::move(*decoder)};
    BOOST_TEST_EQ(test::wipes_in(*decoder, 84), 1U);
    BOOST_TEST_EQ(test::wipes_in(*decoder, 6), 1U);
    BOOST_TEST_EQ(test::wipes_in(*decoder, 2), 2U);
    test::clear_wipes();
    moved_decoder.reset();
    BOOST_TEST_EQ(test::wipes_in(moved_decoder, 84), 1U);
    BOOST_TEST_EQ(test::wipes_in(moved_decoder, 6), 1U);
    BOOST_TEST_EQ(test::wipes_at_destruction(decoder, 84), 1U);
    // The verdict's copy of the reader is wiped too: the one-shot reading of the rest at flush.
    decoder.emplace(formats::armor("A"));
    BOOST_TEST(decoder->send(test::characters_of(text)).has_value());
    BOOST_TEST(decoder->flush().has_value());
    test::clear_wipes();
    std::array<std::uint8_t, 200> span{};
    BOOST_TEST(decoder->receive(span).has_value());
    BOOST_TEST_EQ(test::wipes.count, 2U);

    test::clear_wipes();
    {
        stream_encoder public_encoder{formats::armor("A")};
        BOOST_TEST(public_encoder.send(bytes).has_value());
        BOOST_TEST(public_encoder.receive(characters).has_value());
        public_encoder.reset();
        stream_decoder public_decoder{formats::armor("A")};
        BOOST_TEST(public_decoder.send(test::characters_of(text)).has_value());
        BOOST_TEST(public_decoder.flush().has_value());
        public_decoder.reset();
    }
    BOOST_TEST_EQ(test::wipes.count, 0U);
}

/**
 Every chunking of the decoder and the encoder of basic_armor<public_key_label>, public and secret,
 gives its one-shot form of `text`, `bytes` (the encoder when `text` is what it writes), and its
 decoder the type's label.
*/
void expect_every_chunking_of_the_type(std::string_view text, std::span<std::uint8_t const> bytes) {
    auto const one_shot = codecs::decode(public_key_armor{}, text);
    BOOST_TEST(one_shot.has_value() && std::ranges::equal(one_shot.value(), bytes));
    auto decoder = codecs::decoder(public_key_armor{});
    test::expect_every_chunking(decoder, test::characters_of(text), bytes);
    BOOST_TEST(decoder.label() == "PUBLIC KEY");
    auto secret_decoder = codecs::decoder(public_key_armor{}, codecs::secret_operation);
    test::expect_every_chunking(secret_decoder, test::characters_of(text), bytes);
    BOOST_TEST(secret_decoder.label() == "PUBLIC KEY");
    if (test::reference_armor_encode("PUBLIC KEY", bytes) != text) {
        return;
    }
    auto const written = codecs::encode(public_key_armor{}, bytes);
    BOOST_TEST(written.has_value() && written.value() == text);
    auto encoder = codecs::encoder(public_key_armor{});
    test::expect_every_chunking(encoder, bytes, text);
    auto secret_encoder = codecs::encoder(public_key_armor{}, codecs::secret_operation);
    test::expect_every_chunking(secret_encoder, bytes, text);
}

/**
 The armor whose label is in its type (D11) as a stream: every chunking of the encoder and decoder
 of basic_armor<public_key_label>, public and secret, equals its one-shot form on the files under
 "PUBLIC KEY" and on 40 random inputs, each line ending in turn.
*/
void the_type_through_every_chunking() {
    std::size_t public_keys = 0;
    for (test::armor_vector const& vector : test::read_armor_vectors()) {
        if (vector.file.label == "PUBLIC KEY") {
            expect_every_chunking_of_the_type(vector.text, vector.der);
            ++public_keys;
        }
    }
    BOOST_TEST_EQ(public_keys, 2U);
    // NOLINTNEXTLINE(bugprone-random-generator-seed,cert-msc32-c,cert-msc51-cpp): a fixed seed
    std::mt19937_64 generator{20261202};
    for (int iteration = 0; iteration < 40; ++iteration) {
        std::vector<std::uint8_t> bytes(generator() % 97);
        for (std::uint8_t& byte : bytes) {
            byte = static_cast<std::uint8_t>(generator());
        }
        std::string text = test::reference_armor_encode("PUBLIC KEY", bytes);
        bool const crlf = iteration % 3 == 1;
        if (crlf) {
            text = test::with_carriage_returns(text);
        }
        if (iteration % 5 == 2) {
            text.resize(text.size() - (crlf ? 2 : 1));
        }
        expect_every_chunking_of_the_type(text, bytes);
    }
}

/**
 The one-shot test's invalid texts and a text under another label give, through
 basic_armor<public_key_label>'s stream, the one-shot form's error after flush, for every chunking,
 its decoder giving no label.
*/
void the_types_invalid_texts_after_flush() {
    std::vector<std::uint8_t> const bytes = test::random_bytes(100);
    std::string const text = test::reference_armor_encode("PUBLIC KEY", bytes);
    auto const label_empty = [](auto const& decoder) { BOOST_TEST(decoder.label().empty()); };
    for (std::string const& invalid : invalid_texts_around(text)) {
        test::expect_the_one_shot_verdict(public_key_armor{}, invalid, true, label_empty);
    }
    std::string const other_label = test::reference_armor_encode("PRIVATE KEY", bytes);
    BOOST_TEST(codecs::decode(public_key_armor{}, other_label).error() ==
               codecs::error::invalid_prefix);
    test::expect_the_one_shot_verdict(public_key_armor{}, other_label, true, label_empty);
}

}  // namespace

int main() {
    every_file_through_every_chunking();
    a_thousand_random_inputs();
    invalid_texts_give_the_one_shot_error_after_flush();
    an_armor_as_a_stream();
    a_configuration_fault_by_the_first_call();
    an_encoders_configuration_fault_by_the_first_call();
    the_encoders_protocol();
    the_decoders_protocol();
    empty_input();
    a_moved_from_stream_converts_from_the_start(codecs::encoder(formats::armor("A")),
                                                codecs::decoder(formats::armor("A")));
    a_moved_from_stream_converts_from_the_start(
        codecs::encoder(formats::armor("A"), codecs::secret_operation),
        codecs::decoder(formats::armor("A"), codecs::secret_operation));
    a_secret_streams_state_is_wiped();
    the_type_through_every_chunking();
    the_types_invalid_texts_after_flush();
    return boost::report_errors();
}
