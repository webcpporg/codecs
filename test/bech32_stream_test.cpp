// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// bech32 and bech32m as streams (D20, owner decision 27): encoder(bech32("bc")) writes the
// human-readable part and the data as the input comes and the checksum at flush; decoder(bech32)
// holds the raw characters in place and delivers nothing before flush has verified the checksum,
// and gives the part it read by human_readable_part() after it. BIP-173's and BIP-350's valid
// strings, in bytes and in words, and 1000 random inputs, equal the one-shot forms for every
// chunking (support/chunkings.hpp) and output spans of one and 1024; every invalid string, and
// every byte value as a character at each place of a text, gives the one-shot form's error after
// flush, writing nothing (B44); the encoder's own faults (a word above 31, a text past the
// maximum) after flush too. The spec's scenarios "The stream decoder holds until the checksum",
// "A Lightning invoice through a larger instance" (its stream), "A configuration fault wins" (by
// the stream's first call, also after reset) and the hold of a capacity (B47); empty input (Review
// Focus 3); a moved-from stream converts from the start (Review Focus 5); a secret stream wipes
// its pending state and its hold, as secure's wipe seam records it.

#include "support/wipe_recorder.hpp"

#include "bech32_vectors.hpp"
#include "support/bech32_reference.hpp"
#include "support/chunkings.hpp"
#include "support/samples.hpp"

#include <webcpp/codecs.hpp>
#include <webcpp/codecs/bech32.hpp>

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

using lightning_t = formats::basic_bech32<formats::bech32_variant::bech32, 2048>;
using long_t = formats::basic_bech32<formats::bech32_variant::bech32, 1023>;
using bech32_encoder = decltype(codecs::encoder(formats::bech32));
using bech32_decoder = decltype(codecs::decoder(formats::bech32));
using held_decoder = decltype(codecs::decoder(long_t{}, codecs::capacity<128>));
using stream_encoder = codecs::stream_codec<formats::bech32_t>::encoder<codecs::stream_options{}>;
using stream_decoder = codecs::stream_codec<formats::bech32_t>::decoder<codecs::stream_options{}>;
using secret_stream_encoder =
    codecs::stream_codec<formats::bech32_t>::encoder<codecs::stream_options{.secret = true}>;
using secret_stream_decoder =
    codecs::stream_codec<formats::bech32_t>::decoder<codecs::stream_options{.secret = true}>;

// bech32 streams natively: one-shot and stream transformers, constant time as its codec is.
static_assert(codecs::one_shot_transformer<bech32_encoder>);
static_assert(codecs::stream_transformer<bech32_encoder>);
static_assert(codecs::stream_transformer<bech32_decoder>);
static_assert(codecs::stream_transformer<decltype(codecs::decoder(formats::bech32m.words()))>);
static_assert(std::is_same_v<bech32_encoder::input_type, std::uint8_t>);
static_assert(std::is_same_v<bech32_decoder::output_type, std::uint8_t>);
static_assert(codecs::is_constant_time_v<bech32_encoder>);
static_assert(codecs::is_constant_time_v<bech32_decoder>);
static_assert(bech32_encoder::max_output_size(32) == 90);
static_assert(bech32_decoder::max_output_size(90) == 51);
// The decoder holds its input (B47): the format's maximum by default, a capacity's otherwise,
// never more than the maximum, and it gives the part it read.
static_assert(stream_decoder::holds);
static_assert(stream_decoder::hold_size == 90);
static_assert(codecs::stream_codec<lightning_t>::decoder<codecs::stream_options{}>::hold_size ==
              2048);
static_assert(held_decoder::max_output_size(1023) == 634);
static_assert(
    codecs::stream_codec<long_t>::decoder<codecs::stream_options{.capacity = 128}>::hold_size ==
    128);
static_assert(std::is_same_v<decltype(std::declval<bech32_decoder const&>().human_readable_part()),
                             std::string_view>);
static_assert(noexcept(std::declval<bech32_decoder const&>().human_readable_part()));
// A public stream is copyable and trivially destructible, a secret one move-only and wiping.
static_assert(std::is_trivially_destructible_v<stream_encoder>);
static_assert(std::is_trivially_destructible_v<stream_decoder>);
static_assert(std::is_copy_constructible_v<stream_decoder>);
static_assert(!std::is_trivially_destructible_v<secret_stream_encoder>);
static_assert(!std::is_trivially_destructible_v<secret_stream_decoder>);
static_assert(!std::is_copy_constructible_v<secret_stream_encoder>);
static_assert(!std::is_copy_constructible_v<secret_stream_decoder>);
static_assert(std::is_nothrow_move_constructible_v<secret_stream_decoder>);
static_assert(std::is_nothrow_move_assignable_v<secret_stream_encoder>);

/** Whether `actual` is a step of `count` elements and `flow`. */
bool is_step(codecs::result<codecs::step> const& actual, std::size_t count, codecs::flow flow) {
    return actual.has_value() && actual->count == count && actual->flow == flow;
}

/** Whether `actual` failed with `expected`. */
template <class Result>
bool failed_with(Result const& actual, codecs::error expected) {
    return !actual.has_value() && actual.error() == expected;
}

/**
 A valid `text` through every chunking of `format`'s decoder, and of the secret one when
 `with_secret`, equal to the one-shot decode; its data through every chunking of the encoder of
 the part read, and of the secret one likewise, equal to the text in small letters; the part read
 given by human_readable_part() after the last flush.
*/
template <class Format>
void expect_every_chunking_of(Format const& format, std::string_view text,
                              bool with_secret = true) {
    auto const data = codecs::decode(format, text);
    if (!BOOST_TEST(data.has_value())) {
        std::printf("not decoded: %.*s\n", static_cast<int>(text.size()), text.data());
        return;
    }
    auto const parts = codecs::decode<typename Format::parts_type>(format, text);
    auto decoder = codecs::decoder(format);
    test::expect_every_chunking(decoder, test::characters_of(text), data.value());
    BOOST_TEST(decoder.human_readable_part() == parts->human_readable_part.view());
    auto const configured = format(parts->human_readable_part.view());
    std::string const lowered = test::ascii_lower(text);
    auto encoder = codecs::encoder(configured);
    test::expect_every_chunking(encoder, std::span<std::uint8_t const>{data.value()},
                                std::string_view{lowered});
    if (!with_secret) {
        return;
    }
    auto secret_decoder = codecs::decoder(format, codecs::secret_operation);
    test::expect_every_chunking(secret_decoder, test::characters_of(text), data.value());
    auto secret_encoder = codecs::encoder(configured, codecs::secret_operation);
    test::expect_every_chunking(secret_encoder, std::span<std::uint8_t const>{data.value()},
                                std::string_view{lowered});
}

/**
 Every chunking of `text` decodes as the one-shot form does: the same data, or the same error,
 reported after flush by the call that reads the end, which writes nothing (B44); public and,
 when `with_secret`, secret decoders alike.
*/
template <class Format>
void expect_the_one_shot_verdict(Format const& format, std::string_view text,
                                 bool with_secret = true) {
    auto const one_shot = codecs::decode(format, text);
    auto decoder = codecs::decoder(format);
    if (one_shot.has_value()) {
        test::expect_every_chunking(decoder, test::characters_of(text), one_shot.value());
        return;
    }
    auto secret_decoder = codecs::decoder(format, codecs::secret_operation);
    test::for_each_chunking(
        test::characters_of(text), [&](std::span<std::span<char const> const> chunks) {
            for (std::size_t const span_size : {std::size_t{1}, std::size_t{1024}}) {
                decoder.reset();
                BOOST_TEST(test::error_after_flush(decoder, chunks, span_size) == one_shot.error());
                BOOST_TEST(decoder.human_readable_part().empty());
                decoder.reset();
                auto const streamed = test::stream_whole(decoder, chunks, span_size);
                BOOST_TEST(!streamed.has_value() && streamed.error() == one_shot.error());
                if (with_secret) {
                    secret_decoder.reset();
                    BOOST_TEST(test::error_after_flush(secret_decoder, chunks, span_size) ==
                               one_shot.error());
                }
            }
        });
}

/**
 BIP-173's and BIP-350's valid strings, in their variant, over bytes where they regroup and over
 words always, through every chunking of the decoder and the encoder.
*/
void every_valid_string_through_every_chunking() {
    // The secret streams run the same arithmetic: they take the words, the public ones both modes.
    for (test::valid_string const& entry : test::bip173_valid_strings) {
        if (!entry.bytes_fault) {
            expect_every_chunking_of(formats::bech32, entry.text, false);
        }
        expect_every_chunking_of(formats::bech32.words(), entry.text);
    }
    for (test::valid_string const& entry : test::bip350_valid_strings) {
        if (!entry.bytes_fault) {
            expect_every_chunking_of(formats::bech32m, entry.text, false);
        } else {
            expect_the_one_shot_verdict(formats::bech32m, entry.text);
        }
        expect_every_chunking_of(formats::bech32m.words(), entry.text);
    }
    // The segwit addresses, in words mode: version 0 in bech32, the others in bech32m.
    for (test::segwit_address const& entry : test::bip350_segwit_addresses) {
        if (entry.script.starts_with("00")) {
            expect_every_chunking_of(formats::bech32.words(), entry.address, false);
        } else {
            expect_every_chunking_of(formats::bech32m.words(), entry.address, false);
        }
    }
}

/**
 1000 random inputs: a part of 1 to 4 characters of 33 to 126 and 0 to 8 bytes, or words, in
 either variant, encoded and decoded through every chunking, equal to the one-shot forms; one in
 eight through the secret streams too.
*/
void a_thousand_random_inputs() {
    // NOLINTNEXTLINE(bugprone-random-generator-seed,cert-msc32-c,cert-msc51-cpp): a fixed seed
    std::mt19937_64 generator{20261127};
    for (int iteration = 0; iteration < 1000; ++iteration) {
        std::string part;
        for (std::size_t size = 1 + (generator() % 4); size > 0; --size) {
            part.push_back(static_cast<char>(33 + (generator() % 94)));
        }
        bool const words = iteration % 4 >= 2;
        std::vector<std::uint8_t> data(generator() % 9);
        for (std::uint8_t& element : data) {
            element = static_cast<std::uint8_t>(generator() & (words ? 31U : 255U));
        }
        bool const with_secret = iteration % 32 < 4;
        switch (iteration % 4) {
            case 0:
                expect_every_chunking_of(formats::bech32,
                                         test::reference_bech32_encode(part, data, false, false),
                                         with_secret);
                break;
            case 1:
                expect_every_chunking_of(formats::bech32m,
                                         test::reference_bech32_encode(part, data, true, false),
                                         with_secret);
                break;
            case 2:
                expect_every_chunking_of(formats::bech32.words(),
                                         test::reference_bech32_encode(part, data, false, true),
                                         with_secret);
                break;
            default:
                expect_every_chunking_of(formats::bech32m.words(),
                                         test::reference_bech32_encode(part, data, true, true),
                                         with_secret);
                break;
        }
    }
}

/**
 Every invalid string of the BIPs' lists, in both modes, and each byte value as a character at
 each place of a short text and appended to it, give the one-shot form's error after flush, for
 every chunking.
*/
void invalid_texts_give_the_one_shot_error_after_flush() {
    for (test::invalid_string const& entry : test::bip173_invalid_strings) {
        expect_the_one_shot_verdict(formats::bech32, entry.text);
        expect_the_one_shot_verdict(formats::bech32.words(), entry.text);
    }
    for (test::invalid_string const& entry : test::bip350_invalid_strings) {
        expect_the_one_shot_verdict(formats::bech32m, entry.text);
        expect_the_one_shot_verdict(formats::bech32m.words(), entry.text);
    }
    std::string_view const base = "a12uel5l";
    for (std::size_t place = 0; place <= base.size(); ++place) {
        for (unsigned value = 0; value < 256; ++value) {
            auto const character = static_cast<char>(static_cast<unsigned char>(value));
            std::string text{base};
            if (place == base.size()) {
                text.push_back(character);
            } else {
                text[place] = character;
            }
            // The secret decoder runs the same verdict: one value in sixteen is enough for it.
            expect_the_one_shot_verdict(formats::bech32, text, value % 16 == 0);
        }
    }
    // A part other than the format's, and a mixed case.
    expect_the_one_shot_verdict(formats::bech32("b"), "a12uel5l");
    expect_the_one_shot_verdict(formats::bech32, "A12uel5l");
}

/**
 Sends `text` to `decoder` one character at a time, receiving after each, and checks that each
 send takes its character and each receive delivers nothing, writing nothing.
*/
template <class Decoder>
void send_one_at_a_time(Decoder& decoder, std::string_view text) {
    std::array<std::uint8_t, 64> span{};
    span.fill(0x5a);
    std::size_t delivered = 0;
    for (char const character : text) {
        std::array<char, 1> const one{character};
        BOOST_TEST(is_step(decoder.send(one), 1, codecs::flow::needs_input));
        auto const received = decoder.receive(span);
        BOOST_TEST(is_step(received, 0, codecs::flow::needs_input));
        delivered += received.has_value() ? received->count : 0;
    }
    BOOST_TEST_EQ(delivered, 0U);
    BOOST_TEST(std::ranges::all_of(span, [](std::uint8_t byte) { return byte == 0x5a; }));
}

/**
 The spec's "The stream decoder holds until the checksum": a valid text sent to
 decoder(bech32("bc")) one character at a time, receiving after each, gives zero bytes before
 flush and the data after it; with its last character changed, checksum_mismatch, with no byte
 ever delivered.
*/
void the_decoder_holds_until_the_checksum() {
    std::array<std::uint8_t, 32> const digest = test::digest_bytes();
    std::span<std::uint8_t const, 20> const digest_prefix = std::span{digest}.first<20>();
    auto const encoded = codecs::encode(formats::bech32("bc"), digest_prefix);
    std::string_view const address = encoded.value().view();
    auto const expected = codecs::decode(formats::bech32("bc"), address);
    BOOST_TEST(expected.has_value());
    auto decoder = codecs::decoder(formats::bech32("bc"));
    send_one_at_a_time(decoder, address);
    BOOST_TEST(decoder.human_readable_part().empty());
    auto const flushed = decoder.flush();
    BOOST_TEST(flushed.has_value() && flushed.value() == codecs::flow::output_pending);
    BOOST_TEST(decoder.human_readable_part() == "bc");
    std::array<std::uint8_t, 64> data{};
    auto const received = decoder.receive(data);
    BOOST_TEST(is_step(received, expected->size(), codecs::flow::finished));
    BOOST_TEST(std::ranges::equal(std::span{data}.first(expected->size()), expected.value()));

    std::string changed{address};
    changed.back() = changed.back() == 'q' ? 'p' : 'q';
    decoder.reset();
    send_one_at_a_time(decoder, changed);
    BOOST_TEST(failed_with(decoder.flush(), codecs::error::checksum_mismatch));
    data.fill(0x5a);
    BOOST_TEST(failed_with(decoder.receive(data), codecs::error::checksum_mismatch));
    BOOST_TEST(std::ranges::all_of(data, [](std::uint8_t byte) { return byte == 0x5a; }));
    BOOST_TEST(decoder.human_readable_part().empty());
    // A send after flush accepts nothing; after the error it returns it.
    BOOST_TEST(
        failed_with(decoder.send(test::characters_of("q")), codecs::error::checksum_mismatch));
    decoder.reset();
    BOOST_TEST(decoder.send(test::characters_of(address)).has_value());
    BOOST_TEST(decoder.flush().has_value());
    BOOST_TEST(is_step(decoder.send(test::characters_of("q")), 0, codecs::flow::output_pending));
}

/**
 The spec's "A Lightning invoice through a larger instance", its stream: BOLT 11's first invoice
 through decoder(basic_bech32<bech32, 2048>("lnbc").words()) gives the one-shot words, for spans
 of one and more; through decoder(bech32("lnbc").words()), input_too_long at flush, nothing ever
 delivered.
*/
void a_lightning_invoice_through_a_stream() {
    std::string_view const invoice = test::bolt11_donation_invoice;
    auto const lightning = lightning_t{}("lnbc").words();
    auto const words = codecs::decode(lightning, invoice).value();
    auto decoder = codecs::decoder(lightning);
    std::vector<std::span<char const>> const whole{test::characters_of(invoice)};
    for (std::size_t const span_size : {std::size_t{1}, std::size_t{7}, std::size_t{1024}}) {
        decoder.reset();
        auto const streamed = test::stream_whole(decoder, whole, span_size);
        BOOST_TEST(streamed.has_value() && streamed.value() == words);
        BOOST_TEST(decoder.human_readable_part() == "lnbc");
    }
    std::uint64_t timestamp = 0;
    for (std::size_t index = 0; index < 7; ++index) {
        timestamp = (timestamp * 32) + words[index];
    }
    BOOST_TEST_EQ(timestamp, test::bolt11_donation_timestamp);
    auto encoder = codecs::encoder(lightning);
    test::expect_every_chunking(encoder, std::span<std::uint8_t const>{words}, invoice);

    auto short_decoder = codecs::decoder(formats::bech32("lnbc").words());
    std::array<std::uint8_t, 64> span{};
    std::size_t delivered = 0;
    for (std::size_t position = 0; position < invoice.size(); position += 16) {
        auto const sent = short_decoder.send(test::characters_of(invoice.substr(position, 16)));
        BOOST_TEST(sent.has_value());
        auto const received = short_decoder.receive(span);
        BOOST_TEST(received.has_value());
        delivered += received ? received->count : 0;
    }
    BOOST_TEST(failed_with(short_decoder.flush(), codecs::error::input_too_long));
    BOOST_TEST(failed_with(short_decoder.receive(span), codecs::error::input_too_long));
    BOOST_TEST_EQ(delivered, 0U);
}

/**
 The hold of a capacity (B47): decoder(basic_bech32<bech32, 1023>("lnbc"), capacity<128>) holds
 128 characters: a text of 128 (73 bytes) decodes as the one-shot form does, one of 130 (74
 bytes) and one of 300 (289 words), which the format's own maximum takes, are input_too_long at
 flush.
*/
void the_hold_of_a_capacity() {
    auto const format = long_t{}("lnbc");
    std::string const fits =
        test::reference_bech32_encode("lnbc", test::random_bytes(73), false, false);
    BOOST_TEST_EQ(fits.size(), 128U);
    std::string const just_past =
        test::reference_bech32_encode("lnbc", test::random_bytes(74), false, false);
    BOOST_TEST_EQ(just_past.size(), 130U);
    std::vector<std::uint8_t> const words(289, 17);
    std::string const long_text = test::reference_bech32_encode("lnbc", words, false, true);
    BOOST_TEST_EQ(long_text.size(), 300U);
    BOOST_TEST(codecs::decode(format.words(), long_text).has_value());
    BOOST_TEST(codecs::decode(format, just_past).has_value());
    auto decoder = codecs::decoder(format, codecs::capacity<128>);
    std::vector<std::span<char const>> chunks{test::characters_of(fits)};
    auto const streamed = test::stream_whole(decoder, chunks, 50);
    BOOST_TEST(streamed.has_value() && streamed.value() == codecs::decode(format, fits).value());
    for (std::string const* const text : {&just_past, &long_text}) {
        decoder.reset();
        BOOST_TEST(is_step(decoder.send(test::characters_of(*text)), text->size(),
                           codecs::flow::needs_input));
        BOOST_TEST(failed_with(decoder.flush(), codecs::error::input_too_long));
    }
    auto secret_held = codecs::decoder(format, codecs::secret_operation, codecs::capacity<128>);
    BOOST_TEST(secret_held.send(test::characters_of(long_text)).has_value());
    BOOST_TEST(failed_with(secret_held.flush(), codecs::error::input_too_long));
    auto other_order = codecs::decoder(format, codecs::capacity<128>, codecs::secret_operation);
    auto const streamed_secret = test::stream_whole(other_order, chunks, 1);
    BOOST_TEST(streamed_secret.has_value() && streamed_secret.value() == streamed.value());
}

/**
 The spec's "A configuration fault wins", as streams: a text with an invalid character and a bad
 checksum, with a format whose part is 84 characters, is invalid_prefix from the decoder's first
 call, whatever it is, and every call after, also after reset; the same for the encoder, and for
 an encoder with no part at all, which has nothing to write.
*/
void a_configuration_fault_by_the_first_call() {
    std::string const part_84(84, 'a');
    auto const overflowed = formats::bech32(part_84);
    std::array<std::uint8_t, 8> span{};
    std::array<char, 16> characters{};
    auto decoder = codecs::decoder(overflowed);
    BOOST_TEST(failed_with(decoder.receive(span), codecs::error::invalid_prefix));
    BOOST_TEST(
        failed_with(decoder.send(test::characters_of("x1b4n0q5v")), codecs::error::invalid_prefix));
    BOOST_TEST(failed_with(decoder.flush(), codecs::error::invalid_prefix));
    decoder.reset();
    BOOST_TEST(failed_with(decoder.flush(), codecs::error::invalid_prefix));
    BOOST_TEST(failed_with(decoder.transform(test::characters_of("x1b4n0q5v"), span),
                           codecs::error::invalid_prefix));
    BOOST_TEST_EQ(decoder.output_size(test::characters_of("a12uel5l")), 0U);
    auto first_flush = codecs::decoder(overflowed, codecs::secret_operation);
    BOOST_TEST(failed_with(first_flush.flush(), codecs::error::invalid_prefix));

    std::array<std::uint8_t, 2> const bytes{1, 2};
    for (auto encoder : {codecs::encoder(overflowed), codecs::encoder(formats::bech32)}) {
        BOOST_TEST(failed_with(encoder.send(bytes), codecs::error::invalid_prefix));
        BOOST_TEST(failed_with(encoder.receive(characters), codecs::error::invalid_prefix));
        BOOST_TEST(failed_with(encoder.flush(), codecs::error::invalid_prefix));
        encoder.reset();
        BOOST_TEST(failed_with(encoder.flush(), codecs::error::invalid_prefix));
        BOOST_TEST(
            failed_with(encoder.transform(bytes, characters), codecs::error::invalid_prefix));
        BOOST_TEST_EQ(encoder.output_size(bytes), 0U);
    }
    auto no_part = codecs::encoder(formats::bech32m.words(), codecs::secret_operation);
    BOOST_TEST(failed_with(no_part.receive(characters), codecs::error::invalid_prefix));
}

/**
 The encoder's own faults, after flush, by the call that reaches the end, which writes nothing
 (B44): a word above 31 is invalid_character, a text past the maximum input_too_long, for every
 chunking; the one-shot form's errors.
*/
void the_encoders_faults_after_flush() {
    std::vector<std::uint8_t> words(20, 7);
    words[13] = 32;
    std::vector<std::uint8_t> const long_bytes = test::random_bytes(60);
    auto const format = formats::bech32("bc");
    BOOST_TEST(codecs::encode(format.words(), words).error() == codecs::error::invalid_character);
    BOOST_TEST(codecs::encode(format, long_bytes).error() == codecs::error::input_too_long);
    auto words_encoder = codecs::encoder(format.words());
    auto bytes_encoder = codecs::encoder(format, codecs::secret_operation);
    for (std::size_t const span_size : {std::size_t{1}, std::size_t{1024}}) {
        test::for_each_chunking(
            std::span<std::uint8_t const>{words},
            [&](std::span<std::span<std::uint8_t const> const> chunks) {
                words_encoder.reset();
                BOOST_TEST(test::error_after_flush(words_encoder, chunks, span_size) ==
                           codecs::error::invalid_character);
            });
        test::for_each_chunking(
            std::span<std::uint8_t const>{long_bytes},
            [&](std::span<std::span<std::uint8_t const> const> chunks) {
                bytes_encoder.reset();
                BOOST_TEST(test::error_after_flush(bytes_encoder, chunks, span_size) ==
                           codecs::error::input_too_long);
            });
    }
    // After the error, every call returns it until reset, which converts a valid input.
    BOOST_TEST(failed_with(bytes_encoder.send(long_bytes), codecs::error::input_too_long));
    BOOST_TEST(failed_with(bytes_encoder.flush(), codecs::error::input_too_long));
    bytes_encoder.reset();
    std::vector<std::span<std::uint8_t const>> const short_input{
        std::span<std::uint8_t const>{long_bytes}.first(32),
    };
    auto const again = test::stream_whole(bytes_encoder, short_input, 5);
    auto const short_text = codecs::encode(format, std::span{long_bytes}.first(32));
    BOOST_TEST(again.has_value() &&
               std::string(again->begin(), again->end()) == short_text.value());
}

/**
 The encoder's protocol: the part is written with the first input, not before; a send while
 output is pending accepts nothing; a finished encoder's send is {0, finished}.
*/
void the_encoders_protocol() {
    auto encoder = codecs::encoder(formats::bech32("bc"));
    std::array<char, 4> four{};
    BOOST_TEST(is_step(encoder.receive(four), 0, codecs::flow::needs_input));
    BOOST_TEST(is_step(encoder.send({}), 0, codecs::flow::needs_input));
    std::array<std::uint8_t, 10> const bytes{1, 2, 3, 4, 5, 6, 7, 8, 9, 10};
    BOOST_TEST(is_step(encoder.send(bytes), 10, codecs::flow::output_pending));
    BOOST_TEST(is_step(encoder.send(bytes), 0, codecs::flow::output_pending));
    BOOST_TEST(is_step(encoder.receive(four), 4, codecs::flow::output_pending));
    BOOST_TEST(std::string_view(four.data(), 4).starts_with("bc1"));
    std::array<char, 64> rest{};
    BOOST_TEST(is_step(encoder.receive(rest), 15, codecs::flow::needs_input));
    auto const flushed = encoder.flush();
    BOOST_TEST(flushed.has_value() && flushed.value() == codecs::flow::output_pending);
    BOOST_TEST(is_step(encoder.receive(std::span{rest}.subspan(15)), 6, codecs::flow::finished));
    std::string const text = std::string(four.data(), 4) + std::string(rest.data(), 21);
    auto const one_shot = codecs::encode(formats::bech32("bc"), bytes);
    BOOST_TEST(text == one_shot.value().view());
    BOOST_TEST(is_step(encoder.send(bytes), 0, codecs::flow::finished));
    BOOST_TEST(is_step(encoder.receive(rest), 0, codecs::flow::finished));
}

/**
 Review Focus 3: an encoder flushed with nothing sent writes the part, `1` and the checksum; a
 decoder flushed with nothing sent has no part, invalid_prefix; transform of empty spans gives the
 one-shot forms' errors, an output too small for the part and the checksum, and no part.
*/
void empty_input() {
    auto encoder = codecs::encoder(formats::bech32("bc"));
    std::vector<std::span<std::uint8_t const>> const no_chunk;
    auto const encoded = test::stream_whole(encoder, no_chunk, 1);
    BOOST_TEST(encoded.has_value() && std::string(encoded->begin(), encoded->end()) ==
                                          test::reference_bech32_encode("bc", {}, false, false));
    auto decoder = codecs::decoder(formats::bech32("bc"));
    BOOST_TEST(failed_with(decoder.flush(), codecs::error::invalid_prefix));
    BOOST_TEST(failed_with(encoder.transform(std::span<std::uint8_t const>{}, std::span<char>{}),
                           codecs::error::output_too_small));
    BOOST_TEST(failed_with(decoder.transform(std::span<char const>{}, std::span<std::uint8_t>{}),
                           codecs::error::invalid_prefix));
    // The text of no data decodes to no data: flush finishes at once.
    std::string const empty_text = test::reference_bech32_encode("bc", {}, false, false);
    decoder.reset();
    BOOST_TEST(decoder.send(test::characters_of(empty_text)).has_value());
    auto const flushed = decoder.flush();
    BOOST_TEST(flushed.has_value() && flushed.value() == codecs::flow::finished);
    std::array<std::uint8_t, 1> one{};
    BOOST_TEST(is_step(decoder.receive(one), 0, codecs::flow::finished));
    BOOST_TEST(decoder.human_readable_part() == "bc");
}

/**
 Review Focus 5: a moved-from encoder and decoder, public and secret, convert an input from the
 start, and the moved-to one finishes what the source had begun.
*/
template <class Encoder, class Decoder>
void a_moved_from_stream_converts_from_the_start(Encoder encoder, Decoder decoder) {
    std::vector<std::uint8_t> const bytes = test::random_bytes(31);
    std::string const text = codecs::encode(formats::bech32("bc"), bytes).value();
    BOOST_TEST(encoder.send(bytes).has_value());
    std::array<char, 5> five{};
    BOOST_TEST(is_step(encoder.receive(five), 5, codecs::flow::output_pending));
    Encoder moved_encoder{std::move(encoder)};
    std::vector<std::span<std::uint8_t const>> const no_chunk;
    auto const rest = test::stream_whole(moved_encoder, no_chunk, 3);
    BOOST_TEST(rest.has_value() &&
               std::string(five.data(), 5) + std::string(rest->begin(), rest->end()) == text);
    std::vector<std::span<std::uint8_t const>> const whole{bytes};
    // NOLINTNEXTLINE(bugprone-use-after-move,hicpp-invalid-access-moved): Review Focus 5
    auto const again = test::stream_whole(encoder, whole, 7);
    BOOST_TEST(again.has_value() && std::string(again->begin(), again->end()) == text);

    BOOST_TEST(decoder.send(test::characters_of(text).first(20)).has_value());
    Decoder moved_decoder{std::move(decoder)};
    std::vector<std::span<char const>> const tail{test::characters_of(text).subspan(20)};
    auto const decoded_rest = test::stream_whole(moved_decoder, tail, 4);
    BOOST_TEST(decoded_rest.has_value() && *decoded_rest == bytes);
    BOOST_TEST(moved_decoder.human_readable_part() == "bc");
    std::vector<std::span<char const>> const whole_text{test::characters_of(text)};
    // NOLINTNEXTLINE(bugprone-use-after-move,hicpp-invalid-access-moved): Review Focus 5
    auto const decoded_again = test::stream_whole(decoder, whole_text, 3);
    BOOST_TEST(decoded_again.has_value() && *decoded_again == bytes);
}

/**
 A secret stream wipes its pending state (D21): the encoder's 12 bytes of bits, checksum and mask,
 and the decoder's hold of 90 characters, in the source after a move, at reset and at destruction;
 a public stream wipes nothing.
*/
void a_secret_streams_state_is_wiped() {
    std::vector<std::uint8_t> const bytes = test::random_bytes(31);
    std::string const text = codecs::encode(formats::bech32("bc"), bytes).value();
    std::array<char, 90> characters{};
    std::optional<secret_stream_encoder> encoder;
    encoder.emplace(formats::bech32("bc"));
    BOOST_TEST(encoder->send(bytes).has_value());
    BOOST_TEST(encoder->receive(std::span{characters}.first(10)).has_value());
    test::clear_wipes();
    secret_stream_encoder moved_encoder{std::move(*encoder)};
    BOOST_TEST_EQ(test::wipes_in(*encoder, 12), 1U);
    test::clear_wipes();
    moved_encoder.reset();
    BOOST_TEST_EQ(test::wipes_in(moved_encoder, 12), 1U);
    BOOST_TEST_EQ(test::wipes_at_destruction(encoder, 12), 1U);

    std::optional<secret_stream_decoder> decoder;
    decoder.emplace(formats::bech32("bc"));
    BOOST_TEST(decoder->send(test::characters_of(text)).has_value());
    BOOST_TEST(decoder->flush().has_value());
    test::clear_wipes();
    secret_stream_decoder moved_decoder{std::move(*decoder)};
    BOOST_TEST_EQ(test::wipes_in(*decoder, 90), 1U);
    BOOST_TEST(moved_decoder.human_readable_part() == "bc");
    test::clear_wipes();
    moved_decoder.reset();
    BOOST_TEST_EQ(test::wipes_in(moved_decoder, 90), 1U);
    BOOST_TEST_EQ(test::wipes_at_destruction(decoder, 90), 1U);

    test::clear_wipes();
    {
        stream_encoder public_encoder{formats::bech32("bc")};
        BOOST_TEST(public_encoder.send(bytes).has_value());
        BOOST_TEST(public_encoder.receive(characters).has_value());
        public_encoder.reset();
        stream_decoder public_decoder{formats::bech32("bc")};
        BOOST_TEST(public_decoder.send(test::characters_of(text)).has_value());
        BOOST_TEST(public_decoder.flush().has_value());
        public_decoder.reset();
    }
    BOOST_TEST_EQ(test::wipes.count, 0U);
}

}  // namespace

int main() {
    every_valid_string_through_every_chunking();
    a_thousand_random_inputs();
    invalid_texts_give_the_one_shot_error_after_flush();
    the_decoder_holds_until_the_checksum();
    a_lightning_invoice_through_a_stream();
    the_hold_of_a_capacity();
    a_configuration_fault_by_the_first_call();
    the_encoders_faults_after_flush();
    the_encoders_protocol();
    empty_input();
    a_moved_from_stream_converts_from_the_start(codecs::encoder(formats::bech32("bc")),
                                                codecs::decoder(formats::bech32("bc")));
    a_moved_from_stream_converts_from_the_start(
        codecs::encoder(formats::bech32("bc"), codecs::secret_operation),
        codecs::decoder(formats::bech32("bc"), codecs::secret_operation));
    a_secret_streams_state_is_wiped();
    return boost::report_errors();
}
