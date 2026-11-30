// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// hex as a stream (D20): encoder(hex) and decoder(hex) are its one-shot transformers always and its
// stream transformers through stream_codec<formats::hex_t>, whose encoder holds one character of a
// pair the output had no room for and whose decoder one digit of a pair and the error mask (D20's
// table). RFC 4648's vectors and random bytes of 0 to 1000, in either case, equal the one-shot
// forms for every chunking (support/chunkings.hpp), and so do 1000 random inputs, the first 40 over
// every chunking and the rest over random chunkings, through public and secret streams; every
// invalid text gives the one-shot form's error
// after flush, every byte value as a character at each place of a pair among them (Review Focus
// 1); the spec's "Send while output is pending", "After the end and after an error" and "A file
// ... with no heap" (on hex); empty input (Review Focus 3); a moved-from stream converts from the
// start (Review Focus 5); a secret stream wipes its carries, as secure's wipe seam records it.

#include "support/wipe_recorder.hpp"

#include "support/counting.hpp"

#include "support/chunkings.hpp"
#include "support/letter_cases.hpp"
#include "support/samples.hpp"
#include "support/steps.hpp"

#include <webcpp/codecs.hpp>
#include <webcpp/codecs/hex.hpp>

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

using hex_encoder = decltype(codecs::encoder(formats::hex));
using hex_decoder = decltype(codecs::decoder(formats::hex));
using secret_hex_encoder = decltype(codecs::encoder(formats::hex, codecs::secret_operation));
using secret_hex_decoder = decltype(codecs::decoder(formats::hex, codecs::secret_operation));
using stream_encoder = codecs::stream_codec<formats::hex_t>::encoder<codecs::stream_options{}>;
using stream_decoder = codecs::stream_codec<formats::hex_t>::decoder<codecs::stream_options{}>;
using secret_stream_encoder =
    codecs::stream_codec<formats::hex_t>::encoder<codecs::stream_options{.secret = true}>;
using secret_stream_decoder =
    codecs::stream_codec<formats::hex_t>::decoder<codecs::stream_options{.secret = true}>;

// hex streams natively: its transformers are one-shot and stream transformers, of bytes to
// characters and back, constant time as its codec is.
static_assert(codecs::one_shot_transformer<hex_encoder>);
static_assert(codecs::stream_transformer<hex_encoder>);
static_assert(codecs::one_shot_transformer<hex_decoder>);
static_assert(codecs::stream_transformer<hex_decoder>);
static_assert(std::is_same_v<hex_encoder::input_type, std::uint8_t>);
static_assert(std::is_same_v<hex_encoder::output_type, char>);
static_assert(std::is_same_v<hex_decoder::input_type, char>);
static_assert(std::is_same_v<hex_decoder::output_type, std::uint8_t>);
static_assert(codecs::is_constant_time_v<hex_encoder>);
static_assert(codecs::is_constant_time_v<hex_decoder>);
static_assert(hex_encoder::max_output_size(3) == 6);
static_assert(hex_decoder::max_output_size(7) == 3);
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
static_assert(codecs::is_secret_v<secret_hex_encoder>);
static_assert(!std::is_copy_constructible_v<secret_hex_encoder>);
static_assert(!std::is_copy_constructible_v<secret_hex_decoder>);
static_assert(std::is_copy_constructible_v<hex_encoder>);

/**
 The encoders, in either case, and the decoder of the lower, upper and mixed-case texts, public and
 secret, over every chunking of `bytes`, equal the one-shot forms.
*/
void expect_every_chunking_of(std::span<std::uint8_t const> bytes) {
    std::string const lower = codecs::encode(formats::hex, bytes).value();
    std::string const upper =
        codecs::encode(formats::hex(formats::letter_case::upper), bytes).value();
    std::string const mixed = test::mixed_case(upper);
    auto lower_encoder = codecs::encoder(formats::hex);
    auto upper_encoder = codecs::encoder(formats::hex(formats::letter_case::upper));
    auto decoder = codecs::decoder(formats::hex);
    test::expect_every_chunking(lower_encoder, bytes, lower);
    test::expect_every_chunking(upper_encoder, bytes, upper);
    test::expect_every_chunking(decoder, test::characters_of(lower), bytes);
    test::expect_every_chunking(decoder, test::characters_of(upper), bytes);
    test::expect_every_chunking(decoder, test::characters_of(mixed), bytes);
    auto secret_encoder = codecs::encoder(formats::hex, codecs::secret_operation);
    auto secret_decoder = codecs::decoder(formats::hex, codecs::secret_operation);
    test::expect_every_chunking(secret_encoder, bytes, lower);
    test::expect_every_chunking(secret_decoder, test::characters_of(mixed), bytes);
}

/** RFC 4648 section 10's inputs and random bytes of 0 to 1000 bytes, over every chunking. */
void every_chunking_equals_the_one_shot_form() {
    for (std::string_view const input : {"", "f", "fo", "foo", "foob", "fooba", "foobar"}) {
        expect_every_chunking_of(test::bytes_of(input));
    }
    for (std::size_t const size : std::array<std::size_t, 6>{0, 1, 31, 32, 33, 1000}) {
        std::vector<std::uint8_t> const bytes = test::random_bytes(size);
        expect_every_chunking_of(bytes);
    }
    // RFC 4648's upper-case text through the upper-case encoder, as the RFC writes it.
    auto upper_encoder = codecs::encoder(formats::hex(formats::letter_case::upper));
    test::expect_every_chunking(upper_encoder, test::bytes_of("foobar"),
                                std::string_view{"666F6F626172"});
}

/**
 1000 random inputs of 0 to 24 bytes, in lower and in upper case alternately: the first 40 over
 every chunking, through the public and the secret streams of both directions, and the rest over 8
 random chunkings each, through the same four streams; each equals the one-shot form and decodes
 back.
*/
void a_thousand_random_inputs() {
    // NOLINTNEXTLINE(bugprone-random-generator-seed,cert-msc32-c,cert-msc51-cpp): a fixed seed
    std::mt19937_64 generator{20261130};
    for (int iteration = 0; iteration < 1000; ++iteration) {
        std::vector<std::uint8_t> bytes(generator() % 25);
        for (std::uint8_t& byte : bytes) {
            byte = static_cast<std::uint8_t>(generator());
        }
        if (iteration < 40) {
            expect_every_chunking_of(bytes);
            continue;
        }
        auto const format =
            iteration % 2 == 0 ? formats::hex : formats::hex(formats::letter_case::upper);
        std::string const text = codecs::encode(format, bytes).value();
        auto encoder = codecs::encoder(format);
        auto secret_encoder = codecs::encoder(format, codecs::secret_operation);
        auto decoder = codecs::decoder(format);
        auto secret_decoder = codecs::decoder(format, codecs::secret_operation);
        std::span<std::uint8_t const> const input{bytes};
        test::expect_random_chunkings(encoder, input, text, generator, 8);
        test::expect_random_chunkings(secret_encoder, input, text, generator, 8);
        test::expect_random_chunkings(decoder, test::characters_of(text), bytes, generator, 8);
        test::expect_random_chunkings(secret_decoder, test::characters_of(text), bytes, generator,
                                      8);
    }
}

/**
 Invalid texts give the one-shot form's error after flush, for every chunking: a character that is
 no digit is invalid_character wherever it is, an odd length invalid_length, and both
 invalid_character (B23). Every byte value as a character, `char` signed, at the first and the
 second place of a pair and as a lone last character, gives the one-shot form's verdict (Review
 Focus 1).
*/
void invalid_texts_give_the_one_shot_error_after_flush() {
    std::string const high_character{'a', 'b', static_cast<char>(0xc1), 'b'};
    for (std::string_view const text : {
             std::string_view{"abq"},
             std::string_view{"abc"},
             std::string_view{"qbc"},
             std::string_view{"abcdeq"},
             std::string_view{"abc\n"},
             std::string_view{"0g"},
             std::string_view{"g0"},
             std::string_view{high_character},
         }) {
        BOOST_TEST(!codecs::decode(formats::hex, text).has_value());
        test::expect_the_one_shot_verdict(formats::hex, text);
    }
    for (unsigned value = 0; value < 256; ++value) {
        auto const character = static_cast<char>(static_cast<unsigned char>(value));
        std::array<char, 2> const first{character, '0'};
        std::array<char, 2> const second{'0', character};
        std::array<char, 3> const lone{'a', 'B', character};
        test::expect_the_one_shot_verdict(formats::hex,
                                          std::string_view{first.data(), first.size()});
        test::expect_the_one_shot_verdict(formats::hex,
                                          std::string_view{second.data(), second.size()});
        test::expect_the_one_shot_verdict(formats::hex, std::string_view{lone.data(), lone.size()});
    }
}

/**
 The spec's "Send while output is pending": 64 bytes then 4 more before any receive give {64,
 output_pending} then {0, output_pending}, and the second send is accepted once the output is
 received until needs_input.
*/
void send_while_output_is_pending() {
    std::vector<std::uint8_t> const bytes = test::random_bytes(68);
    auto encoder = codecs::encoder(formats::hex);
    BOOST_TEST(
        test::is_step(encoder.send(std::span{bytes}.first(64)), 64, codecs::flow::output_pending));
    BOOST_TEST(
        test::is_step(encoder.send(std::span{bytes}.subspan(64)), 0, codecs::flow::output_pending));
    BOOST_TEST_EQ(test::receive_until_done(encoder, 100), 128U);
    BOOST_TEST(
        test::is_step(encoder.send(std::span{bytes}.subspan(64)), 4, codecs::flow::output_pending));
    BOOST_TEST_EQ(test::receive_until_done(encoder, 3), 8U);
    // A send of nothing is accepted whole and absorbed.
    BOOST_TEST(test::is_step(encoder.send({}), 0, codecs::flow::needs_input));
    // A lone digit is absorbed into the decoder's state, which frees the input at once.
    auto decoder = codecs::decoder(formats::hex);
    BOOST_TEST(test::is_step(decoder.send(test::characters_of("a")), 1, codecs::flow::needs_input));
    BOOST_TEST(
        test::is_step(decoder.send(test::characters_of("bcd")), 3, codecs::flow::output_pending));
    std::array<std::uint8_t, 2> decoded{};
    BOOST_TEST(test::is_step(decoder.receive(decoded), 2, codecs::flow::needs_input));
    BOOST_TEST((decoded == std::array<std::uint8_t, 2>{0xab, 0xcd}));
}

/** The spec's "After the end and after an error", its first half: a finished hex encoder's send is
 {0, finished}, and so is every call after. */
void after_the_end() {
    std::array<std::uint8_t, 2> const bytes{0x12, 0x34};
    auto encoder = codecs::encoder(formats::hex);
    BOOST_TEST(encoder.send(bytes).has_value());
    BOOST_TEST_EQ(test::receive_until_done(encoder, 16), 4U);
    auto const flushed = encoder.flush();
    BOOST_TEST(flushed.has_value() && flushed.value() == codecs::flow::finished);
    BOOST_TEST(test::is_step(encoder.send(bytes), 0, codecs::flow::finished));
    auto const second_flush = encoder.flush();
    BOOST_TEST(second_flush.has_value() && second_flush.value() == codecs::flow::finished);
    std::array<char, 4> text{};
    BOOST_TEST(test::is_step(encoder.receive(text), 0, codecs::flow::finished));
}

/**
 The spec's "After the end and after an error", its second half: a decoder whose flush reported
 invalid_character returns it from both receives after, writing nothing, and from every call, and
 decodes a valid text after reset; an odd length is invalid_length, from flush when nothing is
 still borrowed.
*/
void after_an_error() {
    auto decoder = codecs::decoder(formats::hex);
    BOOST_TEST(decoder.send(test::characters_of("0g12")).has_value());
    std::array<std::uint8_t, 4> decoded{};
    BOOST_TEST(test::is_step(decoder.receive(decoded), 2, codecs::flow::needs_input));
    BOOST_TEST(test::failed_with(decoder.flush(), codecs::error::invalid_character));
    decoded.fill(0x5a);
    BOOST_TEST(test::failed_with(decoder.receive(decoded), codecs::error::invalid_character));
    BOOST_TEST(test::failed_with(decoder.receive(decoded), codecs::error::invalid_character));
    BOOST_TEST(std::ranges::all_of(decoded, [](std::uint8_t byte) { return byte == 0x5a; }));
    BOOST_TEST(test::failed_with(decoder.send(test::characters_of("12")),
                                 codecs::error::invalid_character));
    BOOST_TEST(test::failed_with(decoder.flush(), codecs::error::invalid_character));
    decoder.reset();
    BOOST_TEST(test::is_step(decoder.send(test::characters_of("C0fFeE")), 6,
                             codecs::flow::output_pending));
    BOOST_TEST(decoder.flush().has_value());
    BOOST_TEST(test::is_step(decoder.receive(decoded), 3, codecs::flow::finished));
    BOOST_TEST(decoded[0] == 0xc0 && decoded[1] == 0xff && decoded[2] == 0xee);

    decoder.reset();
    BOOST_TEST(decoder.send(test::characters_of("abc")).has_value());
    BOOST_TEST(test::is_step(decoder.receive(decoded), 1, codecs::flow::needs_input));
    BOOST_TEST(test::failed_with(decoder.flush(), codecs::error::invalid_length));
}

/**
 Review Focus 3: a stream flushed with nothing sent finishes at once with nothing written, and
 transform of empty spans writes nothing and returns 0.
*/
void empty_input() {
    auto encoder = codecs::encoder(formats::hex);
    auto const flushed = encoder.flush();
    BOOST_TEST(flushed.has_value() && flushed.value() == codecs::flow::finished);
    std::array<char, 4> text{};
    BOOST_TEST(test::is_step(encoder.receive(text), 0, codecs::flow::finished));
    auto decoder = codecs::decoder(formats::hex);
    auto const decoder_flushed = decoder.flush();
    BOOST_TEST(decoder_flushed.has_value() && decoder_flushed.value() == codecs::flow::finished);
    std::array<std::uint8_t, 4> decoded{};
    BOOST_TEST(test::is_step(decoder.receive(decoded), 0, codecs::flow::finished));
    auto const encoded_nothing =
        encoder.transform(std::span<std::uint8_t const>{}, std::span<char>{});
    BOOST_TEST(encoded_nothing.has_value() && encoded_nothing.value() == 0);
    auto const decoded_nothing =
        decoder.transform(std::span<char const>{}, std::span<std::uint8_t>{});
    BOOST_TEST(decoded_nothing.has_value() && decoded_nothing.value() == 0);
}

/**
 Review Focus 5: a moved-from encoder and decoder, public and secret, convert an input from the
 start, and the moved-to one finishes what the source had begun.
*/
template <class Encoder, class Decoder>
void a_moved_from_stream_converts_from_the_start(Encoder encoder, Decoder decoder) {
    std::vector<std::uint8_t> const bytes = test::random_bytes(31);
    std::string const text = codecs::encode(formats::hex, bytes).value();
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

    BOOST_TEST(decoder.send(test::characters_of(text).first(3)).has_value());
    std::array<std::uint8_t, 1> one_byte{};
    BOOST_TEST(test::is_step(decoder.receive(one_byte), 1, codecs::flow::needs_input));
    Decoder moved_decoder{std::move(decoder)};
    std::vector<std::span<char const>> const tail{test::characters_of(text).subspan(3)};
    auto const decoded_rest = test::stream_whole(moved_decoder, tail, 4);
    BOOST_TEST(decoded_rest.has_value() && one_byte[0] == bytes[0] &&
               std::ranges::equal(*decoded_rest, std::span{bytes}.subspan(1)));
    std::vector<std::span<char const>> const whole_text{test::characters_of(text)};
    // NOLINTNEXTLINE(bugprone-use-after-move,hicpp-invalid-access-moved): Review Focus 5
    auto const decoded_again = test::stream_whole(decoder, whole_text, 3);
    BOOST_TEST(decoded_again.has_value() && *decoded_again == bytes);
}

/**
 The spec's "A file in base64 with no heap", on hex: a file of 64 KiB is read in 4096-byte chunks
 into one buffer, each sent to encoder(hex) and drained into a fixed span before the next chunk is
 read; the text equals the one-shot encoding of the whole file, and decodes back the same way, with
 no allocation counted.
*/
void a_file_with_no_heap() {
    std::vector<std::uint8_t> const file = test::random_bytes(std::size_t{64} * 1024);
    std::string const expected = codecs::encode(formats::hex, file).value();
    std::string text(expected.size(), ' ');  // the output, made before the window
    std::vector<std::uint8_t> decoded(file.size());
    bool volatile verdict = false;
    test::expect_no_allocation("a file through encoder(hex) and decoder(hex)", [&] {
        std::array<std::uint8_t, 4096> chunk{};
        std::array<char, 1000> fixed_span{};
        std::size_t written = 0;
        auto const text_sink = [&](std::span<char const> piece) noexcept {
            std::ranges::copy(piece, text.begin() + static_cast<std::ptrdiff_t>(written));
            written += piece.size();
        };
        auto encoder = codecs::encoder(formats::hex);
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
        auto decoder = codecs::decoder(formats::hex);
        std::array<char, 4096> text_chunk{};
        for (std::size_t offset = 0; offset < text.size(); offset += text_chunk.size()) {
            std::ranges::copy(std::string_view{text}.substr(offset, text_chunk.size()),
                              text_chunk.begin());
            streamed = streamed && decoder.send(text_chunk).has_value() &&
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
 A secret stream wipes its carries (D21): the encoder's waiting character, a byte, and the decoder's
 held digit and error mask, a byte each, in the source after a move, at reset and at destruction;
 a public stream wipes nothing.
*/
void a_secret_streams_carries_are_wiped() {
    std::array<std::uint8_t, 2> const bytes{0xab, 0xcd};
    std::array<char, 1> one_character{};
    std::optional<secret_stream_encoder> encoder;
    encoder.emplace(formats::hex);
    BOOST_TEST(encoder->send(bytes).has_value());
    BOOST_TEST(test::is_step(encoder->receive(one_character), 1, codecs::flow::output_pending));
    test::clear_wipes();
    secret_stream_encoder moved_encoder{std::move(*encoder)};
    BOOST_TEST_EQ(test::wipes_in(*encoder, 1), 1U);
    test::clear_wipes();
    moved_encoder.reset();
    BOOST_TEST_EQ(test::wipes_in(moved_encoder, 1), 1U);
    BOOST_TEST_EQ(test::wipes_at_destruction(encoder, 1), 1U);

    std::optional<secret_stream_decoder> decoder;
    decoder.emplace(formats::hex);
    BOOST_TEST(decoder->send(test::characters_of("abc")).has_value());
    std::array<std::uint8_t, 1> one_byte{};
    BOOST_TEST(test::is_step(decoder->receive(one_byte), 1, codecs::flow::needs_input));
    test::clear_wipes();
    secret_stream_decoder moved_decoder{std::move(*decoder)};
    BOOST_TEST_EQ(test::wipes_in(*decoder, 1), 2U);
    test::clear_wipes();
    moved_decoder.reset();
    BOOST_TEST_EQ(test::wipes_in(moved_decoder, 1), 2U);
    BOOST_TEST_EQ(test::wipes_at_destruction(decoder, 1), 2U);

    // A public stream wipes nothing.
    test::clear_wipes();
    {
        stream_encoder public_encoder{formats::hex};
        BOOST_TEST(public_encoder.send(bytes).has_value());
        BOOST_TEST(public_encoder.receive(one_character).has_value());
        public_encoder.reset();
        stream_decoder public_decoder{formats::hex};
        BOOST_TEST(public_decoder.send(test::characters_of("abc")).has_value());
        public_decoder.reset();
    }
    BOOST_TEST_EQ(test::wipes.count, 0U);
}

}  // namespace

int main() {
    every_chunking_equals_the_one_shot_form();
    a_thousand_random_inputs();
    invalid_texts_give_the_one_shot_error_after_flush();
    send_while_output_is_pending();
    after_the_end();
    after_an_error();
    empty_input();
    a_moved_from_stream_converts_from_the_start(codecs::encoder(formats::hex),
                                                codecs::decoder(formats::hex));
    a_moved_from_stream_converts_from_the_start(
        codecs::encoder(formats::hex, codecs::secret_operation),
        codecs::decoder(formats::hex, codecs::secret_operation));
    a_file_with_no_heap();
    a_secret_streams_carries_are_wiped();
    return boost::report_errors();
}
