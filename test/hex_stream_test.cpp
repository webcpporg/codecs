// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// hex as a stream (D20): encoder(hex) and decoder(hex) are its one-shot transformers always and its
// stream transformers through stream_codec<formats::hex_t>, whose encoder holds one character of a
// pair the output had no room for and whose decoder one digit of a pair and the error mask (D20's
// table). RFC 4648's vectors and 1000 random bytes, in either case, equal the one-shot forms for
// every chunking (support/chunkings.hpp), and every invalid text gives the one-shot form's error
// after flush, every byte value as a character at each place of a pair among them (Review Focus
// 1); the spec's "Send while output is pending", "After the end and after an error" and "A file
// ... with no heap" (on hex); empty input (Review Focus 3); a moved-from stream converts from the
// start (Review Focus 5); a secret stream wipes its carries, as secure's wipe seam records it.

#include "support/wipe_recorder.hpp"

#include "support/counting.hpp"

#include "support/chunkings.hpp"

#include <webcpp/codecs.hpp>
#include <webcpp/codecs/hex.hpp>

#include <boost/core/lightweight_test.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <functional>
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

/** `size` bytes from a generator of a fixed seed. */
std::vector<std::uint8_t> random_bytes(std::size_t size) {
    // A fixed seed, so that every lane and every run sees the same bytes.
    // NOLINTNEXTLINE(bugprone-random-generator-seed,cert-msc32-c,cert-msc51-cpp)
    std::mt19937_64 generator{20261126};
    std::uniform_int_distribution<unsigned> byte_value{0, 255};
    std::vector<std::uint8_t> bytes(size);
    for (std::uint8_t& byte : bytes) {
        byte = static_cast<std::uint8_t>(byte_value(generator));
    }
    return bytes;
}

/** The characters of `text` as the span a decoder reads. */
std::span<char const> characters_of(std::string_view text) {
    return {text.data(), text.size()};
}

/** The bytes of `characters` as the span an encoder reads. */
std::span<std::uint8_t const> bytes_of(std::string_view characters) {
    // A char is read through an unsigned char, which may alias any object.
    return {reinterpret_cast<std::uint8_t const*>(characters.data()), characters.size()};
}

/** `text` with every other letter's case changed: mixed case. */
std::string mixed_case(std::string_view text) {
    std::string mixed{text};
    for (std::size_t index = 0; index < mixed.size(); index += 2) {
        char const character = mixed[index];
        if (character >= 'a' && character <= 'f') {
            mixed[index] = static_cast<char>(character - 'a' + 'A');
        } else if (character >= 'A' && character <= 'F') {
            mixed[index] = static_cast<char>(character - 'A' + 'a');
        }
    }
    return mixed;
}

/**
 The encoders, in either case, and the decoder of the lower, upper and mixed-case texts, public and
 secret, over every chunking of `bytes`, equal the one-shot forms.
*/
void expect_every_chunking_of(std::span<std::uint8_t const> bytes) {
    std::string const lower = codecs::encode(formats::hex, bytes).value();
    std::string const upper =
        codecs::encode(formats::hex(formats::letter_case::upper), bytes).value();
    std::string const mixed = mixed_case(upper);
    auto lower_encoder = codecs::encoder(formats::hex);
    auto upper_encoder = codecs::encoder(formats::hex(formats::letter_case::upper));
    auto decoder = codecs::decoder(formats::hex);
    test::expect_every_chunking(lower_encoder, bytes, lower);
    test::expect_every_chunking(upper_encoder, bytes, upper);
    test::expect_every_chunking(decoder, characters_of(lower), bytes);
    test::expect_every_chunking(decoder, characters_of(upper), bytes);
    test::expect_every_chunking(decoder, characters_of(mixed), bytes);
    auto secret_encoder = codecs::encoder(formats::hex, codecs::secret_operation);
    auto secret_decoder = codecs::decoder(formats::hex, codecs::secret_operation);
    test::expect_every_chunking(secret_encoder, bytes, lower);
    test::expect_every_chunking(secret_decoder, characters_of(mixed), bytes);
}

/** RFC 4648 section 10's inputs and random bytes of 0 to 1000 bytes, over every chunking. */
void every_chunking_equals_the_one_shot_form() {
    for (std::string_view const input : {"", "f", "fo", "foo", "foob", "fooba", "foobar"}) {
        expect_every_chunking_of(bytes_of(input));
    }
    for (std::size_t const size : std::array<std::size_t, 6>{0, 1, 31, 32, 33, 1000}) {
        std::vector<std::uint8_t> const bytes = random_bytes(size);
        expect_every_chunking_of(bytes);
    }
    // RFC 4648's upper-case text through the upper-case encoder, as the RFC writes it.
    auto upper_encoder = codecs::encoder(formats::hex(formats::letter_case::upper));
    test::expect_every_chunking(upper_encoder, bytes_of("foobar"),
                                std::string_view{"666F6F626172"});
}

/**
 Every chunking of `text` decodes as the one-shot form does: the same bytes, or the same error,
 reported after flush by the call that reads the end, which writes nothing (B44).
*/
void expect_the_one_shot_verdict(std::string_view text) {
    auto const one_shot = codecs::decode(formats::hex, text);
    auto decoder = codecs::decoder(formats::hex);
    if (one_shot.has_value()) {
        test::expect_every_chunking(decoder, characters_of(text), one_shot.value());
        return;
    }
    auto secret_decoder = codecs::decoder(formats::hex, codecs::secret_operation);
    test::for_each_chunking(
        characters_of(text), [&](std::span<std::span<char const> const> chunks) {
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
        expect_the_one_shot_verdict(text);
    }
    for (unsigned value = 0; value < 256; ++value) {
        auto const character = static_cast<char>(static_cast<unsigned char>(value));
        std::array<char, 2> const first{character, '0'};
        std::array<char, 2> const second{'0', character};
        std::array<char, 3> const lone{'a', 'B', character};
        expect_the_one_shot_verdict(std::string_view{first.data(), first.size()});
        expect_the_one_shot_verdict(std::string_view{second.data(), second.size()});
        expect_the_one_shot_verdict(std::string_view{lone.data(), lone.size()});
    }
}

/** Receives from `transformer` into `span_size` spans until it needs input or finishes. */
template <class Transformer>
std::size_t receive_until_done(Transformer& transformer, std::size_t span_size) {
    std::vector<typename Transformer::output_type> span_buffer(span_size);
    std::size_t total = 0;
    for (;;) {
        auto const received = transformer.receive(std::span{span_buffer});
        BOOST_TEST(received.has_value());
        if (!received) {
            return total;
        }
        total += received->count;
        if (received->flow != codecs::flow::output_pending) {
            return total;
        }
    }
}

/** Whether `actual` is a step of `count` elements and `flow`. */
bool is_step(codecs::result<codecs::step> const& actual, std::size_t count, codecs::flow flow) {
    return actual.has_value() && actual->count == count && actual->flow == flow;
}

/**
 The spec's "Send while output is pending": 64 bytes then 4 more before any receive give {64,
 output_pending} then {0, output_pending}, and the second send is accepted once the output is
 received until needs_input.
*/
void send_while_output_is_pending() {
    std::vector<std::uint8_t> const bytes = random_bytes(68);
    auto encoder = codecs::encoder(formats::hex);
    BOOST_TEST(is_step(encoder.send(std::span{bytes}.first(64)), 64, codecs::flow::output_pending));
    BOOST_TEST(
        is_step(encoder.send(std::span{bytes}.subspan(64)), 0, codecs::flow::output_pending));
    BOOST_TEST_EQ(receive_until_done(encoder, 100), 128U);
    BOOST_TEST(
        is_step(encoder.send(std::span{bytes}.subspan(64)), 4, codecs::flow::output_pending));
    BOOST_TEST_EQ(receive_until_done(encoder, 3), 8U);
    // A send of nothing is accepted whole and absorbed.
    BOOST_TEST(is_step(encoder.send({}), 0, codecs::flow::needs_input));
    // A lone digit is absorbed into the decoder's state, which frees the input at once.
    auto decoder = codecs::decoder(formats::hex);
    BOOST_TEST(is_step(decoder.send(characters_of("a")), 1, codecs::flow::needs_input));
    BOOST_TEST(is_step(decoder.send(characters_of("bcd")), 3, codecs::flow::output_pending));
    std::array<std::uint8_t, 2> decoded{};
    BOOST_TEST(is_step(decoder.receive(decoded), 2, codecs::flow::needs_input));
    BOOST_TEST((decoded == std::array<std::uint8_t, 2>{0xab, 0xcd}));
}

/** The spec's "After the end and after an error", its first half: a finished hex encoder's send is
 {0, finished}, and so is every call after. */
void after_the_end() {
    std::array<std::uint8_t, 2> const bytes{0x12, 0x34};
    auto encoder = codecs::encoder(formats::hex);
    BOOST_TEST(encoder.send(bytes).has_value());
    BOOST_TEST_EQ(receive_until_done(encoder, 16), 4U);
    auto const flushed = encoder.flush();
    BOOST_TEST(flushed.has_value() && flushed.value() == codecs::flow::finished);
    BOOST_TEST(is_step(encoder.send(bytes), 0, codecs::flow::finished));
    auto const second_flush = encoder.flush();
    BOOST_TEST(second_flush.has_value() && second_flush.value() == codecs::flow::finished);
    std::array<char, 4> text{};
    BOOST_TEST(is_step(encoder.receive(text), 0, codecs::flow::finished));
}

/** Whether `actual` failed with `expected`. */
template <class Result>
bool failed_with(Result const& actual, codecs::error expected) {
    return !actual.has_value() && actual.error() == expected;
}

/**
 The spec's "After the end and after an error", its second half: a decoder whose flush reported
 invalid_character returns it from both receives after, writing nothing, and from every call, and
 decodes a valid text after reset; an odd length is invalid_length, from flush when nothing is
 still borrowed.
*/
void after_an_error() {
    auto decoder = codecs::decoder(formats::hex);
    BOOST_TEST(decoder.send(characters_of("0g12")).has_value());
    std::array<std::uint8_t, 4> decoded{};
    BOOST_TEST(is_step(decoder.receive(decoded), 2, codecs::flow::needs_input));
    BOOST_TEST(failed_with(decoder.flush(), codecs::error::invalid_character));
    decoded.fill(0x5a);
    BOOST_TEST(failed_with(decoder.receive(decoded), codecs::error::invalid_character));
    BOOST_TEST(failed_with(decoder.receive(decoded), codecs::error::invalid_character));
    BOOST_TEST(std::ranges::all_of(decoded, [](std::uint8_t byte) { return byte == 0x5a; }));
    BOOST_TEST(failed_with(decoder.send(characters_of("12")), codecs::error::invalid_character));
    BOOST_TEST(failed_with(decoder.flush(), codecs::error::invalid_character));
    decoder.reset();
    BOOST_TEST(is_step(decoder.send(characters_of("C0fFeE")), 6, codecs::flow::output_pending));
    BOOST_TEST(decoder.flush().has_value());
    BOOST_TEST(is_step(decoder.receive(decoded), 3, codecs::flow::finished));
    BOOST_TEST(decoded[0] == 0xc0 && decoded[1] == 0xff && decoded[2] == 0xee);

    decoder.reset();
    BOOST_TEST(decoder.send(characters_of("abc")).has_value());
    BOOST_TEST(is_step(decoder.receive(decoded), 1, codecs::flow::needs_input));
    BOOST_TEST(failed_with(decoder.flush(), codecs::error::invalid_length));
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
    BOOST_TEST(is_step(encoder.receive(text), 0, codecs::flow::finished));
    auto decoder = codecs::decoder(formats::hex);
    auto const decoder_flushed = decoder.flush();
    BOOST_TEST(decoder_flushed.has_value() && decoder_flushed.value() == codecs::flow::finished);
    std::array<std::uint8_t, 4> decoded{};
    BOOST_TEST(is_step(decoder.receive(decoded), 0, codecs::flow::finished));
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
    std::vector<std::uint8_t> const bytes = random_bytes(31);
    std::string const text = codecs::encode(formats::hex, bytes).value();
    BOOST_TEST(encoder.send(bytes).has_value());
    std::array<char, 1> one_character{};
    BOOST_TEST(is_step(encoder.receive(one_character), 1, codecs::flow::output_pending));
    Encoder moved_encoder{std::move(encoder)};
    std::vector<std::span<std::uint8_t const>> const no_chunk;
    auto const rest = test::stream_whole(moved_encoder, no_chunk, 5);
    BOOST_TEST(rest.has_value() &&
               std::string(1, one_character[0]) + std::string(rest->begin(), rest->end()) == text);
    std::vector<std::span<std::uint8_t const>> const whole{bytes};
    // NOLINTNEXTLINE(bugprone-use-after-move,hicpp-invalid-access-moved): Review Focus 5
    auto const again = test::stream_whole(encoder, whole, 7);
    BOOST_TEST(again.has_value() && std::string(again->begin(), again->end()) == text);

    BOOST_TEST(decoder.send(characters_of(text).first(3)).has_value());
    std::array<std::uint8_t, 1> one_byte{};
    BOOST_TEST(is_step(decoder.receive(one_byte), 1, codecs::flow::needs_input));
    Decoder moved_decoder{std::move(decoder)};
    std::vector<std::span<char const>> const tail{characters_of(text).subspan(3)};
    auto const decoded_rest = test::stream_whole(moved_decoder, tail, 4);
    BOOST_TEST(decoded_rest.has_value() && one_byte[0] == bytes[0] &&
               std::ranges::equal(*decoded_rest, std::span{bytes}.subspan(1)));
    std::vector<std::span<char const>> const whole_text{characters_of(text)};
    // NOLINTNEXTLINE(bugprone-use-after-move,hicpp-invalid-access-moved): Review Focus 5
    auto const decoded_again = test::stream_whole(decoder, whole_text, 3);
    BOOST_TEST(decoded_again.has_value() && *decoded_again == bytes);
}

/** Runs `body` and checks that the counting operator new saw nothing of it. */
template <class Body>
void expect_no_allocation(char const* what, Body body) {
    std::size_t const before = test::allocations();
    body();
    std::size_t const allocated = test::allocations() - before;
    if (allocated != 0) {
        std::printf("allocated: %s\n", what);
    }
    BOOST_TEST_EQ(allocated, 0U);
}

/**
 The spec's "A file in base64 with no heap", on hex: a file of 64 KiB is read in 4096-byte chunks
 into one buffer, each sent to encoder(hex) and drained into a fixed span before the next chunk is
 read; the text equals the one-shot encoding of the whole file, and decodes back the same way, with
 no allocation counted.
*/
void a_file_with_no_heap() {
    std::vector<std::uint8_t> const file = random_bytes(std::size_t{64} * 1024);
    std::string const expected = codecs::encode(formats::hex, file).value();
    std::string text(expected.size(), ' ');  // the output, made before the window
    std::vector<std::uint8_t> decoded(file.size());
    bool volatile verdict = false;
    expect_no_allocation("a file through encoder(hex) and decoder(hex)", [&] {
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
 The wipes of `size` bytes, every byte zero when reported, whose first byte is inside the
 `object_size` bytes at `object`: an object's own storage, alive or destroyed.
*/
std::size_t wipes_inside(void const* object, std::size_t object_size, std::size_t size) {
    auto const* const first = static_cast<unsigned char const*>(object);
    auto const* const end = first + object_size;
    std::less<> const before;
    std::size_t found = 0;
    for (std::size_t index = 0; index < test::wipes.count && index < test::wipes.entries.size();
         ++index) {
        test::wipe_entry const& entry = test::wipes.entries[index];
        if (entry.size == size && entry.zero && !before(entry.address, first) &&
            before(entry.address, end)) {
            ++found;
        }
    }
    return found;
}

/** The wipes of one byte inside `object`, as @ref wipes_inside counts them. */
template <class T>
std::size_t byte_wipes_in(T const& object) {
    return wipes_inside(&object, sizeof(T), 1);
}

/** The wipes of one byte inside `held` at its destruction, which it is reset to. */
template <class T>
std::size_t byte_wipes_at_destruction(std::optional<T>& held) {
    void const* const object = &*held;
    test::clear_wipes();
    held.reset();
    return wipes_inside(object, sizeof(T), 1);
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
    BOOST_TEST(is_step(encoder->receive(one_character), 1, codecs::flow::output_pending));
    test::clear_wipes();
    secret_stream_encoder moved_encoder{std::move(*encoder)};
    BOOST_TEST_EQ(byte_wipes_in(*encoder), 1U);
    test::clear_wipes();
    moved_encoder.reset();
    BOOST_TEST_EQ(byte_wipes_in(moved_encoder), 1U);
    BOOST_TEST_EQ(byte_wipes_at_destruction(encoder), 1U);

    std::optional<secret_stream_decoder> decoder;
    decoder.emplace(formats::hex);
    BOOST_TEST(decoder->send(characters_of("abc")).has_value());
    std::array<std::uint8_t, 1> one_byte{};
    BOOST_TEST(is_step(decoder->receive(one_byte), 1, codecs::flow::needs_input));
    test::clear_wipes();
    secret_stream_decoder moved_decoder{std::move(*decoder)};
    BOOST_TEST_EQ(byte_wipes_in(*decoder), 2U);
    test::clear_wipes();
    moved_decoder.reset();
    BOOST_TEST_EQ(byte_wipes_in(moved_decoder), 2U);
    BOOST_TEST_EQ(byte_wipes_at_destruction(decoder), 2U);

    // A public stream wipes nothing.
    test::clear_wipes();
    {
        stream_encoder public_encoder{formats::hex};
        BOOST_TEST(public_encoder.send(bytes).has_value());
        BOOST_TEST(public_encoder.receive(one_character).has_value());
        public_encoder.reset();
        stream_decoder public_decoder{formats::hex};
        BOOST_TEST(public_decoder.send(characters_of("abc")).has_value());
        public_decoder.reset();
    }
    BOOST_TEST_EQ(test::wipes.count, 0U);
}

}  // namespace

int main() {
    every_chunking_equals_the_one_shot_form();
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
