// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// percent as a stream (D20, D15): encoder(percent) and decoder(percent) are its one-shot
// transformers always and its stream transformers through stream_codec<formats::percent_t>, whose
// encoder holds up to two characters of an escape the output had no room for and whose decoder the
// escape it has read so far and the fault it found (D20's table). Boost.URL has no streaming
// function: its one-shot functions are the oracle, and every chunking of a byte string, of its text
// and of the texts that are no encoding gives their bytes, text or error, for the set and options
// of each configuration, public and secret, in output spans of 1 and 1024. 1000 random inputs,
// every vector, valid and invalid, every byte value as a character at each place of an escape
// (Review Focus 1), a truncated escape that holds a bad digit (pre-flight F26), the spec's "Send
// while output is pending", "After the end and after an error" and "A file ... with no heap" (on
// percent), empty input (Review Focus 3), a moved-from stream converting from the start (Review
// Focus 5) and a secret stream wiping its pending state, as secure's wipe seam records it.

#include "support/wipe_recorder.hpp"

#include "support/counting.hpp"

#include "support/chunkings.hpp"
#include "support/percent_oracle.hpp"
#include "support/samples.hpp"
#include "support/steps.hpp"

#include <webcpp/codecs.hpp>
#include <webcpp/codecs/percent.hpp>

#include <boost/core/lightweight_test.hpp>
#include <boost/system/error_code.hpp>
#include <boost/url/encoding_opts.hpp>
#include <boost/url/grammar/lut_chars.hpp>
#include <boost/url/rfc/pchars.hpp>
#include <boost/url/rfc/reserved_chars.hpp>
#include <boost/url/rfc/unreserved_chars.hpp>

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
namespace urls = boost::urls;

using percent_encoder = decltype(codecs::encoder(formats::percent));
using percent_decoder = decltype(codecs::decoder(formats::percent));
using stream_encoder = codecs::stream_codec<formats::percent_t>::encoder<codecs::stream_options{}>;
using stream_decoder = codecs::stream_codec<formats::percent_t>::decoder<codecs::stream_options{}>;
using secret_stream_encoder =
    codecs::stream_codec<formats::percent_t>::encoder<codecs::stream_options{.secret = true}>;
using secret_stream_decoder =
    codecs::stream_codec<formats::percent_t>::decoder<codecs::stream_options{.secret = true}>;
using secret_percent_encoder =
    decltype(codecs::encoder(formats::percent, codecs::secret_operation));
using secret_percent_decoder =
    decltype(codecs::decoder(formats::percent, codecs::secret_operation));

// percent streams natively: its transformers are one-shot and stream transformers, of bytes to
// characters and back, and not constant time, as its codec says.
static_assert(codecs::one_shot_transformer<percent_encoder>);
static_assert(codecs::stream_transformer<percent_encoder>);
static_assert(codecs::one_shot_transformer<percent_decoder>);
static_assert(codecs::stream_transformer<percent_decoder>);
static_assert(std::is_same_v<percent_encoder::input_type, std::uint8_t>);
static_assert(std::is_same_v<percent_encoder::output_type, char>);
static_assert(std::is_same_v<percent_decoder::input_type, char>);
static_assert(std::is_same_v<percent_decoder::output_type, std::uint8_t>);
static_assert(!codecs::is_constant_time_v<percent_encoder>);
static_assert(!codecs::is_constant_time_v<percent_decoder>);
static_assert(percent_encoder::max_output_size(3) == 9);
static_assert(percent_decoder::max_output_size(7) == 7);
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
static_assert(codecs::is_secret_v<secret_percent_encoder>);
static_assert(!std::is_copy_constructible_v<secret_percent_encoder>);
static_assert(!std::is_copy_constructible_v<secret_percent_decoder>);
static_assert(std::is_copy_constructible_v<percent_encoder>);

/** A format of percent and the set and options Boost.URL's functions are given for it. */
struct configuration {
    /** The format. */
    formats::percent_t format;
    /** The set Boost.URL is given, the percent sign not among its characters. */
    urls::grammar::lut_chars oracle_chars;
    /** The options. */
    urls::encoding_opts options;
};

/** The configuration of `allowed` and `options`. */
template <class CharSet>
configuration configure(CharSet const& allowed, urls::encoding_opts options = {}) {
    return configuration{
        .format = formats::percent(allowed, options),
        .oracle_chars = test::oracle_set(allowed),
        .options = options,
    };
}

/** The configurations the tests go over: the default, pchars, a plus for a space, lower-case digits
 and a set that escapes what the others leave. */
std::array<configuration, 5> const& configurations() {
    static std::array<configuration, 5> const all{
        configure(urls::unreserved_chars),
        configure(urls::pchars),
        configure(urls::pchars, urls::encoding_opts(true)),
        configure(urls::unreserved_chars, urls::encoding_opts(false, true)),
        configure(urls::reserved_chars, urls::encoding_opts(true, true)),
    };
    return all;
}

/**
 The encoders of `configuration`, public and secret, over every chunking of `bytes`, give
 Boost.URL's text, and the decoders of that text the bytes, whatever the output span and the chunks.
*/
void expect_every_chunking_of(configuration const& configured,
                              std::span<std::uint8_t const> bytes) {
    std::string const text =
        test::oracle_encode(bytes, configured.oracle_chars, configured.options);
    auto encoder = codecs::encoder(configured.format);
    auto decoder = codecs::decoder(configured.format);
    test::expect_every_chunking(encoder, bytes, text);
    test::expect_every_chunking(decoder, test::characters_of(text), bytes);
    auto secret_encoder = codecs::encoder(configured.format, codecs::secret_operation);
    auto secret_decoder = codecs::decoder(configured.format, codecs::secret_operation);
    test::expect_every_chunking(secret_encoder, bytes, text);
    test::expect_every_chunking(secret_decoder, test::characters_of(text), bytes);
}

/** `expect_every_chunking_of` in every configuration. */
void expect_every_chunking_everywhere(std::span<std::uint8_t const> bytes) {
    for (configuration const& configured : configurations()) {
        expect_every_chunking_of(configured, bytes);
    }
}

/**
 Boost.URL's documentation's inputs, text of a URL's parts and random bytes of 0 to 1000 bytes,
 over every chunking.
*/
void every_chunking_equals_boost_urls_functions() {
    for (std::string_view const input :
         {"", "a", "My Stuff", "Program Files", "caf\xc3\xa9", "~"}) {
        expect_every_chunking_everywhere(test::bytes_of(input));
    }
    std::string const with_nul = std::string{"a b+c/d?e=f&g%h#i\xff"} + '\0' + "j";
    expect_every_chunking_everywhere(test::bytes_of(with_nul));
    for (std::size_t const size : std::array<std::size_t, 6>{0, 1, 31, 32, 33, 300}) {
        expect_every_chunking_everywhere(test::random_bytes(size));
    }
    // The text of Boost.URL's documentation's examples, as the encoder writes it.
    auto encoder = codecs::encoder(formats::percent(urls::pchars));
    test::expect_every_chunking(encoder, test::bytes_of("Program Files"),
                                std::string_view{"Program%20Files"});
    auto plus_encoder = codecs::encoder(formats::percent(urls::pchars, urls::encoding_opts(true)));
    test::expect_every_chunking(plus_encoder, test::bytes_of("My Stuff"),
                                std::string_view{"My+Stuff"});
    auto decoder = codecs::decoder(formats::percent);
    test::expect_every_chunking(decoder, test::characters_of("My%20Stuff"),
                                test::bytes_of("My Stuff"));
}

/**
 The bytes of 0 to 13 bytes drawn from `generator`, of every value or of what a URL holds, a space,
 a plus and a percent sign among them.
*/
std::vector<std::uint8_t> random_bytes_of(std::mt19937_64& generator) {
    std::vector<std::uint8_t> bytes(generator() % 14);
    bool const every_value = generator() % 2 == 0;
    constexpr std::string_view url_characters = "abcXYZ019-._~!$&'()*+,;=:@/? %#";
    for (std::uint8_t& byte : bytes) {
        byte = every_value
                   ? static_cast<std::uint8_t>(generator())
                   : static_cast<std::uint8_t>(url_characters[generator() % url_characters.size()]);
    }
    return bytes;
}

/**
 `bytes` in `configured`, over a random sample of chunkings: the encoders and the decoders, public
 and secret, as `expect_every_chunking_of` has them over every chunking.
*/
void expect_random_chunkings_of(configuration const& configured,
                                std::span<std::uint8_t const> bytes, std::mt19937_64& generator,
                                int chunkings) {
    std::string const text =
        test::oracle_encode(bytes, configured.oracle_chars, configured.options);
    auto encoder = codecs::encoder(configured.format);
    auto decoder = codecs::decoder(configured.format);
    auto secret_encoder = codecs::encoder(configured.format, codecs::secret_operation);
    auto secret_decoder = codecs::decoder(configured.format, codecs::secret_operation);
    test::expect_random_chunkings(encoder, bytes, text, generator, chunkings);
    test::expect_random_chunkings(secret_encoder, bytes, text, generator, chunkings);
    test::expect_random_chunkings(decoder, test::characters_of(text), bytes, generator, chunkings);
    test::expect_random_chunkings(secret_decoder, test::characters_of(text), bytes, generator,
                                  chunkings);
}

/**
 1000 random inputs of 0 to 13 bytes, each in a configuration of the five and as public and as
 secret streams. The product with every chunking is what made such a test slow, so the first 40
 inputs go over every chunking and the other 960 over 6 random chunkings each: the stream equals
 Boost.URL's one-shot functions and decodes back.
*/
void a_thousand_random_inputs() {
    // NOLINTNEXTLINE(bugprone-random-generator-seed,cert-msc32-c,cert-msc51-cpp): a fixed seed
    std::mt19937_64 generator{20261129};
    for (int iteration = 0; iteration < 1000; ++iteration) {
        std::vector<std::uint8_t> const bytes = random_bytes_of(generator);
        configuration const& configured = configurations()[static_cast<std::size_t>(iteration) % 5];
        if (iteration < 40) {
            expect_every_chunking_of(configured, bytes);
        } else {
            expect_random_chunkings_of(configured, bytes, generator, 6);
        }
    }
}

/**
 Every chunking of `text`, which `format` refuses with `expected`, reports it after flush, by the
 call that reads the end, which writes nothing (B44); the public and the secret decoder alike.
*/
void expect_every_chunking_fails(formats::percent_t const& format, std::string_view text,
                                 boost::system::error_code expected) {
    auto decoder = codecs::decoder(format);
    auto secret_decoder = codecs::decoder(format, codecs::secret_operation);
    test::for_each_chunking(
        test::characters_of(text), [&](std::span<std::span<char const> const> chunks) {
            for (std::size_t const span_size : {std::size_t{1}, std::size_t{1024}}) {
                decoder.reset();
                BOOST_TEST(test::error_after_flush(decoder, chunks, span_size) == expected);
                decoder.reset();
                auto const streamed = test::stream_whole(decoder, chunks, span_size);
                BOOST_TEST(!streamed.has_value() && streamed.error() == expected);
                secret_decoder.reset();
                BOOST_TEST(test::error_after_flush(secret_decoder, chunks, span_size) == expected);
            }
        });
}

/**
 Every chunking of `text` decodes as Boost.URL's decode does, its error mapped as percent maps it
 (the lowest of a bad digit and a truncated escape, F26): the same bytes, or the same error,
 reported after flush by the call that reads the end, which writes nothing (B44); the public and
 the secret decoder, with a plus a space or not alike.
*/
void expect_the_oracles_verdict(std::string_view text) {
    for (urls::encoding_opts const options : {urls::encoding_opts{}, urls::encoding_opts(true)}) {
        auto const oracle = test::oracle_decode(text, options);
        auto const format = formats::percent(urls::pchars, options);
        auto const one_shot = codecs::decode(format, text);
        BOOST_TEST_EQ(one_shot.has_value(), oracle.has_value());
        if (oracle.has_value()) {
            BOOST_TEST(one_shot.has_value() && one_shot.value() == oracle.value());
            auto decoder = codecs::decoder(format);
            test::expect_every_chunking(decoder, test::characters_of(text), oracle.value());
            continue;
        }
        BOOST_TEST(!one_shot.has_value() && one_shot.error() == oracle.error());
        expect_every_chunking_fails(format, text, oracle.error());
    }
}

/**
 Invalid texts give Boost.URL's error, mapped, after flush, for every chunking: a character that is
 no hex digit after a `%` is invalid_character wherever it is, a text that ends inside an escape
 invalid_length, and both invalid_character, the lowest value (B23, F26): "%g" and "ab%4" among
 them. Every byte value as a character, `char` signed, plain, at the first and the second place of
 an escape and as the last character of a truncated one, gives the one-shot form's verdict (Review
 Focus 1).
*/
void invalid_texts_give_the_one_shot_error_after_flush() {
    for (std::string_view const text : {
             std::string_view{"%"},
             std::string_view{"%4"},
             std::string_view{"a%"},
             std::string_view{"%41%"},
             std::string_view{"ab%4"},
             std::string_view{"%g"},
             std::string_view{"ab%g"},
             std::string_view{"%4g"},
             std::string_view{"%g4"},
             std::string_view{"%%"},
             std::string_view{"a%g1"},
             std::string_view{"%41%g"},
             std::string_view{"%g%4"},
             std::string_view{"%4%"},
             std::string_view{"a%20b%2"},
             std::string_view{"%\xc1"},
             std::string_view{"\0%", 2},
             std::string_view{"%\0", 2},
         }) {
        BOOST_TEST(!codecs::decode(formats::percent, text).has_value());
        expect_the_oracles_verdict(text);
    }
    for (unsigned value = 0; value < 256; ++value) {
        auto const character = static_cast<char>(static_cast<unsigned char>(value));
        std::array<char, 3> const plain{'a', character, 'b'};
        std::array<char, 3> const first{'%', character, '0'};
        std::array<char, 3> const second{'%', '0', character};
        std::array<char, 4> const truncated{'a', 'b', '%', character};
        expect_the_oracles_verdict(std::string_view{plain.data(), plain.size()});
        expect_the_oracles_verdict(std::string_view{first.data(), first.size()});
        expect_the_oracles_verdict(std::string_view{second.data(), second.size()});
        expect_the_oracles_verdict(std::string_view{truncated.data(), truncated.size()});
    }
}

/**
 The spec's "Send while output is pending", on percent: bytes that each take an escape sent twice
 before any receive give {n, output_pending} then {0, output_pending}, and the second send is
 accepted once the output is received until needs_input; a one-character span leaves two characters
 of an escape pending.
*/
void send_while_output_is_pending() {
    std::vector<std::uint8_t> const bytes(68, 0xff);
    auto encoder = codecs::encoder(formats::percent);
    BOOST_TEST(
        test::is_step(encoder.send(std::span{bytes}.first(64)), 64, codecs::flow::output_pending));
    BOOST_TEST(
        test::is_step(encoder.send(std::span{bytes}.subspan(64)), 0, codecs::flow::output_pending));
    BOOST_TEST_EQ(test::receive_until_done(encoder, 100), 192U);
    BOOST_TEST(
        test::is_step(encoder.send(std::span{bytes}.subspan(64)), 4, codecs::flow::output_pending));
    BOOST_TEST_EQ(test::receive_until_done(encoder, 2), 12U);
    // A one-character span: the percent sign, then the two digits pending.
    std::array<std::uint8_t, 1> const one_byte{0xab};
    BOOST_TEST(encoder.send(one_byte).has_value());
    std::array<char, 1> one_character{};
    BOOST_TEST(test::is_step(encoder.receive(one_character), 1, codecs::flow::output_pending));
    BOOST_TEST_EQ(one_character[0], '%');
    BOOST_TEST(test::is_step(encoder.receive(one_character), 1, codecs::flow::output_pending));
    BOOST_TEST_EQ(one_character[0], 'A');
    BOOST_TEST(test::is_step(encoder.receive(one_character), 1, codecs::flow::needs_input));
    BOOST_TEST_EQ(one_character[0], 'B');
    // A send of nothing is accepted whole and absorbed.
    BOOST_TEST(test::is_step(encoder.send({}), 0, codecs::flow::needs_input));

    // The decoder absorbs the characters that write nothing, the percent sign and the first
    // digit, at once, which frees the input.
    auto decoder = codecs::decoder(formats::percent);
    BOOST_TEST(
        test::is_step(decoder.send(test::characters_of("%4")), 2, codecs::flow::needs_input));
    BOOST_TEST(
        test::is_step(decoder.send(test::characters_of("1bc")), 3, codecs::flow::output_pending));
    std::array<std::uint8_t, 1> one_decoded{};
    BOOST_TEST(test::is_step(decoder.receive(one_decoded), 1, codecs::flow::output_pending));
    BOOST_TEST_EQ(one_decoded[0], 'A');
    std::array<std::uint8_t, 2> decoded{};
    BOOST_TEST(
        test::is_step(decoder.send(test::characters_of("d")), 0, codecs::flow::output_pending));
    BOOST_TEST(test::is_step(decoder.receive(decoded), 2, codecs::flow::needs_input));
    BOOST_TEST((decoded == std::array<std::uint8_t, 2>{'b', 'c'}));
    BOOST_TEST(
        test::is_step(decoder.send(test::characters_of("d")), 1, codecs::flow::output_pending));
    BOOST_TEST(test::is_step(decoder.receive(decoded), 1, codecs::flow::needs_input));
    BOOST_TEST_EQ(decoded[0], 'd');
    // A text that ends in the middle of an escape holds it: nothing is pending, the flush finds it.
    BOOST_TEST(
        test::is_step(decoder.send(test::characters_of("%2")), 2, codecs::flow::needs_input));
    BOOST_TEST(test::failed_with(decoder.flush(), codecs::error::invalid_length));
}

/**
 The spec's "After the end and after an error", its first half: a finished percent encoder's send
 is {0, finished}, and so is every call after.
*/
void after_the_end() {
    std::array<std::uint8_t, 2> const bytes{0x12, ' '};
    auto encoder = codecs::encoder(formats::percent);
    BOOST_TEST(encoder.send(bytes).has_value());
    BOOST_TEST_EQ(test::receive_until_done(encoder, 16), 6U);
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
 decodes a valid text after reset; a truncated escape is invalid_length, from flush when nothing is
 still borrowed, and "%g" is invalid_character (F26), by the receive that reads the end when the
 text is still borrowed.
*/
void after_an_error() {
    auto decoder = codecs::decoder(formats::percent);
    BOOST_TEST(decoder.send(test::characters_of("a%g")).has_value());
    std::array<std::uint8_t, 4> decoded{};
    BOOST_TEST(test::is_step(decoder.receive(decoded), 1, codecs::flow::needs_input));
    BOOST_TEST(test::failed_with(decoder.flush(), codecs::error::invalid_character));
    decoded.fill(0x5a);
    BOOST_TEST(test::failed_with(decoder.receive(decoded), codecs::error::invalid_character));
    BOOST_TEST(test::failed_with(decoder.receive(decoded), codecs::error::invalid_character));
    BOOST_TEST(std::ranges::all_of(decoded, [](std::uint8_t byte) { return byte == 0x5a; }));
    BOOST_TEST(test::failed_with(decoder.send(test::characters_of("12")),
                                 codecs::error::invalid_character));
    BOOST_TEST(test::failed_with(decoder.flush(), codecs::error::invalid_character));
    decoder.reset();
    BOOST_TEST(test::is_step(decoder.send(test::characters_of("%C0f%46e")), 8,
                             codecs::flow::output_pending));
    BOOST_TEST(decoder.flush().has_value());
    BOOST_TEST(test::is_step(decoder.receive(decoded), 4, codecs::flow::finished));
    BOOST_TEST(decoded[0] == 0xc0 && decoded[1] == 'f' && decoded[2] == 'F' && decoded[3] == 'e');

    decoder.reset();
    BOOST_TEST(decoder.send(test::characters_of("abc%4")).has_value());
    BOOST_TEST(test::is_step(decoder.receive(decoded), 3, codecs::flow::needs_input));
    BOOST_TEST(test::failed_with(decoder.flush(), codecs::error::invalid_length));

    // "%g" is both faults, and the lowest value is reported, by flush when nothing is still
    // borrowed, and "ab%g" by the receive that reads the end when it is.
    decoder.reset();
    BOOST_TEST(decoder.send(test::characters_of("%g")).has_value());
    BOOST_TEST(test::failed_with(decoder.flush(), codecs::error::invalid_character));
    decoder.reset();
    BOOST_TEST(decoder.send(test::characters_of("ab%g")).has_value());
    BOOST_TEST(test::is_flow(decoder.flush(), codecs::flow::output_pending));
    std::array<std::uint8_t, 1> one_byte{0x5a};
    BOOST_TEST(test::failed_with(decoder.receive(one_byte), codecs::error::invalid_character));
    BOOST_TEST_EQ(one_byte[0], 0x5aU);
}

/**
 Once the fault is known nothing more is delivered: "%g41" gives no byte before the error, whatever
 the output's room, in one chunk or two.
*/
void no_byte_after_a_known_fault() {
    auto decoder = codecs::decoder(formats::percent);
    BOOST_TEST(decoder.send(test::characters_of("%g41")).has_value());
    std::array<std::uint8_t, 4> room{0x5a, 0x5a, 0x5a, 0x5a};
    BOOST_TEST(test::is_step(decoder.receive(room), 0, codecs::flow::needs_input));
    BOOST_TEST(test::failed_with(decoder.flush(), codecs::error::invalid_character));
    BOOST_TEST(std::ranges::all_of(room, [](std::uint8_t byte) { return byte == 0x5a; }));
    decoder.reset();
    BOOST_TEST(decoder.send(test::characters_of("%g")).has_value());
    BOOST_TEST(decoder.send(test::characters_of("41")).has_value());
    BOOST_TEST(test::is_step(decoder.receive(room), 0, codecs::flow::needs_input));
    BOOST_TEST(test::failed_with(decoder.flush(), codecs::error::invalid_character));
}

/**
 Review Focus 3: a stream flushed with nothing sent finishes at once with nothing written, and
 transform of empty spans writes nothing and returns 0.
*/
void empty_input() {
    auto encoder = codecs::encoder(formats::percent);
    auto const flushed = encoder.flush();
    BOOST_TEST(flushed.has_value() && flushed.value() == codecs::flow::finished);
    std::array<char, 4> text{};
    BOOST_TEST(test::is_step(encoder.receive(text), 0, codecs::flow::finished));
    auto decoder = codecs::decoder(formats::percent);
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
 start, and the moved-to one finishes what the source had begun, a pending escape and a held one
 included.
*/
template <class Encoder, class Decoder>
void a_moved_from_stream_converts_from_the_start(Encoder encoder, Decoder decoder) {
    std::vector<std::uint8_t> const bytes = test::random_bytes(31);
    std::string const text = codecs::encode(formats::percent, bytes).value();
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

    // The text holds a held escape at the cut: "%41" cut after its first digit.
    std::string const held_text = "a%4";
    BOOST_TEST(decoder.send(test::characters_of(held_text)).has_value());
    std::array<std::uint8_t, 1> one_byte{};
    BOOST_TEST(test::is_step(decoder.receive(one_byte), 1, codecs::flow::needs_input));
    Decoder moved_decoder{std::move(decoder)};
    std::vector<std::span<char const>> const tail{test::characters_of("1z")};
    auto const decoded_rest = test::stream_whole(moved_decoder, tail, 4);
    BOOST_TEST(decoded_rest.has_value() && one_byte[0] == 'a' &&
               std::ranges::equal(*decoded_rest, std::string_view{"Az"},
                                  [](std::uint8_t byte, char character) {
                                      return byte == static_cast<std::uint8_t>(character);
                                  }));
    std::vector<std::span<char const>> const whole_text{test::characters_of(text)};
    // NOLINTNEXTLINE(bugprone-use-after-move,hicpp-invalid-access-moved): Review Focus 5
    auto const decoded_again = test::stream_whole(decoder, whole_text, 3);
    BOOST_TEST(decoded_again.has_value() && *decoded_again == bytes);
}

/**
 The spec's "A file in base64 with no heap", on percent: a file of 64 KiB is read in 4096-byte
 chunks into one buffer, each sent to encoder(percent) and drained into a fixed span before the next
 chunk is read; the text equals the one-shot encoding of the whole file, and decodes back the same
 way, with no allocation counted.
*/
void a_file_with_no_heap() {
    std::vector<std::uint8_t> const file = test::random_bytes(std::size_t{64} * 1024);
    std::string const expected = codecs::encode(formats::percent, file).value();
    std::string text(expected.size(), ' ');  // the output, made before the window
    std::vector<std::uint8_t> decoded(file.size());
    bool volatile verdict = false;
    test::expect_no_allocation("a file through encoder(percent) and decoder(percent)", [&] {
        std::array<std::uint8_t, 4096> chunk{};
        std::array<char, 1000> fixed_span{};
        std::size_t written = 0;
        auto const text_sink = [&](std::span<char const> piece) noexcept {
            std::ranges::copy(piece, text.begin() + static_cast<std::ptrdiff_t>(written));
            written += piece.size();
        };
        auto encoder = codecs::encoder(formats::percent);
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
        auto decoder = codecs::decoder(formats::percent);
        std::array<char, 4096> text_chunk{};
        for (std::size_t offset = 0; offset < text.size(); offset += text_chunk.size()) {
            std::size_t const count = std::min(text_chunk.size(), text.size() - offset);
            std::ranges::copy(std::string_view{text}.substr(offset, count), text_chunk.begin());
            streamed = streamed &&
                       decoder.send(std::span<char const>{text_chunk}.first(count)).has_value() &&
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

/** How many wipes of `size` bytes the seam recorded, every byte zero when reported. */
std::size_t wipes_of_size(std::size_t size) {
    std::size_t found = 0;
    for (std::size_t index = 0; index < test::wipes.count && index < test::wipes.entries.size();
         ++index) {
        if (test::wipes.entries[index].size == size && test::wipes.entries[index].zero) {
            ++found;
        }
    }
    return found;
}

/**
 A secret stream wipes its pending state (D21): the encoder's waiting characters, two bytes, and
 the decoder's held escape and fault, three bytes, in the source after a move, at reset and at
 destruction; a public stream wipes nothing.
*/
void a_secret_streams_pending_state_is_wiped() {
    std::array<std::uint8_t, 2> const bytes{0xab, 0xcd};
    std::array<char, 1> one_character{};
    std::optional<secret_stream_encoder> encoder;
    encoder.emplace(formats::percent);
    BOOST_TEST(encoder->send(bytes).has_value());
    BOOST_TEST(test::is_step(encoder->receive(one_character), 1, codecs::flow::output_pending));
    test::clear_wipes();
    secret_stream_encoder moved_encoder{std::move(*encoder)};
    BOOST_TEST_EQ(test::wipes_in(*encoder, 2), 1U);
    test::clear_wipes();
    moved_encoder.reset();
    BOOST_TEST_EQ(test::wipes_in(moved_encoder, 2), 1U);
    BOOST_TEST_EQ(test::wipes_at_destruction(encoder, 2), 1U);

    std::optional<secret_stream_decoder> decoder;
    decoder.emplace(formats::percent);
    BOOST_TEST(decoder->send(test::characters_of("a%4")).has_value());
    std::array<std::uint8_t, 1> one_byte{};
    BOOST_TEST(test::is_step(decoder->receive(one_byte), 1, codecs::flow::needs_input));
    test::clear_wipes();
    secret_stream_decoder moved_decoder{std::move(*decoder)};
    BOOST_TEST_EQ(test::wipes_in(*decoder, 3), 1U);
    test::clear_wipes();
    moved_decoder.reset();
    BOOST_TEST_EQ(test::wipes_in(moved_decoder, 3), 1U);
    BOOST_TEST_EQ(test::wipes_at_destruction(decoder, 3), 1U);

    // The temporaries that held secret bytes are wiped too: for each byte the encoder wipes its
    // character and its escape of three, the decoder's verdict its copy of the progress.
    {
        secret_stream_encoder fresh_encoder{formats::percent};
        std::array<char, 16> room{};
        test::clear_wipes();
        BOOST_TEST(fresh_encoder.send(bytes).has_value());
        BOOST_TEST(fresh_encoder.receive(room).has_value());
        BOOST_TEST_EQ(wipes_of_size(1), 2U);
        BOOST_TEST_EQ(wipes_of_size(3), 2U);
        secret_stream_decoder fresh_decoder{formats::percent};
        std::array<std::uint8_t, 4> room_bytes{};
        BOOST_TEST(fresh_decoder.send(test::characters_of("a%4")).has_value());
        BOOST_TEST(fresh_decoder.flush().has_value());
        test::clear_wipes();
        BOOST_TEST(!fresh_decoder.receive(room_bytes).has_value());
        BOOST_TEST_EQ(wipes_of_size(3), 1U);
    }

    // A public stream wipes nothing.
    test::clear_wipes();
    {
        stream_encoder public_encoder{formats::percent};
        BOOST_TEST(public_encoder.send(bytes).has_value());
        BOOST_TEST(public_encoder.receive(one_character).has_value());
        public_encoder.reset();
        stream_decoder public_decoder{formats::percent};
        BOOST_TEST(public_decoder.send(test::characters_of("a%4")).has_value());
        public_decoder.reset();
    }
    BOOST_TEST_EQ(test::wipes.count, 0U);
}

}  // namespace

int main() {
    every_chunking_equals_boost_urls_functions();
    a_thousand_random_inputs();
    invalid_texts_give_the_one_shot_error_after_flush();
    send_while_output_is_pending();
    after_the_end();
    after_an_error();
    no_byte_after_a_known_fault();
    empty_input();
    a_moved_from_stream_converts_from_the_start(codecs::encoder(formats::percent),
                                                codecs::decoder(formats::percent));
    a_moved_from_stream_converts_from_the_start(
        codecs::encoder(formats::percent, codecs::secret_operation),
        codecs::decoder(formats::percent, codecs::secret_operation));
    a_file_with_no_heap();
    a_secret_streams_pending_state_is_wiped();
    return boost::report_errors();
}
