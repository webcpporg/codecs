// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The formats as transformers (D20): encoder and decoder are a format's one-shot transformer
// always and its stream transformer through stream_codec, here on letters, whose stream codec
// keeps the protocol's error rules (D18, B23, B44). Every chunking of an input equals the one-shot
// form, the valid and the invalid ones; a send while output is pending accepts nothing; the call
// that reports a data error writes nothing; a fault of the configuration comes first, in both
// forms; an error stays until reset; over's transformers stream through a pipe of its links when
// both stream; a moved-from encoder or decoder converts from the start (Review Focus 5); a secret
// transformer runs the format's secret arithmetic (R7); a decoder that holds takes a capacity and
// gives what it read (B39). The refusals are message cases (test/messages).

#include "support/chunkings.hpp"
#include "support/letters.hpp"
#include "support/tagged_letters.hpp"

#include <webcpp/codecs.hpp>

#include <boost/core/lightweight_test.hpp>
#include <boost/system/error_code.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <random>
#include <span>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <vector>

namespace holding_formats {
namespace {

/**
 The type of the format holding_letters, of this test's own: whole_letters' codec, and a stream
 decoder that declares that it holds its input and gives what it read, as bech32's and the
 armor's do; its streams are letters'.
*/
struct holding_letters_t : webcpp::codecs::test::whole_letters_t {
    /** The format's name. */
    static constexpr std::string_view name = "holding_letters";
};

/** The format holding_letters. */
constexpr holding_letters_t holding_letters{};

}  // namespace
}  // namespace holding_formats

namespace webcpp::codecs {

/** The codec of holding_letters: whole_letters', which takes it as its base. */
template <>
struct codec<holding_formats::holding_letters_t> : codec<test::whole_letters_t> {};

/** The stream codec of holding_letters: letters', its decoder holding and giving its parts. */
template <>
struct stream_codec<holding_formats::holding_letters_t> {
    /** letters' encoder. */
    template <stream_options Options>
    class encoder : public stream_codec<test::letters_t>::encoder<Options> {
    public:
        /** letters' encoder. */
        explicit encoder(holding_formats::holding_letters_t const& /*format*/) noexcept
            : stream_codec<test::letters_t>::encoder<Options>(test::letters) {}
    };

    /** letters' decoder, which says that it holds `Options.capacity` letters. */
    template <stream_options Options>
    class decoder : public stream_codec<test::letters_t>::decoder<Options> {
    public:
        /** The decoder holds its input. */
        static constexpr bool holds = true;
        /** Its hold: the capacity, or 90 letters. */
        static constexpr std::size_t hold = Options.capacity == 0 ? 90 : Options.capacity;

        /** letters' decoder. */
        explicit decoder(holding_formats::holding_letters_t const& /*format*/) noexcept
            : stream_codec<test::letters_t>::decoder<Options>(test::letters) {}

        /** The human-readable part it read. */
        [[nodiscard]] std::string_view human_readable_part() const noexcept { return "hl"; }

        /** The label it read. */
        [[nodiscard]] std::string_view label() const noexcept { return "HOLDING"; }
    };
};

}  // namespace webcpp::codecs

namespace {

namespace codecs = webcpp::codecs;
namespace test = webcpp::codecs::test;

/** Whether a transformer has `reset`, a stream member. */
template <class T>
concept resettable = requires(T& transformer) { transformer.reset(); };

/** Whether a transformer gives a label. */
template <class T>
concept gives_label = requires(T const& transformer) { transformer.label(); };

/** Whether a transformer gives a human-readable part. */
template <class T>
concept gives_human_readable_part =
    requires(T const& transformer) { transformer.human_readable_part(); };

using letters_encoder = decltype(codecs::encoder(test::letters));
using letters_decoder = decltype(codecs::decoder(test::letters));
using whole_encoder = decltype(codecs::encoder(test::whole_letters));
using whole_decoder = decltype(codecs::decoder(test::whole_letters));
using letters_over_letters = codecs::over<test::letters_t, test::letters_t>;
using over_encoder = decltype(codecs::encoder(letters_over_letters{test::letters, test::letters}));
using over_decoder = decltype(codecs::decoder(letters_over_letters{test::letters, test::letters}));
using one_shot_over = codecs::over<test::letters_t, test::whole_letters_t>;

// A format's transformers are its one-shot transformers always, and stream transformers when it
// streams natively (D20).
static_assert(std::same_as<letters_encoder,
                           codecs::format_encoder<test::letters_t, codecs::stream_options{}>>);
static_assert(std::same_as<letters_decoder,
                           codecs::format_decoder<test::letters_t, codecs::stream_options{}>>);
static_assert(codecs::one_shot_transformer<letters_encoder>);
static_assert(codecs::stream_transformer<letters_encoder>);
static_assert(codecs::one_shot_transformer<letters_decoder>);
static_assert(codecs::stream_transformer<letters_decoder>);
static_assert(std::same_as<letters_encoder::input_type, std::uint8_t>);
static_assert(std::same_as<letters_encoder::output_type, char>);
static_assert(std::same_as<letters_decoder::input_type, char>);
static_assert(std::same_as<letters_decoder::output_type, std::uint8_t>);
static_assert(codecs::one_shot_transformer<whole_encoder>);
static_assert(!codecs::stream_transformer<whole_encoder>);
static_assert(codecs::one_shot_transformer<whole_decoder>);
static_assert(!codecs::stream_transformer<whole_decoder>);
static_assert(!resettable<whole_encoder>);

// over streams through a pipe of its links when both stream, and is one-shot otherwise (B43).
static_assert(codecs::one_shot_transformer<over_encoder>);
static_assert(codecs::stream_transformer<over_encoder>);
static_assert(codecs::one_shot_transformer<over_decoder>);
static_assert(codecs::stream_transformer<over_decoder>);
static_assert(codecs::one_shot_transformer<decltype(codecs::encoder(one_shot_over{
                  test::letters, test::whole_letters}))>);
static_assert(!codecs::stream_transformer<decltype(codecs::encoder(one_shot_over{
                  test::letters, test::whole_letters}))>);
static_assert(!codecs::stream_transformer<decltype(codecs::decoder(one_shot_over{
                  test::letters, test::whole_letters}))>);

// The bounds and constant time come from the format's codec.
static_assert(letters_encoder::max_output_size(3) == 6);
static_assert(letters_decoder::max_output_size(7) == 3);
static_assert(over_encoder::max_output_size(3) == 12);
static_assert(!codecs::is_constant_time_v<letters_encoder>);
static_assert(!codecs::is_constant_time_v<letters_decoder>);

// secret_operation and capacity<N> are options of the stream, in either order (D20).
static_assert(
    std::same_as<decltype(codecs::encoder(test::letters, codecs::secret_operation)),
                 codecs::format_encoder<test::letters_t, codecs::stream_options{.secret = true}>>);
static_assert(
    std::same_as<decltype(codecs::decoder(test::letters, codecs::secret_operation)),
                 codecs::format_decoder<test::letters_t, codecs::stream_options{.secret = true}>>);
static_assert(
    std::same_as<decltype(codecs::decoder(holding_formats::holding_letters, codecs::capacity<8>)),
                 codecs::format_decoder<holding_formats::holding_letters_t,
                                        codecs::stream_options{.capacity = 8}>>);
static_assert(
    std::same_as<decltype(codecs::decoder(holding_formats::holding_letters,
                                          codecs::secret_operation, codecs::capacity<8>)),
                 codecs::format_decoder<holding_formats::holding_letters_t,
                                        codecs::stream_options{.secret = true, .capacity = 8}>>);
static_assert(
    std::same_as<decltype(codecs::decoder(holding_formats::holding_letters, codecs::capacity<8>,
                                          codecs::secret_operation)),
                 codecs::format_decoder<holding_formats::holding_letters_t,
                                        codecs::stream_options{.secret = true, .capacity = 8}>>);
/** The options of a public stream that holds 8 letters. */
constexpr codecs::stream_options hold_of_eight{.capacity = 8};
static_assert(
    codecs::stream_codec<holding_formats::holding_letters_t>::decoder<hold_of_eight>::hold == 8);
static_assert(codecs::stream_codec<holding_formats::holding_letters_t>::decoder<
                  codecs::stream_options{}>::hold == 90);

// A decoder forwards what its stream decoder gives after flush, where it has it (B39).
static_assert(!gives_label<letters_decoder>);
static_assert(!gives_human_readable_part<letters_decoder>);
static_assert(!gives_label<letters_encoder>);
static_assert(gives_label<decltype(codecs::decoder(holding_formats::holding_letters))>);
static_assert(
    gives_human_readable_part<decltype(codecs::decoder(holding_formats::holding_letters))>);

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

/** The bytes of `text` as the span an encoder reads. */
std::span<std::uint8_t const> bytes_of(std::span<std::uint8_t const> bytes) {
    return bytes;
}

/**
 Streams every chunking of `input` through `transformer`, reset before each, with output spans of
 one element and of 1024, and checks that each gives `expected`.
*/
template <class Transformer, class Input, class Output>
void expect_every_chunking(Transformer& transformer, std::span<Input const> input,
                           Output const& expected) {
    std::size_t chunkings = 0;
    test::for_each_chunking(input, [&](std::span<std::span<Input const> const> chunks) {
        for (std::size_t const span_size : {std::size_t{1}, std::size_t{1024}}) {
            transformer.reset();
            auto const streamed = test::stream_whole(transformer, chunks, span_size);
            BOOST_TEST(streamed.has_value());
            if (streamed) {
                BOOST_TEST(std::ranges::equal(streamed.value(), expected));
            }
        }
        ++chunkings;
    });
    BOOST_TEST(chunkings > 0);
}

/** encoder(letters) and decoder(letters) over every chunking equal the one-shot forms. */
void every_chunking_equals_the_one_shot_form() {
    auto encoder = codecs::encoder(test::letters);
    auto decoder = codecs::decoder(test::letters);
    for (std::size_t const size : std::array<std::size_t, 6>{0, 1, 31, 32, 33, 1000}) {
        std::vector<std::uint8_t> const bytes = random_bytes(size);
        auto const text = codecs::encode(test::letters, bytes);
        BOOST_TEST_EQ(text.value().size(), 2 * size);
        expect_every_chunking(encoder, bytes_of(bytes), text.value());
        expect_every_chunking(decoder, characters_of(text.value()), bytes);
    }
}

/**
 Sends `chunks` to `transformer`, receiving into spans of `span_size` after each but the last, and
 checks that no call fails before flush; then returns the error of flush, or of the receive after
 it when the last chunk is still borrowed, which must write nothing (B44).
*/
template <class Transformer>
boost::system::error_code error_after_flush(
    Transformer& transformer,
    std::span<std::span<typename Transformer::input_type const> const> chunks,
    std::size_t span_size) {
    using output_type = Transformer::output_type;
    std::vector<output_type> span_buffer(span_size);
    for (std::size_t index = 0; index < chunks.size(); ++index) {
        auto const sent = transformer.send(chunks[index]);
        BOOST_TEST(sent.has_value() && sent->count == chunks[index].size());
        while (index + 1 < chunks.size()) {
            auto const received = transformer.receive(std::span{span_buffer});
            BOOST_TEST(received.has_value());
            if (!received || received->flow != codecs::flow::output_pending) {
                break;
            }
        }
    }
    auto const flushed = transformer.flush();
    if (!flushed) {
        return flushed.error();
    }
    BOOST_TEST(flushed.value() == codecs::flow::output_pending);
    std::ranges::fill(span_buffer, static_cast<output_type>(0x5a));
    auto const received = transformer.receive(std::span{span_buffer});
    BOOST_TEST(!received.has_value());
    BOOST_TEST(std::ranges::all_of(span_buffer, [](output_type element) {
        return element == static_cast<output_type>(0x5a);
    }));
    return received ? boost::system::error_code{} : received.error();
}

/**
 An invalid text gives the one-shot form's error after flush, for every chunking, and nothing
 before it: "abq" split everywhere is invalid_character, a text of an odd length invalid_length,
 and a character from 0x80 up is invalid_character with `char` signed (Review Focus 1).
*/
void invalid_texts_give_the_one_shot_error_after_flush() {
    auto decoder = codecs::decoder(test::letters);
    std::string const high_character{'a', 'b', static_cast<char>(0xc1), 'b'};
    std::array<std::string_view, 5> const texts{
        std::string_view{"abq"},    std::string_view{"abc"},          std::string_view{"qbc"},
        std::string_view{"abcdeq"}, std::string_view{high_character},
    };
    for (std::string_view const text : texts) {
        auto const one_shot = codecs::decode(test::letters, text);
        BOOST_TEST(!one_shot.has_value());
        test::for_each_chunking(
            characters_of(text), [&](std::span<std::span<char const> const> chunks) {
                for (std::size_t const span_size : {std::size_t{1}, std::size_t{1024}}) {
                    decoder.reset();
                    BOOST_TEST(error_after_flush(decoder, chunks, span_size) == one_shot.error());
                    decoder.reset();
                    auto const streamed = test::stream_whole(decoder, chunks, span_size);
                    BOOST_TEST(!streamed.has_value() && streamed.error() == one_shot.error());
                }
            });
    }
    BOOST_TEST(codecs::decode(test::letters, std::string_view{"abq"}).error() ==
               codecs::error::invalid_character);
    BOOST_TEST(codecs::decode(test::letters, std::string_view{"abc"}).error() ==
               codecs::error::invalid_length);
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

/**
 The spec's "Send while output is pending", on letters: 64 bytes then 4 more before any receive
 give {64, output_pending} then {0, output_pending}, and the second send is accepted once the
 output is received. A finished encoder accepts nothing: {0, finished}.
*/
void send_while_output_is_pending() {
    std::vector<std::uint8_t> const bytes = random_bytes(68);
    auto encoder = codecs::encoder(test::letters);
    auto const first = encoder.send(std::span{bytes}.first(64));
    BOOST_TEST(first.has_value() && first->count == 64 &&
               first->flow == codecs::flow::output_pending);
    auto const second = encoder.send(std::span{bytes}.subspan(64));
    BOOST_TEST(second.has_value() && second->count == 0 &&
               second->flow == codecs::flow::output_pending);
    BOOST_TEST_EQ(receive_until_done(encoder, 100), 128U);
    auto const again = encoder.send(std::span{bytes}.subspan(64));
    BOOST_TEST(again.has_value() && again->count == 4 &&
               again->flow == codecs::flow::output_pending);
    BOOST_TEST_EQ(receive_until_done(encoder, 3), 8U);
    auto const flushed = encoder.flush();
    BOOST_TEST(flushed.has_value() && flushed.value() == codecs::flow::finished);
    auto const after_end = encoder.send(std::span{bytes}.first(1));
    BOOST_TEST(after_end.has_value() && after_end->count == 0 &&
               after_end->flow == codecs::flow::finished);
    auto const second_flush = encoder.flush();
    BOOST_TEST(second_flush.has_value() && second_flush.value() == codecs::flow::finished);

    // An empty input is accepted whole and absorbed: needs_input.
    encoder.reset();
    auto const nothing = encoder.send({});
    BOOST_TEST(nothing.has_value() && nothing->count == 0 &&
               nothing->flow == codecs::flow::needs_input);
    // A lone letter is absorbed into the decoder's state, which frees the input at once.
    auto decoder = codecs::decoder(test::letters);
    auto const lone = decoder.send(characters_of("a"));
    BOOST_TEST(lone.has_value() && lone->count == 1 && lone->flow == codecs::flow::needs_input);
}

/**
 The spec's "The call that fails writes nothing", on letters (B44): 4000 valid letters drained,
 then 96 letters whose last is `z`, flushed and received into a span of 1024, which the receive
 that reports invalid_character leaves unchanged.
*/
void the_call_that_fails_writes_nothing() {
    std::vector<std::uint8_t> const bytes = random_bytes(2048);
    std::string const text = codecs::encode(test::letters, bytes).value();
    auto decoder = codecs::decoder(test::letters);
    std::vector<std::uint8_t> delivered;
    auto sink = [&delivered](std::span<std::uint8_t const> piece) {
        delivered.insert(delivered.end(), piece.begin(), piece.end());
    };
    BOOST_TEST(decoder.send(characters_of(std::string_view{text}.substr(0, 4000))).has_value());
    auto const drained = codecs::drain(decoder, sink);
    BOOST_TEST(drained.has_value() && drained.value() == codecs::flow::needs_input);
    BOOST_TEST(std::ranges::equal(delivered, std::span{bytes}.first(2000)));

    std::string tail = text.substr(4000, 96);
    tail.back() = 'z';
    BOOST_TEST(decoder.send(characters_of(tail)).has_value());
    auto const flushed = decoder.flush();
    BOOST_TEST(flushed.has_value() && flushed.value() == codecs::flow::output_pending);
    std::array<std::uint8_t, 1024> span{};
    span.fill(0x5a);
    auto const received = decoder.receive(span);
    BOOST_TEST(!received.has_value() && received.error() == codecs::error::invalid_character);
    BOOST_TEST(std::ranges::all_of(span, [](std::uint8_t byte) { return byte == 0x5a; }));
}

/**
 A fault of the format's configuration is reported by the first call, before any data, whatever
 the call, and wins over a data fault, in the stream form and the one-shot form (B23).
*/
void a_configuration_fault_comes_first() {
    std::array<std::uint8_t, 3> const bytes{1, 2, 3};
    std::array<char, 8> text_buffer{};
    BOOST_TEST(codecs::encode(test::letters(true), bytes).error() == codecs::error::invalid_prefix);
    BOOST_TEST(codecs::decode(test::letters(true), std::string_view{"abq"}).error() ==
               codecs::error::invalid_prefix);

    auto encoder = codecs::encoder(test::letters(true));
    auto const transformed = encoder.transform(bytes, text_buffer);
    BOOST_TEST(!transformed.has_value() && transformed.error() == codecs::error::invalid_prefix);
    auto const sent = encoder.send(bytes);
    BOOST_TEST(!sent.has_value() && sent.error() == codecs::error::invalid_prefix);
    encoder.reset();
    auto const flushed = encoder.flush();
    BOOST_TEST(!flushed.has_value() && flushed.error() == codecs::error::invalid_prefix);
    encoder.reset();
    auto const received = encoder.receive(text_buffer);
    BOOST_TEST(!received.has_value() && received.error() == codecs::error::invalid_prefix);

    auto decoder = codecs::decoder(test::letters(true));
    std::array<std::uint8_t, 4> byte_buffer{};
    auto const decoded = decoder.transform(characters_of("abq"), byte_buffer);
    BOOST_TEST(!decoded.has_value() && decoded.error() == codecs::error::invalid_prefix);
    auto const decoder_sent = decoder.send(characters_of("abq"));
    BOOST_TEST(!decoder_sent.has_value() && decoder_sent.error() == codecs::error::invalid_prefix);
    auto const decoder_flushed = decoder.flush();
    BOOST_TEST(!decoder_flushed.has_value() &&
               decoder_flushed.error() == codecs::error::invalid_prefix);
    decoder.reset();
    auto const decoder_received = decoder.receive(byte_buffer);
    BOOST_TEST(!decoder_received.has_value() &&
               decoder_received.error() == codecs::error::invalid_prefix);
}

/**
 The spec's "After the end and after an error", on letters: after flush reports
 invalid_character, every call returns it, two receives among them, and after reset the decoder
 decodes a valid text.
*/
void an_error_stays_until_reset() {
    auto decoder = codecs::decoder(test::letters);
    BOOST_TEST(decoder.send(characters_of("abq")).has_value());
    BOOST_TEST_EQ(receive_until_done(decoder, 8), 1U);
    auto const flushed = decoder.flush();
    BOOST_TEST(!flushed.has_value() && flushed.error() == codecs::error::invalid_character);
    std::array<std::uint8_t, 4> output{};
    for (int call = 0; call < 2; ++call) {
        auto const received = decoder.receive(output);
        BOOST_TEST(!received.has_value() && received.error() == codecs::error::invalid_character);
    }
    auto const sent = decoder.send(characters_of("ab"));
    BOOST_TEST(!sent.has_value() && sent.error() == codecs::error::invalid_character);
    auto const flushed_again = decoder.flush();
    BOOST_TEST(!flushed_again.has_value() &&
               flushed_again.error() == codecs::error::invalid_character);

    decoder.reset();
    std::array<std::span<char const> const, 1> const chunks{characters_of("abcd")};
    auto const decoded = test::stream_whole(decoder, std::span{chunks}, 4);
    BOOST_TEST(decoded.has_value() && (decoded.value() == std::vector<std::uint8_t>{0x01, 0x23}));
}

/** transform is the buffer form: everything written or nothing, and output_size exact. */
void transform_is_the_buffer_form() {
    std::array<std::uint8_t, 3> const bytes{0x01, 0x23, 0xfe};
    auto const encoder = codecs::encoder(test::letters);
    std::array<char, 8> text{};
    text.fill('x');
    auto const short_output = encoder.transform(bytes, std::span{text}.first(5));
    BOOST_TEST(!short_output.has_value() &&
               short_output.error() == codecs::error::output_too_small);
    BOOST_TEST(std::ranges::all_of(text, [](char character) { return character == 'x'; }));
    auto const written = encoder.transform(bytes, text);
    BOOST_TEST(written.has_value() && written.value() == 6);
    BOOST_TEST(std::string_view(text.data(), 6) == "abcdpo");
    BOOST_TEST_EQ(encoder.output_size(bytes), 6U);

    auto const decoder = codecs::decoder(test::letters);
    std::array<std::uint8_t, 4> decoded{};
    decoded.fill(0x5a);
    auto const invalid = decoder.transform(characters_of("abq"), decoded);
    BOOST_TEST(!invalid.has_value() && invalid.error() == codecs::error::invalid_character);
    BOOST_TEST(std::ranges::all_of(decoded, [](std::uint8_t byte) { return byte == 0x5a; }));
    auto const read = decoder.transform(characters_of("abcdpo"), decoded);
    BOOST_TEST(read.has_value() && read.value() == 3);
    BOOST_TEST(std::ranges::equal(std::span{decoded}.first(3), bytes));
    BOOST_TEST_EQ(decoder.output_size(characters_of("abcdpo")), 3U);
    BOOST_TEST_EQ(decoder.output_size(characters_of("abq")), 0U);

    // A format that does not stream natively streams through buffered (D20).
    auto whole = codecs::buffered(codecs::encoder(test::whole_letters));
    std::array<std::span<std::uint8_t const> const, 2> const chunks{
        std::span{bytes}.first(1),
        std::span{bytes}.subspan(1),
    };
    auto const streamed = test::stream_whole(whole, std::span{chunks}, 1);
    BOOST_TEST(streamed.has_value() &&
               std::string_view(streamed->data(), streamed->size()) == "abcdpo");
}

/**
 encoder(over{letters, letters}) and its decoder stream through a pipe of the links and equal the
 one-shot over for every chunking, the errors of either link included (B43); an over whose link
 does not stream is one-shot and transforms as over.
*/
void over_streams_through_a_pipe() {
    letters_over_letters const chain{test::letters, test::letters};
    auto encoder = codecs::encoder(chain);
    auto decoder = codecs::decoder(chain);
    for (std::size_t const size : std::array<std::size_t, 4>{0, 1, 33, 1000}) {
        std::vector<std::uint8_t> const bytes = random_bytes(size);
        auto const text = codecs::encode(chain, bytes);
        BOOST_TEST_EQ(text.value().size(), 4 * size);
        expect_every_chunking(encoder, bytes_of(bytes), text.value());
        expect_every_chunking(decoder, characters_of(text.value()), bytes);
    }
    // The outer link's error, and the inner link's: "abq" is the letters of "abq" over letters.
    std::string const inner_fault = codecs::encode(test::letters, std::string_view{"abq"}).value();
    for (std::string_view const text : {std::string_view{"abq"}, std::string_view{inner_fault}}) {
        auto const one_shot = codecs::decode(chain, text);
        BOOST_TEST(!one_shot.has_value());
        test::for_each_chunking(
            characters_of(text), [&](std::span<std::span<char const> const> chunks) {
                decoder.reset();
                auto const streamed = test::stream_whole(decoder, chunks, 3);
                BOOST_TEST(!streamed.has_value() && streamed.error() == one_shot.error());
            });
    }

    std::array<std::uint8_t, 2> const bytes{0x12, 0xab};
    auto const one_shot_encoder =
        codecs::encoder(one_shot_over{test::letters, test::whole_letters});
    std::array<char, 8> text{};
    auto const written = one_shot_encoder.transform(bytes, text);
    auto const expected = codecs::encode(one_shot_over{test::letters, test::whole_letters}, bytes);
    BOOST_TEST(written.has_value() && written.value() == 8);
    BOOST_TEST(std::string_view(text.data(), 8) == expected.value());
}

/**
 A moved-from encoder or decoder is in the state reset leaves and converts a new input from the
 start, while the target goes on with the stream it took (Review Focus 5): letters' encoder with a
 letter pending, its decoder with a letter held, and over's encoder, moved by construction and by
 assignment.
*/
void a_moved_from_transformer_restarts() {
    std::vector<std::uint8_t> const bytes = random_bytes(31);
    std::string const text = codecs::encode(test::letters, bytes).value();
    std::array<std::span<std::uint8_t const> const, 1> const byte_chunks{bytes_of(bytes)};
    std::array<std::span<char const> const, 1> const text_chunks{characters_of(text)};

    auto source = codecs::encoder(test::letters);
    BOOST_TEST(source.send(bytes).has_value());
    std::array<char, 3> start{};
    auto const begun = source.receive(start);
    BOOST_TEST(begun.has_value() && begun->count == 3 &&
               begun->flow == codecs::flow::output_pending);
    auto target{std::move(source)};
    std::string rest(text.size() - 3, '\0');
    auto const continued = target.receive(std::span{rest});
    BOOST_TEST(continued.has_value() && continued->count == rest.size());
    BOOST_TEST(std::string(start.data(), 3) + rest == text);
    // NOLINTNEXTLINE(bugprone-use-after-move): a moved-from encoder converts from the start
    auto const restarted = test::stream_whole(source, std::span{byte_chunks}, 7);
    BOOST_TEST(restarted.has_value() &&
               std::string_view(restarted->data(), restarted->size()) == text);

    auto decoder_source = codecs::decoder(test::letters);
    BOOST_TEST(decoder_source.send(characters_of(std::string_view{text}.substr(0, 3))).has_value());
    BOOST_TEST_EQ(receive_until_done(decoder_source, 4), 1U);
    auto decoder_target = codecs::decoder(test::letters);
    decoder_target = std::move(decoder_source);
    BOOST_TEST(decoder_target.send(characters_of(std::string_view{text}.substr(3))).has_value());
    BOOST_TEST_EQ(receive_until_done(decoder_target, 64), bytes.size() - 1);
    // NOLINTNEXTLINE(bugprone-use-after-move): a moved-from decoder converts from the start
    auto const decoded = test::stream_whole(decoder_source, std::span{text_chunks}, 5);
    BOOST_TEST(decoded.has_value() && decoded.value() == bytes);

    letters_over_letters const chain{test::letters, test::letters};
    std::string const chain_text = codecs::encode(chain, bytes).value();
    auto over_source = codecs::encoder(chain);
    BOOST_TEST(over_source.send(bytes).has_value());
    auto over_target{std::move(over_source)};
    BOOST_TEST(over_target.flush().has_value());
    std::string chain_output(chain_text.size() + 1, '\0');
    auto const chain_received = over_target.receive(std::span{chain_output});
    BOOST_TEST(chain_received.has_value() && chain_received->count == chain_text.size() &&
               chain_received->flow == codecs::flow::finished);
    BOOST_TEST(std::string_view(chain_output.data(), chain_text.size()) == chain_text);
    // NOLINTNEXTLINE(bugprone-use-after-move): a moved-from encoder converts from the start
    auto const chain_restarted = test::stream_whole(over_source, std::span{byte_chunks}, 11);
    BOOST_TEST(chain_restarted.has_value() &&
               std::string_view(chain_restarted->data(), chain_restarted->size()) == chain_text);
}

/**
 A secret transformer runs the format's secret arithmetic, a public one never (ruling R7), in
 transform and output_size, and so does buffered over it at flush (D21).
*/
void a_secret_transformer_runs_the_secret_arithmetic() {
    std::array<std::uint8_t, 2> const bytes{0x12, 0xab};
    std::array<char, 4> text{};
    std::array<std::uint8_t, 2> decoded{};

    test::tagged_calls.reset();
    auto const public_encoder = codecs::encoder(test::tagged_letters);
    BOOST_TEST(public_encoder.transform(bytes, text).has_value());
    BOOST_TEST_EQ(public_encoder.output_size(bytes), 4U);
    auto const public_decoder = codecs::decoder(test::tagged_letters);
    BOOST_TEST(public_decoder.transform(characters_of("bcklpo"), decoded).error() ==
               codecs::error::output_too_small);
    BOOST_TEST_EQ(test::tagged_calls.total(), 0U);

    auto const secret_encoder = codecs::encoder(test::tagged_letters, codecs::secret_operation);
    BOOST_TEST(secret_encoder.transform(bytes, text).has_value());
    BOOST_TEST(std::string_view(text.data(), text.size()) == "bckl");
    BOOST_TEST_EQ(test::tagged_calls.encode, 1U);
    BOOST_TEST_EQ(test::tagged_calls.encoded_size, 1U);
    BOOST_TEST_EQ(secret_encoder.output_size(bytes), 4U);
    BOOST_TEST_EQ(test::tagged_calls.encoded_size, 2U);

    auto const secret_decoder = codecs::decoder(test::tagged_letters, codecs::secret_operation);
    BOOST_TEST(secret_decoder.transform(characters_of("bckl"), decoded).has_value());
    BOOST_TEST(std::ranges::equal(decoded, bytes));
    BOOST_TEST_EQ(test::tagged_calls.decode, 1U);
    BOOST_TEST_EQ(test::tagged_calls.decoded_size, 1U);
    BOOST_TEST_EQ(secret_decoder.output_size(characters_of("bckl")), 2U);
    BOOST_TEST_EQ(test::tagged_calls.decoded_size, 2U);

    test::tagged_calls.reset();
    auto accumulated = codecs::buffered(
        codecs::encoder(test::tagged_letters, codecs::secret_operation), codecs::capacity<8>);
    std::array<std::span<std::uint8_t const> const, 1> const chunks{std::span{bytes}};
    auto const streamed = test::stream_whole(accumulated, std::span{chunks}, 4);
    BOOST_TEST(streamed.has_value() &&
               std::string_view(streamed->data(), streamed->size()) == "bckl");
    BOOST_TEST_EQ(test::tagged_calls.encode, 1U);
}

/**
 A decoder that holds takes a capacity, and forwards what its stream decoder gives after flush
 (B39, B47).
*/
void a_holding_decoder_gives_what_it_read() {
    auto decoder = codecs::decoder(holding_formats::holding_letters, codecs::capacity<8>);
    std::array<std::span<char const> const, 1> const chunks{characters_of("abcd")};
    auto const decoded = test::stream_whole(decoder, std::span{chunks}, 4);
    BOOST_TEST(decoded.has_value() && (decoded.value() == std::vector<std::uint8_t>{0x01, 0x23}));
    BOOST_TEST(decoder.label() == "HOLDING");
    BOOST_TEST(decoder.human_readable_part() == "hl");
    static_assert(noexcept(decoder.label()));
    static_assert(noexcept(decoder.human_readable_part()));
}

}  // namespace

int main() {
    every_chunking_equals_the_one_shot_form();
    invalid_texts_give_the_one_shot_error_after_flush();
    send_while_output_is_pending();
    the_call_that_fails_writes_nothing();
    a_configuration_fault_comes_first();
    an_error_stays_until_reset();
    transform_is_the_buffer_form();
    over_streams_through_a_pipe();
    a_moved_from_transformer_restarts();
    a_secret_transformer_runs_the_secret_arithmetic();
    a_holding_decoder_gives_what_it_read();
    return boost::report_errors();
}
