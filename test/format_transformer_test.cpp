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

#include "support/be16.hpp"
#include "support/chunkings.hpp"
#include "support/letters.hpp"
#include "support/samples.hpp"
#include "support/tagged_letters.hpp"

#include <webcpp/codecs.hpp>
#include <webcpp/codecs/base64.hpp>
#include <webcpp/codecs/hex.hpp>

#include <boost/core/lightweight_test.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <tuple>
#include <type_traits>
#include <utility>
#include <vector>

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
static_assert(std::same_as<decltype(codecs::decoder(test::holding_letters, codecs::capacity<8>)),
                           codecs::format_decoder<test::holding_letters_t,
                                                  codecs::stream_options{.capacity = 8}>>);
static_assert(
    std::same_as<decltype(codecs::decoder(test::holding_letters, codecs::secret_operation,
                                          codecs::capacity<8>)),
                 codecs::format_decoder<test::holding_letters_t,
                                        codecs::stream_options{.secret = true, .capacity = 8}>>);
static_assert(
    std::same_as<decltype(codecs::decoder(test::holding_letters, codecs::capacity<8>,
                                          codecs::secret_operation)),
                 codecs::format_decoder<test::holding_letters_t,
                                        codecs::stream_options{.secret = true, .capacity = 8}>>);
/** The options of a public stream that holds 8 letters. */
constexpr codecs::stream_options hold_of_eight{.capacity = 8};
static_assert(codecs::stream_codec<test::holding_letters_t>::decoder<hold_of_eight>::hold == 8);
static_assert(
    codecs::stream_codec<test::holding_letters_t>::decoder<codecs::stream_options{}>::hold == 90);

// A decoder forwards what its stream decoder gives after flush, where it has it (B39).
static_assert(!gives_label<letters_decoder>);
static_assert(!gives_human_readable_part<letters_decoder>);
static_assert(!gives_label<letters_encoder>);
static_assert(gives_label<decltype(codecs::decoder(test::holding_letters))>);
static_assert(gives_human_readable_part<decltype(codecs::decoder(test::holding_letters))>);

/** The bytes of `text` as the span an encoder reads. */
std::span<std::uint8_t const> bytes_of(std::span<std::uint8_t const> bytes) {
    return bytes;
}

/** encoder(letters) and decoder(letters) over every chunking equal the one-shot forms. */
void every_chunking_equals_the_one_shot_form() {
    auto encoder = codecs::encoder(test::letters);
    auto decoder = codecs::decoder(test::letters);
    for (std::size_t const size : std::array<std::size_t, 6>{0, 1, 31, 32, 33, 1000}) {
        std::vector<std::uint8_t> const bytes = test::random_bytes(size);
        auto const text = codecs::encode(test::letters, bytes);
        BOOST_TEST_EQ(text.value().size(), 2 * size);
        test::expect_every_chunking(encoder, bytes_of(bytes), text.value());
        test::expect_every_chunking(decoder, test::characters_of(text.value()), bytes);
    }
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
            test::characters_of(text), [&](std::span<std::span<char const> const> chunks) {
                for (std::size_t const span_size : {std::size_t{1}, std::size_t{1024}}) {
                    decoder.reset();
                    BOOST_TEST(test::error_after_flush(decoder, chunks, span_size) ==
                               one_shot.error());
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
    std::vector<std::uint8_t> const bytes = test::random_bytes(68);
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
    auto const lone = decoder.send(test::characters_of("a"));
    BOOST_TEST(lone.has_value() && lone->count == 1 && lone->flow == codecs::flow::needs_input);
}

/**
 The spec's "The call that fails writes nothing", on letters (B44): 4000 valid letters drained,
 then 96 letters whose last is `z`, flushed and received into a span of 1024, which the receive
 that reports invalid_character leaves unchanged.
*/
void the_call_that_fails_writes_nothing() {
    std::vector<std::uint8_t> const bytes = test::random_bytes(2048);
    std::string const text = codecs::encode(test::letters, bytes).value();
    auto decoder = codecs::decoder(test::letters);
    std::vector<std::uint8_t> delivered;
    auto sink = [&delivered](std::span<std::uint8_t const> piece) {
        delivered.insert(delivered.end(), piece.begin(), piece.end());
    };
    BOOST_TEST(
        decoder.send(test::characters_of(std::string_view{text}.substr(0, 4000))).has_value());
    auto const drained = codecs::drain(decoder, sink);
    BOOST_TEST(drained.has_value() && drained.value() == codecs::flow::needs_input);
    BOOST_TEST(std::ranges::equal(delivered, std::span{bytes}.first(2000)));

    std::string tail = text.substr(4000, 96);
    tail.back() = 'z';
    BOOST_TEST(decoder.send(test::characters_of(tail)).has_value());
    auto const flushed = decoder.flush();
    BOOST_TEST(flushed.has_value() && flushed.value() == codecs::flow::output_pending);
    std::array<std::uint8_t, 1024> span{};
    span.fill(0x5a);
    auto const received = decoder.receive(span);
    BOOST_TEST(!received.has_value() && received.error() == codecs::error::invalid_character);
    BOOST_TEST(std::ranges::all_of(span, [](std::uint8_t byte) { return byte == 0x5a; }));
}

// A codec's configuration_fault is optional: letters' and every chain's have it, whole_letters'
// has none (D3); the core asks a chain of a value codec's link through its links (B23).
static_assert(codecs::detail::has_configuration_fault<test::letters_t>);
static_assert(!codecs::detail::takes_configuration_fault<test::whole_letters_t>);
static_assert(codecs::detail::names_configuration_fault<test::letters_t>);
static_assert(!codecs::detail::names_configuration_fault<test::whole_letters_t>);
static_assert(codecs::detail::has_configuration_fault<letters_over_letters>);
static_assert(codecs::detail::has_configuration_fault<one_shot_over>);
static_assert(!codecs::detail::has_codec<codecs::over<test::letters_t, test::be16_t>>);
static_assert(noexcept(codecs::detail::configuration_fault_of(test::letters)));
static_assert(codecs::detail::configuration_fault_of(test::letters(true)) ==
              codecs::error::invalid_prefix);
static_assert(!codecs::detail::configuration_fault_of(test::letters).has_value());
static_assert(!codecs::detail::configuration_fault_of(test::whole_letters).has_value());
static_assert(codecs::detail::configuration_fault_of(codecs::over{test::letters, test::be16}) ==
              std::nullopt);
static_assert(codecs::detail::configuration_fault_of(codecs::over{
                  test::letters, codecs::over{test::letters(true), test::letters}}) ==
              codecs::error::invalid_prefix);
// encoded_size, which has no error channel, is 0 for a format whose configuration is at fault, as
// output_size is, also as a constant expression, and the format's functions are not called (D3).
static_assert(codecs::encoded_size(test::letters(true), std::array<std::uint8_t, 3>{}) == 0);
static_assert(codecs::encoded_size(test::letters, std::array<std::uint8_t, 3>{}) == 6);

/** Whether every byte of `buffer` is still 0x5a, which a call that failed must leave. */
bool untouched_bytes(std::span<std::uint8_t const> buffer) {
    return std::ranges::all_of(buffer, [](std::uint8_t byte) { return byte == 0x5a; });
}

/** The error of a fault of letters' configuration. */
constexpr codecs::error configured_fault = codecs::error::invalid_prefix;

/** Whether `outcome` failed with the fault of the configuration. */
template <class Result>
bool is_configured_fault(Result const& outcome) {
    return !outcome.has_value() && outcome.error() == configured_fault;
}

/**
 Every one-shot encode of `format`, a format whose configuration is at fault, returns the fault,
 writes nothing and leaves its token as it was: into the default results, a buffer too small and
 one large enough, every token, and `transform` and `output_size` of its encoders (B23).
*/
template <class Format>
void expect_the_fault_in_every_encode(Format const& format) {
    std::array<std::uint8_t, 3> const bytes{0x01, 0x23, 0xfe};
    std::vector<std::uint8_t> const heap_bytes(bytes.begin(), bytes.end());
    BOOST_TEST(is_configured_fault(codecs::encode(format, bytes)));
    BOOST_TEST(is_configured_fault(codecs::encode(format, heap_bytes)));
    BOOST_TEST_EQ(codecs::encoded_size(format, bytes), 0U);
    BOOST_TEST_EQ(codecs::encoded_size(format, heap_bytes), 0U);
    BOOST_TEST_EQ(codecs::encoded_size(format, webcpp::secure::secret<3>{}), 0U);
    std::array<char, 64> text_buffer{};
    text_buffer.fill('x');
    BOOST_TEST(is_configured_fault(codecs::encode(format, bytes, std::span{text_buffer})));
    BOOST_TEST(is_configured_fault(codecs::encode(format, bytes, std::span{text_buffer}.first(1))));
    std::string appended{"kept"};
    BOOST_TEST(
        is_configured_fault(codecs::encode(format, bytes, codecs::tokens::append_to(appended))));
    std::string assigned{"kept"};
    BOOST_TEST(
        is_configured_fault(codecs::encode(format, bytes, codecs::tokens::assign_to(assigned))));
    BOOST_TEST(appended == "kept" && assigned == "kept");
    BOOST_TEST(is_configured_fault(codecs::encode(format, bytes, codecs::tokens::return_string)));
    BOOST_TEST(is_configured_fault(codecs::encode(format, bytes, codecs::tokens::fixed<1>{})));
    BOOST_TEST(is_configured_fault(codecs::encode(format, bytes, codecs::tokens::secret)));
    BOOST_TEST(is_configured_fault(codecs::encode(format, heap_bytes, codecs::tokens::secret)));
    auto const encoder = codecs::encoder(format);
    BOOST_TEST(is_configured_fault(encoder.transform(bytes, text_buffer)));
    BOOST_TEST_EQ(encoder.output_size(bytes), 0U);
    auto const secret_encoder = codecs::encoder(format, codecs::secret_operation);
    BOOST_TEST(is_configured_fault(secret_encoder.transform(bytes, text_buffer)));
    BOOST_TEST(std::ranges::all_of(text_buffer, [](char character) { return character == 'x'; }));
}

/**
 Every one-shot decode of `text` in `format`, a format whose configuration is at fault, returns
 the fault, writes nothing and leaves its token as it was: into the default result, a buffer,
 every token, the typed results whose own checks would fail, and `transform` and `output_size` of
 its decoders (B23).
*/
template <class Format>
void expect_the_fault_in_every_decode(Format const& format, std::string_view text) {
    BOOST_TEST(is_configured_fault(codecs::decode(format, text)));
    std::array<std::uint8_t, 64> byte_buffer{};
    byte_buffer.fill(0x5a);
    BOOST_TEST(is_configured_fault(codecs::decode(format, text, std::span{byte_buffer})));
    BOOST_TEST(is_configured_fault(codecs::decode(format, text, std::span{byte_buffer}.first(0))));
    std::vector<std::uint8_t> appended{0x5a};
    BOOST_TEST(
        is_configured_fault(codecs::decode(format, text, codecs::tokens::append_to(appended))));
    std::vector<std::uint8_t> assigned{0x5a};
    BOOST_TEST(
        is_configured_fault(codecs::decode(format, text, codecs::tokens::assign_to(assigned))));
    BOOST_TEST(appended == std::vector<std::uint8_t>{0x5a} &&
               assigned == std::vector<std::uint8_t>{0x5a});
    BOOST_TEST(is_configured_fault(codecs::decode(format, text, codecs::tokens::return_string)));
    BOOST_TEST(is_configured_fault(codecs::decode(format, text, codecs::tokens::fixed<1>{})));
    BOOST_TEST(is_configured_fault(codecs::decode(format, text, codecs::tokens::secret)));
    BOOST_TEST(is_configured_fault(codecs::decode<std::array<std::uint8_t, 1>>(format, text)));
    BOOST_TEST(is_configured_fault(codecs::decode<codecs::bytes<1>>(format, text)));
    BOOST_TEST(is_configured_fault(codecs::decode<std::vector<std::uint8_t>>(format, text)));
    BOOST_TEST(is_configured_fault(codecs::decode<webcpp::secure::secret<1>>(format, text)));
    BOOST_TEST(
        is_configured_fault(codecs::decode<std::string>(format, text, std::allocator<char>{})));
    auto const decoder = codecs::decoder(format);
    BOOST_TEST(is_configured_fault(decoder.transform(test::characters_of(text), byte_buffer)));
    BOOST_TEST_EQ(decoder.output_size(test::characters_of(text)), 0U);
    auto const secret_decoder = codecs::decoder(format, codecs::secret_operation);
    BOOST_TEST(
        is_configured_fault(secret_decoder.transform(test::characters_of(text), byte_buffer)));
    BOOST_TEST(untouched_bytes(byte_buffer));
}

/** Every one-shot encode of `format` and every decode of each of `texts` return the fault. */
template <class Format>
void expect_the_fault_in_every_one_shot_form(Format const& format,
                                             std::span<std::string_view const> texts) {
    expect_the_fault_in_every_encode(format);
    for (std::string_view const text : texts) {
        expect_the_fault_in_every_decode(format, text);
    }
}

/**
 A fault of the format's configuration is checked first and wins over every data error, in every
 one-shot form (B23): of letters(true), of a chain whose outer link's configuration is at fault and
 of one whose inner link's is, the texts of the outer link's data error and of the inner link's
 included, of a chain of chains, and of a chain of a value codec's link. Each text gives its data
 error where no configuration is at fault, which the fault then beats.
*/
void a_configuration_fault_wins_in_every_one_shot_form() {
    std::string const inner_invalid_character =
        codecs::encode(test::letters, std::string_view{"abq"}).value();
    std::string const inner_invalid_length =
        codecs::encode(test::letters, std::string_view{"abc"}).value();
    std::string const inner_valid = codecs::encode(test::letters, std::string_view{"abcd"}).value();
    letters_over_letters const chain{test::letters, test::letters};
    BOOST_TEST(codecs::decode(test::letters, std::string_view{"abq"}).error() ==
               codecs::error::invalid_character);
    BOOST_TEST(codecs::decode(test::letters, std::string_view{"abc"}).error() ==
               codecs::error::invalid_length);
    BOOST_TEST(codecs::decode(chain, std::string_view{"abq"}).error() ==
               codecs::error::invalid_character);
    BOOST_TEST(codecs::decode(chain, inner_invalid_character).error() ==
               codecs::error::invalid_character);
    BOOST_TEST(codecs::decode(chain, inner_invalid_length).error() ==
               codecs::error::invalid_length);

    std::array<std::string_view, 3> const letters_texts{"abq", "abc", "abcd"};
    expect_the_fault_in_every_one_shot_form(test::letters(true), letters_texts);

    std::array<std::string_view, 4> const chain_texts{
        "abq",
        inner_invalid_character,
        inner_invalid_length,
        inner_valid,
    };
    expect_the_fault_in_every_one_shot_form(
        letters_over_letters{test::letters(true), test::letters}, chain_texts);
    expect_the_fault_in_every_one_shot_form(
        letters_over_letters{test::letters, test::letters(true)}, chain_texts);
    expect_the_fault_in_every_one_shot_form(
        codecs::over{test::letters, letters_over_letters{test::letters, test::letters(true)}},
        chain_texts);
    expect_the_fault_in_every_one_shot_form(
        codecs::over{letters_over_letters{test::letters, test::letters(true)}, test::letters},
        chain_texts);

    // over's own encoded_size probes the chain's configuration before it runs the inner link, as
    // the core's does: 0, where the links, which check nothing of it, would give a size.
    std::array<std::uint8_t, 3> const chain_bytes{0x01, 0x23, 0xfe};
    for (letters_over_letters const& faulted_chain : {
             letters_over_letters{test::letters(true), test::letters},
             letters_over_letters{test::letters, test::letters(true)},
         }) {
        BOOST_TEST_EQ(codecs::codec<letters_over_letters>::encoded_size(
                          faulted_chain, std::span<std::uint8_t const>{chain_bytes}),
                      0U);
        BOOST_TEST_EQ(codecs::codec<letters_over_letters>::encoded_size(
                          codecs::detail::secret_tag{}, faulted_chain,
                          std::span<std::uint8_t const>{chain_bytes}),
                      0U);
    }
    BOOST_TEST_EQ(codecs::codec<letters_over_letters>::encoded_size(
                      chain, std::span<std::uint8_t const>{chain_bytes}),
                  12U);

    // A chain of a value codec's link, which has no codec: its outer link's fault comes first, in
    // the encode of a value into the default result, a buffer and a token, and in its typed decode.
    auto const value_chain = codecs::over{test::letters(true), test::be16};
    using value_chain_codec =
        codecs::value_codec<std::remove_const_t<decltype(value_chain)>, test::number>;
    BOOST_TEST_EQ(codecs::encoded_size(value_chain, test::number{0x1234}), 0U);
    BOOST_TEST_EQ(value_chain_codec::encoded_size(value_chain, test::number{0x1234}), 0U);
    BOOST_TEST_EQ(
        codecs::encoded_size(codecs::over{test::letters, test::be16}, test::number{0x1234}), 4U);
    BOOST_TEST(
        codecs::decode<test::number>(codecs::over{test::letters, test::be16}, "bcdebz").error() ==
        codecs::error::invalid_character);
    BOOST_TEST(is_configured_fault(codecs::encode(value_chain, test::number{0x1234})));
    std::array<char, 8> value_text{};
    value_text.fill('x');
    BOOST_TEST(is_configured_fault(
        codecs::encode(value_chain, test::number{0x1234}, std::span{value_text})));
    BOOST_TEST(std::ranges::all_of(value_text, [](char character) { return character == 'x'; }));
    std::string value_appended{"kept"};
    BOOST_TEST(is_configured_fault(codecs::encode(value_chain, test::number{0x1234},
                                                  codecs::tokens::append_to(value_appended))));
    BOOST_TEST_EQ(value_appended, "kept");
    BOOST_TEST(is_configured_fault(
        codecs::encode(value_chain, test::number{0x1234}, codecs::tokens::secret)));
    for (std::string_view const text : {std::string_view{"bcde"}, std::string_view{"bcdebz"}}) {
        BOOST_TEST(is_configured_fault(codecs::decode<test::number>(value_chain, text)));
    }
}

/**
 Every stream call of `transformer`, a transformer of a format whose configuration is at fault,
 returns the fault and writes nothing, twice over and again after `reset`: `send` of `input`,
 `receive` and `flush`, whatever the order (B23).
*/
template <class Transformer>
void expect_the_fault_from_every_stream_call(
    Transformer& transformer, std::span<typename Transformer::input_type const> input) {
    using output_type = Transformer::output_type;
    std::array<output_type, 16> output{};
    output.fill(static_cast<output_type>(0x5a));
    for (int round = 0; round < 2; ++round) {
        BOOST_TEST(is_configured_fault(transformer.send(input)));
        BOOST_TEST(is_configured_fault(transformer.receive(output)));
        BOOST_TEST(is_configured_fault(transformer.flush()));
        BOOST_TEST(is_configured_fault(transformer.receive(output)));
        BOOST_TEST(is_configured_fault(transformer.send(input)));
        BOOST_TEST(is_configured_fault(transformer.flush()));
        transformer.reset();
    }
    BOOST_TEST(std::ranges::all_of(
        output, [](output_type element) { return element == static_cast<output_type>(0x5a); }));
}

/**
 The first stream call of a fresh transformer that `make` gives, `send`, `receive`, `flush` or one
 after `reset`, returns the fault of the configuration, and so does every call after it, of the
 transformer, of the one moved to and of the one moved from, for every chunking of `input` and
 through `drain` (B23).
*/
template <class Make>
void expect_the_fault_from_the_first_stream_call(
    Make make, std::span<typename decltype(make())::input_type const> input) {
    using output_type = decltype(make())::output_type;
    std::array<output_type, 16> output{};
    auto by_send = make();
    BOOST_TEST(is_configured_fault(by_send.send(input)));
    expect_the_fault_from_every_stream_call(by_send, input);
    auto by_receive = make();
    BOOST_TEST(is_configured_fault(by_receive.receive(output)));
    expect_the_fault_from_every_stream_call(by_receive, input);
    auto by_flush = make();
    BOOST_TEST(is_configured_fault(by_flush.flush()));
    expect_the_fault_from_every_stream_call(by_flush, input);
    auto by_reset = make();
    by_reset.reset();
    BOOST_TEST(is_configured_fault(by_reset.send(input)));

    // A moved-to transformer and the moved-from one keep the format, and its fault.
    auto moved_to{std::move(by_send)};
    expect_the_fault_from_every_stream_call(moved_to, input);
    // NOLINTNEXTLINE(bugprone-use-after-move): a moved-from transformer keeps its format
    expect_the_fault_from_every_stream_call(by_send, input);
    by_receive = std::move(moved_to);
    expect_the_fault_from_every_stream_call(by_receive, input);

    // Every chunking ends in the fault at the first call, and drain reports it.
    test::for_each_chunking(
        input, [&](std::span<std::span<typename decltype(make())::input_type const> const> chunks) {
            by_flush.reset();
            auto const streamed = test::stream_whole(by_flush, chunks, 4);
            BOOST_TEST(is_configured_fault(streamed));
        });
    auto drained = make();
    BOOST_TEST(is_configured_fault(drained.send(input)));
    BOOST_TEST(is_configured_fault(codecs::drain(drained, [](auto /*piece*/) noexcept {})));
}

/**
 A fault of the format's configuration is reported by a stream's first call, whatever it is, and
 by every call until the transformer is gone, `reset` changing nothing, and nothing reaches the
 stream codec (B23): of letters(true), and of a chain whose outer link's configuration is at fault
 or whose inner link's is, which the pipe of the links would otherwise report later (the inner
 link's fault at the first receive, the outer link's data error before the inner link's fault).
*/
void a_configuration_fault_comes_from_the_first_stream_call() {
    std::vector<std::uint8_t> const bytes = test::random_bytes(40);
    std::string const valid = codecs::encode(test::letters, bytes).value();
    std::string const inner_invalid_length =
        codecs::encode(test::letters, std::string_view{"abc"}).value();
    std::array<std::string_view, 4> const texts{"abq", "abc", valid, inner_invalid_length};

    auto const formats = std::make_tuple(
        test::letters(true), letters_over_letters{test::letters(true), test::letters},
        letters_over_letters{test::letters, test::letters(true)},
        codecs::over{test::letters, letters_over_letters{test::letters, test::letters(true)}});
    std::apply(
        [&](auto const&... format) {
            (expect_the_fault_from_the_first_stream_call([&] { return codecs::encoder(format); },
                                                         bytes_of(bytes)),
             ...);
            (expect_the_fault_from_the_first_stream_call(
                 [&] { return codecs::encoder(format, codecs::secret_operation); },
                 bytes_of(bytes)),
             ...);
            for (std::string_view const text : texts) {
                (expect_the_fault_from_the_first_stream_call(
                     [&] { return codecs::decoder(format); }, test::characters_of(text)),
                 ...);
            }
        },
        formats);

    // The cases a pipe of the links alone got wrong: the inner link's fault surfaced at the first
    // receive, after {n, output_pending}; the outer link's data error beat the inner link's fault.
    auto encoder = codecs::encoder(letters_over_letters{test::letters(true), test::letters});
    BOOST_TEST(is_configured_fault(encoder.send(bytes_of(bytes))));
    auto decoder = codecs::decoder(letters_over_letters{test::letters, test::letters(true)});
    BOOST_TEST(is_configured_fault(decoder.send(test::characters_of("abq"))));
    BOOST_TEST(is_configured_fault(decoder.flush()));
    std::array<std::uint8_t, 4> output{};
    BOOST_TEST(is_configured_fault(decoder.receive(output)));
}

/**
 The spec's "After the end and after an error", on letters: after flush reports
 invalid_character, every call returns it, two receives among them, and after reset the decoder
 decodes a valid text.
*/
void an_error_stays_until_reset() {
    auto decoder = codecs::decoder(test::letters);
    BOOST_TEST(decoder.send(test::characters_of("abq")).has_value());
    BOOST_TEST_EQ(receive_until_done(decoder, 8), 1U);
    auto const flushed = decoder.flush();
    BOOST_TEST(!flushed.has_value() && flushed.error() == codecs::error::invalid_character);
    std::array<std::uint8_t, 4> output{};
    for (int call = 0; call < 2; ++call) {
        auto const received = decoder.receive(output);
        BOOST_TEST(!received.has_value() && received.error() == codecs::error::invalid_character);
    }
    auto const sent = decoder.send(test::characters_of("ab"));
    BOOST_TEST(!sent.has_value() && sent.error() == codecs::error::invalid_character);
    auto const flushed_again = decoder.flush();
    BOOST_TEST(!flushed_again.has_value() &&
               flushed_again.error() == codecs::error::invalid_character);

    decoder.reset();
    std::array<std::span<char const> const, 1> const chunks{test::characters_of("abcd")};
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
    auto const invalid = decoder.transform(test::characters_of("abq"), decoded);
    BOOST_TEST(!invalid.has_value() && invalid.error() == codecs::error::invalid_character);
    BOOST_TEST(std::ranges::all_of(decoded, [](std::uint8_t byte) { return byte == 0x5a; }));
    auto const read = decoder.transform(test::characters_of("abcdpo"), decoded);
    BOOST_TEST(read.has_value() && read.value() == 3);
    BOOST_TEST(std::ranges::equal(std::span{decoded}.first(3), bytes));
    BOOST_TEST_EQ(decoder.output_size(test::characters_of("abcdpo")), 3U);
    BOOST_TEST_EQ(decoder.output_size(test::characters_of("abq")), 0U);

    // Empty spans: transform writes nothing and returns 0, of the encoder and of the decoder, of a
    // format and of a chain, public and secret (Review Focus 3).
    std::span<std::uint8_t const> const no_bytes;
    std::span<char const> const no_characters;
    BOOST_TEST(encoder.transform(no_bytes, std::span<char>{}).value() == 0);
    BOOST_TEST(decoder.transform(no_characters, std::span<std::uint8_t>{}).value() == 0);
    BOOST_TEST(codecs::encoder(test::letters, codecs::secret_operation)
                   .transform(no_bytes, std::span<char>{})
                   .value() == 0);
    BOOST_TEST(codecs::decoder(test::letters, codecs::secret_operation)
                   .transform(no_characters, std::span<std::uint8_t>{})
                   .value() == 0);
    letters_over_letters const empty_chain{test::letters, test::letters};
    BOOST_TEST(codecs::encoder(empty_chain).transform(no_bytes, std::span<char>{}).value() == 0);
    BOOST_TEST(
        codecs::decoder(empty_chain).transform(no_characters, std::span<std::uint8_t>{}).value() ==
        0);
    BOOST_TEST_EQ(encoder.output_size(no_bytes), 0U);
    BOOST_TEST_EQ(decoder.output_size(no_characters), 0U);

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
        std::vector<std::uint8_t> const bytes = test::random_bytes(size);
        auto const text = codecs::encode(chain, bytes);
        BOOST_TEST_EQ(text.value().size(), 4 * size);
        test::expect_every_chunking(encoder, bytes_of(bytes), text.value());
        test::expect_every_chunking(decoder, test::characters_of(text.value()), bytes);
    }
    // The outer link's error, invalid_character of "abq", and the inner link's, invalid_length of
    // the letters of "abc": the errors differ, so that each shows which link reported it.
    std::string const inner_fault = codecs::encode(test::letters, std::string_view{"abc"}).value();
    std::array<std::pair<std::string_view, codecs::error>, 2> const faults{
        std::pair{std::string_view{"abq"}, codecs::error::invalid_character},
        std::pair{std::string_view{inner_fault}, codecs::error::invalid_length},
    };
    for (auto const& [text, expected_error] : faults) {
        auto const one_shot = codecs::decode(chain, text);
        BOOST_TEST(!one_shot.has_value() && one_shot.error() == expected_error);
        test::for_each_chunking(
            test::characters_of(text), [&](std::span<std::span<char const> const> chunks) {
                decoder.reset();
                auto const streamed = test::stream_whole(decoder, chunks, 3);
                BOOST_TEST(!streamed.has_value() && streamed.error() == expected_error);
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
 The spec's "A stream over equals the one-shot over": 1000 random bytes streamed through
 `pipe(encoder(base64), encoder(hex))` in chunks of 7 and drained into a `std::string` equal the
 one-shot `encode(over{hex, base64}, bytes)`; the decoding pipe gives the bytes back, and the
 stream of the `over` itself, which is that pipe, equals its one-shot form for every chunking.
*/
void base64_into_hex_through_a_pipe() {
    namespace formats = webcpp::codecs::formats;
    std::vector<std::uint8_t> const bytes = test::random_bytes(1000);
    auto const expected = codecs::encode(codecs::over{formats::hex, formats::base64}, bytes);
    BOOST_TEST(expected.has_value());
    auto piped = codecs::pipe(codecs::encoder(formats::base64), codecs::encoder(formats::hex));
    std::string streamed;
    auto const text_sink = [&streamed](std::span<char const> piece) {
        streamed.append(piece.data(), piece.size());
    };
    for (std::size_t offset = 0; offset < bytes.size(); offset += 7) {
        std::span<std::uint8_t const> const chunk = std::span<std::uint8_t const>{bytes}.subspan(
            offset, std::min<std::size_t>(7, bytes.size() - offset));
        std::size_t sent = 0;
        while (sent < chunk.size()) {
            auto const accepted = piped.send(chunk.subspan(sent));
            BOOST_TEST(accepted.has_value());
            if (!accepted) {
                return;
            }
            sent += accepted->count;
            BOOST_TEST(codecs::drain(piped, text_sink).has_value());
        }
    }
    BOOST_TEST(piped.flush().has_value());
    BOOST_TEST(codecs::drain(piped, text_sink).has_value());
    BOOST_TEST(expected.has_value() && streamed == expected.value());
    // The decoding pipe, hex into base64, reads the text back.
    auto unpiped = codecs::pipe(codecs::decoder(formats::hex), codecs::decoder(formats::base64));
    std::vector<std::uint8_t> back;
    auto const byte_sink = [&back](std::span<std::uint8_t const> piece) {
        back.insert(back.end(), piece.begin(), piece.end());
    };
    for (std::size_t offset = 0; offset < streamed.size(); offset += 7) {
        std::span<char const> const chunk = test::characters_of(streamed).subspan(
            offset, std::min<std::size_t>(7, streamed.size() - offset));
        std::size_t sent = 0;
        while (sent < chunk.size()) {
            auto const accepted = unpiped.send(chunk.subspan(sent));
            BOOST_TEST(accepted.has_value());
            if (!accepted) {
                return;
            }
            sent += accepted->count;
            BOOST_TEST(codecs::drain(unpiped, byte_sink).has_value());
        }
    }
    BOOST_TEST(unpiped.flush().has_value());
    BOOST_TEST(codecs::drain(unpiped, byte_sink).has_value());
    BOOST_TEST(back == bytes);
    // Every chunking of the over's own stream equals its one-shot form.
    std::span<std::uint8_t const> const twenty = std::span<std::uint8_t const>{bytes}.first(20);
    auto over_encoder = codecs::encoder(codecs::over{formats::hex, formats::base64});
    test::expect_every_chunking(
        over_encoder, twenty,
        codecs::encode(codecs::over{formats::hex, formats::base64}, twenty).value());
}

/**
 A moved-from encoder or decoder is in the state reset leaves and converts a new input from the
 start, while the target goes on with the stream it took (Review Focus 5): letters' encoder with a
 letter pending, its decoder with a letter held, and over's encoder, moved by construction and by
 assignment.
*/
void a_moved_from_transformer_restarts() {
    std::vector<std::uint8_t> const bytes = test::random_bytes(31);
    std::string const text = codecs::encode(test::letters, bytes).value();
    std::array<std::span<std::uint8_t const> const, 1> const byte_chunks{bytes_of(bytes)};
    std::array<std::span<char const> const, 1> const text_chunks{test::characters_of(text)};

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
    BOOST_TEST(
        decoder_source.send(test::characters_of(std::string_view{text}.substr(0, 3))).has_value());
    BOOST_TEST_EQ(receive_until_done(decoder_source, 4), 1U);
    auto decoder_target = codecs::decoder(test::letters);
    decoder_target = std::move(decoder_source);
    BOOST_TEST(
        decoder_target.send(test::characters_of(std::string_view{text}.substr(3))).has_value());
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
    BOOST_TEST(public_decoder.transform(test::characters_of("bcklpo"), decoded).error() ==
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
    BOOST_TEST(secret_decoder.transform(test::characters_of("bckl"), decoded).has_value());
    BOOST_TEST(std::ranges::equal(decoded, bytes));
    BOOST_TEST_EQ(test::tagged_calls.decode, 1U);
    BOOST_TEST_EQ(test::tagged_calls.decoded_size, 1U);
    BOOST_TEST_EQ(secret_decoder.output_size(test::characters_of("bckl")), 2U);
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
    auto decoder = codecs::decoder(test::holding_letters, codecs::capacity<8>);
    std::array<std::span<char const> const, 1> const chunks{test::characters_of("abcd")};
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
    a_configuration_fault_wins_in_every_one_shot_form();
    a_configuration_fault_comes_from_the_first_stream_call();
    an_error_stays_until_reset();
    transform_is_the_buffer_form();
    over_streams_through_a_pipe();
    base64_into_hex_through_a_pipe();
    a_moved_from_transformer_restarts();
    a_secret_transformer_runs_the_secret_arithmetic();
    a_holding_decoder_gives_what_it_read();
    return boost::report_errors();
}
