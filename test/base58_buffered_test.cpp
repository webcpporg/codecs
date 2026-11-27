// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// base58 as a stream (D19, D20, owner decision 19): base58 does not stream natively, and streams
// through codecs::buffered, which accumulates the input and converts it whole at flush. The spec's
// "Accumulating: base58 over byte chunks": 40 bytes sent to buffered(encoder(formats::base58),
// capacity<64>) in chunks of 7 give nothing before flush and the one-shot text after it, with
// nothing allocated. The spec's "base58 streams only through buffered", its second half: every pair
// of Bitcoin Core's base58_encode_decode.json through buffered(encoder(basic_base58<256,
// bitcoin_alphabet>{})), on the heap as the spec writes it and in place with a capacity of the
// instance's 256 bytes, and every text back through buffered(decoder(...)), for every chunking,
// public and secret (a secret encoder's buffered runs base58's secret conversion at flush, D21);
// its first half, drain refusing the one-shot encoder, is the message case drain_of_base58. A
// capacity past the instance's bound has no in-place output: the bound of an input past
// `maximum_bytes` saturates, as the core refuses such an input before it reads it, so that the
// in-place form takes a capacity of at most `maximum_bytes` bytes, and an input past its capacity
// or past the bound is input_too_long at flush.

#include "support/counting.hpp"

#include "support/bitcoin_base58_vectors.hpp"
#include "support/chunkings.hpp"
#include "support/samples.hpp"
#include "support/steps.hpp"

#include <webcpp/codecs.hpp>
#include <webcpp/codecs/base58.hpp>

#include <boost/core/lightweight_test.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace {

namespace codecs = webcpp::codecs;
namespace formats = webcpp::codecs::formats;
namespace test = webcpp::codecs::test;

using base58_256_t = formats::basic_base58<256, formats::bitcoin_alphabet>;
constexpr base58_256_t base58_256{};

/**
 The spec's "Accumulating: base58 over byte chunks": 40 bytes in chunks of 7 to
 buffered(encoder(formats::base58), capacity<64>); every receive before flush gives nothing, the
 text after flush equals the one-shot base58, and nothing is allocated.
*/
void accumulating_base58_over_byte_chunks() {
    std::vector<std::uint8_t> const input = test::random_bytes(40);
    std::string const expected = codecs::encode(formats::base58, input).value();
    std::array<char, 64> text{};
    bool volatile verdict = true;
    std::size_t received_count = 0;
    test::expect_no_allocation("buffered(encoder(base58), capacity<64>)", [&] {
        auto adapter = codecs::buffered(codecs::encoder(formats::base58), codecs::capacity<64>);
        bool steps_hold = true;
        for (std::size_t offset = 0; offset < input.size(); offset += 7) {
            std::span<std::uint8_t const> const chunk =
                std::span{input}.subspan(offset, std::min<std::size_t>(7, input.size() - offset));
            steps_hold =
                steps_hold &&
                test::is_step(adapter.send(chunk), chunk.size(), codecs::flow::needs_input) &&
                test::is_step(adapter.receive(std::span{text}), 0, codecs::flow::needs_input);
        }
        steps_hold = steps_hold && test::is_flow(adapter.flush(), codecs::flow::output_pending);
        auto const received = adapter.receive(std::span{text});
        steps_hold = steps_hold && received.has_value() && received->flow == codecs::flow::finished;
        received_count = received.has_value() ? received->count : 0;
        verdict = steps_hold;
    });
    BOOST_TEST(verdict);
    BOOST_TEST(std::string_view(text.data(), received_count) == expected);
}

/** Streams every vector's bytes through `encoder` and its text through `decoder`, every chunking.
 */
template <class Encoder, class Decoder>
void every_vector_through(Encoder& encoder, Decoder& decoder,
                          std::vector<test::bitcoin_base58_vector> const& vectors) {
    for (test::bitcoin_base58_vector const& vector : vectors) {
        test::expect_every_chunking(encoder, std::span<std::uint8_t const>{vector.bytes},
                                    test::characters_of(vector.text));
        test::expect_every_chunking(decoder, test::characters_of(vector.text),
                                    std::span<std::uint8_t const>{vector.bytes});
    }
}

/**
 The spec's "base58 streams only through buffered", its second half: every pair of the file
 through buffered over basic_base58<256>'s encoder and decoder, for every chunking and output spans
 of 1 and 1024, gives the file's text and bytes: on the heap, as the spec writes it, in place, and
 secret in both.
*/
void every_vector_through_buffered() {
    std::vector<test::bitcoin_base58_vector> const vectors = test::read_bitcoin_base58_vectors();
    BOOST_TEST_EQ(vectors.size(), 21U);
    auto heap_encoder = codecs::buffered(codecs::encoder(base58_256));
    auto heap_decoder = codecs::buffered(codecs::decoder(base58_256));
    every_vector_through(heap_encoder, heap_decoder, vectors);
    auto encoder = codecs::buffered(codecs::encoder(base58_256), codecs::capacity<256>);
    auto decoder = codecs::buffered(codecs::decoder(base58_256),
                                    codecs::capacity<base58_256_t::maximum_characters>);
    every_vector_through(encoder, decoder, vectors);
    auto secret_encoder = codecs::buffered(codecs::encoder(base58_256, codecs::secret_operation),
                                           codecs::capacity<256>);
    auto secret_decoder = codecs::buffered(codecs::decoder(base58_256, codecs::secret_operation),
                                           codecs::capacity<base58_256_t::maximum_characters>);
    static_assert(codecs::is_secret_v<decltype(secret_encoder)>);
    every_vector_through(secret_encoder, secret_decoder, vectors);
    auto secret_heap_encoder =
        codecs::buffered(codecs::encoder(base58_256, codecs::secret_operation));
    auto secret_heap_decoder =
        codecs::buffered(codecs::decoder(base58_256, codecs::secret_operation));
    every_vector_through(secret_heap_encoder, secret_heap_decoder, vectors);
}

/**
 The refusals at flush: an input past the capacity, an input past formats::base58's 100 bytes on
 the heap and a text that decodes to more than 100 bytes are input_too_long, a character outside
 the alphabet invalid_character, each reported at flush, writing nothing (B44).
*/
void the_refusals_at_flush() {
    std::vector<std::uint8_t> const past_capacity = test::random_bytes(65);
    auto in_place = codecs::buffered(codecs::encoder(formats::base58), codecs::capacity<64>);
    std::array<std::span<std::uint8_t const>, 1> const capacity_chunks{std::span{past_capacity}};
    BOOST_TEST(test::error_after_flush(in_place, capacity_chunks, 8) ==
               codecs::error::input_too_long);
    std::vector<std::uint8_t> const past_bound = test::random_bytes(101);
    auto heap = codecs::buffered(codecs::encoder(formats::base58));
    std::array<std::span<std::uint8_t const>, 2> const bound_chunks{
        std::span{past_bound}.first(50),
        std::span{past_bound}.subspan(50),
    };
    BOOST_TEST(test::error_after_flush(heap, bound_chunks, 8) == codecs::error::input_too_long);
    std::string const too_many_bytes(137, 'z');
    auto decoder =
        codecs::buffered(codecs::decoder(formats::base58),
                         codecs::capacity<formats::base58_bitcoin_t::maximum_characters>);
    std::array<std::span<char const>, 1> const text_chunks{test::characters_of(too_many_bytes)};
    BOOST_TEST(test::error_after_flush(decoder, text_chunks, 8) == codecs::error::input_too_long);
    decoder.reset();
    std::array<std::span<char const>, 1> const invalid_chunks{test::characters_of("2g0")};
    BOOST_TEST(test::error_after_flush(decoder, invalid_chunks, 8) ==
               codecs::error::invalid_character);
}

}  // namespace

int main() {
    accumulating_base58_over_byte_chunks();
    every_vector_through_buffered();
    the_refusals_at_flush();
    return boost::report_errors();
}
