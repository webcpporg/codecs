// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The chunkings a stream test sends an input in (D15, "every chunking equals the one-shot form"):
// for_each_chunking calls back with the input whole, every split into two chunks and into three,
// chunks of one element, and 32 random chunkings, some of their chunks empty, drawn from
// std::mt19937_64{20261126} so that every lane sees the same. Up to every_cut_limit elements, 128,
// the three-chunk splits are exhaustive, every pair of cuts, so that BIP-173's and BIP-350's
// vectors (up to 90 characters) are split everywhere. Of a longer input they are sampled: the
// splits whose two cuts are each at one of the first and last cut_edge positions or on a grid of
// cut_steps steps between, so that 1000 elements give hundreds of splits and not half a million,
// every boundary near the ends included.
// stream_whole sends the chunks to a stream transformer, receiving into spans of a given size after
// each, flushes and receives until it finishes, and checks that a call that reports an error wrote
// nothing (B44). expect_every_chunking streams every chunking through a transformer, reset before
// each, and compares the output with the one-shot form's; error_after_flush sends a chunking of an
// invalid input and returns the error that flush, or the receive after it, reports, which writes
// nothing (B44); expect_the_one_shot_verdict checks that every chunking of a text decodes as the
// one-shot form does, bytes or error, through the public and the secret decoders: the helpers
// every format's stream test runs.

#ifndef WEBCPP_CODECS_TEST_SUPPORT_CHUNKINGS_HPP
#define WEBCPP_CODECS_TEST_SUPPORT_CHUNKINGS_HPP

#include <webcpp/codecs.hpp>

#include <boost/core/lightweight_test.hpp>
#include <boost/system/error_code.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <random>
#include <span>
#include <string_view>
#include <vector>

namespace webcpp::codecs::test {

/**
 Up to this many elements, an input is split into three chunks at every pair of cuts (BIP-173's
 and BIP-350's vectors, up to 90 characters, among them); past it, the cuts are sampled.
*/
inline constexpr std::size_t every_cut_limit = 128;
/** Past `every_cut_limit`, the cuts at each end of the input that a three-chunk split takes. */
inline constexpr std::size_t cut_edge = 8;
/** Past `every_cut_limit`, the steps of the grid of cuts between the ends. */
inline constexpr std::size_t cut_steps = 16;

namespace chunkings_detail {

/** The cut positions of the three-chunk splits of an input of `size` elements. */
inline std::vector<std::size_t> three_chunk_cuts(std::size_t size) {
    std::vector<std::size_t> cuts;
    if (size <= every_cut_limit) {
        for (std::size_t cut = 0; cut <= size; ++cut) {
            cuts.push_back(cut);
        }
        return cuts;
    }
    std::size_t const step = size / cut_steps;
    for (std::size_t cut = 0; cut <= size; ++cut) {
        if (cut <= cut_edge || cut >= size - cut_edge || cut % step == 0) {
            cuts.push_back(cut);
        }
    }
    return cuts;
}

}  // namespace chunkings_detail

/**
 Calls `callback(std::span<std::span<T const> const>)` with each chunking of `input`: the input
 whole, every split into two chunks and into three (on a grid past `every_cut_limit`), chunks of
 one element, and 32 random chunkings.
*/
template <class T, class Callback>
void for_each_chunking(std::span<T const> input, Callback callback) {
    using chunk = std::span<T const>;
    std::vector<chunk> chunks;
    auto const call_back = [&] { callback(std::span<chunk const>{chunks}); };

    chunks = {input};
    call_back();
    for (std::size_t cut = 0; cut <= input.size(); ++cut) {
        chunks = {input.first(cut), input.subspan(cut)};
        call_back();
    }
    std::vector<std::size_t> const cuts = chunkings_detail::three_chunk_cuts(input.size());
    for (std::size_t const first_cut : cuts) {
        for (std::size_t const second_cut : cuts) {
            if (second_cut < first_cut) {
                continue;
            }
            chunks = {
                input.first(first_cut),
                input.subspan(first_cut, second_cut - first_cut),
                input.subspan(second_cut),
            };
            call_back();
        }
    }
    chunks.clear();
    for (std::size_t index = 0; index < input.size(); ++index) {
        chunks.push_back(input.subspan(index, 1));
    }
    call_back();

    // A fixed seed, so that every lane and every run sees the same chunkings: std::mt19937_64's
    // output is fixed by the standard, a distribution's is each standard library's own, so a
    // chunk's size is the engine's output modulo the sizes, through no distribution.
    // NOLINTNEXTLINE(bugprone-random-generator-seed,cert-msc32-c,cert-msc51-cpp)
    std::mt19937_64 generator{20261126};
    std::uint64_t const chunk_sizes = std::max<std::uint64_t>(4, input.size() / 8) + 1;
    for (int chunking = 0; chunking < 32; ++chunking) {
        chunks.clear();
        std::size_t position = 0;
        while (position < input.size()) {
            auto const drawn = static_cast<std::size_t>(generator() % chunk_sizes);
            std::size_t const size = std::min(drawn, input.size() - position);
            chunks.push_back(input.subspan(position, size));
            position += size;
        }
        call_back();
    }
}

/**
 One random chunking of `input`: a cut after each position with the chance of one in three, drawn
 from `generator`, the last chunk ending the input.
*/
template <class T>
std::vector<std::span<T const>> random_chunking(std::span<T const> input,
                                                std::mt19937_64& generator) {
    std::vector<std::span<T const>> chunks;
    std::size_t begin = 0;
    for (std::size_t position = 1; position <= input.size(); ++position) {
        if (position == input.size() || generator() % 3 == 0) {
            chunks.push_back(input.subspan(begin, position - begin));
            begin = position;
        }
    }
    return chunks;
}

namespace chunkings_detail {

/** The value a span is filled with before a receive, to see that a failing call wrote nothing. */
template <class Element>
inline constexpr Element untouched = static_cast<Element>(0x5a);

/**
 Receives from `transformer` into spans of `span_size` elements until it reports another state
 than `flow::output_pending`, appending to `output`; a receive that fails must have written nothing.
*/
template <class Transformer>
result<flow> receive_all(Transformer& transformer,
                         std::vector<typename Transformer::output_type>& output,
                         std::vector<typename Transformer::output_type>& span_buffer) {
    using output_type = Transformer::output_type;
    for (;;) {
        std::ranges::fill(span_buffer, untouched<output_type>);
        auto const received = transformer.receive(std::span{span_buffer});
        if (!received) {
            BOOST_TEST(std::ranges::all_of(span_buffer, [](output_type element) {
                return element == untouched<output_type>;
            }));
            return received.error();
        }
        output.insert(output.end(), span_buffer.begin(),
                      span_buffer.begin() + static_cast<std::ptrdiff_t>(received->count));
        if (received->flow != flow::output_pending) {
            return received->flow;
        }
    }
}

}  // namespace chunkings_detail

/**
 Streams `chunks` through `transformer`: sends each, receiving into spans of `output_span_size`
 elements until the transformer needs input, then flushes and receives until it finishes.

 @return Everything received, or the first error.
*/
template <class Transformer>
result<std::vector<typename Transformer::output_type>> stream_whole(
    Transformer& transformer,
    std::span<std::span<typename Transformer::input_type const> const> chunks,
    std::size_t output_span_size) {
    using output_type = Transformer::output_type;
    std::vector<output_type> output;
    std::vector<output_type> span_buffer(output_span_size);
    for (auto const chunk : chunks) {
        std::size_t sent = 0;
        do {
            auto const accepted = transformer.send(chunk.subspan(sent));
            if (!accepted) {
                return accepted.error();
            }
            sent += accepted->count;
            if (auto const received =
                    chunkings_detail::receive_all(transformer, output, span_buffer);
                !received) {
                return received.error();
            }
        } while (sent < chunk.size());
    }
    auto const flushed = transformer.flush();
    if (!flushed) {
        return flushed.error();
    }
    if (flushed.value() == flow::output_pending) {
        auto const received = chunkings_detail::receive_all(transformer, output, span_buffer);
        if (!received) {
            return received.error();
        }
        BOOST_TEST(received.value() == flow::finished);
    } else {
        BOOST_TEST(flushed.value() == flow::finished);
    }
    return output;
}

/**
 Streams every chunking of `input` through `transformer`, reset before each, with output spans of
 one element and of 1024, and checks that each gives `expected`.
*/
template <class Transformer, class Input, class Output>
void expect_every_chunking(Transformer& transformer, std::span<Input const> input,
                           Output const& expected) {
    std::size_t chunkings = 0;
    for_each_chunking(input, [&](std::span<std::span<Input const> const> chunks) {
        for (std::size_t const span_size : {std::size_t{1}, std::size_t{1024}}) {
            transformer.reset();
            auto const streamed = stream_whole(transformer, chunks, span_size);
            BOOST_TEST(streamed.has_value());
            if (streamed) {
                BOOST_TEST(std::ranges::equal(streamed.value(), expected));
            }
        }
        ++chunkings;
    });
    BOOST_TEST(chunkings > 0);
}

/**
 Streams `chunkings` random chunkings of `input` (@ref random_chunking) through `transformer`, reset
 before each, with output spans of one element and of 1024, and checks that each gives `expected`:
 the check of `expect_every_chunking` over a sample, for inputs too many to go over every chunking.
*/
template <class Transformer, class Input, class Output>
void expect_random_chunkings(Transformer& transformer, std::span<Input const> input,
                             Output const& expected, std::mt19937_64& generator, int chunkings) {
    for (int chunking = 0; chunking < chunkings; ++chunking) {
        std::vector<std::span<Input const>> const chunks = random_chunking(input, generator);
        for (std::size_t const span_size : {std::size_t{1}, std::size_t{1024}}) {
            transformer.reset();
            auto const streamed = stream_whole(
                transformer, std::span<std::span<Input const> const>{chunks}, span_size);
            BOOST_TEST(streamed.has_value());
            if (streamed) {
                BOOST_TEST(std::ranges::equal(streamed.value(), expected));
            }
        }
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
            if (!received || received->flow != flow::output_pending) {
                break;
            }
        }
    }
    auto const flushed = transformer.flush();
    if (!flushed) {
        return flushed.error();
    }
    BOOST_TEST(flushed.value() == flow::output_pending);
    std::ranges::fill(span_buffer, static_cast<output_type>(0x5a));
    auto const received = transformer.receive(std::span{span_buffer});
    BOOST_TEST(!received.has_value());
    BOOST_TEST(std::ranges::all_of(span_buffer, [](output_type element) {
        return element == static_cast<output_type>(0x5a);
    }));
    return received ? boost::system::error_code{} : received.error();
}

/** What @ref expect_the_one_shot_verdict checks of a decoder after an error: nothing. */
struct no_check_after_error {
    /** Checks nothing of `decoder`. */
    template <class Decoder>
    void operator()(Decoder const& /*decoder*/) const noexcept {}
};

/**
 Every chunking of `text` decodes in `format` as the one-shot form does: the same bytes, through the
 public decoder and, when `with_secret`, the secret one; or the same error, reported after flush by
 the call that reads the end, which writes nothing (B44), by error_after_flush and by stream_whole
 with spans of one element and of 1024, and through the secret decoder by error_after_flush when
 `with_secret`. `after_error` is given the public decoder after each error, to check what it gives
 of a part (bech32's human-readable part, the armor's label: empty).
*/
template <class Format, class AfterError = no_check_after_error>
void expect_the_one_shot_verdict(Format const& format, std::string_view text,
                                 bool with_secret = true, AfterError after_error = {}) {
    auto const one_shot = codecs::decode(format, text);
    std::span<char const> const characters{text.data(), text.size()};
    auto decoder = codecs::decoder(format);
    auto secret_decoder = codecs::decoder(format, codecs::secret_operation);
    if (one_shot.has_value()) {
        expect_every_chunking(decoder, characters, one_shot.value());
        if (with_secret) {
            expect_every_chunking(secret_decoder, characters, one_shot.value());
        }
        return;
    }
    for_each_chunking(characters, [&](std::span<std::span<char const> const> chunks) {
        for (std::size_t const span_size : {std::size_t{1}, std::size_t{1024}}) {
            decoder.reset();
            BOOST_TEST(error_after_flush(decoder, chunks, span_size) == one_shot.error());
            after_error(decoder);
            decoder.reset();
            auto const streamed = stream_whole(decoder, chunks, span_size);
            BOOST_TEST(!streamed.has_value() && streamed.error() == one_shot.error());
            if (with_secret) {
                secret_decoder.reset();
                BOOST_TEST(error_after_flush(secret_decoder, chunks, span_size) ==
                           one_shot.error());
            }
        }
    });
}

}  // namespace webcpp::codecs::test

#endif  // WEBCPP_CODECS_TEST_SUPPORT_CHUNKINGS_HPP
