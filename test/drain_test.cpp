// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// drain (D19): receives from a stream transformer until it reports needs_input or finished and
// gives each non-empty piece to a sink, through its own buffer in place, one of capacity<N>, or
// the caller's span; a sink's error stops it and is returned (the spec's scenario), and so does the
// transformer's own.

#include "support/doubler.hpp"
#include "support/failing.hpp"

#include <webcpp/codecs.hpp>

#include <boost/core/lightweight_test.hpp>
#include <boost/system/error_code.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <functional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace {

namespace codecs = webcpp::codecs;
namespace test = webcpp::codecs::test;

/** A sink that keeps every piece it is given. */
struct collector {
    /** The pieces, in order. */
    std::vector<std::string> pieces;

    /** Keeps `piece`. */
    void operator()(std::span<char const> piece) {
        pieces.emplace_back(piece.begin(), piece.end());
    }

    /** The pieces joined. */
    [[nodiscard]] std::string joined() const {
        std::string all;
        for (std::string const& piece : pieces) {
            all += piece;
        }
        return all;
    }

    /** Whether every piece holds at least one character and at most `most`. */
    [[nodiscard]] bool pieces_within(std::size_t most) const {
        return std::ranges::all_of(pieces, [most](std::string const& piece) {
            return !piece.empty() && piece.size() <= most;
        });
    }
};

/** Whether `drained` is the state `state`. */
bool is_flow(codecs::result<codecs::flow> const& drained, codecs::flow state) {
    return drained.has_value() && drained.value() == state;
}

/** drain stops at needs_input after a send and at finished after flush. */
void stops() {
    test::doubler transformer;
    collector sink;
    BOOST_TEST(transformer.send(std::string_view{"abc"}).has_value());
    BOOST_TEST(is_flow(codecs::drain(transformer, sink), codecs::flow::needs_input));
    BOOST_TEST_EQ(sink.joined(), "aabbcc");
    BOOST_TEST(sink.pieces_within(codecs::default_capacity_v<char>));
    // Nothing pending: drain returns the state at once and calls no sink.
    BOOST_TEST(is_flow(codecs::drain(transformer, sink), codecs::flow::needs_input));
    BOOST_TEST_EQ(sink.pieces.size(), 1U);
    BOOST_TEST(transformer.send(std::string_view{"de"}).has_value());
    BOOST_TEST(transformer.flush().has_value());
    BOOST_TEST(is_flow(codecs::drain(transformer, sink), codecs::flow::finished));
    BOOST_TEST_EQ(sink.joined(), "aabbccddee");
    BOOST_TEST(is_flow(codecs::drain(transformer, sink), codecs::flow::finished));
    BOOST_TEST_EQ(sink.pieces.size(), 2U);
}

/** With capacity<3>, the pieces hold at most 3 elements; their concatenation is the output. */
void capacity_pieces() {
    test::doubler transformer;
    collector sink;
    BOOST_TEST(transformer.send(std::string_view{"abcdefgh"}).has_value());
    BOOST_TEST(
        is_flow(codecs::drain(transformer, sink, codecs::capacity<3>), codecs::flow::needs_input));
    BOOST_TEST(transformer.flush().has_value());
    BOOST_TEST(
        is_flow(codecs::drain(transformer, sink, codecs::capacity<3>), codecs::flow::finished));
    BOOST_TEST_EQ(sink.joined(), "aabbccddeeffgghh");
    BOOST_TEST(sink.pieces_within(3));
    BOOST_TEST_EQ(sink.pieces.size(), 6U);
}

/** With the caller's span of 5, the pieces hold at most 5 elements and are views of that span. */
void span_pieces() {
    test::doubler transformer;
    std::array<char, 5> buffer{};
    std::string joined;
    std::size_t pieces = 0;
    bool in_buffer = true;
    auto sink = [&](std::span<char const> piece) {
        ++pieces;
        in_buffer = in_buffer && piece.data() == buffer.data() && piece.size() <= buffer.size() &&
                    !piece.empty();
        joined.append(piece.begin(), piece.end());
    };
    BOOST_TEST(transformer.send(std::string_view{"abcdefgh"}).has_value());
    BOOST_TEST(transformer.flush().has_value());
    BOOST_TEST(
        is_flow(codecs::drain(transformer, sink, std::span{buffer}), codecs::flow::finished));
    BOOST_TEST_EQ(joined, "aabbccddeeffgghh");
    BOOST_TEST_EQ(pieces, 4U);
    BOOST_TEST(in_buffer);
}

/** A sink that returns an error at its second piece stops the drain, which returns that error. */
void sink_error() {
    test::doubler transformer;
    std::size_t calls = 0;
    std::string joined;
    auto sink = [&](std::span<char const> piece) -> codecs::result<void> {
        ++calls;
        if (calls == 2) {
            return codecs::error::invalid_character;
        }
        joined.append(piece.begin(), piece.end());
        return {};
    };
    BOOST_TEST(transformer.send(std::string_view{"abcdefgh"}).has_value());
    auto const drained = codecs::drain(transformer, sink, codecs::capacity<3>);
    BOOST_TEST(!drained.has_value());
    BOOST_TEST(drained.error() == codecs::error::invalid_character);
    BOOST_TEST_EQ(calls, 2U);
    BOOST_TEST_EQ(joined, "aab");
    // The piece the sink refused was received: a sink that succeeds takes what follows it.
    std::string all;
    auto accepting = [&](std::span<char const> piece) -> codecs::result<void> {
        all.append(piece.begin(), piece.end());
        return {};
    };
    BOOST_TEST(is_flow(codecs::drain(transformer, accepting, codecs::capacity<3>),
                       codecs::flow::needs_input));
    BOOST_TEST_EQ(all, "ddeeffgghh");
}

/** A temporary sink, and a pipe drained like any stream transformer. */
void pipes_and_temporaries() {
    auto piped = codecs::pipe(test::doubler{}, test::doubler{}, codecs::capacity<2>);
    std::string joined;
    BOOST_TEST(piped.send(std::string_view{"xyz"}).has_value());
    BOOST_TEST(piped.flush().has_value());
    BOOST_TEST(is_flow(
        codecs::drain(
            piped,
            [&joined](std::span<char const> piece) { joined.append(piece.begin(), piece.end()); },
            codecs::capacity<5>),
        codecs::flow::finished));
    BOOST_TEST_EQ(joined, "xxxxyyyyzzzz");
    // A std::function, called as any sink.
    piped.reset();
    std::string through_function;
    std::function<void(std::span<char const>)> const function_sink =
        [&through_function](std::span<char const> piece) {
            through_function.append(piece.begin(), piece.end());
        };
    BOOST_TEST(piped.send(std::string_view{"q"}).has_value());
    BOOST_TEST(is_flow(codecs::drain(piped, function_sink), codecs::flow::needs_input));
    BOOST_TEST_EQ(through_function, "qqqq");
}

/**
 A transformer's own error stops the drain, which returns it: a pipe whose second part fails at
 its flush gives the sink the output written before the error, and then the error; drained after
 a flush that has already reported it, the drain returns it at once and calls no sink.
*/
void transformer_error() {
    {
        auto piped = codecs::pipe(test::doubler{}, test::failing{});
        collector sink;
        BOOST_TEST(piped.send(std::string_view{"ab"}).has_value());
        auto const flushed = piped.flush();
        BOOST_TEST(is_flow(flushed, codecs::flow::output_pending));
        auto const drained = codecs::drain(piped, sink);
        BOOST_TEST(!drained.has_value());
        BOOST_TEST(drained.error() == codecs::error::invalid_character);
        BOOST_TEST_EQ(sink.joined(), "aabb");
    }
    {
        auto piped = codecs::pipe(test::doubler{}, test::failing{});
        collector sink;
        BOOST_TEST(piped.send(std::string_view{"ab"}).has_value());
        BOOST_TEST(is_flow(codecs::drain(piped, sink), codecs::flow::needs_input));
        auto const flushed = piped.flush();
        BOOST_TEST(!flushed.has_value() && flushed.error() == codecs::error::invalid_character);
        auto const drained = codecs::drain(piped, sink);
        BOOST_TEST(!drained.has_value());
        BOOST_TEST(drained.error() == codecs::error::invalid_character);
        BOOST_TEST_EQ(sink.joined(), "aabb");
        BOOST_TEST_EQ(sink.pieces.size(), 1U);
    }
}

/**
 A buffer of no element cannot take output that is pending: drain reports output_too_small rather
 than calling forever; with nothing pending, it returns the state.
*/
void empty_buffer() {
    test::doubler transformer;
    collector sink;
    BOOST_TEST(
        is_flow(codecs::drain(transformer, sink, std::span<char>{}), codecs::flow::needs_input));
    BOOST_TEST(transformer.send(std::string_view{"a"}).has_value());
    auto const drained = codecs::drain(transformer, sink, std::span<char>{});
    BOOST_TEST(!drained.has_value());
    BOOST_TEST(drained.error() == codecs::error::output_too_small);
    BOOST_TEST(sink.pieces.empty());
}

}  // namespace

int main() {
    stops();
    capacity_pieces();
    span_pieces();
    sink_error();
    pipes_and_temporaries();
    transformer_error();
    empty_buffer();
    return boost::report_errors();
}
