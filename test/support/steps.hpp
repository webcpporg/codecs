// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The small checks the stream tests make of a transformer's calls, once for all of them:
// receive_until_done drains a transformer's output, is_step compares a call's step, is_flow a
// flush's state and failed_with a call's error.

#ifndef WEBCPP_CODECS_TEST_SUPPORT_STEPS_HPP
#define WEBCPP_CODECS_TEST_SUPPORT_STEPS_HPP

#include <webcpp/codecs/detail/core/error.hpp>
#include <webcpp/codecs/detail/core/transformer.hpp>

#include <boost/core/lightweight_test.hpp>

#include <cstddef>
#include <span>
#include <vector>

namespace webcpp::codecs::test {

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
inline bool is_step(codecs::result<codecs::step> const& actual, std::size_t count,
                    codecs::flow flow) {
    return actual.has_value() && actual->count == count && actual->flow == flow;
}

/** Whether `actual` is the state `flow`. */
inline bool is_flow(codecs::result<codecs::flow> const& actual, codecs::flow flow) {
    return actual.has_value() && *actual == flow;
}

/** Whether `actual` failed with `expected`. */
template <class Result>
bool failed_with(Result const& actual, codecs::error expected) {
    return !actual.has_value() && actual.error() == expected;
}

}  // namespace webcpp::codecs::test

#endif  // WEBCPP_CODECS_TEST_SUPPORT_STEPS_HPP
