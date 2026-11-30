// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// What the allocation tests of codecs share, once for both of them (allocation_test.cpp, whose
// program links no Boost.URL, and allocation_percent_test.cpp, whose program does): the control
// that every form of operator new moves support/counting.hpp's counter, so that a zero is not a
// replacement that never ran, and the stream of an input in random chunks through a transformer,
// drained into a fixed span, which allocates nothing once the transformer is made.

#ifndef WEBCPP_CODECS_TEST_SUPPORT_ALLOCATION_CHECKS_HPP
#define WEBCPP_CODECS_TEST_SUPPORT_ALLOCATION_CHECKS_HPP

#include "counting.hpp"

#include <webcpp/codecs.hpp>

#include <boost/core/lightweight_test.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <memory>
#include <new>
#include <random>
#include <span>

namespace webcpp::codecs::test {

/** The alignment of the over-aligned forms of operator new the control calls. */
inline constexpr std::align_val_t aligned{64};

/** Runs `body`, one allocation of operator new's form, and checks that the counter saw it. */
template <class Body>
void expect_counted(char const* form, Body body) {
    std::size_t const before = counted_new.load();
    body();
    std::size_t const counted = counted_new.load() - before;
    if (counted != 1) {
        std::printf("not counted once: %s\n", form);
    }
    BOOST_TEST_EQ(counted, 1U);
}

/** Every form of operator new moves the counter: the control of the zeros below. */
inline void control_counts_every_form() {
    expect_counted("new", [] {
        void* volatile block = ::operator new(24);
        ::operator delete(block);
    });
    expect_counted("new[]", [] {
        void* volatile block = ::operator new[](24);
        ::operator delete[](block);
    });
    expect_counted("sized delete", [] {
        void* volatile block = ::operator new(24);
        ::operator delete(block, std::size_t{24});
    });
    expect_counted("sized delete[]", [] {
        void* volatile block = ::operator new[](24);
        ::operator delete[](block, std::size_t{24});
    });
    expect_counted("nothrow new", [] {
        void* volatile block = ::operator new(24, std::nothrow);
        BOOST_TEST(block != nullptr);
        ::operator delete(block, std::nothrow);
    });
    expect_counted("nothrow new[]", [] {
        void* volatile block = ::operator new[](24, std::nothrow);
        BOOST_TEST(block != nullptr);
        ::operator delete[](block, std::nothrow);
    });
    expect_counted("aligned new", [] {
        void* volatile block = ::operator new(24, aligned);
        ::operator delete(block, aligned);
    });
    expect_counted("aligned new[]", [] {
        void* volatile block = ::operator new[](24, aligned);
        ::operator delete[](block, aligned);
    });
    expect_counted("aligned nothrow new", [] {
        void* volatile block = ::operator new(24, aligned, std::nothrow);
        BOOST_TEST(block != nullptr);
        ::operator delete(block, aligned, std::nothrow);
    });
    expect_counted("aligned nothrow new[]", [] {
        void* volatile block = ::operator new[](24, aligned, std::nothrow);
        BOOST_TEST(block != nullptr);
        ::operator delete[](block, aligned, std::nothrow);
    });
    // The standard allocator's storage, which every container takes: not a container's own, since
    // MSVC's debug library (_ITERATOR_DEBUG_LEVEL 1 or 2) also allocates a proxy per container.
    expect_counted("std::allocator's storage", [] {
        std::allocator<std::uint8_t> allocator;
        std::uint8_t* volatile block = allocator.allocate(16);
        BOOST_TEST(block != nullptr);
        allocator.deallocate(block, 16);
    });
    expect_counted("new int[]", [] {
        int const* volatile block = new int[4];
        delete[] block;
    });
}

/**
 Streams `input`, in random chunks drawn from `generator`, through `transformer`, drained into a
 fixed span of `Span` elements, and checks that what comes out is `expected`.

 @return Whether every call succeeded and the output is `expected`.
*/
template <std::size_t Span, class Transformer, class Input, class Output>
bool stream_in_random_chunks(Transformer& transformer, std::span<Input const> input,
                             std::span<Output const> expected, std::mt19937_64& generator) {
    std::size_t compared = 0;
    bool same = true;
    auto const sink = [&](std::span<Output const> piece) noexcept {
        same = same && compared + piece.size() <= expected.size() &&
               std::ranges::equal(piece, expected.subspan(compared, piece.size()));
        compared += piece.size();
    };
    bool streamed = true;
    std::array<Output, Span> fixed_span{};
    for (std::size_t position = 0; position < input.size() && streamed;) {
        // The engine's output modulo the sizes, through no distribution, whose output is each
        // standard library's own.
        auto const drawn = static_cast<std::size_t>(generator() % 3001U);
        std::size_t const size = std::min(drawn, input.size() - position);
        auto const sent = transformer.send(input.subspan(position, size));
        streamed =
            sent.has_value() && codecs::drain(transformer, sink, std::span{fixed_span}).has_value();
        position += sent.has_value() ? sent->count : 0;
    }
    streamed = streamed && transformer.flush().has_value() &&
               codecs::drain(transformer, sink, std::span{fixed_span}).has_value();
    return streamed && same && compared == expected.size();
}

}  // namespace webcpp::codecs::test

#endif  // WEBCPP_CODECS_TEST_SUPPORT_ALLOCATION_CHECKS_HPP
