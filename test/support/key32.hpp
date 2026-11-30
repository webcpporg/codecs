// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// key32, a secret type of the tests' own: 32 bytes of a constant size, a byte input, which
// codecs::is_secret says is secret, so that an operation on it is secret (D10) whatever the format.

#ifndef WEBCPP_CODECS_TEST_SUPPORT_KEY32_HPP
#define WEBCPP_CODECS_TEST_SUPPORT_KEY32_HPP

#include <webcpp/codecs.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <type_traits>

namespace webcpp::codecs::test {

/** A secret type of the tests' own: 32 bytes of a constant size, a byte input. */
class key32 {
public:
    /** The size. */
    static constexpr std::size_t size() noexcept { return 32; }

    /** The bytes. */
    // NOLINTNEXTLINE(google-explicit-constructor,hicpp-explicit-conversions,misc-explicit-constructor)
    operator std::span<std::uint8_t const, 32>() const& noexcept { return held_bytes; }

    /** The bytes, written by the test. */
    std::array<std::uint8_t, 32> held_bytes{};
};

}  // namespace webcpp::codecs::test

namespace webcpp::codecs {

/** key32 is secret. */
template <>
struct is_secret<test::key32> : std::true_type {};

}  // namespace webcpp::codecs

#endif  // WEBCPP_CODECS_TEST_SUPPORT_KEY32_HPP
