// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// A program that decodes into a buffer with a format no header gave a codec stops in the core's
// refusal, whose requirement names the bytes as webcpp::codecs::detail::decoded_bytes, a type
// every target prints alike, and the format's type (ruling R2).

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so the
// whole text stays on one line.
// clang-format off
// expected-error@webcpp/codecs/detail/core/contract.hpp:* {{static assertion failed due to requirement 'webcpp::codecs::detail::converts<webcpp::codecs::detail::decoded_bytes, unregistered_t>': webcpp::codecs: this format does not convert this type; include the format's header, or specialize webcpp::codecs::value_codec for the format and the type}}
// clang-format on

#include <webcpp/codecs.hpp>

#include <cstdint>
#include <span>
#include <string_view>

/** A format no header specializes `codec` for. */
struct unregistered_t {
    static constexpr std::string_view name = "unregistered";
};

int main() {
    namespace codecs = webcpp::codecs;
    auto const decoded =
        codecs::decode(unregistered_t{}, std::string_view{"ab"}, std::span<std::uint8_t>{});
    return decoded.has_value() ? 0 : 1;
}
