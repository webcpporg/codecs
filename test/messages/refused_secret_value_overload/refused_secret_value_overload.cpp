// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// A value codec that offers an overload that takes detail::secret_tag first (ruling R7) but
// returns another type than the function without the tag (here encode's, a std::size_t for a
// result<std::size_t>) stops the build in the core's check, whose requirement names the format's
// type and the value's: an operation made secret by its token never runs the public arithmetic in
// silence.

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so the
// whole text stays on one line.
// clang-format off
// expected-error@webcpp/codecs/detail/core/secrecy.hpp:* {{static assertion failed due to requirement 'webcpp::codecs::detail::secret_value_overloads_match<mismatched_t, number>': webcpp::codecs: an overload of a value codec's encoded_size, encode or decode that takes detail::secret_tag first takes the parameters of the function without it and returns what it returns: std::size_t for encoded_size, webcpp::codecs::result<std::size_t> for encode, webcpp::codecs::result<Value> for decode}}
// clang-format on

#include <webcpp/codecs.hpp>

#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>

/** A format of a value codec whose secret encode returns a std::size_t. */
struct mismatched_t {
    /** The format's name. */
    static constexpr std::string_view name = "mismatched";
};

/** The value: sixteen bits. */
struct number {
    /** The bits. */
    std::uint16_t value;
};

namespace webcpp::codecs {

/** Two bytes, big endian, with a secret encode of the wrong return type. */
template <>
struct value_codec<mismatched_t, number> {
    /** Bytes. */
    static constexpr output_kind output = output_kind::bytes;

    /** Two bytes. */
    static std::size_t encoded_size(mismatched_t const& /*format*/,
                                    number const& /*held_value*/) noexcept {
        return 2;
    }

    /** Writes the high byte then the low byte. */
    static result<std::size_t> encode(mismatched_t const& /*format*/, number const& held_value,
                                      std::span<std::uint8_t> output_bytes) noexcept {
        output_bytes[0] = static_cast<std::uint8_t>(held_value.value >> 8U);
        output_bytes[1] = static_cast<std::uint8_t>(held_value.value & 0xffU);
        return std::size_t{2};
    }

    /** The secret encode, of the wrong return type. */
    static std::size_t encode(detail::secret_tag /*secret*/, mismatched_t const& /*format*/,
                              number const& /*held_value*/,
                              std::span<std::uint8_t> /*output_bytes*/) noexcept {
        return 0;
    }
};

}  // namespace webcpp::codecs

int main() {
    namespace codecs = webcpp::codecs;
    auto const encoded = codecs::encode(mismatched_t{}, number{0x1234}, codecs::tokens::secret);
    return encoded.has_value() ? 0 : 1;
}
