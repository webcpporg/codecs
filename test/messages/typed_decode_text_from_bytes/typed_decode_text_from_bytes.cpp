// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// A typed decode of a pair that converts, a value codec of text, given bytes: the core's refusal
// says that the value codec decodes from text (ruling R25), and its requirement names the input's
// type and the format's type.

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so the
// whole text stays on one line.
// clang-format off
// expected-error-re@webcpp/codecs/detail/core/contract.hpp:* {{static assertion failed due to requirement 'webcpp::codecs::detail::converts<std::span<const unsigned char{{(, [0-9]+)?}}>, word_t>': webcpp::codecs: this value codec decodes from text: a std::string_view, or a contiguous sized range of char}}
// clang-format on

#include <webcpp/codecs.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>

/** A format of text of this file's own. */
struct word_t {
    /** The format's name. */
    static constexpr std::string_view name = "word";
};

/** A value of word: its length. */
struct word_length {
    /** The length. */
    std::size_t length;
};

/** The value codec of text of word for a word_length. */
template <>
struct webcpp::codecs::value_codec<word_t, word_length> {
    /** Text. */
    static constexpr webcpp::codecs::output_kind output = webcpp::codecs::output_kind::text;

    /** The length of the text. */
    static webcpp::codecs::result<word_length> decode(word_t const& /*format*/,
                                                      std::string_view text_value) noexcept {
        return word_length{text_value.size()};
    }
};

int main() {
    namespace codecs = webcpp::codecs;
    std::array<std::uint8_t, 2> const bytes{0x61, 0x62};
    auto const decoded =
        codecs::decode<word_length>(word_t{}, std::span<std::uint8_t const>{bytes});
    return decoded.has_value() ? 0 : 1;
}
