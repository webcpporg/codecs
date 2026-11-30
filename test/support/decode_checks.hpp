// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The checks of a decode that hex's, base32's and base64's tests share: decodes_to, whether a
// result holds a text's bytes; without_padding, a text without its `=`; expect_tail_unchanged, a
// buffer larger than the result keeps its bytes past the count; expect_in_place, a text decoded
// into its own storage (Review Focus 4) by the core and by the codec, given the text its
// reference encoder wrote; and expect_empty_text_decodes, an empty text in every decode form
// (Review Focus 3).

#ifndef WEBCPP_CODECS_TEST_SUPPORT_DECODE_CHECKS_HPP
#define WEBCPP_CODECS_TEST_SUPPORT_DECODE_CHECKS_HPP

#include "samples.hpp"

#include <webcpp/codecs.hpp>

#include <boost/core/lightweight_test.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace webcpp::codecs::test {

/** Whether `decoded` holds the bytes of `expected`. */
inline bool decodes_to(codecs::result<std::vector<std::uint8_t>> const& decoded,
                       std::string_view expected) {
    return decoded.has_value() && std::ranges::equal(decoded.value(), bytes_of(expected));
}

/** `text` without its `=`. */
inline std::string without_padding(std::string_view text) {
    std::string stripped{text};
    std::erase(stripped, '=');
    return stripped;
}

/**
 A buffer of `Size` bytes, larger than the result, filled with a sentinel and given to
 `decode_into`: the result is `expected` and the bytes past its count are unchanged, also where a
 text's `=` read as bytes that are no bytes of the result.

 @tparam Size The buffer's bytes.
 @param decode_into Decodes into the span it is given and returns the count or the error.
 @param expected The bytes of the result.
*/
template <std::size_t Size, class DecodeInto>
void expect_tail_unchanged(DecodeInto decode_into, std::span<std::uint8_t const> expected) {
    std::array<std::uint8_t, Size> sentinel_buffer{};
    sentinel_buffer.fill(0xa5);
    auto const written = decode_into(std::span<std::uint8_t>{sentinel_buffer});
    BOOST_TEST(written.has_value() && written.value() == expected.size());
    BOOST_TEST(std::ranges::equal(std::span{sentinel_buffer}.first(expected.size()), expected));
    BOOST_TEST(std::ranges::all_of(std::span{sentinel_buffer}.subspan(expected.size()),
                                   [](std::uint8_t byte) { return byte == 0xa5; }));
}

/**
 `text`, the text of `bytes` in `format` as the format's reference encoder wrote it, decoded into
 its own storage by the core and by the codec, gives the bytes; one with an invalid last character
 leaves the storage as it was.
*/
template <class Format>
void expect_in_place(Format const& format, std::string const& text,
                     std::vector<std::uint8_t> const& bytes) {
    std::vector<char> storage(text.size() + 8, 'q');
    std::ranges::copy(text, storage.begin());
    // The bytes are written over the characters, through an unsigned char, which may alias them.
    std::span<std::uint8_t> const output{reinterpret_cast<std::uint8_t*>(storage.data()),
                                         storage.size()};
    auto const written =
        codecs::decode(format, std::string_view{storage.data(), text.size()}, output);
    BOOST_TEST(written.has_value() && written.value() == bytes.size());
    BOOST_TEST(std::ranges::equal(output.first(bytes.size()), bytes));
    // The codec's own decode, likewise.
    std::ranges::copy(text, storage.begin());
    auto const codec_written = codecs::codec<Format>::decode(
        format, std::string_view{storage.data(), text.size()}, output);
    BOOST_TEST(codec_written.has_value() && codec_written.value() == bytes.size());
    BOOST_TEST(std::ranges::equal(output.first(bytes.size()), bytes));
    // An invalid last character: nothing is written.
    if (!text.empty()) {
        std::ranges::copy(text, storage.begin());
        storage[text.size() - 1] = '*';
        std::vector<char> const before = storage;
        auto const refused =
            codecs::decode(format, std::string_view{storage.data(), text.size()}, output);
        BOOST_TEST(!refused.has_value() && refused.error() == codecs::error::invalid_character);
        BOOST_TEST(storage == before);
    }
}

/** An empty text gives an empty result in every decode form of `format`. */
template <class Format>
void expect_empty_text_decodes(Format const& format) {
    auto const decoded = codecs::decode(format, std::string_view{});
    BOOST_TEST(decoded.has_value() && decoded.value().empty());
    auto const fixed_decoded = codecs::decode(format, codecs::text<0>{});
    BOOST_TEST(fixed_decoded.has_value() && fixed_decoded.value().size() == 0);
    auto const literal_decoded = codecs::decode(format, "");
    BOOST_TEST(literal_decoded.has_value() && literal_decoded.value().empty());
    auto const buffer_decoded =
        codecs::decode(format, std::string_view{}, std::span<std::uint8_t>{});
    BOOST_TEST(buffer_decoded.has_value() && buffer_decoded.value() == 0);
    auto const typed = codecs::decode<std::vector<std::uint8_t>>(format, std::string{});
    BOOST_TEST(typed.has_value() && typed.value().empty());
    auto const typed_array = codecs::decode<std::array<std::uint8_t, 0>>(format, "");
    BOOST_TEST(typed_array.has_value());
    auto const into_secret = codecs::decode(format, std::string_view{}, tokens::secret);
    BOOST_TEST(into_secret.has_value() && into_secret.value().empty());
    auto const size = codecs::codec<Format>::decoded_size(format, std::string_view{});
    BOOST_TEST(size.has_value() && size.value() == 0);
    BOOST_TEST_EQ(codecs::max_decoded_size(format, std::string_view{}), 0U);
}

}  // namespace webcpp::codecs::test

#endif  // WEBCPP_CODECS_TEST_SUPPORT_DECODE_CHECKS_HPP
