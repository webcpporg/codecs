// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

/**
 z-base-32 (Zooko O'Whielacronx's human-oriented base-32 encoding, version 0.9.4.6 of its document):
 each five bytes as eight symbols of five bits over the alphabet `ybndrfg8ejkmcpqxot1uwisza345h769`,
 the bytes' bits most significant first, with no padding: the format of pkarr's keys, a 32-byte
 Ed25519 public key as 52 characters. Encode writes lower case; decode takes lower case alone and is
 canonical. It is constant time on every call and streams natively, on base32's one implementation
 (`detail/formats/base32_codec.hpp`) over its own alphabet (`detail/formats/zbase32.hpp`).
*/
#ifndef WEBCPP_CODECS_ZBASE32_HPP
#define WEBCPP_CODECS_ZBASE32_HPP

#include <webcpp/codecs/config.hpp>

#include <webcpp/codecs.hpp>
#include <webcpp/codecs/detail/formats/base32_codec.hpp>
#include <webcpp/codecs/detail/formats/zbase32.hpp>

#include <string_view>

namespace webcpp::codecs::formats {

/**
 The type of the format z-base-32: bytes only, five bytes as eight symbols, the last group as short
 as its bytes make it (2, 4, 5 or 7 symbols) and its unused bits zero, no padding, no option.

 Encode writes lower case, and its exact size: 32 bytes are `text<52>`. Decode is canonical, one
 text for one byte string: a character that is no symbol of the alphabet, an upper-case letter and
 `=` among them (z-base-32 has no padding), is @ref error::invalid_character; a length no byte count
 has (a remainder of 1, 3 or 6 characters modulo 8) is @ref error::invalid_length; non-zero bits
 past the last byte are @ref error::invalid_padding (`yb` is no text: one byte leaves two bits, and
 `b` is 1). When a text has more than one fault, the lowest value of @ref error is reported (B23).
 pkarr's decoder is more lenient on the last two (it truncates such a length and ignores those
 bits): a text it takes that this decode refuses is no z-base-32 its encoder writes.

 The document's bit-length mode, a length in bits known to both sides, is not this format's: it
 converts bytes. A text may be decoded into its own storage. Encode and decode, one-shot and
 streamed, index no table by a data byte and branch on none (D12); the text's length, the result's
 length and its success are public.
*/
struct zbase32_t {
    /** The format's name. */
    static constexpr std::string_view name = "zbase32";
};

/** The format z-base-32: `codecs::encode(codecs::formats::zbase32, public_key)`. */
inline constexpr zbase32_t zbase32{};

}  // namespace webcpp::codecs::formats

namespace webcpp::codecs {

/** The codec of z-base-32: base32's over z-base-32's alphabet, in constant time. */
template <>
struct codec<formats::zbase32_t>
    : detail::base32_codec<detail::zbase32_alphabet, formats::zbase32_t> {};

/** The stream codec of z-base-32 (D20): base32's, which holds a group, in constant time. */
template <>
struct stream_codec<formats::zbase32_t>
    : detail::base32_stream_codec<detail::zbase32_alphabet, formats::zbase32_t> {};

}  // namespace webcpp::codecs

#endif  // WEBCPP_CODECS_ZBASE32_HPP
