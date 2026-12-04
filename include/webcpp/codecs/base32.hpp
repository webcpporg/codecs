// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

/**
 base32 (RFC 4648 section 6) and base32hex (section 7): each five bytes as eight symbols of five
 bits, the first over the alphabet `A` to `Z` and `2` to `7`, the second over `0` to `9` and `A` to
 `V`, which keeps the order of the bytes in the order of the texts. Both write the padding, `=`, by
 default and take its omission by a call, `formats::base32(formats::padding::omitted)`. Encode
 writes upper case and decode takes either (B13); decode is otherwise canonical: it takes the
 format's own alphabet and the padding the option gives, and nothing else. Both are constant time on
 every call and stream natively; one implementation serves both, and z-base-32, over the
 arithmetic of `detail/formats/base32.hpp` (`detail/formats/base32_codec.hpp`).
*/
#ifndef WEBCPP_CODECS_BASE32_HPP
#define WEBCPP_CODECS_BASE32_HPP

#include <webcpp/codecs/config.hpp>

#include <webcpp/codecs.hpp>
#include <webcpp/codecs/detail/formats/base32.hpp>
#include <webcpp/codecs/detail/formats/base32_codec.hpp>
#include <webcpp/codecs/detail/formats/options.hpp>

#include <string_view>

namespace webcpp::codecs::formats {

/**
 The type of the format base32: RFC 4648 section 6's alphabet, five bytes as eight symbols.

 Encode writes the padding `=` that completes the last group to eight characters unless the option
 is `padding::omitted`, and its symbols in upper case. Decode takes only the alphabet's own symbols,
 in either case (a text with a line break, a space or one of base32hex's `0`, `1`, `8` and `9` is
 @ref error::invalid_character), refuses a length no encoding has with @ref error::invalid_length
 (not a multiple of 8 with the padding written, a remainder of 1, 3 or 6 without it), and refuses
 padding against the option, a `=` out of its place (a run of other than 1, 3, 4 or 6 at the end of
 the text) and non-zero bits at the end of the last group with @ref error::invalid_padding
 (`MZ======` is no text of `f`'s encoding, `MY======` is).

 The two refusals are told apart by the rule of base64's `Z===`: @ref error::invalid_length is a
 text whose length no encoding has (with the padding written, a length that is not a multiple of
 8, such as `MZXW6YQ`; without it, a remainder of 1, 3 or 6), and @ref error::invalid_padding is a
 text of a length that has an encoding, a multiple of 8 with the padding written, whose `=` or
 bits are out of place. A trailing run of 2, 5, 7 or 8 `=` is therefore always
 @ref error::invalid_padding, never @ref error::invalid_length (`MZXW6Y==` has a length that
 is valid), and so is a `=` not at the end of the text, a run of 1, 3, 4 or 6 where the group's
 characters do not fit it, and padding against the option (`MZXW6===` with the padding omitted).

 When a text has more than one fault, the
 lowest value of @ref error is reported (B23): `MZXW6YQ` with the padding written is
 @ref error::invalid_length. A text may be decoded into its own storage: byte `i` is written after
 the characters it comes from are read. Encode and decode, one-shot and streamed, index no table by
 a data byte and branch on none (D12); the text's length, the result's length and its success are
 public.
*/
struct base32_t : detail::padding_options<base32_t, false> {
    /** The format's name. */
    static constexpr std::string_view name = "base32";
};

/**
 The type of the format base32hex: RFC 4648 section 7's alphabet, `0` to `9` and `A` to `V`.

 It is base32's format in everything but the alphabet and the order its texts keep: a text with
 `W` to `Z` is @ref error::invalid_character, as one with `0`, `1`, `8` or `9` is in base32. Its
 padding is written by default, as base32's.
*/
struct base32hex_t : detail::padding_options<base32hex_t, false> {
    /** The format's name. */
    static constexpr std::string_view name = "base32hex";
};

/** The format base32, writing its padding: `codecs::encode(codecs::formats::base32, bytes)`. */
inline constexpr base32_t base32{};

/** The format base32hex, writing its padding: `codecs::encode(codecs::formats::base32hex, key)`. */
inline constexpr base32hex_t base32hex{};

}  // namespace webcpp::codecs::formats

namespace webcpp::codecs {

/** The codec of base32: eight characters a group of five bytes, in constant time. */
template <>
struct codec<formats::base32_t>
    : detail::base32_codec<detail::base32_alphabet<false>, formats::base32_t> {};

/** The codec of base32hex: base32's, over the extended hex alphabet. */
template <>
struct codec<formats::base32hex_t>
    : detail::base32_codec<detail::base32_alphabet<true>, formats::base32hex_t> {};

/** The stream codec of base32 (D20): its encoder and decoder hold a group, in constant time. */
template <>
struct stream_codec<formats::base32_t>
    : detail::base32_stream_codec<detail::base32_alphabet<false>, formats::base32_t> {};

/** The stream codec of base32hex: base32's, over the extended hex alphabet. */
template <>
struct stream_codec<formats::base32hex_t>
    : detail::base32_stream_codec<detail::base32_alphabet<true>, formats::base32hex_t> {};

}  // namespace webcpp::codecs

#endif  // WEBCPP_CODECS_BASE32_HPP
