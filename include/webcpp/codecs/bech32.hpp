// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

/**
 bech32 (BIP-173) and bech32m (BIP-350): a human-readable part, the separator `1`, the data in
 5-bit groups and a checksum of six characters over both, in an alphabet of 32 characters with no
 `1`, `b`, `i` or `o`. `formats::bech32` and `formats::bech32m` are the instances of 90 characters
 over bytes; `basic_bech32<Variant, MaximumLength, Data>` names another maximum length (a Lightning
 invoice's) or the words mode, where each element is one 5-bit value as it is (a segwit address's
 version is such a word, never a byte). The human-readable part is configured by a call,
 `formats::bech32("bc")`, and held in the format value; a format with none decodes any.

 Both variants and both data modes are one implementation, over the arithmetic of
 `detail/formats/bech32.hpp`. Encode and decode, one-shot and streamed, are constant time on every
 call; the stream encoder writes as it goes and the checksum at `flush`, and the stream decoder
 holds the raw characters in place and delivers nothing before `flush` has verified the checksum.
 codecs applies none of segwit's rules (the versions, the program sizes, the networks' prefixes)
 and parses none of Lightning's fields.
*/
#ifndef WEBCPP_CODECS_BECH32_HPP
#define WEBCPP_CODECS_BECH32_HPP

#include <webcpp/codecs/config.hpp>

#include <webcpp/codecs.hpp>
#include <webcpp/codecs/detail/core/size_maximum.hpp>
#include <webcpp/codecs/detail/formats/bech32.hpp>
#include <webcpp/codecs/detail/formats/bounded_label.hpp>
#include <webcpp/secure/constant_time.hpp>
#include <webcpp/secure/declassify.hpp>
#include <webcpp/secure/erase_secret.hpp>

#include <boost/system/error_code.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <optional>
#include <span>
#include <string_view>
#include <type_traits>

namespace webcpp::codecs::formats {

/** Which checksum a bech32 format computes: the constant its `polymod` ends with. */
enum class bech32_variant : unsigned char {
    /** BIP-173's bech32, whose constant is 1. */
    bech32 = 1,
    /** BIP-350's bech32m, whose constant is 0x2bc830a3. */
    bech32m = 2,
};

/**
 The data mode of bytes, the default: the bytes regrouped from 8 bits to 5 with zero padding, as
 BIP-173's `convertbits` does, and the padding checked strictly on decode.
*/
struct bech32_bytes {};

/**
 The data mode of words: each element one 5-bit value, 0 to 31, written and read as it is, with no
 regrouping and no padding.

 A word here is a 5-bit value, not a machine word.
*/
struct bech32_words {};

}  // namespace webcpp::codecs::formats

namespace webcpp::codecs::detail {

/**
 Whether a data mode is the words mode.

 @tparam Data `formats::bech32_bytes` or `formats::bech32_words`.
*/
template <class Data>
inline constexpr bool bech32_is_words = std::is_same_v<Data, formats::bech32_words>;

/**
 The most elements the data of a text of `maximum_length` characters gives: the characters left by
 a one-character part, the separator and the checksum, or their whole bytes; 0 below the shortest
 text.

 @tparam Data The data mode.
 @param maximum_length The longest text.
 @return The elements.
*/
template <class Data>
[[nodiscard]] constexpr std::size_t bech32_data_capacity(std::size_t maximum_length) noexcept {
    if (maximum_length < bech32_shortest_text) {
        return 0;
    }
    return bech32_data_count(maximum_length - bech32_shortest_text, bech32_is_words<Data>);
}

/**
 The checksum's final constant of a variant: 1 for bech32, 0x2bc830a3 for bech32m.

 @param variant The variant.
 @return The constant.
*/
[[nodiscard]] constexpr bech32_word bech32_final_constant(
    formats::bech32_variant variant) noexcept {
    return variant == formats::bech32_variant::bech32m ? bech32_word{0x2bc830a3U} : bech32_word{1};
}

/**
 What a text is checked against, for one variant and data mode: the one definition both the
 codec's decode and the stream decoder's verdict use.

 @param part The format's human-readable part; empty, any part is accepted.
 @param variant The variant.
 @param words Whether the data are words.
 @return The expectation.
*/
[[nodiscard]] constexpr bech32_expectation bech32_expect(std::string_view part,
                                                         formats::bech32_variant variant,
                                                         bool words) noexcept {
    return bech32_expectation{
        .part = part,
        .final_constant = bech32_final_constant(variant),
        .words = words,
    };
}

}  // namespace webcpp::codecs::detail

namespace webcpp::codecs::formats {

/**
 What a typed decode of bech32 gives: the human-readable part, in small letters, and the data, each
 in place.

 Its data are a public `bytes<N>`, never wiped, and it is no secret type: a secret payload (a Nostr
 `nsec`) is decoded into a secret type with the human-readable part in the format,
 `codecs::decode<codecs::secret_bytes<32>>(formats::bech32("nsec"), text)`, or through the secret
 stream decoder, `codecs::decoder(formats::bech32, codecs::secret_operation)`, whose
 `human_readable_part()` gives the part it read after a successful `flush`; a program that must
 learn the part first reads it from the format's `human_readable_part()` it chose, or from that
 decoder.

 @tparam Data The data mode: bytes, or words.
 @tparam MaximumLength The instance's longest text, which sizes the data.
*/
template <class Data, std::size_t MaximumLength = 90>
struct bech32_parts {
    /** The human-readable part, 1 to 83 characters. */
    text<detail::bech32_longest_part> human_readable_part;
    /** The data: the bytes, or the words, each 0 to 31. */
    bytes<detail::bech32_data_capacity<Data>(MaximumLength)> data;

    /**
     Whether two parts hold the same human-readable part and the same data.

     @param first_parts Parts.
     @param second_parts Other parts.
     @return Whether they are the same.
    */
    friend constexpr bool operator==(bech32_parts const& first_parts,
                                     bech32_parts const& second_parts) noexcept = default;
};

/**
 The type of the bech32 formats: a variant's checksum, a longest text of `MaximumLength`
 characters, a data mode, and a human-readable part held in the value.

 Encode writes small letters: the human-readable part, `1`, the data and the checksum; it refuses,
 in this order and in every form before any token is prepared, a format with no human-readable
 part with @ref error::invalid_prefix whatever the input's size, a text past `MaximumLength` with
 @ref error::input_too_long and, in words mode, a word above 31 with
 @ref error::invalid_character (the codec's `encode_fault`). Decode takes either case, not both, and
 refuses, the lowest value of @ref error winning when a text has several faults (B23): a character
 of the data outside the alphabet (@ref error::invalid_character), a data part shorter than the
 checksum
 (@ref error::invalid_length), over bytes more than 4 padding bits or a non-zero one
 (@ref error::invalid_padding), a bad checksum (@ref error::checksum_mismatch), a human-readable
 part other than the format's, empty, longer than 83 characters, or holding a character outside 33
 to 126, or no separator at all (@ref error::invalid_prefix), and mixed case
 (@ref error::mixed_case); a text past `MaximumLength` is @ref error::input_too_long before it is
 read. A human-readable part of the format longer than 83 characters or outside 33 to 126 is a
 fault of its configuration, @ref error::invalid_prefix before any data. The separator is the last
 `1` of a text. Input and output must not overlap. Encode and decode, one-shot and streamed,
 index no table by a data byte and branch on none (D12): the text's length, its human-readable
 part, the result's length and its success are public.

 @tparam Variant The checksum's variant.
 @tparam MaximumLength The longest text, at least 8 characters: the shortest text, a
 one-character part, the separator and the checksum.
 @tparam Data `bech32_bytes`, the default, or `bech32_words`.
*/
template <bech32_variant Variant, std::size_t MaximumLength = 90, class Data = bech32_bytes>
class basic_bech32 {
    static_assert(MaximumLength >= 8,
                  "webcpp::codecs: a bech32 maximum length is at least 8 characters");
    static_assert(std::is_same_v<Data, bech32_bytes> || std::is_same_v<Data, bech32_words>,
                  "webcpp::codecs: a bech32 data mode is bech32_bytes or bech32_words");

public:
    /** The format's name. */
    static constexpr std::string_view name =
        Variant == bech32_variant::bech32 ? "bech32" : "bech32m";
    /** The longest text, in characters. */
    static constexpr std::size_t maximum_length = MaximumLength;
    /** The data mode. */
    using data_type = Data;
    /** What a typed decode gives: the human-readable part and the data. */
    using parts_type = bech32_parts<Data, MaximumLength>;

    /** No human-readable part: it decodes any, and encodes nothing. */
    constexpr basic_bech32() noexcept = default;

    /**
     The format with the human-readable part `chosen_part`, held in the value: 1 to 83 characters
     of 33 to 126, either case, its letters written small; another is a fault of the
     configuration.

     @param chosen_part The human-readable part, which the format does not borrow.
     @return The configured format.
    */
    [[nodiscard]] constexpr basic_bech32 operator()(std::string_view chosen_part) const noexcept {
        basic_bech32 configured;
        configured.part_ = detail::bounded_label<detail::bech32_longest_part>{chosen_part};
        return configured;
    }

    /**
     The same format in words mode: each element one 5-bit value, as it is.

     @return The format over `bech32_words`, with this human-readable part.
    */
    [[nodiscard]] constexpr basic_bech32<Variant, MaximumLength, bech32_words> words()
        const noexcept {
        basic_bech32<Variant, MaximumLength, bech32_words> in_words;
        in_words.part_ = part_;
        return in_words;
    }

    /**
     The human-readable part the format holds, as it was given.

     @return The part, valid while the format is; empty when it has none, or when the one given
     was longer than 83 characters.
    */
    [[nodiscard]] constexpr std::string_view human_readable_part() const noexcept {
        return part_.view();
    }

private:
    template <bech32_variant, std::size_t, class>
    friend class basic_bech32;
    friend struct codecs::codec<basic_bech32>;

    /** The human-readable part, in place. */
    detail::bounded_label<detail::bech32_longest_part> part_;
};

/** The type of `formats::bech32`: BIP-173's checksum, 90 characters, bytes. */
using bech32_t = basic_bech32<bech32_variant::bech32>;

/** The type of `formats::bech32m`: BIP-350's checksum, 90 characters, bytes. */
using bech32m_t = basic_bech32<bech32_variant::bech32m>;

/** The format bech32 with no human-readable part: `codecs::encode(formats::bech32("npub"), key)`.
 */
inline constexpr bech32_t bech32{};

/** The format bech32m with no human-readable part: `formats::bech32m("bc").words()`. */
inline constexpr bech32m_t bech32m{};

/**
 Appends BIP-173's `convertbits` of `input_bytes` from 8 bits to 5, the last group padded with
 zero bits, to `words`: the words of a segwit program after its version word, in words mode.

 @tparam Words A container of bytes with `push_back`.
 @param words The container appended to.
 @param input_bytes The bytes.
*/
template <class Words>
    requires requires(Words& container, std::uint8_t element) { container.push_back(element); }
void append_words_from_bytes(Words& words, std::span<std::uint8_t const> input_bytes) {
    detail::bech32_word bits = 0;
    std::size_t bit_count = 0;
    for (std::uint8_t const input_byte : input_bytes) {
        bits = ((bits << 8U) | input_byte) & 0xfffU;
        bit_count += 8;
        while (bit_count >= 5) {
            bit_count -= 5;
            words.push_back(static_cast<std::uint8_t>((bits >> bit_count) & 31U));
        }
    }
    if (bit_count != 0) {
        words.push_back(static_cast<std::uint8_t>((bits << (5 - bit_count)) & 31U));
    }
}

/**
 Regroups 5-bit values into bytes, BIP-173's `convertbits` from 5 to 8 with no padding added, in
 constant time as the format is; nothing is written on an error.

 @param words The values, which may be secret.
 @param output_bytes The buffer.
 @return The bytes written, `words.size() * 5 / 8`, or @ref error::invalid_character for a value
 above 31, else @ref error::invalid_padding for more than 4 padding bits or a non-zero one, else
 @ref error::output_too_small.
*/
[[nodiscard]] inline result<std::size_t> bytes_from_words(
    std::span<std::uint8_t const> words, std::span<std::uint8_t> output_bytes) noexcept {
    namespace constant_time = secure::constant_time;
    using detail::bech32_word;
    std::size_t const padding_bits = (words.size() * 5) % 8;
    bech32_word const last_word = words.empty() ? 0U : bech32_word{words.back()};
    bech32_word const padding_fault = detail::bech32_public_mask(padding_bits > 4) |
                                      static_cast<bech32_word>(~constant_time::is_zero_mask(
                                          last_word & ((bech32_word{1} << padding_bits) - 1U)));
    bech32_word fault_code = constant_time::select(
        padding_fault, static_cast<bech32_word>(error::invalid_padding), bech32_word{0});
    fault_code =
        constant_time::select(detail::bech32_words_fault_mask(words),
                              static_cast<bech32_word>(error::invalid_character), fault_code);
    secure::declassify(fault_code);
    if (fault_code != 0) {
        return static_cast<error>(fault_code);
    }
    std::size_t const byte_count = detail::bech32_data_count(words.size(), false);
    if (output_bytes.size() < byte_count) {
        return error::output_too_small;
    }
    bech32_word bits = 0;
    std::size_t bit_count = 0;
    std::size_t written = 0;
    for (std::uint8_t const word : words) {
        bits = ((bits << 5U) | word) & 0xfffU;
        bit_count += 5;
        if (bit_count >= 8) {
            bit_count -= 8;
            output_bytes[written++] = static_cast<std::uint8_t>(bits >> bit_count);
        }
    }
    return byte_count;
}

}  // namespace webcpp::codecs::formats

namespace webcpp::codecs {

/**
 The codec of every bech32 format: the human-readable part, the data and the checksum, in constant
 time.

 It is one template over the instance's parameters, `Variant`, the checksum's variant,
 `MaximumLength`, the longest text, and `Data`, the data mode (the reference's check keys the
 partial specializations of `codec` by its name, so that they are stated here).
*/
template <formats::bech32_variant Variant, std::size_t MaximumLength, class Data>
struct codec<formats::basic_bech32<Variant, MaximumLength, Data>> {
    /** The format's type. */
    using format_type = formats::basic_bech32<Variant, MaximumLength, Data>;

    /** Whether the data are words. */
    static constexpr bool words = detail::bech32_is_words<Data>;

    /** bech32 indexes no table by a data byte and branches on none. */
    static constexpr bool constant_time = true;

    /**
     The fault of the format's configuration: a human-readable part longer than 83 characters, or
     holding a character outside 33 to 126. A format with none is no fault: it decodes any part.

     @param format_value The format, which is public.
     @return @ref error::invalid_prefix, or `std::nullopt`.
    */
    [[nodiscard]] static constexpr std::optional<error> configuration_fault(
        format_type const& format_value) noexcept {
        if (format_value.part_.overflowed()) {
            return error::invalid_prefix;
        }
        for (char const character : format_value.part_.view()) {
            auto const code = static_cast<std::uint8_t>(character);
            if (code < 33 || code > 126) {
                return error::invalid_prefix;
            }
        }
        return std::nullopt;
    }

    /**
     A bound on the text of `input_size` elements over every human-readable part: at most
     `MaximumLength`, and `SIZE_MAX` when no text of them fits it, so that the core refuses the
     input with @ref error::input_too_long before it reads it.

     @param input_size The bytes, or the words.
     @return The characters.
    */
    static constexpr std::size_t max_encoded_size(std::size_t input_size) noexcept {
        return detail::bech32_max_text_size(input_size, words, MaximumLength);
    }

    /**
     A bound on the elements of `text_size` characters: those of a one-character part's data, and
     `SIZE_MAX` past `MaximumLength`, so that the core refuses the text with
     @ref error::input_too_long before it reads it.

     @param text_size The characters.
     @return The bytes, or the words.
    */
    static constexpr std::size_t max_decoded_size(std::size_t text_size) noexcept {
        return detail::bech32_max_data_size(text_size, words, MaximumLength);
    }

    /**
     The fault an encode of `input_bytes` has, which the core asks before its size check and before
     any token is prepared: a format with no human-readable part (@ref error::invalid_prefix,
     whatever the input's size), else a text past `MaximumLength` (@ref error::input_too_long,
     before a word is read), else, in words mode, a word above 31 (@ref error::invalid_character),
     found by masks over every word and declassified once, in constant time.

     @param format_value The format.
     @param input_bytes The bytes, or the words, which may be secret.
     @return The fault, or `std::nullopt`.
    */
    [[nodiscard]] static constexpr std::optional<error> encode_fault(
        format_type const& format_value, std::span<std::uint8_t const> input_bytes) noexcept {
        std::string_view const part = format_value.human_readable_part();
        if (part.empty()) {
            return error::invalid_prefix;
        }
        if (detail::bech32_text_size(part.size(), input_bytes.size(), words) > MaximumLength) {
            return error::input_too_long;
        }
        if constexpr (words) {
            detail::bech32_word fault = detail::bech32_words_fault_mask(input_bytes);
            // The verdict is public; a constant expression has no timing to protect.
            if (!std::is_constant_evaluated()) {
                secure::declassify(fault);
            }
            if (fault != 0) {
                return error::invalid_character;
            }
        }
        return std::nullopt;
    }

    /**
     The exact size of the text of `input_bytes`, with the one rule of every size for an input
     encode refuses, since it then writes nothing: `SIZE_MAX` for a text past `MaximumLength`, 0
     for a format with no human-readable part.

     @param format_value The format.
     @param input_bytes The bytes, or the words.
     @return The characters, `SIZE_MAX` or 0 for a refused input.
    */
    static constexpr std::size_t encoded_size(format_type const& format_value,
                                              std::span<std::uint8_t const> input_bytes) noexcept {
        std::string_view const part = format_value.human_readable_part();
        if (part.empty()) {
            return 0;
        }
        std::size_t const text_size =
            detail::bech32_text_size(part.size(), input_bytes.size(), words);
        if (text_size > MaximumLength) {
            return detail::size_maximum;
        }
        return text_size;
    }

    /**
     The exact count of elements of `text_characters`, the whole text checked.

     @param format_value The format.
     @param text_characters The text.
     @return The bytes, or the words, or the text's error, the lowest value of its faults.
    */
    [[nodiscard]] static result<std::size_t> decoded_size(
        format_type const& format_value, std::string_view text_characters) noexcept {
        if (text_characters.size() > MaximumLength) {
            return error::input_too_long;
        }
        result<detail::bech32_layout> const layout = detail::bech32_check(
            text_characters,
            detail::bech32_expect(format_value.human_readable_part(), Variant, words));
        if (!layout) {
            return layout.error();
        }
        // Read unchecked: the error was returned above.
        return layout.unsafe_value().count;
    }

    /**
     Writes the text of `input_bytes` at the start of `output_characters`.

     @param format_value The format.
     @param input_bytes The bytes, or the words.
     @param output_characters The buffer.
     @return The characters written, or @ref error::invalid_prefix for a format with no
     human-readable part, else @ref error::input_too_long for a text past `MaximumLength`, else
     @ref error::invalid_character for a word above 31, else @ref error::output_too_small, with
     nothing written.
    */
    [[nodiscard]] static result<std::size_t> encode(format_type const& format_value,
                                                    std::span<std::uint8_t const> input_bytes,
                                                    std::span<char> output_characters) noexcept {
        // The core asked encode_fault already; a direct call is checked the same.
        if (std::optional<error> const fault = encode_fault(format_value, input_bytes)) {
            return *fault;
        }
        std::size_t const text_size = detail::bech32_text_size(
            format_value.human_readable_part().size(), input_bytes.size(), words);
        if (output_characters.size() < text_size) {
            return error::output_too_small;
        }
        detail::bech32_encode_text(format_value.human_readable_part(), input_bytes, words,
                                   detail::bech32_final_constant(Variant),
                                   output_characters.first(text_size));
        return text_size;
    }

    /**
     Writes the elements of `text_characters` at the start of `output_bytes`, after the whole text
     is found valid.

     @param format_value The format.
     @param text_characters The text.
     @param output_bytes The buffer, which must not overlap the text.
     @return The elements written, or the text's error as `decoded_size` gives it, else
     @ref error::output_too_small, with nothing written.
    */
    [[nodiscard]] static result<std::size_t> decode(format_type const& format_value,
                                                    std::string_view text_characters,
                                                    std::span<std::uint8_t> output_bytes) noexcept {
        if (text_characters.size() > MaximumLength) {
            return error::input_too_long;
        }
        result<detail::bech32_layout> const layout = detail::bech32_check(
            text_characters,
            detail::bech32_expect(format_value.human_readable_part(), Variant, words));
        if (!layout) {
            return layout.error();
        }
        // Read unchecked: the error was returned above.
        detail::bech32_layout const& found = layout.unsafe_value();
        if (output_bytes.size() < found.count) {
            return error::output_too_small;
        }
        detail::bech32_write_data(text_characters, found, words, output_bytes.first(found.count));
        return found.count;
    }
};

/**
 The typed decode of every bech32 format into its parts: the human-readable part, in small
 letters, and the data, both in place; with no human-readable part in the format, any is accepted
 (R12).

 It decodes only. It is one template over the instance's parameters, `Variant`, `MaximumLength`
 and `Data`, the parts' being `bech32_parts<Data, MaximumLength>`.
*/
template <formats::bech32_variant Variant, std::size_t MaximumLength, class Data>
struct value_codec<formats::basic_bech32<Variant, MaximumLength, Data>,
                   formats::bech32_parts<Data, MaximumLength>> {
    /** The format's type. */
    using format_type = formats::basic_bech32<Variant, MaximumLength, Data>;
    /** The parts' type. */
    using parts_type = formats::bech32_parts<Data, MaximumLength>;

    /** The encoding is a text. */
    static constexpr output_kind output = output_kind::text;

    /**
     Decodes `text_characters` into its parts, the whole text checked first.

     @param format_value The format.
     @param text_characters The text.
     @return The parts, or the text's error as the codec's `decoded_size` gives it.
    */
    [[nodiscard]] static result<parts_type> decode(format_type const& format_value,
                                                   std::string_view text_characters) noexcept {
        using format_codec = codec<format_type>;
        if (text_characters.size() > MaximumLength) {
            return make_error_code(error::input_too_long);
        }
        result<detail::bech32_layout> const layout = detail::bech32_check(
            text_characters, detail::bech32_expect(format_value.human_readable_part(), Variant,
                                                   format_codec::words));
        if (!layout) {
            return layout.error();
        }
        // Read unchecked: the error was returned above.
        detail::bech32_layout const& found = layout.unsafe_value();
        parts_type parts{};
        detail::bech32_write_part(
            detail::bech32_part_of(text_characters, found.separator),
            detail::fixed_access::writable(parts.human_readable_part).first(found.separator));
        detail::fixed_access::resize(parts.human_readable_part, found.separator);
        detail::bech32_write_data(text_characters, found, format_codec::words,
                                  detail::fixed_access::writable(parts.data).first(found.count));
        detail::fixed_access::resize(parts.data, found.count);
        return parts;
    }
};

/**
 The stream codec of every bech32 format (D20): an encoder that writes the human-readable part and
 the data as it goes and the checksum at `flush`, and a decoder that holds the raw characters in
 place and delivers nothing before `flush` has verified the checksum.

 It is one template over the instance's parameters, `Variant`, `MaximumLength` and `Data`.
*/
template <formats::bech32_variant Variant, std::size_t MaximumLength, class Data>
struct stream_codec<formats::basic_bech32<Variant, MaximumLength, Data>> {
    /** The format's type. */
    using format_type = formats::basic_bech32<Variant, MaximumLength, Data>;

    /** Whether the data are words. */
    static constexpr bool words = detail::bech32_is_words<Data>;

    /** The checksum's final constant. */
    static constexpr detail::bech32_word final_constant = detail::bech32_final_constant(Variant);

    /**
     The longest hold of the decoder, in characters: `decoder(format, codecs::capacity<N>)` above
     it stops the build before the decoder type is named.
    */
    static constexpr std::size_t maximum_hold = MaximumLength;

    /**
     The stream encoder: the human-readable part, the separator and a character every five bits of
     the borrowed bytes (or one a borrowed word), written straight into the caller's span as the
     input comes; `flush` completes the last group and writes the checksum.

     The human-readable part is written with the first input, or at `flush`. It holds up to 12 bits
     of the bytes not yet in a character, the checksum's state and, in words mode, the mask of a
     word above 31. A format with no human-readable part is refused by every call with
     @ref error::invalid_prefix, also after `reset`. The faults of the data are reported after
     `flush`, by the call that reaches the end of the input, which runs the verdict over everything
     still borrowed before it writes (B44): @ref error::input_too_long for a text past
     `MaximumLength`, else @ref error::invalid_character for a word above 31. The characters
     written before may come from such an input: a caller discards them when the stream reports an
     error. With `Options.secret` it is move-only and wipes the bits, the checksum's state and the
     mask by `secure::erase_secret` on `reset`, on destruction and in the moved-from encoder.

     @tparam Options The stream's options.
    */
    template <stream_options Options>
    class encoder {
    public:
        /** Whether the stream wipes its pending state: it is secret. */
        static constexpr bool wipes = Options.secret;

        /** The bytes, or the words, read. */
        using input_type = std::uint8_t;
        /** The characters written. */
        using output_type = char;

        /**
         An encoder in `flow::needs_input`, writing the human-readable part of `format_value`.

         @param format_value The format.
        */
        explicit encoder(format_type const& format_value) noexcept
            : part_(format_value.human_readable_part()) {}

        /** A copy of the state, borrowing what the other borrows; a secret stream has none. */
        encoder(encoder const&) noexcept
            requires(!Options.secret)
        = default;
        /**
         A copy of the state, borrowing what the other borrows; a secret stream has none.

         @return This encoder.
        */
        encoder& operator=(encoder const&) noexcept
            requires(!Options.secret)
        = default;

        /**
         Takes `other`'s state and leaves `other` as `reset` does.

         @param other The encoder moved from.
        */
        encoder(encoder&& other) noexcept
            : borrowed_(other.borrowed_),
              position_(other.position_),
              sent_(other.sent_),
              part_position_(other.part_position_),
              separator_written_(other.separator_written_),
              state_(other.state_),
              bit_count_(other.bit_count_),
              checksum_position_(other.checksum_position_),
              final_ready_(other.final_ready_),
              flushed_(other.flushed_),
              verdict_passed_(other.verdict_passed_),
              error_(other.error_),
              part_(other.part_) {
            other.reset();
        }

        /**
         Takes `other`'s state and leaves `other` as `reset` does.

         @param other The encoder moved from.
         @return This encoder.
        */
        encoder& operator=(encoder&& other) noexcept {
            if (this != &other) {
                wipe_state();
                borrowed_ = other.borrowed_;
                position_ = other.position_;
                sent_ = other.sent_;
                part_position_ = other.part_position_;
                separator_written_ = other.separator_written_;
                state_ = other.state_;
                bit_count_ = other.bit_count_;
                checksum_position_ = other.checksum_position_;
                final_ready_ = other.final_ready_;
                flushed_ = other.flushed_;
                verdict_passed_ = other.verdict_passed_;
                error_ = other.error_;
                part_ = other.part_;
                other.reset();
            }
            return *this;
        }

        /** Wipes the bits, the checksum's state and the mask of a secret stream. */
        ~encoder()
            requires wipes
        {
            wipe_state();
        }

        /** A public stream wipes nothing. */
        ~encoder() = default;

        /**
         Borrows all of `input` in `flow::needs_input`, and accepts nothing in another state.

         @param input The bytes, or the words, to encode.
         @return The elements accepted and the state after, or the error.
        */
        [[nodiscard]] result<step> send(std::span<std::uint8_t const> input) noexcept {
            if (auto const refusal = refused()) {
                return *refusal;
            }
            if (state() != flow::needs_input) {
                return step{.count = 0, .flow = state()};
            }
            borrowed_ = input;
            position_ = 0;
            sent_ = detail::saturating_add(sent_, input.size());
            return step{.count = input.size(), .flow = state()};
        }

        /**
         Writes the characters the input gives, as `output` has room; after `flush`, the last group
         and the checksum too.

         After `flush`, the first call runs the verdict over what is still borrowed and returns its
         error, writing nothing.

         @param output The span to write into.
         @return The characters written and the state after, or the error.
        */
        [[nodiscard]] result<step> receive(std::span<char> output) noexcept {
            if (auto const refusal = refused()) {
                return *refusal;
            }
            if (flushed_ && !verdict_passed_ && !pass_verdict()) {
                return error_;
            }
            std::size_t written = 0;
            char next = 0;
            while (written < output.size() && next_character(next)) {
                output[written++] = next;
            }
            if (position_ == borrowed_.size()) {
                borrowed_ = {};
                position_ = 0;
            }
            return step{.count = written, .flow = state()};
        }

        /**
         Ends the input; with nothing borrowed, it runs the verdict and reports its error itself.

         @return `flow::output_pending` while characters remain, else `flow::finished`, or the
         error.
        */
        [[nodiscard]] result<flow> flush() noexcept {
            if (auto const refusal = refused()) {
                return *refusal;
            }
            if (!flushed_) {
                flushed_ = true;
                if (position_ == borrowed_.size() && !pass_verdict()) {
                    return error_;
                }
            }
            return state();
        }

        /**
         Back to `flow::needs_input`, nothing borrowed or pending, the verdict and the error
         forgotten; the bits, the checksum's state and the mask of a secret stream wiped.

         The human-readable part stays, as the format does.
        */
        void reset() noexcept {
            wipe_state();
            borrowed_ = {};
            position_ = 0;
            sent_ = 0;
            part_position_ = 0;
            separator_written_ = false;
            state_ = secret_state{};
            bit_count_ = 0;
            checksum_position_ = 0;
            final_ready_ = false;
            flushed_ = false;
            verdict_passed_ = false;
            error_.clear();
        }

    private:
        /** What the encoder holds that may be secret, wiped as one. */
        struct secret_state {
            /** The bits of the bytes not yet in a character, the low `bit_count_` of them. */
            detail::bech32_word bits = 0;
            /** The checksum's state, after the part's expansion once the part is written. */
            detail::bech32_word checksum = 0;
            /** All ones once a word above 31 was read, in words mode. */
            detail::bech32_word words_fault = 0;
        };

        /** Wipes the bits, the checksum's state and the mask when the stream is secret. */
        void wipe_state() noexcept {
            if constexpr (Options.secret) {
                secure::erase_secret(std::span<secret_state, 1>{&state_, 1});
            }
        }

        /**
         The error every call returns: @ref error::invalid_prefix for a format with no
         human-readable part, else the error found after `flush`, until `reset`.

         @return The error, or `std::nullopt`.
        */
        [[nodiscard]] std::optional<boost::system::error_code> refused() const noexcept {
            if (part_.empty()) {
                return make_error_code(error::invalid_prefix);
            }
            if (error_) {
                return error_;
            }
            return std::nullopt;
        }

        /** Whether input remains to be written: a borrowed element, or the end after `flush`. */
        [[nodiscard]] bool has_input() const noexcept {
            return position_ < borrowed_.size() || flushed_;
        }

        /**
         The character of a data value, which joins the checksum.

         @param value The 5-bit value, which may be secret.
         @return Its character.
        */
        [[nodiscard]] char data_character(detail::bech32_word value) noexcept {
            state_.checksum = detail::bech32_step(state_.checksum, value);
            return detail::bech32_character(value);
        }

        /**
         The next character to write, when there is one: the part's, the separator, the data's,
         the last group's at `flush`, then the checksum's.

         @param next Set to the character.
         @return Whether there was one.
        */
        [[nodiscard]] bool next_character(char& next) noexcept {
            if (part_position_ < part_.view().size() || !separator_written_) {
                if (!has_input()) {
                    return false;
                }
                if (part_position_ < part_.view().size()) {
                    next = static_cast<char>(
                        detail::bech32_lower(detail::bech32_code(part_.view()[part_position_++])));
                    return true;
                }
                state_.checksum = detail::bech32_part_checksum(part_.view());
                separator_written_ = true;
                next = '1';
                return true;
            }
            for (;;) {
                if (bit_count_ >= 5) {
                    bit_count_ -= 5;
                    next = data_character((state_.bits >> bit_count_) & 31U);
                    return true;
                }
                if (position_ < borrowed_.size()) {
                    std::uint8_t const element = borrowed_[position_++];
                    if constexpr (words) {
                        state_.words_fault |=
                            static_cast<detail::bech32_word>(~secure::constant_time::is_less_mask(
                                detail::bech32_word{element}, detail::bech32_word{32}));
                        next = data_character(element & 31U);
                        return true;
                    } else {
                        state_.bits = ((state_.bits << 8U) | element) & 0xfffU;
                        bit_count_ += 8;
                        continue;
                    }
                }
                if (!flushed_) {
                    return false;
                }
                if (bit_count_ != 0) {
                    next = data_character((state_.bits << (5 - bit_count_)) & 31U);
                    bit_count_ = 0;
                    return true;
                }
                if (!final_ready_) {
                    state_.checksum = detail::bech32_final(state_.checksum, final_constant);
                    final_ready_ = true;
                }
                if (checksum_position_ < detail::bech32_checksum_size) {
                    next = detail::bech32_character(
                        detail::bech32_checksum_value(state_.checksum, checksum_position_++));
                    return true;
                }
                return false;
            }
        }

        /**
         The verdict over the whole input, what is still borrowed included, as the one-shot
         `encode` gives it: the text's size, public, then, in words mode, the mask of a word above
         31, which passes through `secure::declassify` before its one branch.

         @return Whether the input is valid; the error is set when it is not.
        */
        [[nodiscard]] bool pass_verdict() noexcept {
            if (detail::bech32_text_size(part_.view().size(), sent_, words) > MaximumLength) {
                error_ = make_error_code(error::input_too_long);
                return false;
            }
            if constexpr (words) {
                detail::bech32_word fault = state_.words_fault | detail::bech32_words_fault_mask(
                                                                     borrowed_.subspan(position_));
                secure::declassify(fault);
                if (fault != 0) {
                    error_ = make_error_code(error::invalid_character);
                    return false;
                }
            }
            verdict_passed_ = true;
            return true;
        }

        /** The state the next call sees. */
        [[nodiscard]] flow state() const noexcept {
            if (flushed_) {
                return checksum_position_ == detail::bech32_checksum_size ? flow::finished
                                                                          : flow::output_pending;
            }
            if (position_ < borrowed_.size() || bit_count_ >= 5) {
                return flow::output_pending;
            }
            return flow::needs_input;
        }

        /** The elements `send` accepted. */
        std::span<std::uint8_t const> borrowed_;
        /** The next borrowed element to read. */
        std::size_t position_ = 0;
        /** Every element sent since the start, which sizes the text: public. */
        std::size_t sent_ = 0;
        /** The next character of the human-readable part to write. */
        std::size_t part_position_ = 0;
        /** Whether the separator is written. */
        bool separator_written_ = false;
        /** The bits, the checksum's state and the mask. */
        secret_state state_{};
        /** How many bits `state_.bits` holds, 0 to 12, by the place: public. */
        std::size_t bit_count_ = 0;
        /** The next character of the checksum to write. */
        std::size_t checksum_position_ = 0;
        /** Whether the checksum's final value is computed. */
        bool final_ready_ = false;
        /** Whether `flush` ended the input. */
        bool flushed_ = false;
        /** Whether the verdict over the whole input passed. */
        bool verdict_passed_ = false;
        /** The error every call returns until `reset`. */
        boost::system::error_code error_;
        /** The format's human-readable part, which stays across `reset`. */
        detail::bounded_label<detail::bech32_longest_part> part_;
    };

    /**
     The stream decoder: the raw characters held in place until `flush`, which finds the
     separator, checks the whole text as the one-shot form does and, when it is valid, delivers
     the data; nothing is delivered before.

     It holds `Options.capacity` characters, or `MaximumLength` when that is 0, which is
     `decoder(format, codecs::capacity<N>)`'s `N` and may not exceed `MaximumLength` (a
     `static_assert`: a larger hold could hold nothing the format accepts). `send` accepts every
     character, and `flush` reports a text past the hold with @ref error::input_too_long, else the
     one-shot form's error for the whole text (B23). The human-readable part read, in small
     letters, is `human_readable_part()` after a successful `flush`. With `Options.secret` it is
     move-only and wipes the hold by `secure::erase_secret` on `reset`, on destruction and in the
     moved-from decoder.

     @tparam Options The stream's options.
    */
    template <stream_options Options>
    class decoder {
    public:
        /** The characters held: the capacity asked for, else the format's longest text. */
        static constexpr std::size_t hold_size =
            Options.capacity == 0 ? MaximumLength : Options.capacity;

        static_assert(hold_size <= MaximumLength,
                      "webcpp::codecs: a bech32 decoder holds at most its format's maximum "
                      "length; name a larger instance of basic_bech32 for a longer text");

        /** The decoder holds its input until its verdict (B47). */
        static constexpr bool holds = true;

        /** Whether the stream wipes its pending state: it is secret. */
        static constexpr bool wipes = Options.secret;

        /** The characters read. */
        using input_type = char;
        /** The bytes, or the words, written. */
        using output_type = std::uint8_t;

        /**
         A decoder in `flow::needs_input`, which accepts the human-readable part of
         `format_value`, or any when it has none.

         @param format_value The format.
        */
        explicit decoder(format_type const& format_value) noexcept
            : part_(format_value.human_readable_part()) {}

        /** A copy of the state; a secret stream has none. */
        decoder(decoder const&) noexcept
            requires(!Options.secret)
        = default;
        /**
         A copy of the state; a secret stream has none.

         @return This decoder.
        */
        decoder& operator=(decoder const&) noexcept
            requires(!Options.secret)
        = default;

        /**
         Takes `other`'s state and leaves `other` as `reset` does.

         @param other The decoder moved from.
        */
        decoder(decoder&& other) noexcept
            : hold_(other.hold_),
              received_(other.received_),
              layout_(other.layout_),
              delivered_(other.delivered_),
              flushed_(other.flushed_),
              verdict_passed_(other.verdict_passed_),
              error_(other.error_),
              part_(other.part_) {
            other.reset();
        }

        /**
         Takes `other`'s state and leaves `other` as `reset` does.

         @param other The decoder moved from.
         @return This decoder.
        */
        decoder& operator=(decoder&& other) noexcept {
            if (this != &other) {
                wipe_hold();
                hold_ = other.hold_;
                received_ = other.received_;
                layout_ = other.layout_;
                delivered_ = other.delivered_;
                flushed_ = other.flushed_;
                verdict_passed_ = other.verdict_passed_;
                error_ = other.error_;
                part_ = other.part_;
                other.reset();
            }
            return *this;
        }

        /** Wipes the hold of a secret stream. */
        ~decoder()
            requires wipes
        {
            wipe_hold();
        }

        /** A public stream wipes nothing. */
        ~decoder() = default;

        /**
         Holds all of `input` before `flush`, and accepts nothing after it; the characters past
         the hold are counted, not kept, and make `flush` report @ref error::input_too_long.

         @param input The characters to decode.
         @return The characters accepted and the state after, or the error found at `flush`.
        */
        [[nodiscard]] result<step> send(std::span<char const> input) noexcept {
            if (failed()) {
                return error_;
            }
            if (flushed_) {
                return step{.count = 0, .flow = state()};
            }
            std::size_t const held = held_size();
            std::size_t const kept = (std::min)(input.size(), hold_size - held);
            for (std::size_t index = 0; index < kept; ++index) {
                hold_[held + index] = input[index];
            }
            received_ = detail::saturating_add(received_, input.size());
            return step{.count = input.size(), .flow = state()};
        }

        /**
         Writes the data, after a successful `flush`, as `output` has room; nothing before.

         @param output The span to write into.
         @return The elements written and the state after, or the error.
        */
        [[nodiscard]] result<step> receive(std::span<std::uint8_t> output) noexcept {
            if (failed()) {
                return error_;
            }
            std::size_t const room = (std::min)(output.size(), pending());
            std::span<char const> const data = data_characters().subspan(delivered_, room);
            for (std::size_t index = 0; index < room; ++index) {
                output[index] = static_cast<std::uint8_t>(data[index]);
            }
            delivered_ += room;
            return step{.count = room, .flow = state()};
        }

        /**
         Ends the input and runs the verdict over the whole text held: @ref
         error::input_too_long for a text past the hold, else the one-shot form's error; for a
         valid text the data are regrouped in the hold, ready to be received.

         @return `flow::output_pending` while elements remain, else `flow::finished`, or the
         error.
        */
        [[nodiscard]] result<flow> flush() noexcept {
            if (failed()) {
                return error_;
            }
            if (!flushed_) {
                flushed_ = true;
                if (!pass_verdict()) {
                    return error_;
                }
            }
            return state();
        }

        /**
         Back to `flow::needs_input`, nothing held, the verdict and the error forgotten; the hold
         of a secret stream wiped.
        */
        void reset() noexcept {
            wipe_hold();
            received_ = 0;
            layout_ = detail::bech32_layout{.separator = 0, .count = 0};
            delivered_ = 0;
            flushed_ = false;
            verdict_passed_ = false;
            error_.clear();
        }

        /**
         The human-readable part read, in small letters, after a successful `flush`.

         @return A view of it, valid until the next `reset` of this decoder; empty before a
         successful `flush`.
        */
        [[nodiscard]] std::string_view human_readable_part() const noexcept {
            if (!verdict_passed_) {
                return {};
            }
            return {hold_.data(), layout_.separator};
        }

    private:
        /** Wipes the hold when the stream is secret. */
        void wipe_hold() noexcept {
            if constexpr (Options.secret) {
                secure::erase_secret(std::span<char, hold_size>{hold_});
            }
        }

        /** The characters held: those received, up to the hold. */
        [[nodiscard]] std::size_t held_size() const noexcept {
            return (std::min)(received_, hold_size);
        }

        /** The regrouped data in the hold, from the separator's next place. */
        [[nodiscard]] std::span<char const> data_characters() const noexcept {
            if (!verdict_passed_) {
                return {};
            }
            return std::span<char const>{hold_}.subspan(layout_.separator + 1, layout_.count);
        }

        /** The elements not yet delivered. */
        [[nodiscard]] std::size_t pending() const noexcept {
            return verdict_passed_ ? layout_.count - delivered_ : 0;
        }

        /**
         The verdict over the whole text, as the one-shot form gives it; for a valid text, the
         part folded to small and the data regrouped in place.

         @return Whether the text is valid; the error is set when it is not.
        */
        [[nodiscard]] bool pass_verdict() noexcept {
            if (received_ > hold_size) {
                error_ = make_error_code(error::input_too_long);
                return false;
            }
            std::string_view const text{hold_.data(), received_};
            detail::bech32_expectation const expected =
                detail::bech32_expect(part_.view(), Variant, words);
            result<detail::bech32_layout> const layout = detail::bech32_check(text, expected);
            if (!layout) {
                error_ = layout.error();
                return false;
            }
            // Read unchecked: the error was returned above.
            layout_ = layout.unsafe_value();
            std::span<char> const part_storage = std::span{hold_}.first(layout_.separator);
            detail::bech32_write_part(detail::bech32_part_of(text, layout_.separator),
                                      part_storage);
            // The elements are written over the characters, through an unsigned char, which may
            // alias them; each after the characters it comes from are read.
            std::span<char> const data_characters_held =
                std::span{hold_}.subspan(layout_.separator + 1, layout_.count);
            std::span<std::uint8_t> const data_storage{
                reinterpret_cast<std::uint8_t*>(data_characters_held.data()), layout_.count};
            detail::bech32_write_data(text, layout_, words, data_storage);
            verdict_passed_ = true;
            return true;
        }

        /** Whether a call reports an error, which stays until `reset`. */
        [[nodiscard]] bool failed() const noexcept { return static_cast<bool>(error_); }

        /** The state the next call sees. */
        [[nodiscard]] flow state() const noexcept {
            if (!flushed_) {
                return flow::needs_input;
            }
            return pending() != 0 ? flow::output_pending : flow::finished;
        }

        /** The raw characters, then, after a successful `flush`, the part and the data. */
        std::array<char, hold_size> hold_{};
        /** Every character sent since the start, those past the hold counted: public. */
        std::size_t received_ = 0;
        /** Where the parts of the valid text are. */
        detail::bech32_layout layout_{.separator = 0, .count = 0};
        /** The elements delivered. */
        std::size_t delivered_ = 0;
        /** Whether `flush` ended the input. */
        bool flushed_ = false;
        /** Whether the verdict over the whole text passed. */
        bool verdict_passed_ = false;
        /** The error every call returns until `reset`. */
        boost::system::error_code error_;
        /** The format's human-readable part, which stays across `reset`. */
        detail::bounded_label<detail::bech32_longest_part> part_;
    };
};

}  // namespace webcpp::codecs

#endif  // WEBCPP_CODECS_BECH32_HPP
