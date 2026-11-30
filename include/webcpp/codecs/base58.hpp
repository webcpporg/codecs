// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

/**
 base58: bytes as one number in base 58, its digits in an alphabet of 58 characters, each leading
 zero byte as the alphabet's first character, as Bitcoin Core's `EncodeBase58` writes it.
 `formats::basic_base58<MaximumBytes, Alphabet, Checksum>` is the format, a template over its bound
 (owner decision 25), its alphabet, a type, and its checksum, a policy type (owner decision 26);
 `formats::base58`, Bitcoin's alphabet up to 100 bytes, is the default, and a caller who needs more
 names a larger instance. The conversion is quadratic in the length, and the bound caps it. The
 public path follows Bitcoin Core's `EncodeBase58` and `DecodeBase58` (Bitcoin Core's MIT notice is
 the library's `LICENSE-BITCOIN.txt`); a secret operation runs a constant-time conversion instead,
 whose operations depend on the input's length alone. base58 does not stream natively: every digit
 depends on the whole input, and it streams through `codecs::buffered`.
*/
#ifndef WEBCPP_CODECS_BASE58_HPP
#define WEBCPP_CODECS_BASE58_HPP

#include <webcpp/codecs/config.hpp>

#include <webcpp/codecs.hpp>
#include <webcpp/codecs/detail/formats/base58.hpp>
#include <webcpp/secure/constant_time_equal.hpp>
#include <webcpp/secure/declassify.hpp>

#include <algorithm>
#include <array>
#include <concepts>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <optional>
#include <span>
#include <string_view>
#include <type_traits>

namespace webcpp::codecs::formats {

/**
 An alphabet of base58: a type whose `static constexpr std::string_view characters` are its 58
 characters, digit 0 first, from which its tables are built at compile time (owner decision 25).

 That they are 58 distinct characters is checked by `basic_base58`.

 @tparam Alphabet The type to check.
*/
template <class Alphabet>
concept base58_alphabet = std::same_as<decltype(Alphabet::characters), std::string_view const>;

/** No checksum: the payload is the whole number, the default of `basic_base58`. */
struct no_checksum {};

/**
 A checksum of base58 (owner decision 26): `no_checksum`, or a type with
 `static constexpr std::size_t size`, the checksum's bytes, and
 `static void compute(std::span<std::uint8_t const> payload, std::span<std::uint8_t, size> out)
 noexcept`, which writes the checksum of the payload.

 It runs on secrets, so it must be constant time, which the concept cannot check. codecs defines no
 checksum algorithm: webcpp::hash's double SHA-256 is one, in hash's own header.

 @tparam Checksum The type to check.
*/
template <class Checksum>
concept base58_checksum =
    std::same_as<Checksum, no_checksum> ||
    (std::same_as<decltype(Checksum::size), std::size_t const> &&
     requires(std::span<std::uint8_t const> payload, std::span<std::uint8_t, Checksum::size> out) {
         { Checksum::compute(payload, out) } noexcept -> std::same_as<void>;
     });

}  // namespace webcpp::codecs::formats

namespace webcpp::codecs::detail {

/**
 The bytes of a checksum: 0 for `formats::no_checksum`, else its `size`.

 @tparam Checksum The checksum.
*/
template <formats::base58_checksum Checksum>
inline constexpr std::size_t base58_checksum_size = 0;

/** The bytes of a checksum that has some: its `size`. */
template <formats::base58_checksum Checksum>
    requires(!std::same_as<Checksum, formats::no_checksum>)
inline constexpr std::size_t base58_checksum_size<Checksum> = Checksum::size;

}  // namespace webcpp::codecs::detail

namespace webcpp::codecs::formats {

/**
 The type of the base58 formats: a payload of at most `MaximumBytes` bytes, its checksum after it,
 as one number in base 58 written in `Alphabet`.

 Encode writes each leading zero byte as the alphabet's first character, then the number's digits
 with no leading zero digit, as Bitcoin Core's `EncodeBase58`; with a checksum, the checksum's
 `compute(payload)` follows the payload in the number. Decode refuses a character outside the
 alphabet with @ref error::invalid_character; with a checksum it splits the last `checksum_size`
 bytes off, refusing fewer with @ref error::invalid_length, recomputes the checksum of the rest,
 compares the two with `secure::constant_time_equal`, refusing a mismatch with
 @ref error::checksum_mismatch, and gives the payload alone. An input longer than `maximum_bytes`
 and a text longer than `maximum_characters` are @ref error::input_too_long by their length, before
 any read, and then the only fault reported; a decode whose payload would be longer than
 `maximum_bytes` is @ref error::input_too_long too, found after the conversion by the result's
 length, which is public, and before the checksum is computed over it: a bound fault, reported
 after the text's characters and length and before its checksum. Every operation works in a
 scratch in place, sized by the template for the larger of the two bounds, so that the sizes are
 exact, `noexcept` and allocation-free for every instance; the conversion is quadratic in the
 length, and the bound caps it. Input and output must not overlap.

 The public path follows Bitcoin Core's `EncodeBase58` and `DecodeBase58`, with their early exits.
 A secret operation (a secret input, a secret token or a secret typed result) runs the
 constant-time conversion: every limb of the scratch's bound for the input's length is processed
 with no early exit, the leading zeros are counted by a mask scan, the alphabet is read by
 `secure::constant_time::lookup` and its inverse by masks, the checksum is compared inside the
 operation's engaged timing guard and its verdict declassified, and the scratch and the checksums
 are wiped. The text's length and the result's success are public (D12).

 @tparam MaximumBytes The longest payload, without the checksum.
 @tparam Alphabet The alphabet, a type of `base58_alphabet` whose characters are 58 distinct ones.
 @tparam Checksum `no_checksum`, the default, or a checksum of `base58_checksum`.
*/
template <std::size_t MaximumBytes, base58_alphabet Alphabet,
          base58_checksum Checksum = no_checksum>
struct basic_base58 {
    static_assert(detail::is_base58_alphabet(Alphabet::characters),
                  "webcpp::codecs: a base58 alphabet is 58 distinct characters");
    static_assert(detail::base58_length_is_exact(MaximumBytes +
                                                 detail::base58_checksum_size<Checksum>),
                  "webcpp::codecs: the longest base58 text of MaximumBytes and the checksum is "
                  "not computed exactly; choose a smaller bound");

    /** The alphabet. */
    using alphabet_type = Alphabet;
    /** The checksum. */
    using checksum_type = Checksum;

    /** The format's name. */
    static constexpr std::string_view name = "base58";
    /** The longest payload, without the checksum. */
    static constexpr std::size_t maximum_bytes = MaximumBytes;
    /** The checksum's bytes: 0 for `no_checksum`. */
    static constexpr std::size_t checksum_size = detail::base58_checksum_size<Checksum>;
    /**
     The longest text: the length of the longest encoding of `maximum_bytes` and the checksum,
     ceil(n * log(256) / log(58)) for n bytes, derived, never a parameter.
    */
    static constexpr std::size_t maximum_characters =
        detail::base58_encoded_length(MaximumBytes + checksum_size);
};

/** Bitcoin's alphabet: the digits and letters but `0`, `O`, `I` and `l`. */
struct bitcoin_alphabet {
    /** The characters, digit 0 first. */
    static constexpr std::string_view characters =
        "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
};

/** Ripple's alphabet, of the XRP Ledger's addresses. */
struct ripple_alphabet {
    /** The characters, digit 0 first. */
    static constexpr std::string_view characters =
        "rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz";
};

/** Flickr's alphabet: Bitcoin's with the small letters before the capitals. */
struct flickr_alphabet {
    /** The characters, digit 0 first. */
    static constexpr std::string_view characters =
        "123456789abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ";
};

/** The type of `formats::base58_bitcoin`: 100 bytes in Bitcoin's alphabet, no checksum. */
using base58_bitcoin_t = basic_base58<100, bitcoin_alphabet>;

/** The type of `formats::base58_ripple`: 100 bytes in Ripple's alphabet, no checksum. */
using base58_ripple_t = basic_base58<100, ripple_alphabet>;

/** The type of `formats::base58_flickr`: 100 bytes in Flickr's alphabet, no checksum. */
using base58_flickr_t = basic_base58<100, flickr_alphabet>;

/** base58 in Bitcoin's alphabet, up to 100 bytes: Bitcoin's addresses, WIF keys, BIP-32 keys. */
inline constexpr base58_bitcoin_t base58_bitcoin{};

/** base58 in Ripple's alphabet, up to 100 bytes. */
inline constexpr base58_ripple_t base58_ripple{};

/** base58 in Flickr's alphabet, up to 100 bytes. */
inline constexpr base58_flickr_t base58_flickr{};

/**
 The default base58, `base58_bitcoin`: `codecs::encode(formats::base58, address_bytes)`; a longer
 input names an instance, `formats::basic_base58<1024, formats::bitcoin_alphabet>{}`.
*/
inline constexpr base58_bitcoin_t base58{};

}  // namespace webcpp::codecs::formats

namespace webcpp::codecs {

/**
 The codec of every base58 format: Bitcoin Core's quadratic conversion for a public operation, and
 a constant-time one for a secret operation, which the core calls through the overloads that take
 `detail::secret_tag` first (ruling R7), in an in-place scratch sized by the template.

 It is one template over the instance's parameters, `MaximumBytes`, the longest payload,
 `Alphabet`, the alphabet, and `Checksum`, the checksum (the reference's check keys the partial
 specializations of `codec` by its name, so that they are stated here). No instance is constant
 time on every call (`constant_time` is false); every instance is when the operation is secret
 (`constant_time_when_secret`, B24). No instance has a stream codec.
*/
template <std::size_t MaximumBytes, formats::base58_alphabet Alphabet,
          formats::base58_checksum Checksum>
struct codec<formats::basic_base58<MaximumBytes, Alphabet, Checksum>> {
    /** The format's type. */
    using format_type = formats::basic_base58<MaximumBytes, Alphabet, Checksum>;

    /** A public operation runs Bitcoin Core's conversion, with its early exits. */
    static constexpr bool constant_time = false;

    /** A secret operation runs the constant-time conversion (B24). */
    static constexpr bool constant_time_when_secret = true;

    /**
     A bound on the text of `input_size` bytes: the longest text of them and the checksum, and
     `SIZE_MAX` past `MaximumBytes`, so that the core refuses the input with
     @ref error::input_too_long before it reads it.

     @param input_size The bytes.
     @return The characters.
    */
    static constexpr std::size_t max_encoded_size(std::size_t input_size) noexcept {
        if (input_size > MaximumBytes) {
            return (std::numeric_limits<std::size_t>::max)();
        }
        return detail::base58_encoded_length(input_size + format_type::checksum_size);
    }

    /**
     A bound on the payload of `text_size` characters: a byte a character at most, without the
     checksum, and at most `MaximumBytes`; `SIZE_MAX` past `maximum_characters`, so that the core
     refuses the text with @ref error::input_too_long before it reads it.

     @param text_size The characters.
     @return The bytes.
    */
    static constexpr std::size_t max_decoded_size(std::size_t text_size) noexcept {
        if (text_size > format_type::maximum_characters) {
            return (std::numeric_limits<std::size_t>::max)();
        }
        std::size_t const payload_size =
            text_size > format_type::checksum_size ? text_size - format_type::checksum_size : 0;
        return (std::min)(payload_size, MaximumBytes);
    }

    /**
     The exact size of the text of `input_bytes`, by Bitcoin Core's conversion.

     @param format_value The format.
     @param input_bytes The bytes.
     @return The characters, `SIZE_MAX` past `MaximumBytes`, which encode refuses.
    */
    static constexpr std::size_t encoded_size(format_type const& format_value,
                                              std::span<std::uint8_t const> input_bytes) noexcept {
        static_cast<void>(format_value);
        if (input_bytes.size() > MaximumBytes) {
            return (std::numeric_limits<std::size_t>::max)();
        }
        scratch_type scratch{};
        checksum_bytes checksum{};
        return convert_bytes<false>(input_bytes, checksum, scratch);
    }

    /**
     The exact size of the text of the secret `input_bytes`, by the constant-time conversion, its
     scratch wiped.

     @param secret The tag of a secret operation.
     @param format_value The format.
     @param input_bytes The bytes.
     @return The characters, `SIZE_MAX` past `MaximumBytes`, which encode refuses.
    */
    static std::size_t encoded_size(detail::secret_tag secret, format_type const& format_value,
                                    std::span<std::uint8_t const> input_bytes) noexcept {
        static_cast<void>(secret);
        static_cast<void>(format_value);
        if (input_bytes.size() > MaximumBytes) {
            return (std::numeric_limits<std::size_t>::max)();
        }
        scratch_type scratch{};
        checksum_bytes checksum{};
        detail::temporary_wipe<true, std::uint8_t> const scratch_wipe{scratch};
        detail::temporary_wipe<true, std::uint8_t> const checksum_wipe{checksum};
        return convert_bytes<true>(input_bytes, checksum, scratch);
    }

    /**
     The exact size of the payload of `text_characters`, the whole text checked, by Bitcoin Core's
     conversion.

     @param format_value The format.
     @param text_characters The text.
     @return The bytes, or the text's error: @ref error::input_too_long for a text past
     `maximum_characters`, else @ref error::invalid_character, else @ref error::invalid_length for
     fewer bytes than the checksum, else @ref error::input_too_long for a payload past
     `MaximumBytes`, else @ref error::checksum_mismatch.
    */
    [[nodiscard]] static result<std::size_t> decoded_size(
        format_type const& format_value, std::string_view text_characters) noexcept {
        static_cast<void>(format_value);
        scratch_type scratch{};
        return convert_text<false>(text_characters, scratch);
    }

    /**
     The exact size of the payload of the secret `text_characters`, the whole text checked, by the
     constant-time conversion, its scratch wiped.

     @param secret The tag of a secret operation.
     @param format_value The format.
     @param text_characters The text.
     @return The bytes, or the text's error, as the public `decoded_size` gives it.
    */
    [[nodiscard]] static result<std::size_t> decoded_size(
        detail::secret_tag secret, format_type const& format_value,
        std::string_view text_characters) noexcept {
        static_cast<void>(secret);
        static_cast<void>(format_value);
        scratch_type scratch{};
        detail::temporary_wipe<true, std::uint8_t> const scratch_wipe{scratch};
        return convert_text<true>(text_characters, scratch);
    }

    /**
     Writes the text of `input_bytes` at the start of `output_characters`, by Bitcoin Core's
     conversion.

     @param format_value The format.
     @param input_bytes The bytes.
     @param output_characters The buffer.
     @return The characters written, or @ref error::input_too_long past `MaximumBytes`, else
     @ref error::output_too_small, with nothing written.
    */
    [[nodiscard]] static result<std::size_t> encode(format_type const& format_value,
                                                    std::span<std::uint8_t const> input_bytes,
                                                    std::span<char> output_characters) noexcept {
        static_cast<void>(format_value);
        return encode_text<false>(input_bytes, output_characters);
    }

    /**
     Writes the text of the secret `input_bytes` at the start of `output_characters`, by the
     constant-time conversion, its scratch wiped.

     @param secret The tag of a secret operation.
     @param format_value The format.
     @param input_bytes The bytes.
     @param output_characters The buffer.
     @return The characters written, or the error, as the public `encode` gives it.
    */
    [[nodiscard]] static result<std::size_t> encode(detail::secret_tag secret,
                                                    format_type const& format_value,
                                                    std::span<std::uint8_t const> input_bytes,
                                                    std::span<char> output_characters) noexcept {
        static_cast<void>(secret);
        static_cast<void>(format_value);
        return encode_text<true>(input_bytes, output_characters);
    }

    /**
     Writes the payload of `text_characters` at the start of `output_bytes`, after the whole text
     is found valid, by Bitcoin Core's conversion.

     @param format_value The format.
     @param text_characters The text.
     @param output_bytes The buffer, which must not overlap the text.
     @return The bytes written, or the text's error as `decoded_size` gives it, else
     @ref error::output_too_small, with nothing written.
    */
    [[nodiscard]] static result<std::size_t> decode(format_type const& format_value,
                                                    std::string_view text_characters,
                                                    std::span<std::uint8_t> output_bytes) noexcept {
        static_cast<void>(format_value);
        return decode_text<false>(text_characters, output_bytes);
    }

    /**
     Writes the payload of the secret `text_characters` at the start of `output_bytes`, after the
     whole text is found valid, by the constant-time conversion, its scratch wiped.

     @param secret The tag of a secret operation.
     @param format_value The format.
     @param text_characters The text.
     @param output_bytes The buffer, which must not overlap the text.
     @return The bytes written, or the error, as the public `decode` gives it.
    */
    [[nodiscard]] static result<std::size_t> decode(detail::secret_tag secret,
                                                    format_type const& format_value,
                                                    std::string_view text_characters,
                                                    std::span<std::uint8_t> output_bytes) noexcept {
        static_cast<void>(secret);
        static_cast<void>(format_value);
        return decode_text<true>(text_characters, output_bytes);
    }

private:
    /** Whether the format has a checksum. */
    static constexpr bool checksummed = !std::same_as<Checksum, formats::no_checksum>;

    /**
     The bytes of the scratch every operation converts in, in place: the larger of the two bounds,
     the longest text, a digit a byte, and the longest payload with its checksum.
    */
    static constexpr std::size_t scratch_size = (std::max)({
        format_type::maximum_characters,
        MaximumBytes + format_type::checksum_size,
        std::size_t{1},
    });

    /** The scratch. */
    using scratch_type = std::array<std::uint8_t, scratch_size>;

    /** A checksum's bytes. */
    using checksum_bytes = std::array<std::uint8_t, format_type::checksum_size>;

    /**
     Computes the checksum of `payload` into `checksum`; nothing with no checksum.

     @param payload The payload.
     @param checksum The checksum's bytes.
    */
    static constexpr void compute_checksum(std::span<std::uint8_t const> payload,
                                           checksum_bytes& checksum) noexcept {
        if constexpr (checksummed) {
            Checksum::compute(payload,
                              std::span<std::uint8_t, format_type::checksum_size>{checksum});
        }
    }

    /**
     Converts `input_bytes` and their checksum into the digits at the end of `scratch`, zero before
     the call: Bitcoin Core's conversion, or the constant-time one when `Secret`, over the digits of
     the bound for the input's length.

     @tparam Secret Whether the operation is secret.
     @param input_bytes The payload, at most `MaximumBytes`.
     @param checksum The checksum's bytes, written here.
     @param scratch The scratch.
     @return The text's length, its digits the last of `scratch`.
    */
    template <bool Secret>
    static constexpr std::size_t convert_bytes(std::span<std::uint8_t const> input_bytes,
                                               checksum_bytes& checksum,
                                               scratch_type& scratch) noexcept {
        compute_checksum(input_bytes, checksum);
        detail::base58_bytes const bytes{.payload = input_bytes, .checksum = checksum};
        if constexpr (Secret) {
            return detail::base58_secret_digits(
                bytes, std::span{scratch}.last(detail::base58_encoded_length(bytes.size())));
        } else {
            return detail::base58_public_digits(bytes, scratch);
        }
    }

    /**
     Writes the text of `input_bytes` at the start of `output_characters`, the scratch and the
     checksum wiped when `Secret`.

     @tparam Secret Whether the operation is secret.
     @param input_bytes The payload.
     @param output_characters The buffer.
     @return The characters written, or the error, with nothing written.
    */
    template <bool Secret>
    [[nodiscard]] static result<std::size_t> encode_text(
        std::span<std::uint8_t const> input_bytes, std::span<char> output_characters) noexcept {
        if (input_bytes.size() > MaximumBytes) {
            return error::input_too_long;
        }
        scratch_type scratch{};
        checksum_bytes checksum{};
        detail::temporary_wipe<Secret, std::uint8_t> const scratch_wipe{scratch};
        detail::temporary_wipe<Secret, std::uint8_t> const checksum_wipe{checksum};
        std::size_t const text_size = convert_bytes<Secret>(input_bytes, checksum, scratch);
        if (output_characters.size() < text_size) {
            return error::output_too_small;
        }
        detail::base58_write_text<Alphabet, Secret>(std::span{scratch}.last(text_size),
                                                    output_characters.first(text_size));
        return text_size;
    }

    /**
     Converts `text_characters` into the bytes at the end of `scratch`, zero before the call, and
     checks them: Bitcoin Core's conversion, or the constant-time one when `Secret`, over the limbs
     of the bound for the text's length; then the checksum, recomputed into a local wiped when
     `Secret`, compared with `secure::constant_time_equal` (inside the operation's engaged guard
     when it is secret), its verdict declassified before its one branch.

     @tparam Secret Whether the operation is secret.
     @param text_characters The text.
     @param scratch The scratch.
     @return The payload's length, the payload the first bytes of the decoded ones, which are the
     last of `scratch`; or the text's error.
    */
    template <bool Secret>
    [[nodiscard]] static result<std::size_t> convert_text(std::string_view text_characters,
                                                          scratch_type& scratch) noexcept {
        if (text_characters.size() > format_type::maximum_characters) {
            return error::input_too_long;
        }
        std::optional<std::size_t> decoded_count;
        if constexpr (Secret) {
            decoded_count = detail::base58_secret_bytes<Alphabet>(
                text_characters,
                std::span{scratch}.last(detail::base58_decoded_limbs(text_characters.size())));
        } else {
            decoded_count = detail::base58_public_bytes<Alphabet>(text_characters, scratch);
        }
        if (!decoded_count) {
            return error::invalid_character;
        }
        std::span<std::uint8_t const> const decoded = std::span{scratch}.last(*decoded_count);
        if (decoded.size() < format_type::checksum_size) {
            return error::invalid_length;
        }
        std::size_t const payload_size = decoded.size() - format_type::checksum_size;
        if (payload_size > MaximumBytes) {
            return error::input_too_long;
        }
        if constexpr (checksummed) {
            checksum_bytes expected{};
            detail::temporary_wipe<Secret, std::uint8_t> const expected_wipe{expected};
            compute_checksum(decoded.first(payload_size), expected);
            bool matches = secure::constant_time_equal(expected, decoded.last(expected.size()));
            secure::declassify(matches);
            if (!matches) {
                return error::checksum_mismatch;
            }
        }
        return payload_size;
    }

    /**
     Writes the payload of `text_characters` at the start of `output_bytes`, after the whole text
     is found valid, the scratch wiped when `Secret`.

     @tparam Secret Whether the operation is secret.
     @param text_characters The text.
     @param output_bytes The buffer.
     @return The bytes written, or the error, with nothing written.
    */
    template <bool Secret>
    [[nodiscard]] static result<std::size_t> decode_text(
        std::string_view text_characters, std::span<std::uint8_t> output_bytes) noexcept {
        scratch_type scratch{};
        detail::temporary_wipe<Secret, std::uint8_t> const scratch_wipe{scratch};
        result<std::size_t> const payload_count = convert_text<Secret>(text_characters, scratch);
        if (!payload_count) {
            return payload_count;
        }
        // Read unchecked: the error was returned above.
        std::size_t const payload_size = payload_count.unsafe_value();
        if (output_bytes.size() < payload_size) {
            return error::output_too_small;
        }
        std::span<std::uint8_t const> const decoded =
            std::span{scratch}.last(payload_size + format_type::checksum_size);
        std::ranges::copy(decoded.first(payload_size), output_bytes.begin());
        return payload_size;
    }
};

}  // namespace webcpp::codecs

#endif  // WEBCPP_CODECS_BASE58_HPP
