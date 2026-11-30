// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

/**
 percent, percent-encoding (RFC 3986 section 2.1) over Boost.URL: each byte outside a `CharSet` as
 `%` and two hex digits. The format `formats::percent` leaves the unreserved characters of RFC 3986
 as they are, and `formats::percent(boost::urls::pchars)` or any other Boost.URL `CharSet` and
 `boost::urls::encoding_opts` choose the characters left as they are, the case of the digits and a
 plus sign for a space. The sizes, encode and decode are Boost.URL's own, byte for byte. It is not
 constant time, and streams natively.

 This is the only header of codecs that includes Boost.URL, whose decode is compiled: a program that
 includes it names the target `/webcpp/codecs//percent`.
*/
#ifndef WEBCPP_CODECS_PERCENT_HPP
#define WEBCPP_CODECS_PERCENT_HPP

#include <webcpp/codecs/config.hpp>

#include <webcpp/codecs.hpp>
#include <webcpp/secure/erase_secret.hpp>

#include <boost/system/error_code.hpp>
#include <boost/url/decode.hpp>
#include <boost/url/encode.hpp>
#include <boost/url/encoding_opts.hpp>
#include <boost/url/error.hpp>
#include <boost/url/grammar/charset.hpp>
#include <boost/url/grammar/lut_chars.hpp>
#include <boost/url/rfc/unreserved_chars.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string_view>

namespace webcpp::codecs::formats {

/**
 The type of the format percent: percent-encoding over Boost.URL, with the `CharSet` of the
 characters it leaves as they are and the options of Boost.URL's `encoding_opts`.

 Encode writes a byte of `char_set` as it is and every other byte as `%` and two hex digits, in
 upper case unless `options.lower_case`; with `options.space_as_plus` a space is written as `+`
 and a plus sign always as `%2B`, as `boost::urls::encode` does. The percent sign is never a
 character of the set: it is written as `%25` whatever `char_set` holds, as `reserved_chars`,
 which names it, would otherwise give a text no decode reads back.

 Decode reads each escape, and a `+` as a space when `options.space_as_plus`. As
 `boost::urls::decode`, it does not check that the characters it takes as they are belong to the
 set: a text that holds a character the set would escape decodes to that character. It refuses a
 `%` followed by a character that is no hex digit with @ref error::invalid_character, and a text
 that ends inside an escape with @ref error::invalid_length; a text that does both, as `"%g"`,
 gets @ref error::invalid_character, the lowest value. `options.disallow_null` is Boost.URL's,
 which neither its encode nor its decode reads. Input and output must not overlap: the decode is
 `boost::urls::decode`'s, which promises nothing of overlapping buffers.
*/
struct percent_t {
    /** The format's name. */
    static constexpr std::string_view name = "percent";

    /** The characters encode leaves as they are: the unreserved characters by default. */
    boost::urls::grammar::lut_chars char_set = boost::urls::unreserved_chars;

    /** Boost.URL's options of encode and decode: none by default. */
    boost::urls::encoding_opts options{};

    /**
     The format leaving the characters of `chosen` as they are and using `chosen_options`.

     @tparam CharSet The type of a Boost.URL `CharSet`: a type invocable with a `char` that gives
     whether the character is in the set, as `boost::urls::pchars` and
     `boost::urls::grammar::lut_chars` are.
     @param chosen Any Boost.URL `CharSet`, held as `boost::urls::grammar::lut_chars`.
     @param chosen_options The options of encode and decode.
     @return The configured format.
    */
    template <class CharSet>
        requires boost::urls::grammar::is_charset<CharSet>::value
    [[nodiscard]] constexpr percent_t operator()(
        CharSet const& chosen, boost::urls::encoding_opts chosen_options = {}) const noexcept {
        return percent_t{
            .char_set = boost::urls::grammar::lut_chars(chosen),
            .options = chosen_options,
        };
    }
};

/** The format percent, leaving the unreserved characters: `codecs::encode(formats::percent, text)`.
 */
inline constexpr percent_t percent{};

}  // namespace webcpp::codecs::formats

namespace webcpp::codecs {

namespace detail {

/** The progress of an escape through the characters of a text: its stage, nibble and fault. */
using percent_progress = std::array<std::uint8_t, 3>;

/** The place in a @ref percent_progress of its stage: 0 outside an escape, 1 after `%`, 2 after `%`
 * and a digit. */
inline constexpr std::size_t percent_stage = 0;
/** The place in a @ref percent_progress of the first digit's value, at stage 2. */
inline constexpr std::size_t percent_nibble = 1;
/** The place in a @ref percent_progress of whether a `%` was followed by a character that is no hex
 * digit. */
inline constexpr std::size_t percent_invalid = 2;

/**
 The characters `format_value` leaves as they are: its `char_set` less the percent sign, which
 `boost::urls::encode` asks its set never to hold.

 @param format_value The format.
 @return The set encode passes to Boost.URL.
*/
[[nodiscard]] constexpr boost::urls::grammar::lut_chars percent_set(
    formats::percent_t const& format_value) noexcept {
    return format_value.char_set - boost::urls::grammar::lut_chars('%');
}

/**
 The value of a hex digit.

 @param character The character.
 @return 0 to 15, or -1 when it is no hex digit.
*/
[[nodiscard]] constexpr int percent_digit(char character) noexcept {
    auto const value = static_cast<unsigned char>(character);
    if (value >= '0' && value <= '9') {
        return value - '0';
    }
    if (value >= 'a' && value <= 'f') {
        return value - 'a' + 10;
    }
    if (value >= 'A' && value <= 'F') {
        return value - 'A' + 10;
    }
    return -1;
}

/**
 Whether the escape a text ends in is truncated by a character that is no hex digit: a `%` and the
 last character, which is not one. Boost.URL reports such a text, `"%g"`, as an incomplete
 escape, though it holds a bad digit too (pre-flight F26).

 @param text_characters The text.
 @return Whether its last two characters are a `%` and a character that is no hex digit.
*/
[[nodiscard]] constexpr bool percent_ends_in_bad_digit(std::string_view text_characters) noexcept {
    return text_characters.size() >= 2 && text_characters[text_characters.size() - 2] == '%' &&
           percent_digit(text_characters.back()) < 0;
}

/**
 The error of codecs a Boost.URL error of the text stands for: a bad hex digit, and a truncated
 escape that holds one, are @ref error::invalid_character, the lowest value of the two; a truncated
 escape is @ref error::invalid_length; any other is @ref error::invalid_character (B20).

 @param failure Boost.URL's error.
 @param text_characters The text Boost.URL refused.
 @return The error.
*/
[[nodiscard]] inline error percent_error(boost::system::error_code const& failure,
                                         std::string_view text_characters) noexcept {
    if (failure == boost::urls::error::incomplete_encoding &&
        !percent_ends_in_bad_digit(text_characters)) {
        return error::invalid_length;
    }
    return error::invalid_character;
}

/**
 Whether reading `character` writes a byte: outside an escape any character but `%`, and the
 second digit of an escape when it is a hex digit; never once a fault is known.

 @param progress The progress of the escape so far.
 @param character The next character.
 @return Whether `percent_read` returns a byte for it.
*/
[[nodiscard]] constexpr bool percent_writes(percent_progress const& progress,
                                            char character) noexcept {
    if (progress[percent_invalid] != 0) {
        return false;
    }
    if (progress[percent_stage] == 0) {
        return character != '%';
    }
    return progress[percent_stage] == 2 && percent_digit(character) >= 0;
}

/**
 Reads `character`, as `boost::urls::decode` does: a `%` begins an escape, two hex digits end it,
 `+` is a space when `space_as_plus`, any other character is its own byte. A `%` followed by a
 character that is no hex digit is a fault, kept in `progress` until the progress is rebuilt; once
 it is known, no character gives a byte any more, since the text is refused whatever follows.

 @param progress The progress of the escape so far, which this updates.
 @param character The next character.
 @param space_as_plus Whether a `+` is a space.
 @return The byte the character completes, or no byte.
*/
[[nodiscard]] constexpr std::optional<std::uint8_t> percent_read(percent_progress& progress,
                                                                 char character,
                                                                 bool space_as_plus) noexcept {
    if (progress[percent_invalid] != 0) {
        return std::nullopt;
    }
    if (progress[percent_stage] == 0) {
        if (character == '%') {
            progress[percent_stage] = 1;
            return std::nullopt;
        }
        if (space_as_plus && character == '+') {
            return std::uint8_t{' '};
        }
        return static_cast<std::uint8_t>(character);
    }
    int const digit = percent_digit(character);
    if (digit < 0) {
        progress[percent_stage] = 0;
        progress[percent_nibble] = 0;
        progress[percent_invalid] = 1;
        return std::nullopt;
    }
    auto const digit_value = static_cast<std::uint8_t>(digit);
    if (progress[percent_stage] == 1) {
        progress[percent_stage] = 2;
        progress[percent_nibble] = digit_value;
        return std::nullopt;
    }
    progress[percent_stage] = 0;
    return static_cast<std::uint8_t>((static_cast<unsigned>(progress[percent_nibble]) << 4U) |
                                     digit_value);
}

/**
 The fault of a text read so far, as the one-shot form reports it for the whole text: a character
 that is no hex digit after a `%` is @ref error::invalid_character, a text that ends inside an
 escape @ref error::invalid_length.

 @param progress The progress after the last character.
 @return The fault, or none.
*/
[[nodiscard]] constexpr std::optional<error> percent_fault(
    percent_progress const& progress) noexcept {
    if (progress[percent_invalid] != 0) {
        return error::invalid_character;
    }
    if (progress[percent_stage] != 0) {
        return error::invalid_length;
    }
    return std::nullopt;
}

/**
 Writes the text of one byte, as `boost::urls::encode` writes it in a text of its own: the
 character, or `%` and two digits, or `+`.

 @param input_byte The byte.
 @param allowed The characters left as they are, the percent sign not among them.
 @param encoding_options The options.
 @param escape The place for up to three characters.
 @return How many characters were written, 1 to 3.
 @tparam Secret Whether the byte is secret: the copy of it that is read as a character is wiped.
*/
template <bool Secret>
[[nodiscard]] inline std::size_t percent_encode_byte(std::uint8_t input_byte,
                                                     boost::urls::grammar::lut_chars const& allowed,
                                                     boost::urls::encoding_opts encoding_options,
                                                     std::array<char, 3>& escape) noexcept {
    std::array<char, 1> byte_character{static_cast<char>(input_byte)};
    std::size_t const count =
        boost::urls::encode(escape.data(), escape.size(),
                            std::string_view{byte_character.data(), 1}, allowed, encoding_options);
    if constexpr (Secret) {
        secure::erase_secret(byte_character);
    }
    return count;
}

}  // namespace detail

/** The codec of percent: Boost.URL's sizes, encode and decode, with its errors as codecs'. */
template <>
struct codec<formats::percent_t> {
    /** percent takes a different time for each byte: it is not constant time. */
    static constexpr bool constant_time = false;

    /**
     Three characters a byte at most, for an escape.

     @param input_size The bytes.
     @return The characters, `SIZE_MAX` when they do not fit.
    */
    static constexpr std::size_t max_encoded_size(std::size_t input_size) noexcept {
        return detail::saturating_multiply(input_size, 3);
    }

    /**
     One byte a character at most, for a character that is its own byte.

     @param text_size The characters.
     @return The most bytes.
    */
    static constexpr std::size_t max_decoded_size(std::size_t text_size) noexcept {
        return text_size;
    }

    /**
     The exact size of the text of `input_bytes`, as `boost::urls::encoded_size` gives it.

     @param format_value The format.
     @param input_bytes The bytes.
     @return The characters.
    */
    static std::size_t encoded_size(formats::percent_t const& format_value,
                                    std::span<std::uint8_t const> input_bytes) noexcept {
        return boost::urls::encoded_size(
            std::string_view{reinterpret_cast<char const*>(input_bytes.data()), input_bytes.size()},
            detail::percent_set(format_value), format_value.options);
    }

    /**
     The exact size of the bytes of `text_characters`, as `boost::urls::decoded_size` gives it.

     @param format_value The format.
     @param text_characters The text.
     @return The bytes, or @ref error::invalid_character for a `%` followed by a character that is
     no hex digit, else @ref error::invalid_length for a text that ends inside an escape.
    */
    [[nodiscard]] static result<std::size_t> decoded_size(
        formats::percent_t const& format_value, std::string_view text_characters) noexcept {
        static_cast<void>(format_value);
        result<std::size_t> const counted = boost::urls::decoded_size(text_characters);
        if (!counted) {
            return detail::percent_error(counted.error(), text_characters);
        }
        // Read unchecked: the error was returned above.
        return counted.unsafe_value();
    }

    /**
     Writes the text of `input_bytes` at the start of `output_characters`, as `boost::urls::encode`
     does.

     @param format_value The format.
     @param input_bytes The bytes.
     @param output_characters The buffer.
     @return The characters written, or @ref error::output_too_small, with nothing written, when
     `output_characters` cannot hold them.
    */
    [[nodiscard]] static result<std::size_t> encode(formats::percent_t const& format_value,
                                                    std::span<std::uint8_t const> input_bytes,
                                                    std::span<char> output_characters) noexcept {
        std::size_t const written_size = encoded_size(format_value, input_bytes);
        if (output_characters.size() < written_size) {
            return error::output_too_small;
        }
        return boost::urls::encode(
            output_characters.data(), written_size,
            std::string_view{reinterpret_cast<char const*>(input_bytes.data()), input_bytes.size()},
            detail::percent_set(format_value), format_value.options);
    }

    /**
     Writes the bytes of `text_characters` at the start of `output_bytes`, as `boost::urls::decode`
     does, after the whole text is found valid.

     @param format_value The format.
     @param text_characters The text.
     @param output_bytes The buffer, which must not overlap the text.
     @return The bytes written, or the text's error as `decoded_size` gives it, else
     @ref error::output_too_small, with nothing written.
    */
    [[nodiscard]] static result<std::size_t> decode(formats::percent_t const& format_value,
                                                    std::string_view text_characters,
                                                    std::span<std::uint8_t> output_bytes) noexcept {
        result<std::size_t> const decoded_count = decoded_size(format_value, text_characters);
        if (!decoded_count) {
            return decoded_count;
        }
        // Read unchecked: the error was returned above.
        std::size_t const byte_count = decoded_count.unsafe_value();
        if (output_bytes.size() < byte_count) {
            return error::output_too_small;
        }
        result<std::size_t> const written =
            boost::urls::decode(reinterpret_cast<char*>(output_bytes.data()), byte_count,
                                text_characters, format_value.options);
        if (!written) {
            return detail::percent_error(written.error(), text_characters);
        }
        // Read unchecked: the error was returned above.
        return written.unsafe_value();
    }
};

/**
 The stream codec of percent (D20): an encoder that holds up to two characters of an escape its
 output had no room for, and a decoder that holds the escape it has read so far and the fault it
 found. Each applies the format's set and options byte by byte, which Boost.URL has no stream
 function for.
*/
template <>
struct stream_codec<formats::percent_t> {
    /**
     The stream encoder: a character or an escape a borrowed byte, written straight into the
     caller's span.

     The characters of an escape that the span had no room for, one or two, wait for the next
     `receive`. It never fails. With `Options.secret` it is move-only and wipes the waiting
     characters by `secure::erase_secret` on `reset`, on destruction and in the moved-from encoder.

     @tparam Options The stream's options.
    */
    template <stream_options Options>
    class encoder {
    public:
        /** Whether the stream wipes its pending state: it is secret. */
        static constexpr bool wipes = Options.secret;

        /** The bytes read. */
        using input_type = std::uint8_t;
        /** The characters written. */
        using output_type = char;

        /**
         An encoder in `flow::needs_input`, leaving the characters of `format_value` as they are.

         @param format_value The format.
        */
        explicit encoder(formats::percent_t const& format_value) noexcept
            : allowed_(detail::percent_set(format_value)), options_(format_value.options) {}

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
            : allowed_(other.allowed_),
              options_(other.options_),
              borrowed_(other.borrowed_),
              position_(other.position_),
              pending_(other.pending_),
              pending_count_(other.pending_count_),
              flushed_(other.flushed_) {
            other.reset();
        }

        /**
         Takes `other`'s state and leaves `other` as `reset` does.

         @param other The encoder moved from.
         @return This encoder.
        */
        encoder& operator=(encoder&& other) noexcept {
            if (this != &other) {
                allowed_ = other.allowed_;
                options_ = other.options_;
                borrowed_ = other.borrowed_;
                position_ = other.position_;
                pending_ = other.pending_;
                pending_count_ = other.pending_count_;
                flushed_ = other.flushed_;
                other.reset();
            }
            return *this;
        }

        /** Wipes the waiting characters of a secret stream. */
        ~encoder()
            requires wipes
        {
            wipe_pending();
        }

        /** A public stream wipes nothing. */
        ~encoder() = default;

        /**
         Borrows all of `input` in `flow::needs_input`, and accepts nothing in another state.

         @param input The bytes to encode.
         @return The bytes accepted and the state after.
        */
        [[nodiscard]] result<step> send(std::span<std::uint8_t const> input) noexcept {
            if (state() != flow::needs_input) {
                return step{.count = 0, .flow = state()};
            }
            borrowed_ = input;
            position_ = 0;
            return step{.count = input.size(), .flow = state()};
        }

        /**
         Writes the waiting characters, then the character or the escape of each borrowed byte, as
         `output` has room.

         @param output The span to write into.
         @return The characters written and the state after.
        */
        [[nodiscard]] result<step> receive(std::span<char> output) noexcept {
            std::size_t written = 0;
            while (pending_count_ > 0 && written < output.size()) {
                output[written++] = pending_[0];
                pending_[0] = pending_[1];
                --pending_count_;
            }
            while (position_ < borrowed_.size() && written < output.size()) {
                std::array<char, 3> escape{};
                std::size_t const count = detail::percent_encode_byte<Options.secret>(
                    borrowed_[position_++], allowed_, options_, escape);
                std::size_t const fitting = (std::min)(count, output.size() - written);
                std::copy_n(escape.begin(), fitting,
                            output.begin() + static_cast<std::ptrdiff_t>(written));
                written += fitting;
                for (std::size_t index = fitting; index < count; ++index) {
                    pending_[pending_count_++] = escape[index];
                }
                if constexpr (Options.secret) {
                    secure::erase_secret(escape);
                }
            }
            if (position_ == borrowed_.size()) {
                borrowed_ = {};
                position_ = 0;
            }
            return step{.count = written, .flow = state()};
        }

        /**
         Ends the input: percent has no fault of the data to find in bytes.

         @return `flow::output_pending` while characters remain, else `flow::finished`.
        */
        [[nodiscard]] result<flow> flush() noexcept {
            flushed_ = true;
            return state();
        }

        /**
         Back to `flow::needs_input`, nothing borrowed or pending; the waiting characters of a
         secret stream wiped.
        */
        void reset() noexcept {
            wipe_pending();
            borrowed_ = {};
            position_ = 0;
            pending_ = {};
            pending_count_ = 0;
            flushed_ = false;
        }

    private:
        /** Wipes the waiting characters, two bytes, when the stream is secret. */
        void wipe_pending() noexcept {
            if constexpr (Options.secret) {
                secure::erase_secret(pending_);
            }
        }

        /** The state the next call sees. */
        [[nodiscard]] flow state() const noexcept {
            if (pending_count_ > 0 || position_ < borrowed_.size()) {
                return flow::output_pending;
            }
            return flushed_ ? flow::finished : flow::needs_input;
        }

        /** The characters that are left as they are, the percent sign not among them. */
        boost::urls::grammar::lut_chars allowed_;
        /** The format's options. */
        boost::urls::encoding_opts options_;
        /** The bytes `send` accepted. */
        std::span<std::uint8_t const> borrowed_;
        /** The next borrowed byte to read. */
        std::size_t position_ = 0;
        /** The characters of an escape the output had no room for, the next one first. */
        std::array<char, 2> pending_{};
        /** How many of `pending_` wait. */
        std::size_t pending_count_ = 0;
        /** Whether `flush` ended the input. */
        bool flushed_ = false;
    };

    /**
     The stream decoder: a byte for each character that is its own and each escape, written
     straight into the caller's span.

     The `%` and the first digit of an escape whose second digit is not borrowed yet are held. The
     fault of the text is kept, and reported after `flush` by the call that reads the end of the
     input, which runs it over everything still borrowed before it writes, as the one-shot form
     reports it (B44): @ref error::invalid_character for a `%` followed by a character that is no
     hex digit, else @ref error::invalid_length for a text that ends inside an escape. The bytes
     delivered before `flush` may come from a text that later fails: a caller discards what was
     delivered when the stream reports an error. Once a fault is known, nothing more is delivered:
     what was delivered is always the bytes of a valid text's prefix. For "a%g", one byte is
     delivered and `flush` then reports @ref error::invalid_character; for "%g41", none is. With
     `Options.secret` it is move-only and wipes the held escape and the fault by
     `secure::erase_secret` on `reset`, on destruction and in the moved-from decoder.

     @tparam Options The stream's options.
    */
    template <stream_options Options>
    class decoder {
    public:
        /** Whether the stream wipes its pending state: it is secret. */
        static constexpr bool wipes = Options.secret;

        /** The characters read. */
        using input_type = char;
        /** The bytes written. */
        using output_type = std::uint8_t;

        /**
         A decoder in `flow::needs_input`, reading a plus sign as a space as the format's options
         say.

         @param format_value The format.
        */
        explicit decoder(formats::percent_t const& format_value) noexcept
            : space_as_plus_(format_value.options.space_as_plus) {}

        /** A copy of the state, borrowing what the other borrows; a secret stream has none. */
        decoder(decoder const&) noexcept
            requires(!Options.secret)
        = default;
        /**
         A copy of the state, borrowing what the other borrows; a secret stream has none.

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
            : space_as_plus_(other.space_as_plus_),
              borrowed_(other.borrowed_),
              position_(other.position_),
              progress_(other.progress_),
              flushed_(other.flushed_),
              verdict_passed_(other.verdict_passed_),
              error_(other.error_) {
            other.reset();
        }

        /**
         Takes `other`'s state and leaves `other` as `reset` does.

         @param other The decoder moved from.
         @return This decoder.
        */
        decoder& operator=(decoder&& other) noexcept {
            if (this != &other) {
                space_as_plus_ = other.space_as_plus_;
                borrowed_ = other.borrowed_;
                position_ = other.position_;
                progress_ = other.progress_;
                flushed_ = other.flushed_;
                verdict_passed_ = other.verdict_passed_;
                error_ = other.error_;
                other.reset();
            }
            return *this;
        }

        /** Wipes the held escape and the fault of a secret stream. */
        ~decoder()
            requires wipes
        {
            wipe_progress();
        }

        /** A public stream wipes nothing. */
        ~decoder() = default;

        /**
         Borrows all of `input` in `flow::needs_input`, and accepts nothing in another state; the
         characters that write nothing, a `%` and a first digit, are held at once.

         @param input The characters to decode.
         @return The characters accepted and the state after, or the error found after `flush`.
        */
        [[nodiscard]] result<step> send(std::span<char const> input) noexcept {
            if (failed()) {
                return error_;
            }
            if (state() != flow::needs_input) {
                return step{.count = 0, .flow = state()};
            }
            borrowed_ = input;
            position_ = 0;
            hold_silent_characters();
            return step{.count = input.size(), .flow = state()};
        }

        /**
         Writes a byte for each character that is its own and each escape, as `output` has room.

         After `flush`, the first call runs the verdict over what is still borrowed and returns its
         error, writing nothing.

         @param output The span to write into.
         @return The bytes written and the state after, or the error.
        */
        [[nodiscard]] result<step> receive(std::span<std::uint8_t> output) noexcept {
            if (failed()) {
                return error_;
            }
            if (flushed_ && !verdict_passed_ && !pass_verdict()) {
                return error_;
            }
            std::size_t written = 0;
            while (position_ < borrowed_.size()) {
                char const character = borrowed_[position_];
                if (written == output.size() && detail::percent_writes(progress_, character)) {
                    break;
                }
                ++position_;
                if (auto const decoded =
                        detail::percent_read(progress_, character, space_as_plus_)) {
                    output[written++] = *decoded;
                }
            }
            if (position_ == borrowed_.size()) {
                borrowed_ = {};
                position_ = 0;
            }
            return step{.count = written, .flow = state()};
        }

        /**
         Ends the input; with nothing borrowed, it runs the verdict and reports its error itself.

         @return `flow::output_pending` while bytes remain, else `flow::finished`, or the error.
        */
        [[nodiscard]] result<flow> flush() noexcept {
            if (failed()) {
                return error_;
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
         Back to `flow::needs_input`, nothing borrowed or held, the verdict and the error
         forgotten; the held escape and the fault of a secret stream wiped.
        */
        void reset() noexcept {
            wipe_progress();
            borrowed_ = {};
            position_ = 0;
            progress_ = {};
            flushed_ = false;
            verdict_passed_ = false;
            error_.clear();
        }

    private:
        /** Wipes the held escape and the fault, three bytes, when the stream is secret. */
        void wipe_progress() noexcept {
            if constexpr (Options.secret) {
                secure::erase_secret(progress_);
            }
        }

        /** Reads the borrowed characters that write nothing, up to the first that does. */
        void hold_silent_characters() noexcept {
            while (position_ < borrowed_.size() &&
                   !detail::percent_writes(progress_, borrowed_[position_])) {
                static_cast<void>(
                    detail::percent_read(progress_, borrowed_[position_++], space_as_plus_));
            }
        }

        /**
         The verdict over the whole input, what is still borrowed included, as `decoded_size`
         gives it for the whole text.

         @return Whether the input is valid; the error is set when it is not.
        */
        [[nodiscard]] bool pass_verdict() noexcept {
            detail::percent_progress unread_progress = progress_;
            for (char const character : borrowed_.subspan(position_)) {
                static_cast<void>(detail::percent_read(unread_progress, character, space_as_plus_));
            }
            if (auto const fault = detail::percent_fault(unread_progress)) {
                error_ = *fault;
            }
            if constexpr (Options.secret) {
                secure::erase_secret(unread_progress);
            }
            verdict_passed_ = !error_;
            return verdict_passed_;
        }

        /** Whether a call reports an error, which stays until `reset`. */
        [[nodiscard]] bool failed() const noexcept { return static_cast<bool>(error_); }

        /** The state the next call sees. */
        [[nodiscard]] flow state() const noexcept {
            if (position_ < borrowed_.size()) {
                return flow::output_pending;
            }
            return flushed_ ? flow::finished : flow::needs_input;
        }

        /** Whether a plus sign is a space. */
        bool space_as_plus_;
        /** The characters `send` accepted. */
        std::span<char const> borrowed_;
        /** The next borrowed character to read. */
        std::size_t position_ = 0;
        /** The escape read so far and the fault found: stage, first digit, fault. */
        detail::percent_progress progress_{};
        /** Whether `flush` ended the input. */
        bool flushed_ = false;
        /** Whether the verdict over the whole input passed. */
        bool verdict_passed_ = false;
        /** The error every call returns until `reset`. */
        boost::system::error_code error_;
    };
};

}  // namespace webcpp::codecs

#endif  // WEBCPP_CODECS_PERCENT_HPP
