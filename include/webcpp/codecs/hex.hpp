// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

/**
 hex, base16 (RFC 4648 section 8): each byte as two hex digits, its high nibble first. The format
 `formats::hex` writes lower case, and `formats::hex(formats::letter_case::upper)` upper case, as
 RFC 4648 does; decode takes either case, mixed included. It is constant time on every call, and
 streams natively.
*/
#ifndef WEBCPP_CODECS_HEX_HPP
#define WEBCPP_CODECS_HEX_HPP

#include <webcpp/codecs/config.hpp>

#include <webcpp/codecs.hpp>
#include <webcpp/codecs/detail/formats/hex.hpp>
#include <webcpp/secure/erase_secret.hpp>

#include <boost/system/error_code.hpp>

#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>

namespace webcpp::codecs::formats {

/** The case of the letters `a` to `f` a format writes. */
enum class letter_case : unsigned char {
    /** `a` to `f`. */
    lower = 1,
    /** `A` to `F`. */
    upper = 2,
};

/**
 The type of the format hex: base16, each byte as two hex digits, its high nibble first.

 Encode writes `written_case`; decode takes either case, mixed included, and refuses a text of an
 odd length with @ref error::invalid_length and any character that is no hex digit with
 @ref error::invalid_character, which wins when both are found. A text may be decoded into its own
 storage: byte `i` is written after characters `2i` and `2i + 1` are read. Encode and decode,
 one-shot and streamed, index no table by a data byte and branch on none (D12); the text's length
 and the result's success are public.
*/
struct hex_t {
    /** The format's name. */
    static constexpr std::string_view name = "hex";

    /** The case of the letters encode writes. */
    letter_case written_case = letter_case::lower;

    /**
     The format writing letters in `chosen` case.

     @param chosen The case.
     @return The configured format.
    */
    [[nodiscard]] constexpr hex_t operator()(letter_case chosen) const noexcept {
        return hex_t{.written_case = chosen};
    }
};

/** The format hex, writing lower case: `codecs::encode(formats::hex, digest)`. */
inline constexpr hex_t hex{};

}  // namespace webcpp::codecs::formats

namespace webcpp::codecs {

namespace detail {

/**
 The first letter hex writes in its format's case: `A` for upper case, else `a`.

 @param format_value The format, whose case is public.
 @return `a` or `A`.
*/
[[nodiscard]] constexpr char hex_letter_base(formats::hex_t const& format_value) noexcept {
    return format_value.written_case == formats::letter_case::upper ? 'A' : 'a';
}

}  // namespace detail

/** The codec of hex: two digits a byte, in constant time. */
template <>
struct codec<formats::hex_t> {
    /** hex indexes no table by a data byte and branches on none. */
    static constexpr bool constant_time = true;

    /**
     Two characters a byte.

     @param input_size The bytes.
     @return The characters, `SIZE_MAX` when they do not fit.
    */
    static constexpr std::size_t max_encoded_size(std::size_t input_size) noexcept {
        return detail::saturating_multiply(input_size, 2);
    }

    /**
     One byte every two characters.

     @param text_size The characters.
     @return The most bytes.
    */
    static constexpr std::size_t max_decoded_size(std::size_t text_size) noexcept {
        return text_size / 2;
    }

    /**
     The exact size of the text of `input_bytes`: two characters a byte.

     @param format_value The format.
     @param input_bytes The bytes.
     @return The characters.
    */
    static constexpr std::size_t encoded_size(formats::hex_t const& format_value,
                                              std::span<std::uint8_t const> input_bytes) noexcept {
        static_cast<void>(format_value);
        return max_encoded_size(input_bytes.size());
    }

    /**
     The exact size of the bytes of `text_characters`, every character checked.

     @param format_value The format.
     @param text_characters The text.
     @return The bytes, or @ref error::invalid_character for a character that is no hex digit,
     else @ref error::invalid_length for an odd length.
    */
    [[nodiscard]] static result<std::size_t> decoded_size(
        formats::hex_t const& format_value, std::string_view text_characters) noexcept {
        static_cast<void>(format_value);
        if (auto const fault = detail::hex_verdict(detail::hex_invalid_mask(text_characters),
                                                   text_characters.size())) {
            return *fault;
        }
        return text_characters.size() / 2;
    }

    /**
     Writes the two digits of each byte of `input_bytes` at the start of `output_characters`.

     @param format_value The format, whose case the letters are written in.
     @param input_bytes The bytes.
     @param output_characters The buffer.
     @return The characters written, or @ref error::output_too_small, with nothing written, when
     `output_characters` cannot hold them.
    */
    [[nodiscard]] static result<std::size_t> encode(formats::hex_t const& format_value,
                                                    std::span<std::uint8_t const> input_bytes,
                                                    std::span<char> output_characters) noexcept {
        std::size_t const written_size = encoded_size(format_value, input_bytes);
        if (output_characters.size() < written_size) {
            return error::output_too_small;
        }
        detail::hex_encode_bytes(input_bytes, output_characters.first(written_size),
                                 detail::hex_letter_base(format_value));
        return written_size;
    }

    /**
     Writes the bytes of `text_characters` at the start of `output_bytes`, after the whole text is
     found valid; `output_bytes` may be the text's own storage.

     @param format_value The format.
     @param text_characters The text.
     @param output_bytes The buffer.
     @return The bytes written, or the text's error as `decoded_size` gives it, else
     @ref error::output_too_small, with nothing written.
    */
    [[nodiscard]] static result<std::size_t> decode(formats::hex_t const& format_value,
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
        detail::hex_decode_pairs(text_characters, output_bytes.first(byte_count));
        return byte_count;
    }
};

/**
 The stream codec of hex (D20): an encoder that holds one character of a pair its output had no
 room for, and a decoder that holds one digit of a pair and the error mask, each in constant time.
*/
template <>
struct stream_codec<formats::hex_t> {
    /**
     The stream encoder: two digits a borrowed byte, written straight into the caller's span.

     The low digit of a byte whose high digit filled the span waits for the next `receive`. It
     never fails. With `Options.secret` it is move-only and wipes the waiting digit by
     `secure::erase_secret` on `reset`, on destruction and in the moved-from encoder.

     @tparam Options The stream's options.
    */
    template <stream_options Options>
    class encoder {
    public:
        /** Whether the stream wipes its pending state: it is secret. */
        static constexpr bool wipes = Options.secret;

        /** The bytes read. */
        using input_type = std::uint8_t;
        /** The digits written. */
        using output_type = char;

        /**
         An encoder in `flow::needs_input`, writing the case of `format_value`.

         @param format_value The format.
        */
        explicit encoder(formats::hex_t const& format_value) noexcept
            : letter_base_(detail::hex_letter_base(format_value)) {}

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
              pending_(other.pending_),
              has_pending_(other.has_pending_),
              flushed_(other.flushed_),
              letter_base_(other.letter_base_) {
            other.reset();
        }

        /**
         Takes `other`'s state and leaves `other` as `reset` does.

         @param other The encoder moved from.
         @return This encoder.
        */
        encoder& operator=(encoder&& other) noexcept {
            if (this != &other) {
                borrowed_ = other.borrowed_;
                position_ = other.position_;
                pending_ = other.pending_;
                has_pending_ = other.has_pending_;
                flushed_ = other.flushed_;
                letter_base_ = other.letter_base_;
                other.reset();
            }
            return *this;
        }

        /** Wipes the waiting digit of a secret stream. */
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
         Writes the waiting digit, then two digits a borrowed byte, as `output` has room.

         @param output The span to write into.
         @return The digits written and the state after.
        */
        [[nodiscard]] result<step> receive(std::span<char> output) noexcept {
            std::size_t written = 0;
            if (has_pending_ && written < output.size()) {
                output[written++] = pending_;
                has_pending_ = false;
            }
            while (position_ < borrowed_.size() && written < output.size()) {
                std::uint8_t const input_byte = borrowed_[position_++];
                output[written++] = detail::hex_character(
                    static_cast<std::uint8_t>(input_byte >> 4U), letter_base_);
                char const low_digit = detail::hex_character(
                    static_cast<std::uint8_t>(input_byte & 15U), letter_base_);
                if (written < output.size()) {
                    output[written++] = low_digit;
                } else {
                    pending_ = low_digit;
                    has_pending_ = true;
                }
            }
            if (position_ == borrowed_.size()) {
                borrowed_ = {};
                position_ = 0;
            }
            return step{.count = written, .flow = state()};
        }

        /**
         Ends the input: hex has no fault of the data to find in bytes.

         @return `flow::output_pending` while digits remain, else `flow::finished`.
        */
        [[nodiscard]] result<flow> flush() noexcept {
            flushed_ = true;
            return state();
        }

        /**
         Back to `flow::needs_input`, nothing borrowed or pending; the waiting digit of a secret
         stream wiped.
        */
        void reset() noexcept {
            wipe_pending();
            borrowed_ = {};
            position_ = 0;
            pending_ = 0;
            has_pending_ = false;
            flushed_ = false;
        }

    private:
        /** Wipes the waiting digit, a byte, when the stream is secret. */
        void wipe_pending() noexcept {
            if constexpr (Options.secret) {
                secure::erase_secret(std::span<char, 1>{&pending_, 1});
            }
        }

        /** The state the next call sees. */
        [[nodiscard]] flow state() const noexcept {
            if (has_pending_ || position_ < borrowed_.size()) {
                return flow::output_pending;
            }
            return flushed_ ? flow::finished : flow::needs_input;
        }

        /** The bytes `send` accepted. */
        std::span<std::uint8_t const> borrowed_;
        /** The next borrowed byte to read. */
        std::size_t position_ = 0;
        /** The low digit the output had no room for. */
        char pending_ = 0;
        /** Whether `pending_` waits. */
        bool has_pending_ = false;
        /** Whether `flush` ended the input. */
        bool flushed_ = false;
        /** `a` or `A`: the format's case, which stays across `reset`. */
        char letter_base_;
    };

    /**
     The stream decoder: a byte for each pair of digits, written straight into the caller's span.

     The first digit of a pair whose second is not borrowed yet is held. Every digit's verdict is
     accumulated in a mask, and reported after `flush` by the call that reads the end of the input,
     which runs it over everything still borrowed before it writes, as the one-shot form reports
     it (B44): @ref error::invalid_character, else @ref error::invalid_length. The bytes delivered
     before `flush` may come from pairs that later fail that verdict (the error is reported after
     `flush` so that the time does not depend on where the text is invalid): a caller discards what
     was delivered when the stream reports an error. For "0g12", two bytes are delivered and
     `flush` then reports @ref error::invalid_character. With
     `Options.secret` it is move-only and wipes the held digit and the error mask by
     `secure::erase_secret` on `reset`, on destruction and in the moved-from decoder.

     @tparam Options The stream's options.
    */
    template <stream_options Options>
    class decoder {
    public:
        /** Whether the stream wipes its pending state: it is secret. */
        static constexpr bool wipes = Options.secret;

        /** The digits read. */
        using input_type = char;
        /** The bytes written. */
        using output_type = std::uint8_t;

        /**
         A decoder in `flow::needs_input`; it reads either case, whatever the format's.

         @param format_value The format.
        */
        explicit decoder(formats::hex_t const& format_value) noexcept {
            static_cast<void>(format_value);
        }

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
            : borrowed_(other.borrowed_),
              position_(other.position_),
              held_(other.held_),
              has_held_(other.has_held_),
              invalid_mask_(other.invalid_mask_),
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
                borrowed_ = other.borrowed_;
                position_ = other.position_;
                held_ = other.held_;
                has_held_ = other.has_held_;
                invalid_mask_ = other.invalid_mask_;
                flushed_ = other.flushed_;
                verdict_passed_ = other.verdict_passed_;
                error_ = other.error_;
                other.reset();
            }
            return *this;
        }

        /** Wipes the held digit and the error mask of a secret stream. */
        ~decoder()
            requires wipes
        {
            wipe_held();
        }

        /** A public stream wipes nothing. */
        ~decoder() = default;

        /**
         Borrows all of `input` in `flow::needs_input`, and accepts nothing in another state; a lone
         digit is held at once, which frees the input.

         @param input The digits to decode.
         @return The digits accepted and the state after, or the error found after `flush`.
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
            hold_lone_digit();
            return step{.count = input.size(), .flow = state()};
        }

        /**
         Writes a byte for each pair of digits, as `output` has room.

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
            while (written < output.size()) {
                if (!has_held_) {
                    if (borrowed_.size() - position_ < 2) {
                        break;
                    }
                    take_held(borrowed_[position_++]);
                }
                if (position_ == borrowed_.size()) {
                    break;
                }
                detail::hex_reading const low_digit = detail::hex_nibble(borrowed_[position_++]);
                invalid_mask_ |= low_digit.invalid_mask;
                output[written++] = static_cast<std::uint8_t>((static_cast<unsigned>(held_) << 4U) |
                                                              low_digit.value);
                has_held_ = false;
            }
            hold_lone_digit();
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
         forgotten; the held digit and the error mask of a secret stream wiped.
        */
        void reset() noexcept {
            wipe_held();
            borrowed_ = {};
            position_ = 0;
            held_ = 0;
            has_held_ = false;
            invalid_mask_ = 0;
            flushed_ = false;
            verdict_passed_ = false;
            error_.clear();
        }

    private:
        /** Wipes the held digit and the error mask, a byte each, when the stream is secret. */
        void wipe_held() noexcept {
            if constexpr (Options.secret) {
                secure::erase_secret(std::span<std::uint8_t, 1>{&held_, 1});
                secure::erase_secret(std::span<std::uint8_t, 1>{&invalid_mask_, 1});
            }
        }

        /** Holds the nibble of `digit`, the first of a pair, its verdict accumulated. */
        void take_held(char digit) noexcept {
            detail::hex_reading const reading = detail::hex_nibble(digit);
            invalid_mask_ |= reading.invalid_mask;
            held_ = reading.value;
            has_held_ = true;
        }

        /** Holds the last borrowed digit when it is alone, which frees the borrow. */
        void hold_lone_digit() noexcept {
            if (!has_held_ && borrowed_.size() - position_ == 1) {
                take_held(borrowed_[position_++]);
            }
        }

        /**
         The verdict over the whole input, what is still borrowed included, as `decoded_size`
         gives it for the whole text: a digit read in pairs before counts in the mask, and the
         held digit in the length.

         @return Whether the input is valid; the error is set when it is not.
        */
        [[nodiscard]] bool pass_verdict() noexcept {
            std::span<char const> const unread = borrowed_.subspan(position_);
            auto const invalid_mask =
                static_cast<std::uint8_t>(invalid_mask_ | detail::hex_invalid_mask(std::string_view{
                                                              unread.data(), unread.size()}));
            std::size_t const character_count =
                (has_held_ ? std::size_t{1} : std::size_t{0}) + unread.size();
            if (auto const fault = detail::hex_verdict(invalid_mask, character_count)) {
                error_ = *fault;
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

        /** The digits `send` accepted. */
        std::span<char const> borrowed_;
        /** The next borrowed digit to read. */
        std::size_t position_ = 0;
        /** The nibble of the first digit of a pair whose second is not read yet. */
        std::uint8_t held_ = 0;
        /** Whether `held_` waits. */
        bool has_held_ = false;
        /** All ones once a character that is no hex digit was read, else zero. */
        std::uint8_t invalid_mask_ = 0;
        /** Whether `flush` ended the input. */
        bool flushed_ = false;
        /** Whether the verdict over the whole input passed. */
        bool verdict_passed_ = false;
        /** The error every call returns until `reset`. */
        boost::system::error_code error_;
    };
};

}  // namespace webcpp::codecs

#endif  // WEBCPP_CODECS_HEX_HPP
