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
 every call and stream natively; one implementation serves both, over the arithmetic of
 `detail/formats/base32.hpp`.
*/
#ifndef WEBCPP_CODECS_BASE32_HPP
#define WEBCPP_CODECS_BASE32_HPP

#include <webcpp/codecs/config.hpp>

#include <webcpp/codecs.hpp>
#include <webcpp/codecs/detail/formats/base32.hpp>
#include <webcpp/codecs/detail/formats/options.hpp>
#include <webcpp/secure/erase_secret.hpp>

#include <boost/system/error_code.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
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

namespace webcpp::codecs::detail {

/**
 The codec of base32 and of base32hex, which differ in their alphabet alone: eight characters a
 group of five bytes, in constant time.

 @tparam Hex Whether the alphabet is the extended hex one.
 @tparam Format The format's type.
*/
template <bool Hex, class Format>
struct base32_codec {
    /** base32 indexes no table by a data byte and branches on none. */
    static constexpr bool constant_time = true;

    /**
     The padded size, eight characters a group of five bytes, which is the unpadded size's bound.

     @param input_size The bytes.
     @return The characters, `SIZE_MAX` when they do not fit.
    */
    static constexpr std::size_t max_encoded_size(std::size_t input_size) noexcept {
        return base32_max_text_size(input_size);
    }

    /**
     Five bytes every eight characters, and of a last short group 5/8 of a byte a character, down.

     @param text_size The characters.
     @return The most bytes.
    */
    static constexpr std::size_t max_decoded_size(std::size_t text_size) noexcept {
        return base32_max_byte_size(text_size);
    }

    /**
     The exact size of the text of `input_bytes`, as the format's padding makes it.

     @param format_value The format.
     @param input_bytes The bytes.
     @return The characters, `SIZE_MAX` when they do not fit.
    */
    static constexpr std::size_t encoded_size(Format const& format_value,
                                              std::span<std::uint8_t const> input_bytes) noexcept {
        return base32_text_size(input_bytes.size(), padding_is_written(format_value));
    }

    /**
     The exact size of the bytes of `text_characters`, every character read.

     @param format_value The format.
     @param text_characters The text.
     @return The bytes, or the text's error of the lowest value: @ref error::invalid_character,
     else @ref error::invalid_length, else @ref error::invalid_padding.
    */
    [[nodiscard]] static result<std::size_t> decoded_size(
        Format const& format_value, std::string_view text_characters) noexcept {
        base32_reader<Hex> reader{padding_is_written(format_value)};
        for (char const text_character : text_characters) {
            static_cast<void>(reader.read(text_character));
        }
        // The bytes the `=` drop are public with the verdict alone, for a valid text: the result's
        // length.
        result<std::size_t> const dropped_count = reader.verdict();
        // The reader's bits and masks may be secret. The arithmetic is the same in a secret
        // operation, so that the codec has no overloads that take secret_tag (R7): wiping these
        // few bytes always, seven bytes, is cheaper than such an overload; a codec with a large scratch,
        // base58's, wipes it through its secret overloads alone.
        reader.wipe();
        if (!dropped_count) {
            return dropped_count.error();
        }
        // Read unchecked: the error was returned above.
        return base32_max_byte_size(text_characters.size()) - dropped_count.unsafe_value();
    }

    /**
     Writes the characters of `input_bytes` at the start of `output_characters`.

     @param format_value The format.
     @param input_bytes The bytes.
     @param output_characters The buffer.
     @return The characters written, or @ref error::output_too_small, with nothing written, when
     `output_characters` cannot hold them.
    */
    [[nodiscard]] static result<std::size_t> encode(Format const& format_value,
                                                    std::span<std::uint8_t const> input_bytes,
                                                    std::span<char> output_characters) noexcept {
        std::size_t const written_size = encoded_size(format_value, input_bytes);
        if (output_characters.size() < written_size) {
            return error::output_too_small;
        }
        base32_encode_bytes<Hex>(input_bytes, output_characters.first(written_size),
                                 padding_is_written(format_value));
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
    [[nodiscard]] static result<std::size_t> decode(Format const& format_value,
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
        // The character at column c of group g that completes a byte gives the byte at 5g + b, b
        // being the bytes the group's earlier columns completed, which is a byte of the result when
        // it is below the public count: every byte is written after the character that completes
        // it is read, below that character (a byte is complete at column 1, 3, 4, 6 or 7 for b = 0
        // to 4), so that the text may be the output's own storage. Which characters are `=` decides
        // nothing here.
        base32_reader<Hex> reader{padding_is_written(format_value)};
        std::size_t byte_index = 0;
        for (char const text_character : text_characters) {
            bool const completes_a_byte = base32_completes_byte(reader.column());
            std::uint8_t const byte = reader.read(text_character);
            if (completes_a_byte) {
                if (byte_index < byte_count) {
                    output_bytes[byte_index] = byte;
                }
                ++byte_index;
            }
        }
        reader.wipe();
        return byte_count;
    }
};

/**
 The stream codec of base32 and of base32hex (D20): an encoder that holds the up to four bytes of
 a group and the characters its output had no room for, and a decoder that holds the bits of a
 group, the padding seen and the fault masks, and with the padding written the bytes of a group
 from its fourth place on until it is known not to be the last, each in constant time.

 @tparam Hex Whether the alphabet is the extended hex one.
 @tparam Format The format's type.
*/
template <bool Hex, class Format>
struct base32_stream_codec {
    /**
     The stream encoder: eight characters a group of five borrowed bytes, written straight into
     the caller's span.

     The bytes of a group not yet whole wait in the encoder, and the characters of a group the
     span had no room for wait for the next `receive`; `flush` completes the last group, with the
     format's padding. It never fails. With `Options.secret` it is move-only and wipes the waiting
     bytes and characters by `secure::erase_secret` on `reset`, on destruction and in the
     moved-from encoder.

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
         An encoder in `flow::needs_input`, writing the padding of `format_value`.

         @param format_value The format.
        */
        explicit encoder(Format const& format_value) noexcept
            : padded_(padding_is_written(format_value)) {}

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
              held_(other.held_),
              held_count_(other.held_count_),
              characters_(other.characters_),
              character_count_(other.character_count_),
              character_position_(other.character_position_),
              flushed_(other.flushed_),
              padded_(other.padded_) {
            other.reset();
        }

        /**
         Takes `other`'s state and leaves `other` as `reset` does.

         @param other The encoder moved from.
         @return This encoder.
        */
        encoder& operator=(encoder&& other) noexcept {
            if (this != &other) {
                wipe_pending();
                borrowed_ = other.borrowed_;
                position_ = other.position_;
                held_ = other.held_;
                held_count_ = other.held_count_;
                characters_ = other.characters_;
                character_count_ = other.character_count_;
                character_position_ = other.character_position_;
                flushed_ = other.flushed_;
                padded_ = other.padded_;
                other.reset();
            }
            return *this;
        }

        /** Wipes the waiting bytes and characters of a secret stream. */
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
         Writes the characters of the borrowed bytes, a group of eight for each five, as `output`
         has room; after `flush`, the last group too.

         @param output The span to write into.
         @return The characters written and the state after.
        */
        [[nodiscard]] result<step> receive(std::span<char> output) noexcept {
            std::size_t written = 0;
            for (;;) {
                while (character_position_ < character_count_ && written < output.size()) {
                    output[written++] = characters_[character_position_++];
                }
                if (character_position_ < character_count_ || written == output.size()) {
                    break;
                }
                character_count_ = 0;
                character_position_ = 0;
                if (position_ < borrowed_.size()) {
                    if (held_count_ == 0 && borrowed_.size() - position_ >= base32_group_bytes &&
                        output.size() - written >= base32_group_characters) {
                        // A whole group into a span with room for it, with no stop on the way.
                        static_cast<void>(base32_group_symbols<Hex>(
                            borrowed_.subspan(position_, base32_group_bytes),
                            output.subspan(written).template first<base32_group_characters>()));
                        position_ += base32_group_bytes;
                        written += base32_group_characters;
                    } else {
                        take_byte();
                    }
                } else if (flushed_ && held_count_ != 0) {
                    character_count_ = base32_last_group<Hex>(
                        std::span<std::uint8_t const>{held_}.first(held_count_), padded_,
                        characters_);
                    held_count_ = 0;
                } else {
                    break;
                }
            }
            if (position_ == borrowed_.size()) {
                borrowed_ = {};
                position_ = 0;
            }
            return step{.count = written, .flow = state()};
        }

        /**
         Ends the input: base32 has no fault of the data to find in bytes.

         @return `flow::output_pending` while characters remain, else `flow::finished`.
        */
        [[nodiscard]] result<flow> flush() noexcept {
            flushed_ = true;
            return state();
        }

        /**
         Back to `flow::needs_input`, nothing borrowed or pending; the waiting bytes and characters
         of a secret stream wiped.
        */
        void reset() noexcept {
            wipe_pending();
            borrowed_ = {};
            position_ = 0;
            held_ = {};
            held_count_ = 0;
            characters_ = {};
            character_count_ = 0;
            character_position_ = 0;
            flushed_ = false;
        }

    private:
        /** Wipes the waiting bytes and characters when the stream is secret. */
        void wipe_pending() noexcept {
            if constexpr (Options.secret) {
                secure::erase_secret(held_);
                secure::erase_secret(characters_);
            }
        }

        /** Takes the next borrowed byte into the group, which is encoded when it is whole. */
        void take_byte() noexcept {
            held_[held_count_++] = borrowed_[position_++];
            if (held_count_ == base32_group_bytes) {
                character_count_ = base32_group_symbols<Hex>(held_, characters_);
                character_position_ = 0;
                held_count_ = 0;
            }
        }

        /** The state the next call sees. */
        [[nodiscard]] flow state() const noexcept {
            if (character_position_ < character_count_ || position_ < borrowed_.size() ||
                (flushed_ && held_count_ != 0)) {
                return flow::output_pending;
            }
            return flushed_ ? flow::finished : flow::needs_input;
        }

        /** The bytes `send` accepted. */
        std::span<std::uint8_t const> borrowed_;
        /** The next borrowed byte to read. */
        std::size_t position_ = 0;
        /** The bytes of the group not yet whole; the fifth is encoded at once. */
        std::array<std::uint8_t, base32_group_bytes> held_{};
        /** How many of `held_` wait: 0 to 4. */
        std::size_t held_count_ = 0;
        /** The characters of a group the output had no room for. */
        std::array<char, base32_group_characters> characters_{};
        /** How many characters `characters_` holds. */
        std::size_t character_count_ = 0;
        /** The next character of `characters_` to write. */
        std::size_t character_position_ = 0;
        /** Whether `flush` ended the input. */
        bool flushed_ = false;
        /** Whether the padding is written: the format's, which stays across `reset`. */
        bool padded_;
    };

    /**
     The stream decoder: the bytes of a group written straight into the caller's span as its
     characters are read.

     It holds the bits of a group not yet in a byte and the masks of what is wrong, and decides
     which bytes it delivers from public facts alone, never from whether a character is a `=`. With
     the padding omitted, the byte each character that completes one gives (the second, fourth,
     fifth, seventh and eighth of a group) is delivered at once (any `=` is a fault, which the
     verdict reports). With the padding written, the first byte of a group is delivered at once, and
     the bytes of its fourth, fifth, seventh and eighth places, which are `=` in the last group of a
     short input, are held until the group is known not to be the last: the next character
     delivers them; at the end, how many bytes the `=` of the last group drop, made public with the
     verdict once the input is valid (it is the result's length), says how many of the held bytes
     are bytes. Bytes the span has no room for wait for the next `receive`, and every character
     that delivers nothing is read whether the span has room or not: a caller that gives a span of
     exactly the room the bytes need reaches `flow::needs_input` with the padding read, and
     `flow::finished` after `flush` and the receive of the held bytes, or at `flush` when none are
     held. Every character's verdict is accumulated in the masks, and reported after `flush` by
     the call that reads the end of the input, which runs it over everything still borrowed before
     it writes, as the one-shot form reports it (B44): @ref error::invalid_character, else
     @ref error::invalid_length, else @ref error::invalid_padding. The bytes delivered before
     `flush` may come from characters that later fail that verdict (the error is reported after
     `flush` so that the time does not depend on where the text is invalid): a caller discards
     what was delivered when the stream reports an error. With `Options.secret` it is move-only and
     wipes the bits, the masks and the held and waiting bytes by `secure::erase_secret` on `reset`,
     on destruction and in the moved-from decoder.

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
         A decoder in `flow::needs_input`, requiring the padding of `format_value`, or refusing it.

         @param format_value The format.
        */
        explicit decoder(Format const& format_value) noexcept
            : reader_(padding_is_written(format_value)) {}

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
              reader_(other.reader_),
              held_(other.held_),
              held_count_(other.held_count_),
              waiting_(other.waiting_),
              waiting_count_(other.waiting_count_),
              waiting_position_(other.waiting_position_),
              last_padding_(other.last_padding_),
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
                wipe_state();
                borrowed_ = other.borrowed_;
                position_ = other.position_;
                reader_ = other.reader_;
                held_ = other.held_;
                held_count_ = other.held_count_;
                waiting_ = other.waiting_;
                waiting_count_ = other.waiting_count_;
                waiting_position_ = other.waiting_position_;
                last_padding_ = other.last_padding_;
                flushed_ = other.flushed_;
                verdict_passed_ = other.verdict_passed_;
                error_ = other.error_;
                other.reset();
            }
            return *this;
        }

        /** Wipes the bits, the masks and the held and waiting bytes of a secret stream. */
        ~decoder()
            requires wipes
        {
            wipe_state();
        }

        /** A public stream wipes nothing. */
        ~decoder() = default;

        /**
         Borrows all of `input` in `flow::needs_input`, and accepts nothing in another state; the
         characters that deliver no byte at the front of it are read at once, which frees a lone
         first character of a group.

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
            std::size_t none_written = 0;
            while (position_ < borrowed_.size() && delivered_by_next() == 0) {
                read_next({}, none_written);
            }
            return step{.count = input.size(), .flow = state()};
        }

        /**
         Writes the bytes each character delivers as it is read, as `output` has room, and after
         `flush` the held bytes of the last group.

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
            // A character is read when no byte waits, so that the at most two it delivers have
            // room to wait; one that delivers none is read with or without room in `output`.
            for (;;) {
                while (waiting_position_ < waiting_count_ && written < output.size()) {
                    output[written++] = waiting_[waiting_position_++];
                }
                if (waiting_position_ < waiting_count_) {
                    break;
                }
                waiting_count_ = 0;
                waiting_position_ = 0;
                if (position_ < borrowed_.size()) {
                    read_next(output, written);
                } else if (flushed_ && held_count_ != 0) {
                    end_input();
                    release_held(output, written);
                } else {
                    break;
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
                if (position_ == borrowed_.size()) {
                    if (!pass_verdict()) {
                        return error_;
                    }
                    end_input();
                }
            }
            return state();
        }

        /**
         Back to `flow::needs_input`, nothing borrowed, the verdict and the error forgotten; the
         bits, the masks and the held and waiting bytes of a secret stream wiped.
        */
        void reset() noexcept {
            wipe_state();
            borrowed_ = {};
            position_ = 0;
            reader_.reset();
            held_ = {};
            held_count_ = 0;
            waiting_ = {};
            waiting_count_ = 0;
            waiting_position_ = 0;
            last_padding_ = 0;
            flushed_ = false;
            verdict_passed_ = false;
            error_.clear();
        }

    private:
        /** Wipes the bits, the masks and the held and waiting bytes when the stream is secret. */
        void wipe_state() noexcept {
            if constexpr (Options.secret) {
                reader_.wipe();
                secure::erase_secret(held_);
                secure::erase_secret(waiting_);
            }
        }

        /**
         How many bytes the next character delivers, from public facts alone: its column, the
         padding option and how many bytes are held.

         @return 0 to 4.
        */
        [[nodiscard]] std::size_t delivered_by_next() const noexcept {
            unsigned const column = reader_.column();
            if (!reader_.padded()) {
                return base32_completes_byte(column) ? 1 : 0;
            }
            if (column == 0) {
                return held_count_;
            }
            return column == 1 ? 1 : 0;
        }

        /** Writes `byte` into `output` when it has room and no byte waits, else makes it wait. */
        void deliver(std::uint8_t byte, std::span<std::uint8_t> output,
                     std::size_t& written) noexcept {
            if (waiting_count_ == 0 && written < output.size()) {
                output[written++] = byte;
            } else {
                waiting_[waiting_count_++] = byte;
            }
        }

        /** Delivers the held bytes: those of a group that is not the last. */
        void release_held(std::span<std::uint8_t> output, std::size_t& written) noexcept {
            for (std::size_t index = 0; index < held_count_; ++index) {
                deliver(held_[index], output, written);
            }
            held_count_ = 0;
        }

        /** Reads the next borrowed character and delivers or holds the byte its place gives. */
        void read_next(std::span<std::uint8_t> output, std::size_t& written) noexcept {
            unsigned const column = reader_.column();
            std::uint8_t const byte = reader_.read(borrowed_[position_++]);
            if (column == 0) {
                // A group follows the one whose bytes are held: they are bytes of the result.
                release_held(output, written);
            } else if (base32_completes_byte(column)) {
                if (column == 1 || !reader_.padded()) {
                    deliver(byte, output, written);
                } else {
                    held_[held_count_++] = byte;
                }
            }
        }

        /**
         At the end of a valid input, nothing borrowed: of the held bytes of the last group, those
         the `=` drop, which come last, are no bytes.
        */
        void end_input() noexcept {
            held_count_ -= last_padding_;
            last_padding_ = 0;
        }

        /**
         The verdict over the whole input, what is still borrowed included, as `decoded_size`
         gives it for the whole text: a copy of the reader reads the rest, so that the characters
         are read again, and delivered, by the calls that follow. For a valid input, it keeps the
         count of bytes the `=` of the last group drop, public with the verdict.

         @return Whether the input is valid; the error is set when it is not.
        */
        [[nodiscard]] bool pass_verdict() noexcept {
            auto scan = reader_;
            for (char const unread : borrowed_.subspan(position_)) {
                static_cast<void>(scan.read(unread));
            }
            result<std::size_t> const dropped_count = scan.verdict();
            if constexpr (Options.secret) {
                scan.wipe();
            }
            if (!dropped_count) {
                error_ = dropped_count.error();
                return false;
            }
            // Read unchecked: the error was returned above.
            last_padding_ = dropped_count.unsafe_value();
            verdict_passed_ = true;
            return true;
        }

        /** Whether a call reports an error, which stays until `reset`. */
        [[nodiscard]] bool failed() const noexcept { return static_cast<bool>(error_); }

        /** The state the next call sees. */
        [[nodiscard]] flow state() const noexcept {
            if (waiting_position_ < waiting_count_ || position_ < borrowed_.size()) {
                return flow::output_pending;
            }
            if (!flushed_) {
                return flow::needs_input;
            }
            return held_count_ != 0 ? flow::output_pending : flow::finished;
        }

        /** The characters `send` accepted. */
        std::span<char const> borrowed_;
        /** The next borrowed character to read. */
        std::size_t position_ = 0;
        /** The bits of the group in progress, the masks and the padding seen. */
        base32_reader<Hex> reader_;
        /** With the padding written, the bytes of the fourth, fifth, seventh and eighth places. */
        std::array<std::uint8_t, 4> held_{};
        /** How many of `held_` are held: 0 to 4, by the column, public. */
        std::size_t held_count_ = 0;
        /** The bytes delivered that the output had no room for. */
        std::array<std::uint8_t, 4> waiting_{};
        /** How many bytes `waiting_` holds. */
        std::size_t waiting_count_ = 0;
        /** The next byte of `waiting_` to write. */
        std::size_t waiting_position_ = 0;
        /** The count of bytes the `=` of the last group drop, public once the verdict passed. */
        std::size_t last_padding_ = 0;
        /** Whether `flush` ended the input. */
        bool flushed_ = false;
        /** Whether the verdict over the whole input passed. */
        bool verdict_passed_ = false;
        /** The error every call returns until `reset`. */
        boost::system::error_code error_;
    };
};

}  // namespace webcpp::codecs::detail

namespace webcpp::codecs {

/** The codec of base32: eight characters a group of five bytes, in constant time. */
template <>
struct codec<formats::base32_t> : detail::base32_codec<false, formats::base32_t> {};

/** The codec of base32hex: base32's, over the extended hex alphabet. */
template <>
struct codec<formats::base32hex_t> : detail::base32_codec<true, formats::base32hex_t> {};

/** The stream codec of base32 (D20): its encoder and decoder hold a group, in constant time. */
template <>
struct stream_codec<formats::base32_t> : detail::base32_stream_codec<false, formats::base32_t> {};

/** The stream codec of base32hex: base32's, over the extended hex alphabet. */
template <>
struct stream_codec<formats::base32hex_t>
    : detail::base32_stream_codec<true, formats::base32hex_t> {};

}  // namespace webcpp::codecs

#endif  // WEBCPP_CODECS_BASE32_HPP
