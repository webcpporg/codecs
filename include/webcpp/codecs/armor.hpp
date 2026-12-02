// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

/**
 The armor, RFC 7468's strict textual encoding: `-----BEGIN <label>-----`, the padded base64 of the
 bytes (RFC 4648 section 4) in lines of 64 characters, and `-----END <label>-----`, each line ended
 by a line feed, which is what OpenSSL's `PEM_write_bio` writes. The label is configured by a call,
 `formats::armor("PUBLIC KEY")`, and held in the format value; a format with none decodes any, and
 `codecs::decode<formats::armor_parts>(formats::armor, text)` gives the label and the bytes. It
 composes: `over{formats::armor("PRIVATE KEY"), inner}` armors any bytes format's output. When the
 label follows from what the bytes are, `formats::basic_armor<Label>` fixes it in the type
 (`Label::value`), and its result is exactly as long as its longest text.

 Its structure is public (B45): the line endings, the optional final line ending, the boundaries
 and their positions, and the label; its base64 payload is read and written in constant time, on
 every call, one-shot and streamed, over the arithmetic of `detail/formats/armor.hpp` and base64's.
*/
#ifndef WEBCPP_CODECS_ARMOR_HPP
#define WEBCPP_CODECS_ARMOR_HPP

#include <webcpp/codecs/config.hpp>

#include <webcpp/codecs.hpp>
#include <webcpp/codecs/detail/formats/armor.hpp>
#include <webcpp/codecs/detail/formats/base64.hpp>
#include <webcpp/codecs/detail/formats/bounded_label.hpp>
#include <webcpp/secure/erase_secret.hpp>

#include <boost/assert.hpp>
#include <boost/system/error_code.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string_view>
#include <vector>

namespace webcpp::codecs::formats {

/**
 The type of the format armor: RFC 7468's strict textual encoding of bytes, with a label held in
 the value.

 Encode writes `-----BEGIN <label>-----`, the padded base64 of the bytes in lines of 64 characters,
 the last shorter, and `-----END <label>-----`, each line ended by a line feed; the armor of no
 bytes is the two boundary lines. A format with no label encodes nothing: @ref
 error::invalid_prefix in every form, whatever the input's size, before any token is prepared (the
 codec's `encode_fault`).

 Decode takes lines ended by a line feed or by a carriage return and a line feed, the last line
 ending optional, and refuses, in this order: a fault of a boundary, @ref error::invalid_prefix (a
 first line that is not `-----BEGIN <label>-----`, which explanatory text before it is; a last
 line that is not `-----END <label>-----` with the BEGIN line's label, which explanatory text
 after it is; a label outside RFC 7468's grammar, empty, or other than the format's); then a fault
 of the lines, @ref error::invalid_length (a line of the payload longer than 64 characters or
 shorter before the last, as RFC 1421's headers and their empty line are, or as a space added to a
 line makes it, and an empty line); then base64's own faults over the payload's symbols, as
 `formats::base64` reports them, the lowest value first (B23): a character that is no symbol, a
 space among them, @ref error::invalid_character, a count of symbols that is not a multiple of 4,
 @ref error::invalid_length, and padding out of its place or non-zero bits at its end,
 @ref error::invalid_padding. The structure, which is public, comes before the payload. A label
 longer than 64 characters, or outside the grammar, given to the call is a fault of the
 configuration, @ref error::invalid_prefix before anything is read. Input and output must not
 overlap.

 Exactly one armor is decoded: two back to back are one text whose last line is the second
 END boundary, and the first END and the second BEGIN are lines of its payload, short or not
 symbols, @ref error::invalid_length. The last line is taken as the END boundary, a structure,
 and branched on as such even when the last line of a malformed text holds payload (it is then
 @ref error::invalid_prefix); the verdict that line gives is public.

 Encode and decode, one-shot and streamed, index no table by a symbol's or a byte's value and
 branch on none (D12): the text's length, its structure, its label, the result's length and its
 success are public.
*/
class armor_t {
public:
    /** The format's name. */
    static constexpr std::string_view name = "armor";

    /** No label: it decodes any, and encodes nothing. */
    constexpr armor_t() noexcept = default;

    /**
     The format with the label `chosen_label`, held in the value: 1 to 64 characters of RFC
     7468's grammar (printable characters other than `-`, two of which a `-` or a space may
     separate); another is a fault of the configuration.

     @param chosen_label The label, which the format does not borrow.
     @return The configured format.
    */
    [[nodiscard]] constexpr armor_t operator()(std::string_view chosen_label) const noexcept {
        armor_t configured;
        configured.label_ = detail::bounded_label<detail::armor_longest_label>{chosen_label};
        return configured;
    }

    /**
     The label the format holds, as it was given.

     @return The label, valid while the format is; empty when it has none, or when the one given
     was longer than 64 characters.
    */
    [[nodiscard]] constexpr std::string_view label() const noexcept { return label_.view(); }

private:
    friend struct codecs::codec<armor_t>;
    friend struct codecs::stream_codec<armor_t>;

    /** The label, held in place: empty for none, which decodes any. */
    detail::bounded_label<detail::armor_longest_label> label_;
};

/** The format armor with no label: `codecs::encode(codecs::formats::armor("PUBLIC KEY"), der)`. */
inline constexpr armor_t armor{};

/**
 What a typed decode of the armor gives: the label, in place, and the bytes.

 Its bytes are a public `std::vector`, never wiped, and it is no secret type: a secret payload (a
 `PRIVATE KEY` armor) is decoded into a secret type with the label in the format,
 `codecs::decode<codecs::secret_byte_vector>(formats::armor("PRIVATE KEY"), text)`, or through the
 secret stream decoder, `codecs::decoder(formats::armor, codecs::secret_operation)`, whose
 `label()` gives the label it read after a successful `flush`.
*/
struct armor_parts {
    /** The label of the BEGIN line, 1 to 64 characters. */
    text<detail::armor_longest_label> label;
    /** The bytes of the payload. */
    std::vector<std::uint8_t> data;

    /**
     Whether two parts hold the same label and the same bytes.

     @param first_parts Parts.
     @param second_parts Other parts.
     @return Whether they are the same.
    */
    friend bool operator==(armor_parts const& first_parts,
                           armor_parts const& second_parts) = default;
};

/**
 RFC 7468's armor with the label `Label::value`, fixed by the type: no value of it holds another
 label (D11). It is the armor to name when the label follows from what the bytes are, as crypto's
 PEM does: `codecs::over<formats::basic_armor<Label>, Inner>` writes and accepts that one label
 through every verb, with no label in a value to be wrong.

 It encodes exactly what `formats::armor(Label::value)` encodes and decodes exactly what that armor
 accepts, another label refused with @ref error::invalid_prefix; the typed decode into
 @ref armor_parts gives `Label::value`; it streams, composes with `over`, is constant time and keeps
 secrets as `armor_t` does. It has no configuration and no encode fault: it always has its label.
 Its bound is its label's: `max_encoded_size(n)` is the exact length of the armor of `n` bytes with
 `Label::value`, so that the default result of `over{formats::basic_armor<Label>{}, inner}` over a
 value codec of `max_encoded_size` `M` is exactly as long as the armor of `M` bytes (138 bytes under
 `PRIVATE KEY`: `text<241>`, where `armor_t`'s bound over every label gives `text<347>`).

 Naming the type checks nothing; its codec checks the label where the format is used: a label that
 is empty, longer than 64 characters or outside RFC 7468's grammar stops the build there, "an
 armor's label is 1 to 64 characters of RFC 7468's grammar".

 @tparam Label A type with `static constexpr std::string_view value`, the label.
*/
template <class Label>
struct basic_armor {
    /** The format's name. */
    static constexpr std::string_view name = "armor";
};

}  // namespace webcpp::codecs::formats

namespace webcpp::codecs::detail {

/**
 Stops the build when `Label::value` is no label of RFC 7468's grammar of 1 to 64 characters. The
 codec of `basic_armor<Label>` calls it from every member, its typed decode and its streams too, so
 that a use of the format checks the label and naming the type checks nothing; it is a function,
 not an assertion of the codec's class body, so that the core's probe of whether the format has a
 codec, which instantiates that body, sees the codec and the use reports this message alone.
*/
template <class Label>
constexpr void check_armor_label() noexcept {
    static_assert(detail::armor_label_is_valid(Label::value),
                  "webcpp::codecs: an armor's label is 1 to 64 characters of RFC 7468's grammar");
}

/** The armor configured with `Label::value`, through which `basic_armor<Label>` runs. */
template <class Label>
inline constexpr formats::armor_t armor_with_label = formats::armor(Label::value);

}  // namespace webcpp::codecs::detail

namespace webcpp::codecs {

/**
 The codec of the armor: its boundaries, and the base64 of the bytes in lines of 64, the payload
 in constant time.
*/
template <>
struct codec<formats::armor_t> {
    /** The armor's payload indexes no table by a data byte and branches on none. */
    static constexpr bool constant_time = true;

    /**
     The fault of the format's configuration: a label longer than 64 characters, or outside RFC
     7468's grammar.

     A format with none is no fault: it decodes any label.

     @param format_value The format, which is public.
     @return @ref error::invalid_prefix, or `std::nullopt`.
    */
    [[nodiscard]] static constexpr std::optional<error> configuration_fault(
        formats::armor_t const& format_value) noexcept {
        if (format_value.label_.overflowed() ||
            (!format_value.label_.empty() && !detail::armor_label_is_valid(format_value.label()))) {
            return error::invalid_prefix;
        }
        return std::nullopt;
    }

    /**
     A bound on the armor of `input_size` bytes over every label: the size with a label of 64
     characters.

     @param input_size The bytes.
     @return The characters, `SIZE_MAX` when they do not fit, so that the core refuses the input
     with @ref error::input_too_long before it reads it.
    */
    static constexpr std::size_t max_encoded_size(std::size_t input_size) noexcept {
        return detail::armor_text_size(detail::armor_longest_label, input_size);
    }

    /**
     A bound on the bytes of `text_size` characters: those of as many base64 symbols.

     @param text_size The characters.
     @return The bytes, which never wrap.
    */
    static constexpr std::size_t max_decoded_size(std::size_t text_size) noexcept {
        return detail::base64_max_byte_size(text_size);
    }

    /**
     The fault an encode has, which the core asks before its size check and before any token is
     prepared: a format with no label, @ref error::invalid_prefix, whatever the input's size.

     @param format_value The format.
     @return The fault, or `std::nullopt`.
    */
    [[nodiscard]] static constexpr std::optional<error> encode_fault(
        formats::armor_t const& format_value,
        std::span<std::uint8_t const> /*input_bytes*/) noexcept {
        if (format_value.label_.empty()) {
            return error::invalid_prefix;
        }
        return std::nullopt;
    }

    /**
     The exact size of the armor of `input_bytes`: 0 for a format with no label, which encode
     refuses for a fault of the encode.

     @param format_value The format.
     @param input_bytes The bytes.
     @return The characters, `SIZE_MAX` when they do not fit.
    */
    static constexpr std::size_t encoded_size(formats::armor_t const& format_value,
                                              std::span<std::uint8_t const> input_bytes) noexcept {
        if (format_value.label_.empty()) {
            return 0;
        }
        return detail::armor_text_size(format_value.label().size(), input_bytes.size());
    }

    /**
     The exact size of the bytes of `text_characters`, the whole text checked.

     @param format_value The format.
     @param text_characters The text.
     @return The bytes, or the text's fault as the format's type says.
    */
    [[nodiscard]] static result<std::size_t> decoded_size(
        formats::armor_t const& format_value, std::string_view text_characters) noexcept {
        detail::armor_reader reader{format_value.label()};
        auto ignore = [](std::uint8_t /*byte*/, unsigned /*group_column*/) noexcept {};
        detail::armor_read_text(reader, text_characters, ignore);
        result<std::size_t> const byte_count = reader.verdict();
        // The window and the masks may be secret. The arithmetic is the same in a secret operation,
        // so that the codec has no overloads that take secret_tag (R7): wiping these few bytes
        // always is cheaper than such an overload; a codec with a large scratch, base58's, wipes it
        // through its secret overloads alone.
        reader.wipe();
        return byte_count;
    }

    /**
     Writes the armor of `input_bytes` at the start of `output_characters`.

     @param format_value The format.
     @param input_bytes The bytes.
     @param output_characters The buffer.
     @return The characters written, or @ref error::invalid_prefix for a format with no label,
     else @ref error::output_too_small, with nothing written.
    */
    [[nodiscard]] static result<std::size_t> encode(formats::armor_t const& format_value,
                                                    std::span<std::uint8_t const> input_bytes,
                                                    std::span<char> output_characters) noexcept {
        // The core asked encode_fault already; a direct call is checked the same.
        if (std::optional<error> const fault = encode_fault(format_value, input_bytes)) {
            return *fault;
        }
        std::size_t const written_size = encoded_size(format_value, input_bytes);
        if (output_characters.size() < written_size) {
            return error::output_too_small;
        }
        detail::armor_encode_text(format_value.label(), input_bytes,
                                  output_characters.first(written_size));
        return written_size;
    }

    /**
     Writes the bytes of `text_characters` at the start of `output_bytes`, after the whole text is
     found valid.

     @param format_value The format.
     @param text_characters The text.
     @param output_bytes The buffer, which must not overlap the text.
     @return The bytes written, or the text's fault as `decoded_size` gives it, else
     @ref error::output_too_small, with nothing written.
    */
    [[nodiscard]] static result<std::size_t> decode(formats::armor_t const& format_value,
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
        write_bytes(format_value, text_characters, output_bytes.first(byte_count));
        return byte_count;
    }

private:
    friend struct value_codec<formats::armor_t, formats::armor_parts>;

    /**
     Reads a valid text again and writes its bytes: the symbol at column c of a group gives the
     byte at 3g + c - 1, a byte of the result when it is below the public count, so that which
     symbols are `=` decides nothing.

     @param format_value The format.
     @param text_characters The text, found valid.
     @param output_bytes Exactly the bytes' room.
     @param label Set to the BEGIN line's label, when not null.
    */
    static void write_bytes(formats::armor_t const& format_value, std::string_view text_characters,
                            std::span<std::uint8_t> output_bytes,
                            text<detail::armor_longest_label>* label = nullptr) noexcept {
        detail::armor_reader reader{format_value.label()};
        std::size_t byte_index = 0;
        auto write = [&](std::uint8_t byte, unsigned group_column) noexcept {
            if (group_column != 0) {
                if (byte_index < output_bytes.size()) {
                    output_bytes[byte_index] = byte;
                }
                ++byte_index;
            }
        };
        detail::armor_read_text(reader, text_characters, write);
        if (label != nullptr) {
            std::string_view const read_label = reader.label();
            std::ranges::copy(read_label, detail::fixed_access::writable(*label).begin());
            detail::fixed_access::resize(*label, read_label.size());
        }
        reader.wipe();
    }
};

/**
 The typed decode of the armor into its parts: the label and the bytes; with no label in the
 format, any is accepted (R12). It decodes only, and allocates the bytes.
*/
template <>
struct value_codec<formats::armor_t, formats::armor_parts> {
    /** The encoding is a text. */
    static constexpr output_kind output = output_kind::text;

    /**
     Decodes `text_characters` into its parts, the whole text checked first.

     @param format_value The format.
     @param text_characters The text.
     @return The parts, or the text's fault as the codec's `decoded_size` gives it.
    */
    [[nodiscard]] static result<formats::armor_parts> decode(formats::armor_t const& format_value,
                                                             std::string_view text_characters) {
        using format_codec = codec<formats::armor_t>;
        result<std::size_t> const decoded_count =
            format_codec::decoded_size(format_value, text_characters);
        if (!decoded_count) {
            return decoded_count.error();
        }
        formats::armor_parts parts{};
        // Read unchecked: the error was returned above.
        parts.data.resize(decoded_count.unsafe_value());
        format_codec::write_bytes(format_value, text_characters, std::span{parts.data},
                                  &parts.label);
        return parts;
    }
};

/**
 The stream codec of the armor (D20): an encoder that writes the BEGIN boundary with the first
 input, the base64 lines as it goes and the END boundary at `flush`, and a decoder that reads the
 BEGIN line, the payload as it comes, and the END boundary at `flush`, the payload in constant
 time.
*/
template <>
struct stream_codec<formats::armor_t> {
    /**
     The stream encoder: the BEGIN boundary, then four characters a group of three borrowed bytes
     and a line feed every 64, written straight into the caller's span; `flush` completes the last
     group, with its padding, the last line and the END boundary.

     The BEGIN boundary is written with the first input, or at `flush`. It holds up to two bytes of
     a group and the characters of a group its output had no room for. A format with no label is
     refused by every call with @ref error::invalid_prefix, also after `reset`; it has no other
     fault. With `Options.secret` it is move-only and wipes the waiting bytes and characters by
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
        /** The characters written. */
        using output_type = char;

        /**
         An encoder in `flow::needs_input`, writing the label of `format_value`.

         @param format_value The format.
        */
        explicit encoder(formats::armor_t const& format_value) noexcept
            : label_(format_value.label_) {}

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
              begin_position_(other.begin_position_),
              end_position_(other.end_position_),
              column_(other.column_),
              held_(other.held_),
              held_count_(other.held_count_),
              characters_(other.characters_),
              character_count_(other.character_count_),
              character_position_(other.character_position_),
              flushed_(other.flushed_),
              label_(other.label_) {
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
                begin_position_ = other.begin_position_;
                end_position_ = other.end_position_;
                column_ = other.column_;
                held_ = other.held_;
                held_count_ = other.held_count_;
                characters_ = other.characters_;
                character_count_ = other.character_count_;
                character_position_ = other.character_position_;
                flushed_ = other.flushed_;
                label_ = other.label_;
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
         @return The bytes accepted and the state after, or @ref error::invalid_prefix for a
         format with no label.
        */
        [[nodiscard]] result<step> send(std::span<std::uint8_t const> input) noexcept {
            if (label_.empty()) {
                return make_error_code(error::invalid_prefix);
            }
            if (state() != flow::needs_input) {
                return step{.count = 0, .flow = state()};
            }
            borrowed_ = input;
            position_ = 0;
            return step{.count = input.size(), .flow = state()};
        }

        /**
         Writes the characters the input gives, as `output` has room; after `flush`, the last
         group, the last line and the END boundary too.

         @param output The span to write into.
         @return The characters written and the state after, or @ref error::invalid_prefix for a
         format with no label.
        */
        [[nodiscard]] result<step> receive(std::span<char> output) noexcept {
            if (label_.empty()) {
                return make_error_code(error::invalid_prefix);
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
         Ends the input: bytes have no fault for the armor to find.

         @return `flow::output_pending` while characters remain, else `flow::finished`, or
         @ref error::invalid_prefix for a format with no label.
        */
        [[nodiscard]] result<flow> flush() noexcept {
            if (label_.empty()) {
                return make_error_code(error::invalid_prefix);
            }
            flushed_ = true;
            return state();
        }

        /**
         Back to `flow::needs_input`, nothing borrowed or pending; the waiting bytes and characters
         of a secret stream wiped.

         The label stays, as the format does.
        */
        void reset() noexcept {
            wipe_pending();
            borrowed_ = {};
            position_ = 0;
            begin_position_ = 0;
            end_position_ = 0;
            column_ = 0;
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

        /** The characters of a boundary line with the format's label. */
        [[nodiscard]] std::size_t boundary_size(std::string_view prefix) const noexcept {
            return detail::armor_boundary_size(prefix, label_.view().size());
        }

        /**
         The next character to write, when there is one: the BEGIN boundary's, a group's, a line
         feed after 64 of them, the last group's at `flush`, the last line feed, then the END
         boundary's.

         @param next Set to the character.
         @return Whether there was one.
        */
        [[nodiscard]] bool next_character(char& next) noexcept {
            if (begin_position_ < boundary_size(detail::armor_begin_prefix)) {
                if (position_ == borrowed_.size() && !flushed_) {
                    return false;
                }
                next = detail::armor_boundary_character(detail::armor_begin_prefix, label_.view(),
                                                        begin_position_++);
                return true;
            }
            for (;;) {
                if (character_position_ < character_count_) {
                    if (column_ == detail::armor_line_symbols) {
                        column_ = 0;
                        next = '\n';
                        return true;
                    }
                    next = characters_[character_position_++];
                    ++column_;
                    return true;
                }
                if (position_ < borrowed_.size()) {
                    held_[held_count_++] = borrowed_[position_++];
                    if (held_count_ == 3) {
                        character_count_ = detail::base64_group_symbols<false>(held_, characters_);
                        character_position_ = 0;
                        held_count_ = 0;
                    }
                    continue;
                }
                if (!flushed_) {
                    return false;
                }
                if (held_count_ != 0) {
                    character_count_ = detail::base64_last_group<false>(
                        std::span<std::uint8_t const>{held_}.first(held_count_), true, characters_);
                    character_position_ = 0;
                    held_count_ = 0;
                    continue;
                }
                if (column_ != 0) {
                    column_ = 0;
                    next = '\n';
                    return true;
                }
                if (end_position_ < boundary_size(detail::armor_end_prefix)) {
                    next = detail::armor_boundary_character(detail::armor_end_prefix, label_.view(),
                                                            end_position_++);
                    return true;
                }
                return false;
            }
        }

        /** The state the next call sees. */
        [[nodiscard]] flow state() const noexcept {
            if (character_position_ < character_count_ || position_ < borrowed_.size()) {
                return flow::output_pending;
            }
            if (!flushed_) {
                return flow::needs_input;
            }
            return end_position_ == boundary_size(detail::armor_end_prefix) ? flow::finished
                                                                            : flow::output_pending;
        }

        /** The bytes `send` accepted. */
        std::span<std::uint8_t const> borrowed_;
        /** The next borrowed byte to read. */
        std::size_t position_ = 0;
        /** The next character of the BEGIN boundary to write. */
        std::size_t begin_position_ = 0;
        /** The next character of the END boundary to write. */
        std::size_t end_position_ = 0;
        /** The characters of the current line written: public. */
        std::size_t column_ = 0;
        /** The bytes of the group not yet whole; the third is encoded at once. */
        std::array<std::uint8_t, 3> held_{};
        /** How many of `held_` wait: 0, 1 or 2. */
        std::size_t held_count_ = 0;
        /** The characters of a group not yet written. */
        std::array<char, 4> characters_{};
        /** How many characters `characters_` holds. */
        std::size_t character_count_ = 0;
        /** The next character of `characters_` to write. */
        std::size_t character_position_ = 0;
        /** Whether `flush` ended the input. */
        bool flushed_ = false;
        /** The format's label, which stays across `reset`. */
        detail::bounded_label<detail::armor_longest_label> label_;
    };

    /**
     The stream decoder: the BEGIN line read as it comes, the payload's bytes written straight
     into the caller's span as its characters leave a window of the last 82 characters, and at
     `flush` the END boundary taken from the window, its payload read and the last line checked.

     It holds the BEGIN line (public), the window (which may hold symbols), base64's bits of a
     group and the masks, and the third and fourth bytes of a group until the group is known not to
     be the last, as base64's padded decoder does; which bytes it delivers it decides from public
     facts alone. Every fault is reported after `flush` by the call that reads the end of the
     input, which runs the verdict over everything still borrowed before it writes, as the
     one-shot form reports it (B44). The bytes delivered before `flush` may come from a text that
     later fails that verdict: a caller discards what was delivered when the stream reports an
     error. The label read is `label()` after a successful `flush`. With `Options.secret` it is
     move-only and wipes the window, the masks, base64's state and the held and waiting bytes by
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
         A decoder in `flow::needs_input`, which accepts the label of `format_value`, or any when
         it has none.

         @param format_value The format.
        */
        explicit decoder(formats::armor_t const& format_value) noexcept
            : reader_(format_value.label()) {}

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
              window_position_(other.window_position_),
              flushed_(other.flushed_),
              verdict_passed_(other.verdict_passed_),
              end_located_(other.end_located_),
              closed_(other.closed_),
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
                window_position_ = other.window_position_;
                flushed_ = other.flushed_;
                verdict_passed_ = other.verdict_passed_;
                end_located_ = other.end_located_;
                closed_ = other.closed_;
                error_ = other.error_;
                other.reset();
            }
            return *this;
        }

        /** Wipes the window, the masks and the held and waiting bytes of a secret stream. */
        ~decoder()
            requires wipes
        {
            wipe_state();
        }

        /** A public stream wipes nothing. */
        ~decoder() = default;

        /**
         Borrows all of `input` in `flow::needs_input`, and accepts nothing in another state.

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
            return step{.count = input.size(), .flow = state()};
        }

        /**
         Reads the borrowed characters, writing the bytes they give as `output` has room; after
         `flush`, the window's payload and the held bytes of the last group too.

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
            delivery sink{.owner = this, .output = output, .written = &written};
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
                    reader_.read(borrowed_[position_++], sink);
                } else if (!flushed_ || closed_) {
                    break;
                } else if (!end_located_) {
                    reader_.locate_end();
                    end_located_ = true;
                } else if (window_position_ < reader_.window_payload()) {
                    reader_.read_window(window_position_++, sink);
                } else {
                    finish(sink);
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
                    reader_.locate_end();
                    end_located_ = true;
                    if (reader_.window_payload() == 0) {
                        // The verdict passed, so the payload's symbols are a whole number of
                        // groups and the last one read was a group's fourth, which delivers
                        // nothing; a character is read only when no byte waits. So no byte waits,
                        // and the held bytes `finish` releases into this empty span (two at most)
                        // fit the waiting bytes.
                        BOOST_ASSERT(waiting_count_ == 0);
                        std::size_t none_written = 0;
                        delivery sink{.owner = this, .output = {}, .written = &none_written};
                        finish(sink);
                    }
                }
            }
            return state();
        }

        /**
         Back to `flow::needs_input`, nothing borrowed, the verdict and the error forgotten; the
         window, the masks and the held and waiting bytes of a secret stream wiped.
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
            window_position_ = 0;
            flushed_ = false;
            verdict_passed_ = false;
            end_located_ = false;
            closed_ = false;
            error_.clear();
        }

        /**
         The label the BEGIN line held, after a successful `flush`.

         @return A view of it, valid until the next `reset` of this decoder; empty before a
         successful `flush`.
        */
        [[nodiscard]] std::string_view label() const noexcept {
            if (!verdict_passed_) {
                return {};
            }
            return reader_.label();
        }

    private:
        /** Where the bytes a character gives go: the caller's span, else the waiting bytes. */
        struct delivery {
            /** The decoder. */
            decoder* owner = nullptr;
            /** The caller's span. */
            std::span<std::uint8_t> output;
            /** The bytes written into it so far. */
            std::size_t* written = nullptr;

            /**
             Takes the byte a symbol gives at its group's column, as base64's padded decoder does:
             at column 0 the held bytes of the group before, which is not the last, at column 1
             the group's first byte at once, at columns 2 and 3 a byte held.

             @param byte The byte, which may be secret.
             @param group_column The symbol's column in its group, which is public.
            */
            void operator()(std::uint8_t byte, unsigned group_column) noexcept {
                if (group_column == 0) {
                    owner->release_held(*this);
                } else if (group_column == 1) {
                    give(byte);
                } else {
                    owner->held_[owner->held_count_++] = byte;
                }
            }

            /** Writes `byte` into the span when it has room and no byte waits, else makes it wait.
             */
            void give(std::uint8_t byte) noexcept {
                if (owner->waiting_count_ == 0 && *written < output.size()) {
                    output[(*written)++] = byte;
                } else {
                    owner->waiting_[owner->waiting_count_++] = byte;
                }
            }
        };

        /** Wipes the window, the masks and the held and waiting bytes when the stream is secret. */
        void wipe_state() noexcept {
            if constexpr (Options.secret) {
                reader_.wipe();
                secure::erase_secret(held_);
                secure::erase_secret(waiting_);
            }
        }

        /** Delivers the held bytes: the third and fourth places of a group that is not the last. */
        void release_held(delivery& sink) noexcept {
            for (std::size_t index = 0; index < held_count_; ++index) {
                sink.give(held_[index]);
            }
            held_count_ = 0;
        }

        /**
         At the end of a valid input, its payload read: of the held bytes of the last group, those
         of its `=` are no bytes; the others are delivered.
        */
        void finish(delivery& sink) noexcept {
            reader_.close();
            closed_ = true;
            held_count_ -= last_padding_;
            last_padding_ = 0;
            release_held(sink);
        }

        /**
         The verdict over the whole input, what is still borrowed included, as `decoded_size`
         gives it for the whole text: a copy of the reader reads the rest and the end, so that the
         characters are read again, and delivered, by the calls that follow. For a valid input, it
         keeps the count of `=` of the last group, public with the verdict.

         @return Whether the input is valid; the error is set when it is not.
        */
        [[nodiscard]] bool pass_verdict() noexcept {
            auto scan = reader_;
            auto ignore = [](std::uint8_t /*byte*/, unsigned /*group_column*/) noexcept {};
            std::span<char const> const unread = borrowed_.subspan(position_);
            detail::armor_read_text(scan, std::string_view{unread.data(), unread.size()}, ignore);
            result<std::size_t> const byte_count = scan.verdict();
            std::size_t const symbols = scan.symbols();
            if constexpr (Options.secret) {
                scan.wipe();
            }
            if (!byte_count) {
                error_ = byte_count.error();
                return false;
            }
            // Read unchecked: the error was returned above.
            last_padding_ = detail::base64_max_byte_size(symbols) - byte_count.unsafe_value();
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
            return closed_ && held_count_ == 0 ? flow::finished : flow::output_pending;
        }

        /** The characters `send` accepted. */
        std::span<char const> borrowed_;
        /** The next borrowed character to read. */
        std::size_t position_ = 0;
        /** The armor's reader: the BEGIN line, the window, base64's state and the masks. */
        detail::armor_reader reader_;
        /** The bytes of the third and fourth places of a group. */
        std::array<std::uint8_t, 2> held_{};
        /** How many of `held_` are held: 0, 1 or 2, by the column, public. */
        std::size_t held_count_ = 0;
        /** The bytes delivered that the output had no room for. */
        std::array<std::uint8_t, 2> waiting_{};
        /** How many bytes `waiting_` holds. */
        std::size_t waiting_count_ = 0;
        /** The next byte of `waiting_` to write. */
        std::size_t waiting_position_ = 0;
        /** The count of `=` of the last group, public once the verdict passed. */
        std::size_t last_padding_ = 0;
        /** The next of the window's payload characters to read, after `flush`. */
        std::size_t window_position_ = 0;
        /** Whether `flush` ended the input. */
        bool flushed_ = false;
        /** Whether the verdict over the whole input passed. */
        bool verdict_passed_ = false;
        /** Whether the END boundary was located, after `flush`. */
        bool end_located_ = false;
        /** Whether the last line was checked and the last bytes released. */
        bool closed_ = false;
        /** The error every call returns until `reset`. */
        boost::system::error_code error_;
    };
};

/**
 The codec of the armor whose label is in its type: `armor_t`'s configured with `Label::value`, its
 bounds those of that label. It has no configuration fault and no encode fault; each of its members
 checks the label (`detail::check_armor_label`), which stops the build when it is not one of RFC
 7468's grammar of 1 to 64 characters.

 @tparam Label The label's type.
*/
template <class Label>
struct codec<formats::basic_armor<Label>> {
    /** The armor's payload indexes no table by a data byte and branches on none. */
    static constexpr bool constant_time = true;

    /**
     The exact size of the armor of `input_size` bytes with the type's label.

     @param input_size The bytes.
     @return The characters, `SIZE_MAX` when they do not fit, so that the core refuses the input
     with @ref error::input_too_long before it reads it.
    */
    static constexpr std::size_t max_encoded_size(std::size_t input_size) noexcept {
        detail::check_armor_label<Label>();
        return detail::armor_text_size(Label::value.size(), input_size);
    }

    /**
     A bound on the bytes of `text_size` characters, `armor_t`'s: those of as many base64 symbols.

     @param text_size The characters.
     @return The bytes, which never wrap.
    */
    static constexpr std::size_t max_decoded_size(std::size_t text_size) noexcept {
        detail::check_armor_label<Label>();
        return codec<formats::armor_t>::max_decoded_size(text_size);
    }

    /**
     The exact size of the armor of `input_bytes` with the type's label.

     @param input_bytes The bytes.
     @return The characters, `SIZE_MAX` when they do not fit.
    */
    static constexpr std::size_t encoded_size(formats::basic_armor<Label> const& /*format_value*/,
                                              std::span<std::uint8_t const> input_bytes) noexcept {
        return max_encoded_size(input_bytes.size());
    }

    /**
     The exact size of the bytes of `text_characters`, the whole text checked as `armor_t` checks
     it with the type's label.

     @param text_characters The text.
     @return The bytes, or the text's fault as `armor_t`'s type says.
    */
    [[nodiscard]] static result<std::size_t> decoded_size(
        formats::basic_armor<Label> const& /*format_value*/,
        std::string_view text_characters) noexcept {
        detail::check_armor_label<Label>();
        return codec<formats::armor_t>::decoded_size(detail::armor_with_label<Label>,
                                                     text_characters);
    }

    /**
     Writes the armor of `input_bytes` with the type's label at the start of `output_characters`.

     @param input_bytes The bytes.
     @param output_characters The buffer.
     @return The characters written, else @ref error::output_too_small, with nothing written.
    */
    [[nodiscard]] static result<std::size_t> encode(
        formats::basic_armor<Label> const& /*format_value*/,
        std::span<std::uint8_t const> input_bytes, std::span<char> output_characters) noexcept {
        detail::check_armor_label<Label>();
        return codec<formats::armor_t>::encode(detail::armor_with_label<Label>, input_bytes,
                                               output_characters);
    }

    /**
     Writes the bytes of `text_characters` at the start of `output_bytes`, after the whole text is
     found valid with the type's label.

     @param text_characters The text.
     @param output_bytes The buffer, which must not overlap the text.
     @return The bytes written, or the text's fault as `decoded_size` gives it, else
     @ref error::output_too_small, with nothing written.
    */
    [[nodiscard]] static result<std::size_t> decode(
        formats::basic_armor<Label> const& /*format_value*/, std::string_view text_characters,
        std::span<std::uint8_t> output_bytes) noexcept {
        detail::check_armor_label<Label>();
        return codec<formats::armor_t>::decode(detail::armor_with_label<Label>, text_characters,
                                               output_bytes);
    }
};

/**
 The typed decode of the armor whose label is in its type into its parts: `Label::value` and the
 bytes. It decodes only, and allocates the bytes.

 @tparam Label The label's type.
*/
template <class Label>
struct value_codec<formats::basic_armor<Label>, formats::armor_parts> {
    /** The encoding is a text. */
    static constexpr output_kind output = output_kind::text;

    /**
     Decodes `text_characters` into its parts, the whole text checked first.

     @param text_characters The text.
     @return The parts, or the text's fault as the codec's `decoded_size` gives it.
    */
    [[nodiscard]] static result<formats::armor_parts> decode(
        formats::basic_armor<Label> const& /*format_value*/, std::string_view text_characters) {
        detail::check_armor_label<Label>();
        return value_codec<formats::armor_t, formats::armor_parts>::decode(
            detail::armor_with_label<Label>, text_characters);
    }
};

/**
 The stream codec of the armor whose label is in its type: `armor_t`'s encoder and decoder,
 configured with `Label::value`.

 @tparam Label The label's type.
*/
template <class Label>
struct stream_codec<formats::basic_armor<Label>> {
    /**
     The stream encoder: `armor_t`'s, writing the type's label.

     @tparam Options The stream's options.
    */
    template <stream_options Options>
    class encoder : public stream_codec<formats::armor_t>::encoder<Options> {
    public:
        /** An encoder in `flow::needs_input`, writing the type's label. */
        explicit encoder(formats::basic_armor<Label> const& /*format_value*/) noexcept
            : stream_codec<formats::armor_t>::encoder<Options>(detail::armor_with_label<Label>) {
            detail::check_armor_label<Label>();
        }
    };

    /**
     The stream decoder: `armor_t`'s, which accepts the type's label alone.

     @tparam Options The stream's options.
    */
    template <stream_options Options>
    class decoder : public stream_codec<formats::armor_t>::decoder<Options> {
    public:
        /** A decoder in `flow::needs_input`, which accepts the type's label. */
        explicit decoder(formats::basic_armor<Label> const& /*format_value*/) noexcept
            : stream_codec<formats::armor_t>::decoder<Options>(detail::armor_with_label<Label>) {
            detail::check_armor_label<Label>();
        }
    };
};

}  // namespace webcpp::codecs

#endif  // WEBCPP_CODECS_ARMOR_HPP
