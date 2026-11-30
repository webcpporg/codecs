// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

/**
 The arithmetic of the armor (RFC 7468's strict textual encoding), which its codec and stream codec
 share (`<webcpp/codecs/armor.hpp>`): the label's grammar, the sizes, the writing of the boundaries
 and of the base64 lines, and the reader, one character at a time, that both decode forms run, so
 that the stream gives the one-shot form's bytes and error for every input.

 The armor's structure is public (B45, D12): its line endings, the optional final line ending, the
 boundary lines and their positions, and the label. Its payload is base64 (RFC 4648 section 4,
 padded), read and written by the arithmetic of `detail/formats/base64.hpp`, by masks alone. The
 reader never decides in the open whether a character of the payload is a line ending: it takes
 the boundaries from the first line and from the last, and the lines between them from their
 positions, a line ending where the format writes one, after 64 symbols; a line feed where a
 symbol is (a line shorter than 64 before the last) is a mask, declassified with the verdict.
*/
#ifndef WEBCPP_CODECS_DETAIL_FORMATS_ARMOR_HPP
#define WEBCPP_CODECS_DETAIL_FORMATS_ARMOR_HPP

#include <webcpp/codecs/config.hpp>

#include <webcpp/codecs/detail/core/error.hpp>
#include <webcpp/codecs/detail/formats/base64.hpp>
#include <webcpp/codecs/detail/formats/bounded_label.hpp>
#include <webcpp/secure/constant_time.hpp>
#include <webcpp/secure/declassify.hpp>
#include <webcpp/secure/erase_secret.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <limits>
#include <span>
#include <string_view>

namespace webcpp::codecs::detail {

/** The most characters of a label the format holds (B25). */
inline constexpr std::size_t armor_longest_label = 64;

/** The start of the pre-encapsulation boundary, before the label. */
inline constexpr std::string_view armor_begin_prefix = "-----BEGIN ";

/** The start of the post-encapsulation boundary, before the label. */
inline constexpr std::string_view armor_end_prefix = "-----END ";

/** The end of both boundaries, after the label. */
inline constexpr std::string_view armor_boundary_suffix = "-----";

/** The symbols of a whole line of the payload. */
inline constexpr std::size_t armor_line_symbols = 64;

/** The bytes of a whole line of the payload: 64 symbols, 16 groups of three bytes. */
inline constexpr std::size_t armor_line_bytes = 48;

/**
 Whether a character is RFC 7468's `labelchar`: a printable character of 0x21 to 0x7E other than
 `-`.

 @param character The character, which is public.
 @return Whether it is one.
*/
[[nodiscard]] constexpr bool armor_is_label_character(char character) noexcept {
    auto const code = static_cast<std::uint8_t>(character);
    return code >= 0x21 && code <= 0x7e && character != '-';
}

/**
 Whether `label` is a label of RFC 7468's grammar, not empty and of 64 characters at most (B25):
 `labelchar`s, any two of which may be separated by one `-` or one space.

 @param label The label, which is public.
 @return Whether it is one.
*/
[[nodiscard]] constexpr bool armor_label_is_valid(std::string_view label) noexcept {
    if (label.empty() || label.size() > armor_longest_label ||
        !armor_is_label_character(label.front()) || !armor_is_label_character(label.back())) {
        return false;
    }
    bool after_separator = false;
    for (char const character : label) {
        if (armor_is_label_character(character)) {
            after_separator = false;
        } else if ((character == '-' || character == ' ') && !after_separator) {
            after_separator = true;
        } else {
            return false;
        }
    }
    return true;
}

/**
 The characters of a boundary line with a label of `label_size` characters, its line feed
 included.

 @param prefix The boundary's start, `armor_begin_prefix` or `armor_end_prefix`.
 @param label_size The label's characters.
 @return The characters.
*/
[[nodiscard]] constexpr std::size_t armor_boundary_size(std::string_view prefix,
                                                        std::size_t label_size) noexcept {
    return prefix.size() + label_size + armor_boundary_suffix.size() + 1;
}

/**
 The exact size of the armor of `byte_count` bytes with a label of `label_size` characters: the
 two boundaries, and the padded base64 of the bytes in lines of 64 characters, each ended by a line
 feed.

 @param label_size The label's characters, at most 64.
 @param byte_count The bytes.
 @return The characters, `SIZE_MAX` when they do not fit in `std::size_t`.
*/
[[nodiscard]] constexpr std::size_t armor_text_size(std::size_t label_size,
                                                    std::size_t byte_count) noexcept {
    constexpr std::size_t size_maximum = (std::numeric_limits<std::size_t>::max)();
    std::size_t const symbols = base64_text_size(byte_count, true);
    if (symbols == size_maximum) {
        return size_maximum;
    }
    std::size_t const line_feeds = (symbols / armor_line_symbols) +
                                   static_cast<std::size_t>(symbols % armor_line_symbols != 0);
    std::size_t const boundaries = armor_boundary_size(armor_begin_prefix, label_size) +
                                   armor_boundary_size(armor_end_prefix, label_size);
    if (symbols > size_maximum - line_feeds - boundaries) {
        return size_maximum;
    }
    return symbols + line_feeds + boundaries;
}

/**
 Writes a boundary line: its start, the label, `-----` and a line feed.

 @param prefix The boundary's start.
 @param label The label.
 @param output Exactly the boundary's room.
*/
constexpr void armor_write_boundary(std::string_view prefix, std::string_view label,
                                    std::span<char> output) noexcept {
    std::size_t position = 0;
    for (std::string_view const piece : {prefix, label, armor_boundary_suffix}) {
        for (char const character : piece) {
            output[position++] = character;
        }
    }
    output[position] = '\n';
}

/**
 The character at `index` of a boundary line, its line feed last.

 @param prefix The boundary's start.
 @param label The label.
 @param index The place, below the boundary's size.
 @return The character.
*/
[[nodiscard]] constexpr char armor_boundary_character(std::string_view prefix,
                                                      std::string_view label,
                                                      std::size_t index) noexcept {
    if (index < prefix.size()) {
        return prefix[index];
    }
    index -= prefix.size();
    if (index < label.size()) {
        return label[index];
    }
    index -= label.size();
    if (index < armor_boundary_suffix.size()) {
        return armor_boundary_suffix[index];
    }
    return '\n';
}

/**
 Writes the armor of `input_bytes`: the BEGIN boundary, the padded base64 of the bytes in lines of
 64 characters, 48 bytes a line, each ended by a line feed, and the END boundary.

 @param label The label, valid and not empty.
 @param input_bytes The bytes, which may be secret.
 @param output_characters Exactly the armor's room, as `armor_text_size` gives it.
*/
constexpr void armor_encode_text(std::string_view label, std::span<std::uint8_t const> input_bytes,
                                 std::span<char> output_characters) noexcept {
    std::size_t const begin_size = armor_boundary_size(armor_begin_prefix, label.size());
    armor_write_boundary(armor_begin_prefix, label, output_characters.first(begin_size));
    std::size_t position = begin_size;
    for (std::size_t byte_index = 0; byte_index < input_bytes.size();
         byte_index += armor_line_bytes) {
        std::span<std::uint8_t const> const line_bytes = input_bytes.subspan(
            byte_index, (std::min)(armor_line_bytes, input_bytes.size() - byte_index));
        std::size_t const line_size = base64_text_size(line_bytes.size(), true);
        base64_encode_bytes<false>(line_bytes, output_characters.subspan(position, line_size),
                                   true);
        position += line_size;
        output_characters[position++] = '\n';
    }
    armor_write_boundary(armor_end_prefix, label, output_characters.subspan(position));
}

/**
 The reader of an armor, one character at a time, which the one-shot decode and the stream decoder
 both run, so that they agree on every input.

 The first line, to its line feed, is the BEGIN boundary, held and checked when its line feed
 comes. Every character after it enters a window of the last 82 characters, which at the end holds
 the END boundary (78 characters at most), the final line ending and the one before the END line;
 a character the window pushes out is the payload's, read at its place in its line: a line ending
 after 64 symbols (a line feed, or a carriage return and a line feed), a symbol everywhere else, by
 masks. At the end, @ref locate_end takes the END boundary from the window's last line, and the
 window's characters before its line ending are read as the others were (@ref read_window); then
 @ref close checks the last line, and @ref verdict gives the fault or the count of bytes.

 The faults, in their order: the boundaries' (a missing or malformed boundary, a label outside RFC
 7468's grammar or other than the format's, an END label other than the BEGIN label), each
 @ref error::invalid_prefix and public; then the lines' (a line longer than 64 characters, a line
 shorter than 64 before the last, an empty one), each @ref error::invalid_length and public but for
 a line feed where a symbol is, a mask; then base64's own, its reader's verdict over the symbols
 (@ref error::invalid_character, @ref error::invalid_length, @ref error::invalid_padding). The
 armor's structure comes before its payload, as a configuration comes before data: it is public,
 and a text whose structure is not the format's is not read as base64.

 The symbols reach the caller's sink with the column of their base64 group (`sink(byte, column)`,
 the byte the character completes at columns 1 to 3, as base64's reader gives it), so that a stream
 delivers them and the one-shot form writes them.
*/
class armor_reader {
public:
    /** The characters the window holds: the END boundary, the final line ending and the one before.
     */
    static constexpr std::size_t window_size = 82;

    /** The characters of the BEGIN line held: its start, the longest label, its end, a return. */
    static constexpr std::size_t begin_hold = 81;

    /**
     A reader at the start of a text, which accepts the label `expected_label`, or any when it is
     empty.

     @param expected_label The format's label, valid or empty.
    */
    explicit constexpr armor_reader(std::string_view expected_label) noexcept
        : expected_(expected_label) {}

    /**
     Reads a character of the input.

     @param character The character, which may be secret when it is a symbol of the payload.
     @param sink Called with each byte a symbol pushed out of the window gives, and its column.
    */
    template <class Sink>
    void read(char character, Sink& sink) noexcept {
        if (!in_body_) {
            read_begin(character);
            return;
        }
        if (window_count_ < window_size) {
            state_.window[(window_start_ + window_count_) % window_size] = character;
            ++window_count_;
            return;
        }
        char const oldest = state_.window[window_start_];
        state_.window[window_start_] = character;
        window_start_ = (window_start_ + 1) % window_size;
        pushed_out_ = true;
        read_payload(oldest, sink);
    }

    /**
     At the end of the input: finds the END boundary in the window's last line and checks it, and
     how many of the window's characters are the payload's, before the line ending that precedes
     the END line.
    */
    void locate_end() noexcept {
        if (!in_body_) {
            prefix_fault_ = true;
            return;
        }
        std::size_t end = window_count_;
        if (end > 0 && window_at(end - 1) == '\n') {
            --end;
            if (end > 0 && window_at(end - 1) == '\r') {
                --end;
            }
        }
        std::size_t start = end;
        while (start > 0 && window_at(start - 1) != '\n') {
            --start;
        }
        if (start > 0) {
            preceded_ = true;
            std::size_t ending = start - 1;
            if (ending > 0) {
                // The line ending's form is public (B45): for a last line ended by a line feed
                // alone, the character before it is a symbol, of which only "is it a carriage
                // return" passes declassify, as one value.
                auto return_mask = static_cast<std::uint8_t>(secure::constant_time::is_equal_mask(
                    unsigned{static_cast<std::uint8_t>(window_at(ending - 1))}, unsigned{'\r'}));
                secure::declassify(return_mask);
                if (return_mask != 0) {
                    --ending;
                }
            }
            payload_in_window_ = ending;
        } else if (pushed_out_) {
            // The END line is longer than the window: no END boundary of the format.
            prefix_fault_ = true;
        }
        if (!end_line_matches(start, end)) {
            prefix_fault_ = true;
        }
    }

    /**
     The window's characters that are the payload's, after @ref locate_end.

     @return Their count, which is public.
    */
    [[nodiscard]] constexpr std::size_t window_payload() const noexcept {
        return payload_in_window_;
    }

    /**
     Reads the window's payload character at `index`, after @ref locate_end.

     @param index The place, below @ref window_payload.
     @param sink As for @ref read.
    */
    template <class Sink>
    void read_window(std::size_t index, Sink& sink) noexcept {
        read_payload(window_at(index), sink);
    }

    /** Checks the last line of the payload, after the window's payload is read. */
    constexpr void close() noexcept {
        if (in_body_ && preceded_ && (column_ == 0 || after_return_)) {
            length_fault_ = true;
        }
    }

    /**
     The verdict over the whole text, once @ref close has run, which is
     @ref error::invalid_prefix for a fault of the boundaries, else @ref error::invalid_length for
     one of the lines, else base64's verdict over the symbols; for a valid text, the count of bytes.

     The lines' mask passes through `secure::declassify` as one value (the structure is public);
     base64's reader declassifies its own verdict and, for a valid text, its count of `=`.

     @return The count of bytes, or the fault.
    */
    [[nodiscard]] result<std::size_t> verdict() const noexcept {
        if (prefix_fault_) {
            return error::invalid_prefix;
        }
        std::uint8_t line_fault = state_.line_fault;
        secure::declassify(line_fault);
        if (length_fault_ || line_fault != 0) {
            return error::invalid_length;
        }
        result<std::size_t> const padding_count = reader_.verdict();
        if (!padding_count) {
            return padding_count.error();
        }
        // Read unchecked: the error was returned above.
        return base64_max_byte_size(symbols_) - padding_count.unsafe_value();
    }

    /**
     The symbols read, which is public.

     @return Their count.
    */
    [[nodiscard]] constexpr std::size_t symbols() const noexcept { return symbols_; }

    /**
     The label of the BEGIN line, valid while the reader is.

     @return The label, empty when the BEGIN line has a fault or was not read.
    */
    [[nodiscard]] constexpr std::string_view label() const noexcept {
        return {begin_.data() + armor_begin_prefix.size(), label_size_};
    }

    /** Wipes what may be secret: the window, the masks and base64's state. */
    void wipe() noexcept {
        secure::erase_secret(std::span<secret_state, 1>{&state_, 1});
        reader_.wipe();
    }

    /** Back to the start of a text; the expected label stays. */
    constexpr void reset() noexcept {
        in_body_ = false;
        begin_ = {};
        begin_count_ = 0;
        begin_overflowed_ = false;
        label_size_ = 0;
        prefix_fault_ = false;
        length_fault_ = false;
        column_ = 0;
        after_return_ = false;
        symbols_ = 0;
        reader_.reset();
        state_ = secret_state{};
        window_start_ = 0;
        window_count_ = 0;
        pushed_out_ = false;
        preceded_ = false;
        payload_in_window_ = 0;
    }

private:
    /** What the reader holds that may be secret, wiped as one. */
    struct secret_state {
        /** The last characters after the BEGIN line, a ring from `window_start_`. */
        std::array<char, window_size> window{};
        /** All ones once a line feed was read where a symbol is. */
        std::uint8_t line_fault = 0;
        /** All ones when the last symbol read was a carriage return. */
        std::uint8_t return_before = 0;
    };

    /**
     The window's character at `index` from its oldest.

     @param index The place, below `window_count_`.
     @return The character.
    */
    [[nodiscard]] constexpr char window_at(std::size_t index) const noexcept {
        return state_.window[(window_start_ + index) % window_size];
    }

    /** A character of the BEGIN line, which is public; its line feed ends it. */
    constexpr void read_begin(char character) noexcept {
        if (character == '\n') {
            check_begin();
            in_body_ = true;
            return;
        }
        if (begin_count_ < begin_hold) {
            begin_[begin_count_++] = character;
        } else {
            begin_overflowed_ = true;
        }
    }

    /** Checks the BEGIN line: its start, a label of the grammar and the format's, its end. */
    constexpr void check_begin() noexcept {
        std::string_view line{begin_.data(), begin_count_};
        if (!line.empty() && line.back() == '\r') {
            line.remove_suffix(1);
        }
        std::size_t const frame = armor_begin_prefix.size() + armor_boundary_suffix.size();
        if (begin_overflowed_ || line.size() < frame || !line.starts_with(armor_begin_prefix) ||
            !line.ends_with(armor_boundary_suffix)) {
            prefix_fault_ = true;
            return;
        }
        std::string_view begin_label = line;
        begin_label.remove_prefix(armor_begin_prefix.size());
        begin_label.remove_suffix(armor_boundary_suffix.size());
        if (!armor_label_is_valid(begin_label) ||
            (!expected_.empty() && begin_label != expected_.view())) {
            prefix_fault_ = true;
            return;
        }
        label_size_ = begin_label.size();
    }

    /**
     Whether the window's characters `[start, end)` are the END boundary of the BEGIN line's label.

     @param start The END line's first place.
     @param end The place after its last character.
     @return Whether they are.
    */
    [[nodiscard]] constexpr bool end_line_matches(std::size_t start,
                                                  std::size_t end) const noexcept {
        std::string_view const begin_label = label();
        std::size_t const size = armor_boundary_size(armor_end_prefix, begin_label.size()) - 1;
        if (end - start != size) {
            return false;
        }
        for (std::size_t index = 0; index < size; ++index) {
            if (window_at(start + index) !=
                armor_boundary_character(armor_end_prefix, begin_label, index)) {
                return false;
            }
        }
        return true;
    }

    /**
     A character of the payload at its place: a line ending after 64 symbols, else a symbol, read
     by masks into base64's reader.
    */
    template <class Sink>
    void read_payload(char character, Sink& sink) noexcept {
        if (after_return_) {
            after_return_ = false;
            if (character == '\n') {
                column_ = 0;
                return;
            }
            // A carriage return with no line feed after it: the line is longer than 64.
            length_fault_ = true;
            column_ = 0;
        } else if (column_ == armor_line_symbols) {
            if (character == '\n') {
                // A line feed after a carriage return among the symbols: a line of 63 or fewer,
                // ended by a carriage return and a line feed, before the last.
                state_.line_fault =
                    static_cast<std::uint8_t>(state_.line_fault | state_.return_before);
                column_ = 0;
                return;
            }
            if (character == '\r') {
                after_return_ = true;
                return;
            }
            // A 65th character: the line is longer than 64; the character starts the next.
            length_fault_ = true;
            column_ = 0;
        }
        auto const code = static_cast<unsigned>(static_cast<std::uint8_t>(character));
        state_.line_fault = static_cast<std::uint8_t>(
            state_.line_fault | secure::constant_time::is_equal_mask(code, unsigned{'\n'}));
        state_.return_before =
            static_cast<std::uint8_t>(secure::constant_time::is_equal_mask(code, unsigned{'\r'}));
        unsigned const group_column = reader_.column();
        std::uint8_t const byte = reader_.read(character);
        sink(byte, group_column);
        ++column_;
        ++symbols_;
    }

    /** The format's label, or none. */
    bounded_label<armor_longest_label> expected_;
    /** Whether the BEGIN line's line feed was read. */
    bool in_body_ = false;
    /** The BEGIN line, public. */
    std::array<char, begin_hold> begin_{};
    /** How many characters of the BEGIN line are held. */
    std::size_t begin_count_ = 0;
    /** Whether the BEGIN line was longer than its hold. */
    bool begin_overflowed_ = false;
    /** The label's characters, after the BEGIN line's start; 0 for a BEGIN line with a fault. */
    std::size_t label_size_ = 0;
    /** A fault of a boundary. */
    bool prefix_fault_ = false;
    /** A fault of a line found at a line ending's place. */
    bool length_fault_ = false;
    /** The characters of the current line read, 0 to 64: public. */
    std::size_t column_ = 0;
    /** Whether a carriage return was read at a line ending's place. */
    bool after_return_ = false;
    /** The symbols read: public. */
    std::size_t symbols_ = 0;
    /** base64's state over the symbols. */
    base64_reader<false> reader_{true};
    /** The window and the masks. */
    secret_state state_{};
    /** The window's oldest place. */
    std::size_t window_start_ = 0;
    /** How many characters the window holds. */
    std::size_t window_count_ = 0;
    /** Whether a character was pushed out of the window. */
    bool pushed_out_ = false;
    /** Whether a line ending precedes the END line in the window. */
    bool preceded_ = false;
    /** The window's characters that are the payload's. */
    std::size_t payload_in_window_ = 0;
};

/**
 Reads the whole `text_characters` through `reader`, from the state `reset` leaves, and its end:
 every character, the END boundary, the window's payload and the last line.

 @param reader The reader.
 @param text_characters The text.
 @param sink As for `armor_reader::read`.
*/
template <class Sink>
void armor_read_text(armor_reader& reader, std::string_view text_characters, Sink& sink) noexcept {
    for (char const text_character : text_characters) {
        reader.read(text_character, sink);
    }
    reader.locate_end();
    for (std::size_t index = 0; index < reader.window_payload(); ++index) {
        reader.read_window(index, sink);
    }
    reader.close();
}

}  // namespace webcpp::codecs::detail

#endif  // WEBCPP_CODECS_DETAIL_FORMATS_ARMOR_HPP
