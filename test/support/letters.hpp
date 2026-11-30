// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// letters, a format of the tests' own: every byte is written as two letters `a` to `p`, its high
// half then its low half, so that the contract is proven before any real format exists. Its codec
// is the six functions of D3 and the optional configuration_fault; it is not constant time.
// `letters(true)` is the format with a fault of its configuration, which its codec's
// configuration_fault gives as `invalid_prefix` and nothing else checks: the core reports it first
// in every form (B23). Its stream codec (D20) keeps the protocol's error rules (D18, B44): the
// encoder holds the one letter its output had no room for, the decoder one letter of a pair and the
// lowest data error seen; with Options.secret (D21) each is move-only and wipes its pending state
// (the encoder's waiting letter, the decoder's held letter and its error mask) by
// secure::erase_secret on reset, on destruction and in the moved-from object, one byte a wipe.
// whole_letters is letters' codec under another name, with no stream codec and no configuration, so
// that its transformers are one-shot alone. holding_letters is whole_letters' codec with letters'
// streams, its decoder declaring that it holds its input and giving what it read, as bech32's and
// the armor's do. letters_of and letters_of_letters are the one-shot texts the tests compare a
// stream's or a chain's output with.

#ifndef WEBCPP_CODECS_TEST_SUPPORT_LETTERS_HPP
#define WEBCPP_CODECS_TEST_SUPPORT_LETTERS_HPP

#include <webcpp/codecs.hpp>
#include <webcpp/secure/erase_secret.hpp>

#include <boost/system/error_code.hpp>

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>

namespace webcpp::codecs::test {

/** The type of the format letters. */
struct letters_t {
    /** The format's name. */
    static constexpr std::string_view name = "letters";

    /** Whether the format's configuration is at fault, which every form reports first. */
    bool configured_fault = false;

    /** The format, its configuration at fault when `fault` is true. */
    [[nodiscard]] constexpr letters_t operator()(bool fault) const noexcept {
        return letters_t{.configured_fault = fault};
    }
};

/** The format letters: byte `b` as `'a' + (b >> 4)` then `'a' + (b & 15)`. */
inline constexpr letters_t letters{};

/** The type of the format whole_letters: letters, with no stream codec. */
struct whole_letters_t {
    /** The format's name. */
    static constexpr std::string_view name = "whole_letters";
};

/** The format whole_letters, whose transformers are one-shot alone. */
inline constexpr whole_letters_t whole_letters{};

/**
 The type of the format holding_letters: whole_letters' codec, and a stream decoder that holds its
 input and gives what it read.
*/
struct holding_letters_t : whole_letters_t {
    /** The format's name. */
    static constexpr std::string_view name = "holding_letters";
};

/** The format holding_letters. */
inline constexpr holding_letters_t holding_letters{};

}  // namespace webcpp::codecs::test

namespace webcpp::codecs {

/** The codec of letters. */
template <>
struct codec<test::letters_t> {
    /** letters branches on its data. */
    static constexpr bool constant_time = false;

    /** Two letters a byte, saturated at `SIZE_MAX`. */
    static constexpr std::size_t max_encoded_size(std::size_t input_size) noexcept {
        return detail::saturating_multiply(input_size, 2);
    }

    /** One byte every two letters. */
    static constexpr std::size_t max_decoded_size(std::size_t text_size) noexcept {
        return text_size / 2;
    }

    /**
     The fault of the format's configuration: `invalid_prefix` for `letters(true)`, which the core
     reports before any data; the other functions check nothing of it.
    */
    static constexpr std::optional<error> configuration_fault(
        test::letters_t const& format_value) noexcept {
        if (format_value.configured_fault) {
            return error::invalid_prefix;
        }
        return std::nullopt;
    }

    /** Two letters a byte. */
    static constexpr std::size_t encoded_size(test::letters_t const& /*format*/,
                                              std::span<std::uint8_t const> input_bytes) noexcept {
        return max_encoded_size(input_bytes.size());
    }

    /**
     The bytes of a text: `invalid_character` for a character outside `a` to `p`, else
     `invalid_length` for an odd length (the lowest value wins, B23).
    */
    static result<std::size_t> decoded_size(test::letters_t const& /*format*/,
                                            std::string_view text_characters) noexcept {
        for (char const text_character : text_characters) {
            // Read as an unsigned byte first: a signed char from 0x80 up is negative.
            auto const character_value = static_cast<std::uint8_t>(text_character);
            if (character_value < static_cast<std::uint8_t>('a') ||
                character_value > static_cast<std::uint8_t>('p')) {
                return error::invalid_character;
            }
        }
        if (text_characters.size() % 2 != 0) {
            return error::invalid_length;
        }
        return text_characters.size() / 2;
    }

    /** Writes two letters a byte into `output_characters`, which must hold them. */
    static result<std::size_t> encode(test::letters_t const& format_value,
                                      std::span<std::uint8_t const> input_bytes,
                                      std::span<char> output_characters) noexcept {
        std::size_t const written_size = encoded_size(format_value, input_bytes);
        if (output_characters.size() < written_size) {
            return error::output_too_small;
        }
        std::size_t character_index = 0;
        for (std::uint8_t const input_byte : input_bytes) {
            output_characters[character_index] = static_cast<char>('a' + (input_byte >> 4U));
            output_characters[character_index + 1] = static_cast<char>('a' + (input_byte & 15U));
            character_index += 2;
        }
        return written_size;
    }

    /**
     Writes the bytes of a valid text into `output_bytes`, which must hold them; refuses the text
     as `decoded_size` does, writing nothing. The output may be the text's own storage: byte `i`
     is written after letters `2i` and `2i + 1` are read.
    */
    static result<std::size_t> decode(test::letters_t const& format_value,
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
        for (std::size_t byte_index = 0; byte_index < byte_count; ++byte_index) {
            auto const high_half = static_cast<unsigned>(text_characters[2 * byte_index] - 'a');
            auto const low_half =
                static_cast<unsigned>(text_characters[(2 * byte_index) + 1] - 'a');
            output_bytes[byte_index] = static_cast<std::uint8_t>((high_half << 4U) | low_half);
        }
        return byte_count;
    }
};

/** The codec of whole_letters: letters', forwarded. */
template <>
struct codec<test::whole_letters_t> {
    /** letters branches on its data. */
    static constexpr bool constant_time = false;

    /** The letters of `input_size` bytes. */
    static constexpr std::size_t max_encoded_size(std::size_t input_size) noexcept {
        return codec<test::letters_t>::max_encoded_size(input_size);
    }

    /** The bytes of `text_size` letters. */
    static constexpr std::size_t max_decoded_size(std::size_t text_size) noexcept {
        return codec<test::letters_t>::max_decoded_size(text_size);
    }

    /** The letters of `input_bytes`. */
    static constexpr std::size_t encoded_size(test::whole_letters_t const& /*format*/,
                                              std::span<std::uint8_t const> input_bytes) noexcept {
        return codec<test::letters_t>::encoded_size(test::letters, input_bytes);
    }

    /** The bytes of `text_characters`, as letters checks them. */
    static result<std::size_t> decoded_size(test::whole_letters_t const& /*format*/,
                                            std::string_view text_characters) noexcept {
        return codec<test::letters_t>::decoded_size(test::letters, text_characters);
    }

    /** Writes the letters of `input_bytes`. */
    static result<std::size_t> encode(test::whole_letters_t const& /*format*/,
                                      std::span<std::uint8_t const> input_bytes,
                                      std::span<char> output_characters) noexcept {
        return codec<test::letters_t>::encode(test::letters, input_bytes, output_characters);
    }

    /** Writes the bytes of `text_characters`. */
    static result<std::size_t> decode(test::whole_letters_t const& /*format*/,
                                      std::string_view text_characters,
                                      std::span<std::uint8_t> output_bytes) noexcept {
        return codec<test::letters_t>::decode(test::letters, text_characters, output_bytes);
    }
};

/** The stream codec of letters (D20): an encoder and a decoder of the protocol's rules. */
template <>
struct stream_codec<test::letters_t> {
    /**
     The stream encoder: two letters a borrowed byte, written straight into the caller's span; the
     low letter of a byte whose high letter filled the span waits for the next `receive`.

     @tparam Options The stream's options.
    */
    template <stream_options Options>
    class encoder {
    public:
        /** Whether the stream wipes its pending state: it is secret. */
        static constexpr bool wipes = Options.secret;

        /** The bytes read. */
        using input_type = std::uint8_t;
        /** The letters written. */
        using output_type = char;

        /** An encoder in `needs_input`; letters' stream has nothing of the format to keep. */
        explicit encoder(test::letters_t const& /*format*/) noexcept {}

        /** A copy of the state, borrowing what `other` borrows; a secret stream has none. */
        encoder(encoder const&) noexcept
            requires(!Options.secret)
        = default;
        /** A copy of the state, borrowing what `other` borrows; a secret stream has none. */
        encoder& operator=(encoder const&) noexcept
            requires(!Options.secret)
        = default;

        /** Takes `other`'s state and leaves `other` as `reset` does. */
        encoder(encoder&& other) noexcept
            : borrowed_(other.borrowed_),
              position_(other.position_),
              pending_(other.pending_),
              has_pending_(other.has_pending_),
              flushed_(other.flushed_),
              error_(other.error_) {
            other.reset();
        }

        /** Takes `other`'s state and leaves `other` as `reset` does. */
        encoder& operator=(encoder&& other) noexcept {
            if (this != &other) {
                borrowed_ = other.borrowed_;
                position_ = other.position_;
                pending_ = other.pending_;
                has_pending_ = other.has_pending_;
                flushed_ = other.flushed_;
                error_ = other.error_;
                other.reset();
            }
            return *this;
        }

        /** Wipes the waiting letter of a secret stream. */
        ~encoder()
            requires wipes
        {
            wipe_pending();
        }

        /** A public stream wipes nothing. */
        ~encoder() = default;

        /** Borrows all of `input` in `needs_input`. */
        result<step> send(std::span<std::uint8_t const> input) noexcept {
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

        /** Writes the waiting letter, then two letters a borrowed byte, as `output` has room. */
        result<step> receive(std::span<char> output) noexcept {
            if (failed()) {
                return error_;
            }
            std::size_t written = 0;
            if (has_pending_ && written < output.size()) {
                output[written++] = pending_;
                has_pending_ = false;
            }
            while (position_ < borrowed_.size() && written < output.size()) {
                std::uint8_t const input_byte = borrowed_[position_++];
                output[written++] = static_cast<char>('a' + (input_byte >> 4U));
                auto const low_letter = static_cast<char>('a' + (input_byte & 15U));
                if (written < output.size()) {
                    output[written++] = low_letter;
                } else {
                    pending_ = low_letter;
                    has_pending_ = true;
                }
            }
            if (position_ == borrowed_.size()) {
                borrowed_ = {};
                position_ = 0;
            }
            return step{.count = written, .flow = state()};
        }

        /** Ends the input: letters has no data fault to find. */
        result<flow> flush() noexcept {
            if (failed()) {
                return error_;
            }
            flushed_ = true;
            return state();
        }

        /**
         Back to `needs_input`, nothing borrowed or pending, the error forgotten; the waiting
         letter of a secret stream wiped.
        */
        void reset() noexcept {
            wipe_pending();
            borrowed_ = {};
            position_ = 0;
            pending_ = 0;
            has_pending_ = false;
            flushed_ = false;
            error_.clear();
        }

    private:
        /** Wipes the waiting letter, a byte, when the stream is secret. */
        void wipe_pending() noexcept {
            if constexpr (Options.secret) {
                secure::erase_secret(std::span<char, 1>{&pending_, 1});
            }
        }

        /** Whether a call reports an error, which stays until `reset`. */
        [[nodiscard]] bool failed() const noexcept { return static_cast<bool>(error_); }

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
        /** The low letter the output had no room for. */
        char pending_ = 0;
        /** Whether `pending_` waits. */
        bool has_pending_ = false;
        /** Whether `flush` ended the input. */
        bool flushed_ = false;
        /** The error every call returns until `reset`. */
        boost::system::error_code error_;
    };

    /**
     The stream decoder: a byte for each pair of letters, written straight into the caller's span;
     the first letter of a pair whose second is not borrowed yet is held. Every letter's verdict
     is accumulated, and reported after `flush` by the call that reads the end of the input, which
     runs it over everything still borrowed before it writes (B44).

     @tparam Options The stream's options.
    */
    template <stream_options Options>
    class decoder {
    public:
        /** Whether the stream wipes its pending state: it is secret. */
        static constexpr bool wipes = Options.secret;

        /** The letters read. */
        using input_type = char;
        /** The bytes written. */
        using output_type = std::uint8_t;

        /** A decoder in `needs_input`; letters' stream has nothing of the format to keep. */
        explicit decoder(test::letters_t const& /*format*/) noexcept {}

        /** A copy of the state, borrowing what `other` borrows; a secret stream has none. */
        decoder(decoder const&) noexcept
            requires(!Options.secret)
        = default;
        /** A copy of the state, borrowing what `other` borrows; a secret stream has none. */
        decoder& operator=(decoder const&) noexcept
            requires(!Options.secret)
        = default;

        /** Takes `other`'s state and leaves `other` as `reset` does. */
        decoder(decoder&& other) noexcept
            : borrowed_(other.borrowed_),
              position_(other.position_),
              held_(other.held_),
              has_held_(other.has_held_),
              invalid_seen_(other.invalid_seen_),
              flushed_(other.flushed_),
              verdict_passed_(other.verdict_passed_),
              error_(other.error_) {
            other.reset();
        }

        /** Takes `other`'s state and leaves `other` as `reset` does. */
        decoder& operator=(decoder&& other) noexcept {
            if (this != &other) {
                borrowed_ = other.borrowed_;
                position_ = other.position_;
                held_ = other.held_;
                has_held_ = other.has_held_;
                invalid_seen_ = other.invalid_seen_;
                flushed_ = other.flushed_;
                verdict_passed_ = other.verdict_passed_;
                error_ = other.error_;
                other.reset();
            }
            return *this;
        }

        /** Wipes the held letter and the error mask of a secret stream. */
        ~decoder()
            requires wipes
        {
            wipe_held();
        }

        /** A public stream wipes nothing. */
        ~decoder() = default;

        /** Borrows all of `input` in `needs_input`; a lone letter is held at once. */
        result<step> send(std::span<char const> input) noexcept {
            if (failed()) {
                return error_;
            }
            if (state() != flow::needs_input) {
                return step{.count = 0, .flow = state()};
            }
            borrowed_ = input;
            position_ = 0;
            hold_lone_letter();
            return step{.count = input.size(), .flow = state()};
        }

        /**
         Writes a byte for each pair of letters, as `output` has room. After `flush`, the first call
         runs the verdict over what is still borrowed and returns its error, writing nothing.
        */
        result<step> receive(std::span<std::uint8_t> output) noexcept {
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
                char const low_letter = borrowed_[position_++];
                invalid_seen_ = invalid_seen_ || !is_letter(low_letter);
                output[written++] =
                    static_cast<std::uint8_t>((half_of(held_) << 4U) | half_of(low_letter));
                has_held_ = false;
            }
            hold_lone_letter();
            if (position_ == borrowed_.size()) {
                borrowed_ = {};
                position_ = 0;
            }
            return step{.count = written, .flow = state()};
        }

        /**
         Ends the input; with nothing borrowed, it runs the verdict, and reports its error, itself.
        */
        result<flow> flush() noexcept {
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
         Back to `needs_input`, nothing borrowed or held, the verdict and the error forgotten; the
         held letter and the error mask of a secret stream wiped.
        */
        void reset() noexcept {
            wipe_held();
            borrowed_ = {};
            position_ = 0;
            held_ = 0;
            has_held_ = false;
            invalid_seen_ = false;
            flushed_ = false;
            verdict_passed_ = false;
            error_.clear();
        }

    private:
        /** Wipes the held letter and the error mask, a byte each, when the stream is secret. */
        void wipe_held() noexcept {
            if constexpr (Options.secret) {
                secure::erase_secret(std::span<char, 1>{&held_, 1});
                secure::erase_secret(std::span<bool, 1>{&invalid_seen_, 1});
            }
        }

        /** Whether `letter` is one of `a` to `p`, read as an unsigned byte. */
        [[nodiscard]] static bool is_letter(char letter) noexcept {
            auto const letter_value = static_cast<std::uint8_t>(letter);
            return letter_value >= static_cast<std::uint8_t>('a') &&
                   letter_value <= static_cast<std::uint8_t>('p');
        }

        /** The half a letter stands for; any four bits for a character that is no letter. */
        [[nodiscard]] static unsigned half_of(char letter) noexcept {
            return static_cast<unsigned>(static_cast<std::uint8_t>(letter) -
                                         static_cast<std::uint8_t>('a')) &
                   15U;
        }

        /** Holds `letter`, the first of a pair, its verdict accumulated. */
        void take_held(char letter) noexcept {
            invalid_seen_ = invalid_seen_ || !is_letter(letter);
            held_ = letter;
            has_held_ = true;
        }

        /** Holds the last borrowed letter when it is alone, which frees the borrow. */
        void hold_lone_letter() noexcept {
            if (!has_held_ && borrowed_.size() - position_ == 1) {
                take_held(borrowed_[position_++]);
            }
        }

        /**
         The verdict over the whole input, what is still borrowed included: `invalid_character`,
         else `invalid_length` for a letter with no pair (the lowest value wins, B23).
        */
        [[nodiscard]] bool pass_verdict() noexcept {
            bool invalid = invalid_seen_;
            for (char const letter : borrowed_.subspan(position_)) {
                invalid = invalid || !is_letter(letter);
            }
            std::size_t const letter_count =
                (has_held_ ? std::size_t{1} : std::size_t{0}) + (borrowed_.size() - position_);
            if (invalid) {
                error_ = error::invalid_character;
            } else if (letter_count % 2 != 0) {
                error_ = error::invalid_length;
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

        /** The letters `send` accepted. */
        std::span<char const> borrowed_;
        /** The next borrowed letter to read. */
        std::size_t position_ = 0;
        /** The first letter of a pair whose second is not read yet. */
        char held_ = 0;
        /** Whether `held_` waits. */
        bool has_held_ = false;
        /** Whether a character that is no letter was read. */
        bool invalid_seen_ = false;
        /** Whether `flush` ended the input. */
        bool flushed_ = false;
        /** Whether the verdict over the whole input passed. */
        bool verdict_passed_ = false;
        /** The error every call returns until `reset`. */
        boost::system::error_code error_;
    };
};

/** The codec of holding_letters: whole_letters', which takes it as its base. */
template <>
struct codec<test::holding_letters_t> : codec<test::whole_letters_t> {};

/** The stream codec of holding_letters: letters', its decoder holding and giving its parts. */
template <>
struct stream_codec<test::holding_letters_t> {
    /** letters' encoder. */
    template <stream_options Options>
    class encoder : public stream_codec<test::letters_t>::encoder<Options> {
    public:
        /** letters' encoder. */
        explicit encoder(test::holding_letters_t const& /*format*/) noexcept
            : stream_codec<test::letters_t>::encoder<Options>(test::letters) {}
    };

    /** letters' decoder, which says that it holds `Options.capacity` letters. */
    template <stream_options Options>
    class decoder : public stream_codec<test::letters_t>::decoder<Options> {
    public:
        /** The decoder holds its input. */
        static constexpr bool holds = true;
        /** Its hold: the capacity, or 90 letters. */
        static constexpr std::size_t hold = Options.capacity == 0 ? 90 : Options.capacity;

        /** letters' decoder. */
        explicit decoder(test::holding_letters_t const& /*format*/) noexcept
            : stream_codec<test::letters_t>::decoder<Options>(test::letters) {}

        /** The human-readable part it read. */
        [[nodiscard]] std::string_view human_readable_part() const noexcept { return "hl"; }

        /** The label it read. */
        [[nodiscard]] std::string_view label() const noexcept { return "HOLDING"; }
    };
};

}  // namespace webcpp::codecs

namespace webcpp::codecs::test {

/** letters' text of `input`, by the one-shot form: the oracle of the tests that stream it. */
inline std::string letters_of(std::span<std::uint8_t const> input) {
    return codecs::encode(letters, input, tokens::return_string).value();
}

/** letters' text of the characters of `text`, read as bytes. */
inline std::string letters_of(std::string_view text) {
    return codecs::encode(letters, text, tokens::return_string).value();
}

/** The letters of the letters of `input`, made link by link: over's and a pipe's oracle. */
inline std::string letters_of_letters(std::span<std::uint8_t const> input) {
    return letters_of(std::string_view{letters_of(input)});
}

}  // namespace webcpp::codecs::test

#endif  // WEBCPP_CODECS_TEST_SUPPORT_LETTERS_HPP
