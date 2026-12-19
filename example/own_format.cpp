// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// A format of a program's own, with no change to codecs: nibbles writes each byte as two letters
// `a` to `p`. The codec is the six functions every format has, the stream codec its stream
// transformers, the value codec converts a typed value, and is_secret and fixed_byte_storage
// mark a secret type of the program's own.

// tag::main[]
#include <webcpp/codecs.hpp>
#include <webcpp/secure/erase_secret.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <limits>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>

namespace codecs = webcpp::codecs;
namespace secure = webcpp::secure;

// ... format: shown in its own section of the page
// end::main[]
// tag::format[]
namespace {

// A format is a copyable type with a constant name. Its options, if any, are its members.
struct nibbles_t {
    static constexpr std::string_view name = "nibbles";
};

inline constexpr nibbles_t nibbles{};

// A format whose only job is to convert a typed value to bytes: it has no codec, so it has no
// transformer, and a value codec below gives it its values.
struct big_endian_t {
    static constexpr std::string_view name = "big_endian";
};

inline constexpr big_endian_t big_endian{};

// The values it converts.
struct temperature {
    std::uint16_t tenths;
};

}  // namespace

// end::format[]
// tag::main[]

namespace webcpp::codecs {

// ... codec: shown in its own section of the page
// end::main[]
// tag::codec[]
// The codec: one constant, two bounds, and four functions, each noexcept, over the span types the
// contract names. It declares its constant_time truthfully: nibbles branches on its data.
template <>
struct codec<nibbles_t> {
    // Whether encode and decode run in a time that does not depend on the data. Secret operations,
    // encoder() and decoder() read it; this program runs none of them, so the compiler's warning of
    // an unused constant is silenced.
    [[maybe_unused]] static constexpr bool constant_time = false;

    // A bound that holds for every option of the format; SIZE_MAX says "does not fit".
    static constexpr std::size_t max_encoded_size(std::size_t input_size) noexcept {
        // The parentheses around max keep <windows.h>'s macro max from expanding it.
        // NOLINTNEXTLINE(readability-redundant-parentheses): they stop <windows.h>'s macro max
        constexpr std::size_t largest = (std::numeric_limits<std::size_t>::max)();
        return input_size > largest / 2 ? largest : input_size * 2;
    }

    static constexpr std::size_t max_decoded_size(std::size_t text_size) noexcept {
        return text_size / 2;
    }

    // The exact size of the text of the bytes.
    static constexpr std::size_t encoded_size(nibbles_t const& /*format*/,
                                              std::span<std::uint8_t const> input) noexcept {
        return max_encoded_size(input.size());
    }

    // The exact size of the bytes of the text, the whole text checked: the lowest error wins.
    static result<std::size_t> decoded_size(nibbles_t const& /*format*/,
                                            std::string_view text) noexcept {
        for (char const character : text) {
            // Read as an unsigned byte first: char may be signed.
            auto const value = static_cast<std::uint8_t>(character);
            if (value < 'a' || value > 'p') {
                return error::invalid_character;
            }
        }
        if (text.size() % 2 != 0) {
            return error::invalid_length;
        }
        return text.size() / 2;
    }

    // Writes the text, or nothing and output_too_small.
    static result<std::size_t> encode(nibbles_t const& format, std::span<std::uint8_t const> input,
                                      std::span<char> output) noexcept {
        std::size_t const size = encoded_size(format, input);
        if (output.size() < size) {
            return error::output_too_small;
        }
        for (std::size_t index = 0; index < input.size(); ++index) {
            output[2 * index] = static_cast<char>('a' + (input[index] >> 4U));
            output[(2 * index) + 1] = static_cast<char>('a' + (input[index] & 15U));
        }
        return size;
    }

    // Writes the bytes after the whole text is found valid, or nothing.
    static result<std::size_t> decode(nibbles_t const& format, std::string_view text,
                                      std::span<std::uint8_t> output) noexcept {
        result<std::size_t> const size = decoded_size(format, text);
        if (!size) {
            return size;
        }
        // Read unchecked: the error was returned above.
        std::size_t const byte_count = size.unsafe_value();
        if (output.size() < byte_count) {
            return error::output_too_small;
        }
        for (std::size_t index = 0; index < byte_count; ++index) {
            auto const high = static_cast<unsigned>(text[2 * index] - 'a');
            auto const low = static_cast<unsigned>(text[(2 * index) + 1] - 'a');
            output[index] = static_cast<std::uint8_t>((high << 4U) | low);
        }
        return byte_count;
    }
};

// end::codec[]
// tag::main[]
// ... stream_codec: shown in its own section of the page
// end::main[]
// tag::stream_codec[]
// The stream codec: an encoder and a decoder, each a class template over the stream's options.
// Each keeps the protocol (it borrows what send accepts, writes into the caller's span, ends at
// flush, and is in reset's state when moved from), holds only the state it needs, and wipes it
// by secure::erase_secret when Options.secret says the stream is secret.
template <>
struct stream_codec<nibbles_t> {
    template <stream_options Options>
    class encoder {
    public:
        using input_type = std::uint8_t;
        using output_type = char;

        explicit encoder(nibbles_t const& /*format*/) noexcept {}

        encoder(encoder const&) = delete;
        encoder& operator=(encoder const&) = delete;

        encoder(encoder&& other) noexcept : state_(other.state_) { other.reset(); }

        encoder& operator=(encoder&& other) noexcept {
            if (this != &other) {
                state_ = other.state_;
                other.reset();
            }
            return *this;
        }

        ~encoder() { wipe(); }

        // Borrows all of the input in needs_input, and accepts nothing in another state.
        result<step> send(std::span<std::uint8_t const> input) noexcept {
            if (flow_state() != flow::needs_input) {
                return step{.count = 0, .flow = flow_state()};
            }
            state_.borrowed = input;
            state_.position = 0;
            return step{.count = input.size(), .flow = flow_state()};
        }

        // Writes two letters a borrowed byte; the low letter of a byte whose high letter filled
        // the span waits for the next receive.
        result<step> receive(std::span<char> output) noexcept {
            std::size_t written = 0;
            if (state_.has_pending && written < output.size()) {
                output[written++] = state_.pending;
                state_.has_pending = false;
            }
            while (state_.position < state_.borrowed.size() && written < output.size()) {
                std::uint8_t const byte = state_.borrowed[state_.position++];
                output[written++] = static_cast<char>('a' + (byte >> 4U));
                auto const low = static_cast<char>('a' + (byte & 15U));
                if (written < output.size()) {
                    output[written++] = low;
                } else {
                    state_.pending = low;
                    state_.has_pending = true;
                }
            }
            if (state_.position == state_.borrowed.size()) {
                state_.borrowed = {};
                state_.position = 0;
            }
            return step{.count = written, .flow = flow_state()};
        }

        // Ends the input; this format has no fault of the data to find in bytes.
        result<flow> flush() noexcept {
            state_.flushed = true;
            return flow_state();
        }

        void reset() noexcept {
            wipe();
            state_ = {};
        }

    private:
        // What the encoder holds: trivially copyable, so that one erase_secret wipes it all.
        struct state {
            std::span<std::uint8_t const> borrowed;
            std::size_t position = 0;
            char pending = 0;
            bool has_pending = false;
            bool flushed = false;
        };

        void wipe() noexcept {
            if constexpr (Options.secret) {
                secure::erase_secret(std::span<state, 1>{&state_, 1});
            }
        }

        [[nodiscard]] flow flow_state() const noexcept {
            if (state_.has_pending || state_.position < state_.borrowed.size()) {
                return flow::output_pending;
            }
            return state_.flushed ? flow::finished : flow::needs_input;
        }

        state state_;
    };

    template <stream_options Options>
    class decoder {
    public:
        using input_type = char;
        using output_type = std::uint8_t;

        explicit decoder(nibbles_t const& /*format*/) noexcept {}

        decoder(decoder const&) = delete;
        decoder& operator=(decoder const&) = delete;

        decoder(decoder&& other) noexcept : state_(other.state_) { other.reset(); }

        decoder& operator=(decoder&& other) noexcept {
            if (this != &other) {
                state_ = other.state_;
                other.reset();
            }
            return *this;
        }

        ~decoder() { wipe(); }

        // After an error every call returns it, until reset.
        result<step> send(std::span<char const> input) noexcept {
            if (state_.fault) {
                return *state_.fault;
            }
            if (flow_state() != flow::needs_input) {
                return step{.count = 0, .flow = flow_state()};
            }
            state_.borrowed = input;
            state_.position = 0;
            return step{.count = input.size(), .flow = flow_state()};
        }

        // Writes a byte a pair of letters. The first call after flush that reaches the end of the
        // input runs the verdict over everything still borrowed and, when it fails, returns the
        // error and writes nothing: the one-shot form's error.
        result<step> receive(std::span<std::uint8_t> output) noexcept {
            if (state_.fault) {
                return *state_.fault;
            }
            if (state_.flushed && !state_.verdict_passed) {
                if (auto const fault = pass_verdict()) {
                    return *fault;
                }
            }
            std::size_t written = 0;
            while (written < output.size() && state_.position < state_.borrowed.size()) {
                std::uint8_t const value = read(state_.borrowed[state_.position++]);
                if (!state_.has_held) {
                    state_.held = value;
                    state_.has_held = true;
                } else {
                    output[written++] =
                        static_cast<std::uint8_t>((unsigned{state_.held} << 4U) | value);
                    state_.has_held = false;
                }
            }
            if (state_.position == state_.borrowed.size()) {
                state_.borrowed = {};
                state_.position = 0;
            }
            return step{.count = written, .flow = flow_state()};
        }

        // With nothing borrowed, flush runs the verdict and reports its error itself.
        result<flow> flush() noexcept {
            if (state_.fault) {
                return *state_.fault;
            }
            if (!state_.flushed) {
                state_.flushed = true;
                if (state_.position == state_.borrowed.size()) {
                    if (auto const fault = pass_verdict()) {
                        return *fault;
                    }
                }
            }
            return flow_state();
        }

        void reset() noexcept {
            wipe();
            state_ = {};
        }

    private:
        struct state {
            std::span<char const> borrowed;
            std::size_t position = 0;
            std::uint8_t held = 0;
            bool has_held = false;
            bool invalid = false;
            bool flushed = false;
            bool verdict_passed = false;
            std::optional<error> fault;
        };

        void wipe() noexcept {
            if constexpr (Options.secret) {
                secure::erase_secret(std::span<state, 1>{&state_, 1});
            }
        }

        // The value of a letter; a letter outside `a` to `p` is remembered, not reported yet.
        std::uint8_t read(char letter) noexcept {
            auto const value = static_cast<std::uint8_t>(letter);
            if (value < 'a' || value > 'p') {
                state_.invalid = true;
                return 0;
            }
            return static_cast<std::uint8_t>(value - 'a');
        }

        // The whole input's verdict: the lowest error, as decoded_size gives it; none when valid.
        std::optional<error> pass_verdict() noexcept {
            std::size_t letters = state_.has_held ? 1 : 0;
            for (char const letter : state_.borrowed.subspan(state_.position)) {
                static_cast<void>(read(letter));
                ++letters;
            }
            if (state_.invalid) {
                state_.fault = error::invalid_character;
            } else if (letters % 2 != 0) {
                state_.fault = error::invalid_length;
            }
            state_.verdict_passed = !state_.fault;
            return state_.fault;
        }

        [[nodiscard]] flow flow_state() const noexcept {
            if (state_.position < state_.borrowed.size()) {
                return flow::output_pending;
            }
            return state_.flushed ? flow::finished : flow::needs_input;
        }

        state state_;
    };
};

// end::stream_codec[]
// tag::main[]
// ... value_codec: shown in its own section of the page
// end::main[]
// tag::value_codec[]
// The value codec: a library that owns a type converts it to the bytes or the text of a format.
// Its output is bytes, its encoding is two bytes at most (so that the default result is a
// bytes<2>, in place), and it converts both ways.
template <>
struct value_codec<big_endian_t, temperature> {
    static constexpr output_kind output = output_kind::bytes;
    static constexpr std::size_t max_encoded_size = 2;

    static constexpr std::size_t encoded_size(big_endian_t const& /*format*/,
                                              temperature const& /*value*/) noexcept {
        return 2;
    }

    static result<std::size_t> encode(big_endian_t const& /*format*/, temperature const& value,
                                      std::span<std::uint8_t> destination) noexcept {
        if (destination.size() < 2) {
            return error::output_too_small;
        }
        destination[0] = static_cast<std::uint8_t>(value.tenths >> 8U);
        destination[1] = static_cast<std::uint8_t>(value.tenths & 0xffU);
        return std::size_t{2};
    }

    static result<void> decode_into(big_endian_t const& /*format*/,
                                    std::span<std::uint8_t const> input,
                                    temperature& destination) noexcept {
        if (input.size() != 2) {
            return error::invalid_length;
        }
        destination.tenths = static_cast<std::uint16_t>((unsigned{input[0]} << 8U) | input[1]);
        return {};
    }

    static result<temperature> decode(big_endian_t const& format,
                                      std::span<std::uint8_t const> input) noexcept {
        temperature value{};
        if (auto const status = decode_into(format, input, value); !status) {
            return status.error();
        }
        return value;
    }
};

// end::value_codec[]
// tag::main[]

}  // namespace webcpp::codecs

// ... secret_type: shown in its own section of the page
// end::main[]
// tag::secret_type[]
namespace {

// A secret type of the program's own: it wipes itself, it states its size and it converts to the
// span of its bytes, so that it is a byte input of a known size.
class session_key {
public:
    session_key() = default;
    session_key(session_key const&) = delete;
    session_key& operator=(session_key const&) = delete;

    session_key(session_key&& other) noexcept : bytes_(other.bytes_) {
        secure::erase_secret(other.bytes_);
    }

    session_key& operator=(session_key&& other) noexcept {
        if (this != &other) {
            bytes_ = other.bytes_;
            secure::erase_secret(other.bytes_);
        }
        return *this;
    }

    ~session_key() { secure::erase_secret(bytes_); }

    static constexpr std::size_t size() noexcept { return 16; }

    // The conversion must be implicit: that is what makes the type a byte input of a known size.
    // NOLINTNEXTLINE(google-explicit-constructor,hicpp-explicit-conversions,misc-explicit-constructor)
    operator std::span<std::uint8_t const, 16>() const noexcept { return bytes_; }

    std::span<std::uint8_t, 16> writable() noexcept { return bytes_; }

private:
    std::array<std::uint8_t, 16> bytes_{};
};

}  // namespace

namespace webcpp::codecs {

// Every operation on a session_key is secret: the result is wiped, the timing guard is held.
template <>
struct is_secret<session_key> : std::true_type {};

// The target of a typed decode: exactly 16 bytes, written through writable().
template <>
struct fixed_byte_storage<session_key> {
    static constexpr std::size_t size = 16;

    static std::span<std::uint8_t, 16> writable(session_key& key) noexcept {
        return key.writable();
    }
};

}  // namespace webcpp::codecs

// end::secret_type[]
// tag::main[]

static_assert(codecs::format<nibbles_t>);
static_assert(codecs::stream_transformer<decltype(codecs::encoder(nibbles))>);
static_assert(codecs::stream_transformer<decltype(codecs::decoder(nibbles))>);

int main() {
    // The core's operations work with the format as with a format of the library's.
    std::array<std::uint8_t, 3> const bytes{0x01, 0x02, 0xff};
    auto const text = codecs::encode(nibbles, bytes);
    if (!text) {
        return 1;
    }
    std::cout << "encode: " << text->view() << '\n';
    auto const back = codecs::decode<std::array<std::uint8_t, 3>>(nibbles, text->view());
    if (!back) {
        return 1;
    }
    std::cout << "decode: " << back->size() << " bytes, the last is "
              << static_cast<unsigned>(back->back()) << '\n';

    // The value codec: a temperature as two bytes, in place; and over chains it with the format.
    auto const raw = codecs::encode(big_endian, temperature{215});
    if (!raw) {
        return 1;
    }
    auto const value = codecs::decode<temperature>(big_endian, *raw);
    if (!value) {
        return 1;
    }
    std::cout << "a temperature: " << raw->size() << " bytes -> " << value->tenths << " tenths\n";
    temperature reading{};
    if (!codecs::decode_into(big_endian, *raw, reading)) {
        return 1;
    }
    std::cout << "existing destination holds " << reading.tenths << " tenths\n";
    auto const chained = codecs::encode(codecs::over{nibbles, big_endian}, temperature{215});
    if (!chained) {
        return 1;
    }
    std::cout << "over: " << chained->view() << '\n';

    // A secret type of the program's own: the result is a secret text, wiped when it is destroyed.
    session_key key;
    for (std::size_t index = 0; index < session_key::size(); ++index) {
        key.writable()[index] = static_cast<std::uint8_t>(index + 1);
    }
    auto const secret_text = codecs::encode(nibbles, key);
    if (!secret_text) {
        return 1;
    }
    static_assert(
        std::is_same_v<std::remove_cvref_t<decltype(*secret_text)>, codecs::secret_text<32>>);
    std::cout << "session key: " << secret_text->view() << '\n';
    auto const key_back = codecs::decode<session_key>(nibbles, secret_text->view());
    std::cout << "typed decode of a secret type: " << (key_back ? "ok" : "failed") << '\n';

    // The stream: one character a receive, so that the low letter of a byte waits.
    auto encoder = codecs::encoder(nibbles);
    std::string streamed;
    if (!encoder.send(bytes)) {
        return 1;
    }
    std::array<char, 1> one{};
    for (;;) {
        auto const got = encoder.receive(one);
        if (!got) {
            return 1;
        }
        streamed.append(one.data(), got->count);
        if (got->flow != codecs::flow::output_pending) {
            break;
        }
    }
    std::cout << "stream, one character a receive: " << streamed << '\n';

    // A fault of the data is reported after flush, by the receive that reaches the end: nothing is
    // written by it, and what came before is for the caller to discard.
    auto decoder = codecs::decoder(nibbles);
    std::string_view const bad = "abxb";
    if (!decoder.send(std::span{bad.data(), bad.size()})) {
        return 1;
    }
    auto const flushed = decoder.flush();
    std::array<std::uint8_t, 8> out{};
    auto const refused = decoder.receive(out);
    std::cout << "flush: " << (flushed ? "no error yet" : "error")
              << ", receive: " << refused.error().message() << '\n';
}

// end::main[]
