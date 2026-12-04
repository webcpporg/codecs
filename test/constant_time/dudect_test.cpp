// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// dudect's statistics, natively, over every format's secret operations (each format's task adds
// its cases): hex's decode of 64 characters into a secure::secret<32> against its text (class 0
// every character '0', class 1 random hex digits of either case) and hex's encode of a
// secure::secret<32> against its bytes (class 0 zeros, class 1 random), and base64's decode of 64
// characters into a secure::secret<48> against its text (class 0 every character 'A', class 1
// random symbols), base64url's likewise with its alphabet, base64's encode of a
// secure::secret<48> against its bytes (class 0 zeros, class 1 random), and base64's decode of an
// invalid text of 64 characters, one-shot and through the secret stream, whose `=` lie where a
// class puts them (class 0 in the last group alone, class 1 also at the third and fourth places of
// the 15 groups before it, drawn at random), the verdict invalid_padding in both: only the input's
// length, the output's length and the result's success are public, so that where the `=` of an
// invalid text are is secret, and no time may depend on it; base32's and base32hex's decode of 64
// characters into a secure::secret<40> against its text (class 0 every character 'A' or '0', class
// 1 random symbols), base32's encode of a secure::secret<40> against its bytes (class 0 zeros,
// class 1 random), and base32's decode of an invalid text of 64 characters, one-shot and through
// the secret stream, whose `=` lie where a class puts them (class 0 in the last group alone, class
// 1 also at the third to eighth places of the 7 groups before it, drawn at random), the verdict
// invalid_padding in both; z-base-32's decode of 64 characters into a secure::secret<40> against
// its text (class 0 every character 'y', class 1 random symbols) and its encode of a
// secure::secret<40> (class 0 zeros, class 1 random); bech32's decode of the 61 characters
// of 32 bytes under "bc" into a secure::secret<32> (class 0 the text of zeros, class 1 the text of
// random bytes, both valid, encoded unmeasured by the constant-time conversion of a
// secure::secret<32>), the same text through the secret stream decoder,
// bech32's encode of a secure::secret<32> (class 0 zeros, class 1 random), and the decode of an
// invalid text whose one character outside the alphabet lies where a class puts it (class 0 the
// first of the data, class 1 anywhere in it), invalid_character in both; base58's secret decode of
// the 44 characters of 32 bytes into a secure::secret<32> (class 0 the text of 0xc0 then zeros,
// class 1 the text of random bytes whose two top bits are set, so that both texts are 44
// characters and decode to 32 bytes: the lengths, which are public, are equal), its secret encode
// of such a secure::secret<32>, and the secret decode of the 50 characters of such 32 bytes and the
// tests' checksum (test::base58_with_checksum), its checksum compared inside the guard; the
// armor's decode of the 117 characters of 48 bytes under "PUBLIC KEY" into a secure::secret<48>
// (class 0 the armor of zeros, class 1 of random bytes, encoded unmeasured: the structure, which
// is public, is the same), the same text through the secret stream decoder, its encode of a
// secure::secret<48> (class 0 zeros, class 1 random), and the decode of an invalid text whose one
// character that is no symbol lies where a class puts it (class 0 the first of the payload, class
// 1 anywhere in it), invalid_character in both. Each case
// is measured once
// more as its A/A control (<case>_aa), both classes the class 0 input, prepared by the same
// instructions. `--case <name>` measures one case alone. Each operation is secret, so that it holds
// secure's timing guard, which sets DIT where the CPU has it, as a program's secret operation
// does: on 64-bit ARM only DIT makes the instructions' time independent of their data (secure's
// dudect_test.cpp). The program is named dudect_formats, not dudect: the CI's judge reads every
// dudect_*.output (pre-flight F10). secure's dudect_test.cpp at 951401a is the model, and
// measure_with_control is its own, copied (pre-flight F27).

#include "dudect.hpp"

#include "../support/base58_checksum.hpp"

#include <webcpp/codecs.hpp>
#include <webcpp/codecs/armor.hpp>
#include <webcpp/codecs/base32.hpp>
#include <webcpp/codecs/base58.hpp>
#include <webcpp/codecs/base64.hpp>
#include <webcpp/codecs/bech32.hpp>
#include <webcpp/codecs/hex.hpp>
#include <webcpp/codecs/zbase32.hpp>
#include <webcpp/secure/secret.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <span>
#include <string>
#include <string_view>

namespace {

namespace codecs = webcpp::codecs;
namespace formats = webcpp::codecs::formats;
namespace secure = webcpp::secure;
namespace test = webcpp::codecs::test;

constexpr std::size_t count = 2'000'000;

/**
 * Measures a case and its A/A control, each when selected, with `prepare.template
 * operator()<Control>(which, generator)` setting up the class's input.
 * @param results Where each case measured is recorded.
 * @param selection The cases to measure.
 * @param name The case's name; its control's is `<name>_aa`.
 * @param prepare Sets up the class's input, unmeasured, for the case or its control.
 * @param run The operation measured.
 * @param buffers The buffers it measures.
 */
template <class Prepare, class Run>
void measure_with_control(test::case_results& results, test::case_selection const& selection,
                          char const* name, Prepare&& prepare, Run&& run,
                          std::initializer_list<test::address> buffers) {
    std::string const control = std::string(name) + "_aa";
    std::string const control_label = std::string(name) + " A/A";
    if (selection.runs(name)) {
        auto const measured = test::twice(
            count,
            [&](int which, auto& generator) {
                prepare.template operator()<false>(which, generator);
            },
            run);
        results.record(name, name, measured, true, buffers);
    }
    if (selection.runs(control.c_str())) {
        auto const measured = test::twice(
            count,
            [&](int which, auto& generator) {
                prepare.template operator()<true>(which, generator);
            },
            run);
        results.record(control.c_str(), control_label.c_str(), measured, true, buffers);
    }
}

/**
 * The hex digit of a drawn byte, with no branch and no table: its low nibble, a letter in upper
 * case when bit 4 is set; the byte 0 gives '0', the class 0 input.
 */
char hex_digit_of(std::uint8_t drawn) {
    unsigned const nibble = drawn & 15U;
    // All ones when the nibble is 10 or more: 9 - nibble wraps, its top bit set.
    unsigned const letter = 0U - ((9U - nibble) >> 31U);
    unsigned const upper = 0U - ((unsigned{drawn} >> 4U) & 1U);
    // From '0' + nibble to the letter: 39 to lower case, 7 to upper case.
    unsigned const to_letter = letter & (39U - (upper & 32U));
    return static_cast<char>(unsigned{'0'} + nibble + to_letter);
}

/**
 * The base64 symbol of a drawn byte, by the library's own arithmetic (the class's input is
 * prepared by the same instructions for both classes, unmeasured): its low six bits' symbol; the
 * byte 0 gives 'A', the class 0 input. `Url` chooses the alphabet.
 */
template <bool Url>
char base64_symbol_of(std::uint8_t drawn) {
    return static_cast<char>(
        codecs::detail::base64_arithmetic::symbol_of<Url>(static_cast<std::uint8_t>(drawn & 63U)));
}

/**
 * The base32 symbol of a drawn byte, by the library's own arithmetic (the class's input is
 * prepared by the same instructions for both classes, unmeasured): its low five bits' symbol; the
 * byte 0 gives 'A' (`0` for `Hex`), the class 0 input. `Hex` chooses the alphabet.
 */
template <bool Hex>
char base32_symbol_of(std::uint8_t drawn) {
    return static_cast<char>(
        codecs::detail::base32_arithmetic::symbol_of<Hex>(static_cast<std::uint8_t>(drawn & 31U)));
}

/**
 * The invalid text of the base32 padding layout cases from 64 drawn bytes, with no branch on a
 * drawn byte: every character 'A' but, at the third to eighth places of the 7 groups before the
 * last, a `=` where the drawn byte's low bit is set, and the last group "AA=AAAAA" (symbols after
 * a `=`). The bytes 0 give the class 0 text, whose `=` is the last group's alone. Every layout is
 * invalid_padding: no character is bad and the length is a multiple of 8.
 * @param draws The drawn bytes, one a character.
 * @param text The text written.
 */
void base32_padding_layout_of(std::array<std::uint8_t, 64> const& draws,
                              std::array<char, 64>& text) {
    constexpr std::size_t last_group = 56;
    for (std::size_t index = 0; index < last_group; ++index) {
        // A public place: the third to the eighth of a group take a drawn `=`.
        unsigned const place_mask = index % 8 >= 2 ? 1U : 0U;
        unsigned const padding_mask = 0U - (draws[index] & place_mask);
        text[index] =
            static_cast<char>(unsigned{'A'} ^ (padding_mask & (unsigned{'A'} ^ unsigned{'='})));
    }
    std::ranges::copy(std::string_view{"AA=AAAAA"}, text.begin() + last_group);
}

/**
 * The invalid text of the padding layout cases from 64 drawn bytes, with no branch on a drawn
 * byte: every character 'A' but, at the third and fourth places of the 15 groups before the last,
 * a `=` where the drawn byte's low bit is set, and the last group "AA=A" (a symbol after a `=`).
 * The bytes 0 give the class 0 text, whose `=` is the last group's alone. Every layout is
 * invalid_padding: no character is bad and the length is a multiple of 4.
 * @param draws The drawn bytes, one a character.
 * @param text The text written.
 */
void padding_layout_of(std::array<std::uint8_t, 64> const& draws, std::array<char, 64>& text) {
    constexpr std::size_t last_group = 60;
    for (std::size_t index = 0; index < last_group; ++index) {
        // A public place: the third and fourth of a group take a drawn `=`.
        unsigned const place_mask = index % 4 >= 2 ? 1U : 0U;
        unsigned const padding_mask = 0U - (draws[index] & place_mask);
        text[index] =
            static_cast<char>(unsigned{'A'} ^ (padding_mask & (unsigned{'A'} ^ unsigned{'='})));
    }
    std::ranges::copy(std::string_view{"AA=A"}, text.begin() + last_group);
}

/**
 * Measures base32's and base32hex's cases, each with its A/A control, when selected: the decode of
 * 64 characters (40 bytes) of each alphabet, the encode of 40 bytes, and the decode of an invalid
 * text whose `=` lie where a class puts them, one-shot and through the secret stream.
 * @param results Where each case measured is recorded.
 * @param selection The cases to measure.
 */
void measure_base32_cases(test::case_results& results, test::case_selection const& selection) {
    std::uint8_t volatile byte_sink = 0;  // keeps an operation from being optimised away
    char volatile character_sink = 0;
    std::array<std::uint8_t, 64> const zero_symbols{};
    std::array<std::uint8_t, 64> symbol_draws{};
    std::array<std::uint8_t, 64> layout_draws{};
    // base32 decode: 64 characters, every one 'A', against random symbols of the alphabet. The text
    // has no padding: its 64 characters are 40 bytes, a whole number of groups.
    std::array<char, 64> base32_symbols{};
    measure_with_control(
        results, selection, "base32_decode",
        [&]<bool Control>(int which, auto& generator) {
            test::choose<Control>(which, generator, zero_symbols, symbol_draws);
            std::ranges::transform(symbol_draws, base32_symbols.begin(), base32_symbol_of<false>);
        },
        [&] {
            auto const key = codecs::decode<secure::secret<40>>(
                formats::base32, std::string_view{base32_symbols.data(), base32_symbols.size()});
            byte_sink = key ? key->bytes()[0] : std::uint8_t{0};
        },
        {{"symbols", base32_symbols.data()}});

    // base32hex decode: the same text of the extended hex alphabet.
    std::array<char, 64> hex_symbols{};
    measure_with_control(
        results, selection, "base32hex_decode",
        [&]<bool Control>(int which, auto& generator) {
            test::choose<Control>(which, generator, zero_symbols, symbol_draws);
            std::ranges::transform(symbol_draws, hex_symbols.begin(), base32_symbol_of<true>);
        },
        [&] {
            auto const key = codecs::decode<secure::secret<40>>(
                formats::base32hex, std::string_view{hex_symbols.data(), hex_symbols.size()});
            byte_sink = key ? key->bytes()[0] : std::uint8_t{0};
        },
        {{"symbols", hex_symbols.data()}});

    // base32 encode: 40 zero bytes, against random bytes.
    std::array<std::uint8_t, 40> const zero_base32_bytes{};
    std::array<std::uint8_t, 40> drawn_base32_bytes{};
    secure::secret<40> base32_key;
    measure_with_control(
        results, selection, "base32_encode",
        [&]<bool Control>(int which, auto& generator) {
            test::choose<Control>(which, generator, zero_base32_bytes, drawn_base32_bytes);
            std::ranges::copy(drawn_base32_bytes, base32_key.writable().begin());
        },
        [&] {
            auto const encoded = codecs::encode(formats::base32, base32_key);
            character_sink = encoded ? encoded->data()[0] : '\0';
        },
        {{"key", base32_key.bytes().data()}});

    // base32 decode of an invalid text, one-shot: the `=` of the last group alone, against `=` at
    // the third to eighth places of the groups before it too, the verdict invalid_padding.
    std::array<char, 64> base32_layout_text{};
    measure_with_control(
        results, selection, "base32_padding_layout",
        [&]<bool Control>(int which, auto& generator) {
            test::choose<Control>(which, generator, zero_symbols, layout_draws);
            base32_padding_layout_of(layout_draws, base32_layout_text);
        },
        [&] {
            auto const key = codecs::decode<secure::secret<40>>(
                formats::base32,
                std::string_view{base32_layout_text.data(), base32_layout_text.size()});
            byte_sink = key ? key->bytes()[0] : static_cast<std::uint8_t>(key.error().value());
        },
        {{"text", base32_layout_text.data()}});

    // The same texts through the secret stream: sent whole, received into 40 bytes, flushed and
    // received again, which reports the verdict.
    std::array<std::uint8_t, 40> base32_streamed{};
    measure_with_control(
        results, selection, "base32_stream_padding_layout",
        [&]<bool Control>(int which, auto& generator) {
            test::choose<Control>(which, generator, zero_symbols, layout_draws);
            base32_padding_layout_of(layout_draws, base32_layout_text);
        },
        [&] {
            auto decoder = codecs::decoder(formats::base32, codecs::secret_operation);
            bool const sent = decoder.send(std::span<char const>{base32_layout_text}).has_value();
            bool const received = decoder.receive(std::span{base32_streamed}).has_value();
            auto const flushed = decoder.flush();
            auto const verdict = decoder.receive(std::span{base32_streamed});
            byte_sink = static_cast<std::uint8_t>(
                static_cast<unsigned>(sent) + static_cast<unsigned>(received) +
                static_cast<unsigned>(flushed.has_value()) + static_cast<unsigned>(!verdict));
        },
        {{"text", base32_layout_text.data()}});

    static_cast<void>(byte_sink);
    static_cast<void>(character_sink);
}

/**
 * The z-base-32 symbol of a drawn byte, by the library's own arithmetic (the class's input is
 * prepared by the same instructions for both classes, unmeasured): its low five bits' symbol; the
 * byte 0 gives 'y', the class 0 input.
 */
char zbase32_symbol_of(std::uint8_t drawn) {
    return static_cast<char>(
        codecs::detail::zbase32_alphabet::symbol_of(static_cast<std::uint8_t>(drawn & 31U)));
}

/**
 * Measures z-base-32's cases (the change zbase32), each with its A/A control, when selected: the
 * decode of 64 characters (40 bytes, a whole number of groups) into a secure::secret<40>, every one
 * 'y' against random symbols of the alphabet, and the encode of a secure::secret<40>, zeros against
 * random bytes. Its alphabet is read by masks over its 32 symbols, which no range of ASCII holds.
 * @param results Where each case measured is recorded.
 * @param selection The cases to measure.
 */
void measure_zbase32_cases(test::case_results& results, test::case_selection const& selection) {
    std::uint8_t volatile byte_sink = 0;  // keeps an operation from being optimised away
    char volatile character_sink = 0;
    std::array<std::uint8_t, 64> const zero_symbols{};
    std::array<std::uint8_t, 64> symbol_draws{};
    std::array<char, 64> symbols{};
    measure_with_control(
        results, selection, "zbase32_decode",
        [&]<bool Control>(int which, auto& generator) {
            test::choose<Control>(which, generator, zero_symbols, symbol_draws);
            std::ranges::transform(symbol_draws, symbols.begin(), zbase32_symbol_of);
        },
        [&] {
            auto const key = codecs::decode<secure::secret<40>>(
                formats::zbase32, std::string_view{symbols.data(), symbols.size()});
            byte_sink = key ? key->bytes()[0] : std::uint8_t{0};
        },
        {{"symbols", symbols.data()}});

    std::array<std::uint8_t, 40> const zero_bytes{};
    std::array<std::uint8_t, 40> drawn_bytes{};
    secure::secret<40> key;
    measure_with_control(
        results, selection, "zbase32_encode",
        [&]<bool Control>(int which, auto& generator) {
            test::choose<Control>(which, generator, zero_bytes, drawn_bytes);
            std::ranges::copy(drawn_bytes, key.writable().begin());
        },
        [&] {
            auto const encoded = codecs::encode(formats::zbase32, key);
            character_sink = encoded ? encoded->data()[0] : '\0';
        },
        {{"key", key.bytes().data()}});

    static_cast<void>(byte_sink);
    static_cast<void>(character_sink);
}

/**
 * base58's cases, its secret operations: 32 bytes, 0xc0 then zeros for class 0 and random for
 * class 1, their two top bits set in both by the same instructions, so that every text is of one
 * length (44 characters, 50 with the tests' checksum) and decodes to 32 bytes; each text encoded
 * unmeasured, by the constant-time conversion of a secure::secret<32>, which runs the same
 * instructions for both classes. The public conversion, Bitcoin Core's, exits its loops early by
 * the bytes' values, so that it left the two classes a different branch history before each
 * measurement, which the measured operation, with no branch on the text, then read: on the hosted
 * runners (an Intel Xeon 6975P-C, an AMD EPYC 9V45 and 9V74, 2026-12-03), base58's three cases
 * read |t| up to 108 with it and 1.3 to 4.0 with the constant-time conversion, three runs on each
 * of six runners; base58_checksum_decode had read 33 to 45 on webcpp's main (run 46916884991).
 */
void measure_base58_cases(test::case_results& results, test::case_selection const& selection) {
    std::uint8_t volatile byte_sink = 0;  // keeps an operation from being optimised away
    char volatile character_sink = 0;
    std::array<std::uint8_t, 32> fixed_bytes{};
    fixed_bytes[0] = 0xc0;
    std::array<std::uint8_t, 32> drawn_bytes{};
    secure::secret<32> encoded_key;
    std::array<char, 44> text{};
    std::array<char, 50> checksummed_text{};
    auto const prepare = [&]<bool Control>(int which, auto& generator) {
        test::choose<Control>(which, generator, fixed_bytes, drawn_bytes);
        drawn_bytes[0] = static_cast<std::uint8_t>(drawn_bytes[0] | 0xc0U);
        std::ranges::copy(drawn_bytes, encoded_key.writable().begin());
        static_cast<void>(codecs::encode(formats::base58, encoded_key, std::span{text}));
        static_cast<void>(
            codecs::encode(test::base58_with_checksum, encoded_key, std::span{checksummed_text}));
    };

    // base58 decode: the text of 0xc0 and zeros, against the text of random bytes.
    measure_with_control(results, selection, "base58_decode", prepare,
                         [&] {
                             auto const key = codecs::decode<secure::secret<32>>(
                                 formats::base58, std::string_view{text.data(), text.size()});
                             byte_sink = key ? key->bytes()[0] : std::uint8_t{0};
                         },
                         {{"text", text.data()}});

    // base58 encode: 0xc0 and zeros, against random bytes, from a secure::secret<32>.
    secure::secret<32> key;
    measure_with_control(
        results, selection, "base58_encode",
        [&]<bool Control>(int which, auto& generator) {
            prepare.template operator()<Control>(which, generator);
            std::ranges::copy(drawn_bytes, key.writable().begin());
        },
        [&] {
            auto const encoded = codecs::encode(formats::base58, key);
            character_sink = encoded ? encoded->data()[0] : '\0';
        },
        {{"key", key.bytes().data()}});

    // base58 decode with the tests' checksum: the same bytes and their checksum.
    measure_with_control(
        results, selection, "base58_checksum_decode", prepare,
        [&] {
            auto const decoded = codecs::decode<secure::secret<32>>(
                test::base58_with_checksum,
                std::string_view{checksummed_text.data(), checksummed_text.size()});
            byte_sink = decoded ? decoded->bytes()[0] : std::uint8_t{0};
        },
        {{"text", checksummed_text.data()}});
    static_cast<void>(byte_sink);
    static_cast<void>(character_sink);
}

/**
 * The armor's cases: its decode, its stream decode, its encode and the place of an invalid
 * character, each with its A/A control.
 */
void measure_armor_cases(test::case_results& results, test::case_selection const& selection) {
    std::uint8_t volatile byte_sink = 0;  // keeps an operation from being optimised away
    char volatile character_sink = 0;
    auto const label = formats::armor("PUBLIC KEY");
    std::array<std::uint8_t, 48> const zero_bytes{};
    std::array<std::uint8_t, 48> drawn_bytes{};
    std::array<char, 117> text{};
    auto const prepare = [&]<bool Control>(int which, auto& generator) {
        test::choose<Control>(which, generator, zero_bytes, drawn_bytes);
        static_cast<void>(codecs::encode(label, drawn_bytes, std::span{text}));
    };

    // armor decode: the armor of zeros, against the armor of random bytes.
    measure_with_control(results, selection, "armor_decode", prepare,
                         [&] {
                             auto const key = codecs::decode<secure::secret<48>>(
                                 label, std::string_view{text.data(), text.size()});
                             byte_sink = key ? key->bytes()[0] : std::uint8_t{0};
                         },
                         {{"text", text.data()}});

    // The same texts through the secret stream: sent whole, flushed, received into 48 bytes.
    std::array<std::uint8_t, 48> streamed{};
    measure_with_control(results, selection, "armor_stream_decode", prepare,
                         [&] {
                             auto decoder = codecs::decoder(label, codecs::secret_operation);
                             bool const sent =
                                 decoder.send(std::span<char const>{text}).has_value();
                             bool const received = decoder.receive(std::span{streamed}).has_value();
                             auto const flushed = decoder.flush();
                             auto const rest = decoder.receive(std::span{streamed}.subspan(16));
                             byte_sink = static_cast<std::uint8_t>(
                                 static_cast<unsigned>(sent) + static_cast<unsigned>(received) +
                                 static_cast<unsigned>(flushed.has_value()) +
                                 static_cast<unsigned>(rest.has_value()) + streamed[0]);
                         },
                         {{"text", text.data()}});

    // armor encode: 48 zero bytes, against random bytes, from a secure::secret<48>.
    secure::secret<48> key;
    measure_with_control(
        results, selection, "armor_encode",
        [&]<bool Control>(int which, auto& generator) {
            test::choose<Control>(which, generator, zero_bytes, drawn_bytes);
            std::ranges::copy(drawn_bytes, key.writable().begin());
        },
        [&] {
            auto const encoded = codecs::encode(label, key);
            character_sink = encoded ? encoded->data()[30] : '\0';
        },
        {{"key", key.bytes().data()}});

    // armor decode of an invalid text: the armor of zeros with one '*' among its 64 symbols, the
    // first for class 0, where the drawn byte says for class 1; invalid_character in both.
    std::array<std::uint8_t, 48> place_draws{};
    measure_with_control(
        results, selection, "armor_character_layout",
        [&]<bool Control>(int which, auto& generator) {
            test::choose<Control>(which, generator, zero_bytes, place_draws);
            static_cast<void>(codecs::encode(label, zero_bytes, std::span{text}));
            text[27 + (place_draws[0] % 64U)] = '*';
        },
        [&] {
            auto const decoded = codecs::decode<secure::secret<48>>(
                label, std::string_view{text.data(), text.size()});
            byte_sink =
                decoded ? decoded->bytes()[0] : static_cast<std::uint8_t>(decoded.error().value());
        },
        {{"text", text.data()}});
    static_cast<void>(byte_sink);
    static_cast<void>(character_sink);
}

}  // namespace

// NOLINTNEXTLINE(misc-const-correctness): main's arguments have the type the standard gives them
int main(int argc, char** argv) {
    auto const selection = test::select_case(argc, argv,
                                             {
                                                 "hex_decode",
                                                 "hex_decode_aa",
                                                 "hex_encode",
                                                 "hex_encode_aa",
                                                 "base64_decode",
                                                 "base64_decode_aa",
                                                 "base64url_decode",
                                                 "base64url_decode_aa",
                                                 "base64_encode",
                                                 "base64_encode_aa",
                                                 "base64_padding_layout",
                                                 "base64_padding_layout_aa",
                                                 "base64_stream_padding_layout",
                                                 "base64_stream_padding_layout_aa",
                                                 "base32_decode",
                                                 "base32_decode_aa",
                                                 "base32hex_decode",
                                                 "base32hex_decode_aa",
                                                 "base32_encode",
                                                 "base32_encode_aa",
                                                 "base32_padding_layout",
                                                 "base32_padding_layout_aa",
                                                 "base32_stream_padding_layout",
                                                 "base32_stream_padding_layout_aa",
                                                 "zbase32_decode",
                                                 "zbase32_decode_aa",
                                                 "zbase32_encode",
                                                 "zbase32_encode_aa",
                                                 "bech32_decode",
                                                 "bech32_decode_aa",
                                                 "bech32_stream_decode",
                                                 "bech32_stream_decode_aa",
                                                 "bech32_encode",
                                                 "bech32_encode_aa",
                                                 "bech32_character_layout",
                                                 "bech32_character_layout_aa",
                                                 "base58_decode",
                                                 "base58_decode_aa",
                                                 "base58_encode",
                                                 "base58_encode_aa",
                                                 "base58_checksum_decode",
                                                 "base58_checksum_decode_aa",
                                                 "armor_decode",
                                                 "armor_decode_aa",
                                                 "armor_stream_decode",
                                                 "armor_stream_decode_aa",
                                                 "armor_encode",
                                                 "armor_encode_aa",
                                                 "armor_character_layout",
                                                 "armor_character_layout_aa",
                                             });
    if (!selection) {
        return 2;
    }
    if (!test::report_data_independent_timing()) {
        return 1;
    }
    test::report_machine();
    test::case_results results;
    std::uint8_t volatile byte_sink = 0;  // keeps an operation from being optimised away
    char volatile character_sink = 0;

    // hex decode: 64 characters, every one '0', against random hex digits of either case.
    std::array<std::uint8_t, 64> const zero_draws{};
    std::array<std::uint8_t, 64> draws{};
    std::array<char, 64> text{};
    measure_with_control(
        results, *selection, "hex_decode",
        [&]<bool Control>(int which, auto& generator) {
            test::choose<Control>(which, generator, zero_draws, draws);
            std::ranges::transform(draws, text.begin(), hex_digit_of);
        },
        [&] {
            auto const key = codecs::decode<secure::secret<32>>(
                formats::hex, std::string_view{text.data(), text.size()});
            byte_sink = key ? key->bytes()[0] : std::uint8_t{0};
        },
        {{"text", text.data()}});

    // hex encode: 32 zero bytes, against random bytes.
    std::array<std::uint8_t, 32> const zero_bytes{};
    std::array<std::uint8_t, 32> drawn_bytes{};
    secure::secret<32> key;
    measure_with_control(
        results, *selection, "hex_encode",
        [&]<bool Control>(int which, auto& generator) {
            test::choose<Control>(which, generator, zero_bytes, drawn_bytes);
            std::ranges::copy(drawn_bytes, key.writable().begin());
        },
        [&] {
            auto const encoded = codecs::encode(formats::hex, key);
            character_sink = encoded ? encoded->data()[0] : '\0';
        },
        {{"key", key.bytes().data()}});

    // base64 decode: 64 characters, every one 'A', against random symbols of the alphabet. The text
    // has no padding: its 64 characters are 48 bytes, a whole number of groups.
    std::array<std::uint8_t, 64> const zero_symbols{};
    std::array<std::uint8_t, 64> symbol_draws{};
    std::array<char, 64> symbols{};
    measure_with_control(
        results, *selection, "base64_decode",
        [&]<bool Control>(int which, auto& generator) {
            test::choose<Control>(which, generator, zero_symbols, symbol_draws);
            std::ranges::transform(symbol_draws, symbols.begin(), base64_symbol_of<false>);
        },
        [&] {
            auto const key = codecs::decode<secure::secret<48>>(
                formats::base64, std::string_view{symbols.data(), symbols.size()});
            byte_sink = key ? key->bytes()[0] : std::uint8_t{0};
        },
        {{"symbols", symbols.data()}});

    // base64url decode: the same text of the URL alphabet, with the padding omitted.
    std::array<char, 64> url_symbols{};
    measure_with_control(
        results, *selection, "base64url_decode",
        [&]<bool Control>(int which, auto& generator) {
            test::choose<Control>(which, generator, zero_symbols, symbol_draws);
            std::ranges::transform(symbol_draws, url_symbols.begin(), base64_symbol_of<true>);
        },
        [&] {
            auto const key = codecs::decode<secure::secret<48>>(
                formats::base64url, std::string_view{url_symbols.data(), url_symbols.size()});
            byte_sink = key ? key->bytes()[0] : std::uint8_t{0};
        },
        {{"symbols", url_symbols.data()}});

    // base64 encode: 48 zero bytes, against random bytes.
    std::array<std::uint8_t, 48> const zero_key_bytes{};
    std::array<std::uint8_t, 48> drawn_key_bytes{};
    secure::secret<48> long_key;
    measure_with_control(
        results, *selection, "base64_encode",
        [&]<bool Control>(int which, auto& generator) {
            test::choose<Control>(which, generator, zero_key_bytes, drawn_key_bytes);
            std::ranges::copy(drawn_key_bytes, long_key.writable().begin());
        },
        [&] {
            auto const encoded = codecs::encode(formats::base64, long_key);
            character_sink = encoded ? encoded->data()[0] : '\0';
        },
        {{"key", long_key.bytes().data()}});

    // base64 decode of an invalid text, one-shot: the `=` of the last group alone, against `=` at
    // the third and fourth places of the groups before it too, the verdict invalid_padding.
    std::array<std::uint8_t, 64> layout_draws{};
    std::array<char, 64> layout_text{};
    measure_with_control(
        results, *selection, "base64_padding_layout",
        [&]<bool Control>(int which, auto& generator) {
            test::choose<Control>(which, generator, zero_symbols, layout_draws);
            padding_layout_of(layout_draws, layout_text);
        },
        [&] {
            auto const key = codecs::decode<secure::secret<48>>(
                formats::base64, std::string_view{layout_text.data(), layout_text.size()});
            byte_sink = key ? key->bytes()[0] : static_cast<std::uint8_t>(key.error().value());
        },
        {{"text", layout_text.data()}});

    // The same texts through the secret stream: sent whole, received into 48 bytes, flushed and
    // received again, which reports the verdict.
    std::array<std::uint8_t, 48> streamed{};
    measure_with_control(
        results, *selection, "base64_stream_padding_layout",
        [&]<bool Control>(int which, auto& generator) {
            test::choose<Control>(which, generator, zero_symbols, layout_draws);
            padding_layout_of(layout_draws, layout_text);
        },
        [&] {
            auto decoder = codecs::decoder(formats::base64, codecs::secret_operation);
            bool const sent = decoder.send(std::span<char const>{layout_text}).has_value();
            bool const received = decoder.receive(std::span{streamed}).has_value();
            auto const flushed = decoder.flush();
            auto const verdict = decoder.receive(std::span{streamed});
            byte_sink = static_cast<std::uint8_t>(
                static_cast<unsigned>(sent) + static_cast<unsigned>(received) +
                static_cast<unsigned>(flushed.has_value()) + static_cast<unsigned>(!verdict));
        },
        {{"text", layout_text.data()}});

    measure_base32_cases(results, *selection);
    measure_zbase32_cases(results, *selection);

    // bech32 decode: the text of 32 zero bytes under "bc", against the text of random bytes, each
    // encoded unmeasured: the same length, both valid. Each text is encoded by the constant-time
    // conversion of a secure::secret<32>, as base58's are. With the public conversion of the
    // public bytes, bech32_stream_decode read |t| over 10 on AMD EPYC 9V74 runners in 23 of 56
    // processes (up to 122; seven runners, eight processes each, 2026-12-03), and at least as often
    // with the stream decoder changed to write its data apart from its hold (54 of 56) or not to
    // wipe it (32 of 56): the decode is not where the classes differ. With this preparation it read
    // 1 to 4 in all 56. codecs#2's run had read 132 and 104 there.
    auto const bech32_part = formats::bech32("bc");
    std::array<char, 61> bech32_text{};
    secure::secret<32> bech32_key;
    auto const encode_bech32_text = [&](std::array<std::uint8_t, 32> const& bytes) {
        std::ranges::copy(bytes, bech32_key.writable().begin());
        static_cast<void>(codecs::encode(bech32_part, bech32_key, std::span{bech32_text}));
    };
    measure_with_control(
        results, *selection, "bech32_decode",
        [&]<bool Control>(int which, auto& generator) {
            test::choose<Control>(which, generator, zero_bytes, drawn_bytes);
            encode_bech32_text(drawn_bytes);
        },
        [&] {
            auto const decoded = codecs::decode<secure::secret<32>>(
                bech32_part, std::string_view{bech32_text.data(), bech32_text.size()});
            byte_sink = decoded ? decoded->bytes()[0] : std::uint8_t{0};
        },
        {{"text", bech32_text.data()}});

    // The same texts through the secret stream: sent whole, flushed, received into 32 bytes.
    std::array<std::uint8_t, 32> bech32_streamed{};
    measure_with_control(
        results, *selection, "bech32_stream_decode",
        [&]<bool Control>(int which, auto& generator) {
            test::choose<Control>(which, generator, zero_bytes, drawn_bytes);
            encode_bech32_text(drawn_bytes);
        },
        [&] {
            auto decoder = codecs::decoder(bech32_part, codecs::secret_operation);
            bool const sent = decoder.send(std::span<char const>{bech32_text}).has_value();
            auto const flushed = decoder.flush();
            auto const received = decoder.receive(std::span{bech32_streamed});
            byte_sink = static_cast<std::uint8_t>(
                static_cast<unsigned>(sent) + static_cast<unsigned>(flushed.has_value()) +
                static_cast<unsigned>(received.has_value()) + bech32_streamed[0]);
        },
        {{"text", bech32_text.data()}});

    // bech32 encode: 32 zero bytes, against random bytes.
    measure_with_control(
        results, *selection, "bech32_encode",
        [&]<bool Control>(int which, auto& generator) {
            test::choose<Control>(which, generator, zero_bytes, drawn_bytes);
            std::ranges::copy(drawn_bytes, key.writable().begin());
        },
        [&] {
            auto const encoded = codecs::encode(bech32_part, key);
            character_sink = encoded ? encoded->data()[3] : '\0';
        },
        {{"key", key.bytes().data()}});

    // bech32 decode of an invalid text: the text of zeros with one 'b' among its 52 characters of
    // data, the first for class 0, where the drawn byte says for class 1; invalid_character in
    // both.
    std::array<std::uint8_t, 32> place_draws{};
    measure_with_control(
        results, *selection, "bech32_character_layout",
        [&]<bool Control>(int which, auto& generator) {
            test::choose<Control>(which, generator, zero_bytes, place_draws);
            encode_bech32_text(zero_bytes);
            bech32_text[3 + (place_draws[0] % 52U)] = 'b';
        },
        [&] {
            auto const decoded = codecs::decode<secure::secret<32>>(
                bech32_part, std::string_view{bech32_text.data(), bech32_text.size()});
            byte_sink =
                decoded ? decoded->bytes()[0] : static_cast<std::uint8_t>(decoded.error().value());
        },
        {{"text", bech32_text.data()}});

    measure_base58_cases(results, *selection);
    measure_armor_cases(results, *selection);

    static_cast<void>(byte_sink);
    static_cast<void>(character_sink);
    results.print();
    return test::verdict(results.passes());
}
