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
// random symbols), base64url's likewise with its alphabet, and base64's encode of a
// secure::secret<48> against its bytes (class 0 zeros, class 1 random). Each case is measured once
// more as its A/A control (<case>_aa), both classes the class 0 input, prepared by the same
// instructions. `--case <name>` measures one case alone. Each operation is secret, so that it holds
// secure's timing guard, which sets DIT where the CPU has it, as a program's secret operation
// does: on 64-bit ARM only DIT makes the instructions' time independent of their data (secure's
// dudect_test.cpp). The program is named dudect_formats, not dudect: the CI's judge reads every
// dudect_*.output (pre-flight F10). secure's dudect_test.cpp at 951401a is the model, and
// measure_with_control is its own, copied (pre-flight F27).

#include "dudect.hpp"

#include <webcpp/codecs.hpp>
#include <webcpp/codecs/base64.hpp>
#include <webcpp/codecs/hex.hpp>
#include <webcpp/secure/secret.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <initializer_list>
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

    static_cast<void>(byte_sink);
    static_cast<void>(character_sink);
    results.print();
    return test::verdict(results.passes());
}
