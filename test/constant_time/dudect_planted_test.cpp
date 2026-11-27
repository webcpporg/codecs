// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The planted leak under dudect: a hex validation of 4096 characters that returns at the first
// character that is no hex digit, where hex's decode accumulates its verdict over the whole text;
// class 0 is invalid at its first character, class 1 valid, so that class 1 reads every character.
// The program passes only when dudect finds the leak, judged everywhere, on hosted runners too: it
// shows that the measurement, on the machine it ran on, finds a leak the lane's cases must not
// have. It is an early exit, as secure's and crypto's dudect_planted are, and not the table-indexed
// encode that memcheck and MemorySanitizer must report (paths.hpp's planted_hex): whether a load
// from a 16-byte table in one cache line takes a time that depends on its index is the processor's
// own (measured on an Apple M5 Max natively, 2026-11-26: |t| 372 over 4096 bytes, zeros against
// random), and this program must find its leak on every machine the lane runs on, the CI's x86-64
// runners among them. secure's dudect_planted_test.cpp at 951401a is the model (pre-flight F27).

#include "dudect.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>

namespace {

namespace test = webcpp::codecs::test;

constexpr std::size_t count = 200'000;

/**
 * The planted leak: whether every character is a hex digit, returning at the first that is not.
 * Each character is read through a volatile, so that the compiler keeps one read per character.
 */
template <std::size_t Size>
bool planted_hex_validation(std::array<char, Size> const& text) {
    for (std::size_t index = 0; index < Size; ++index) {
        char const character = static_cast<char const volatile&>(text[index]);
        bool const digit = (character >= '0' && character <= '9') ||
                           (character >= 'a' && character <= 'f') ||
                           (character >= 'A' && character <= 'F');
        if (!digit) {
            return false;
        }
    }
    return true;
}

}  // namespace

// NOLINTNEXTLINE(misc-const-correctness): main's arguments have the type the standard gives them
int main(int argc, char** argv) {
    auto const selection = test::select_case(argc, argv, {"planted_hex_validation"});
    if (!selection) {
        return 2;
    }
    if (!test::report_data_independent_timing()) {
        return 1;
    }
    test::report_machine();
    std::array<char, 4096> valid{};
    valid.fill('0');
    std::array<char, 4096> invalid = valid;
    invalid[0] = 'g';
    std::array<char, 4096> text{};
    bool volatile sink = false;  // keeps the validation from being optimised away
    // Class 0 validates a text invalid at its first character; class 1 the valid text.
    auto const planted = test::measure(
        20261011, count,
        [&](int which, auto&) {
            std::uint8_t volatile const chosen = which == 0 ? 0xFFU : 0x00U;
            unsigned const keep = chosen;
            unsigned const drop = keep ^ 0xFFU;
            for (std::size_t index = 0; index < text.size(); ++index) {
                auto const invalid_byte = static_cast<std::uint8_t>(invalid[index]);
                auto const valid_byte = static_cast<std::uint8_t>(valid[index]);
                text[index] = static_cast<char>((unsigned{invalid_byte} & keep) |
                                                (unsigned{valid_byte} & drop));
            }
        },
        [&] { sink = planted_hex_validation(text); });
    static_cast<void>(sink);
    test::report_case("planted_hex_validation", planted, true,
                      {{"valid", valid.data()}, {"text", text.data()}});
    std::printf("|t| early-exit hex validation %.2f (threshold 10)\n", test::printed(planted.t));
    bool const found = test::printed(planted.t) >= 10;
    std::printf("planted leak %s\n", found ? "found" : "not found");
    return found ? 0 : 1;
}
