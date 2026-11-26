// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The errors of webcpp::codecs: eight fixed values, one category, eight
// distinct messages and the unknown text for a value that is none of them.

#include <webcpp/codecs.hpp>

#include <boost/system/error_code.hpp>

#include <array>
#include <cstdlib>
#include <iostream>
#include <set>
#include <string>
#include <string_view>

namespace {}  // namespace

int main() {
    int failures = 0;
    auto const check = [&failures](bool condition, char const* what) {
        if (!condition) {
            std::cerr << "FAILED: " << what << '\n';
            ++failures;
        }
    };
    namespace codecs = webcpp::codecs;
    constexpr std::array<codecs::error, 8> all{
        codecs::error::invalid_character, codecs::error::invalid_length,
        codecs::error::invalid_padding,   codecs::error::checksum_mismatch,
        codecs::error::invalid_prefix,    codecs::error::mixed_case,
        codecs::error::output_too_small,  codecs::error::input_too_long,
    };
    std::set<std::string> messages;
    int expected = 1;
    for (codecs::error const value : all) {
        auto const code = make_error_code(value);
        check(code.value() == static_cast<int>(value), "the code's value is the enumerator's");
        check(static_cast<int>(value) == expected, "the values are 1 to 8 in order");
        ++expected;
        check(code.category() == codecs::category(), "the code is of the codecs category");
        check(!code.message().empty(), "every message is not empty");
        messages.insert(code.message());
    }
    check(messages.size() == 8, "the eight messages are distinct");
    check(codecs::category().name() == std::string_view{"webcpp.codecs"},
          "the category is named webcpp.codecs");
    check(codecs::category().message(9) == "unknown webcpp.codecs error",
          "a value that is no error has the unknown text");
    check(codecs::category().message(0) == "unknown webcpp.codecs error",
          "zero is no error either");
    check(boost::system::error_code{codecs::error::mixed_case} == codecs::error::mixed_case,
          "an error converts to an equal error code");
    auto const& first = codecs::category();
    auto const& second = codecs::category();
    check(&first == &second, "the category is one object");
    // The exact texts the contract fixes.
    check(make_error_code(codecs::error::invalid_character).message() ==
              "a character is outside the format's alphabet",
          "invalid_character's message");
    check(make_error_code(codecs::error::input_too_long).message() ==
              "the input is longer than the format or the buffer allows",
          "input_too_long's message");
    // A message cut to a small buffer is still terminated.
    std::array<char, 4> small{};
    auto const* const whole = codecs::category().message(4, small.data(), small.size());
    check(std::string_view{small.data()} == "the" &&
              std::string_view{whole} == "the checksum does not match",
          "a message is cut to the buffer");
    codecs::result<int> const fine = 3;
    check(fine.has_value() && *fine == 3, "result carries a value");
    return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
