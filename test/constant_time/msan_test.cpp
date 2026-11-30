// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// MemorySanitizer's poisoning: the input of every format's encode and decode, one-shot, in the
// buffer form, to a secret result and streamed in fixed chunks, is poisoned (paths.hpp, shared
// with ctgrind_test.cpp), and a branch or an index that depends on it ends the run with a report.
// A planted program (msan_planted_test.cpp) runs its planted leak first, which MemorySanitizer
// must report. secure's msan_test.cpp at 951401a is the model (pre-flight F27).
//
// MemorySanitizer approximates a subtraction's shadow by its operands' without the carry, so the
// constant-time reduction to one bit of a value whose low bits are poisoned can come out
// initialised (secure's and crypto's msan_test.cpp, measured with clang 18): the outputs are not
// checked poisoned here, and ctgrind_test.cpp checks them traced.

#include "paths.hpp"

#include <cstdio>

int main() {
    using checker = webcpp::codecs::test::memory_sanitizer;
    webcpp::codecs::test::run_planted<checker>();
    int const failures = webcpp::codecs::test::format_paths<checker>();
    std::printf("constant time under MemorySanitizer: %s\n", failures == 0 ? "ok" : "FAILED");
    return failures == 0 ? 0 : 1;
}
