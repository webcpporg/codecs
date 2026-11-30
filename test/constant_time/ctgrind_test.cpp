// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// Under Valgrind's memcheck, the input of every format's encode and decode, one-shot, in the
// buffer form, to a secret result and streamed in fixed chunks, is marked undefined (paths.hpp,
// shared with msan_test.cpp): a branch or a memory index that depends on it is an error, and the
// run fails (valgrind.mjs's --error-exitcode). memcheck follows a subtraction's carry, so each
// output is also checked to be undefined until it is marked public: the mark reaches it, so the
// path is traced. A planted program (ctgrind_planted_test.cpp) runs its planted leak first, which
// memcheck must report. secure's ctgrind_test.cpp at 951401a is the model (pre-flight F27).

#include "paths.hpp"

#include <cstdio>

int main() {
    using checker = webcpp::codecs::test::memcheck;
    webcpp::codecs::test::run_planted<checker>();
    int const failures = webcpp::codecs::test::format_paths<checker>();
    std::printf("constant time under memcheck: %s\n", failures == 0 ? "ok" : "FAILED");
    return failures == 0 ? 0 : 1;
}
