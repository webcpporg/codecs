// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// ctgrind_test.cpp with a planted leak, a source of its own so that b2 compiles it with its own
// define: the build the lane expects memcheck to fail, in its planted function (paths.hpp), run
// before every path. With WEBCPP_TEST_CODECS_PLANTED_HEX, a hex encode that indexes its digits by
// each secret nibble.
#include "ctgrind_test.cpp"  // NOLINT(bugprone-suspicious-include)
