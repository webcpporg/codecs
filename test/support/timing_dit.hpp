// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// Copied from webcpp::secure's test/support/timing_dit.hpp at 951401a (pre-flight F27, the
// design's O5), with its namespace webcpp::secure::test renamed webcpp::codecs::test and its
// include guard renamed; secure's names it calls are qualified with secure::, which its own
// namespace made unneeded, and with codecs' own dit_applies added, which its tests share. Nothing
// else differs. What follows is secure's comment.
//
// A test's control of the thread's DIT: force_dit sets or clears it, as a program can, so that a
// check starts from a known state. A test that defines the seam of webcpp::secure::timing_guard
// ("support/timing_seam.hpp") includes it before this header, which includes the guard's.

#ifndef WEBCPP_TEST_CODECS_SUPPORT_TIMING_DIT_HPP
#define WEBCPP_TEST_CODECS_SUPPORT_TIMING_DIT_HPP

#include <webcpp/secure/timing_guard.hpp>

namespace webcpp::codecs::test {

/**
 * Sets or clears DIT for this thread, as a program can; only where the CPU has DIT, since the
 * instruction traps on a CPU without it, and nothing where the guard does not act.
 *
 * @param set Whether to set DIT.
 */
inline void force_dit([[maybe_unused]] bool set) noexcept {
#ifdef WEBCPP_SECURE_TIMING_COVERED
    if (secure::cpu_has_dit()) {
        secure::detail::write_dit(set ? secure::detail::dit_bit : 0);
    }
#endif
}

/** Whether DIT reads set inside a guard here: the guard acts and the CPU has DIT. */
inline bool dit_applies() noexcept {
#ifdef WEBCPP_SECURE_TIMING_COVERED
    return secure::cpu_has_dit();
#else
    return false;
#endif
}

}  // namespace webcpp::codecs::test

#endif  // WEBCPP_TEST_CODECS_SUPPORT_TIMING_DIT_HPP
