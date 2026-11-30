// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The wipe's test seam of webcpp::secure, recorded (secure's wipe_record_test, in a header of
// codecs' tests): a program built with WEBCPP_SECURE_TEST_WIPE_RECORD (its Jamfile line) includes
// this header first, in one translation unit only, since it defines the seam's function. Every
// wipe of secure::erase_secret and of secure::secret<N> then reports here, once its bytes are
// zero: where, how many bytes, and whether they read zero when it was reported.

#ifndef WEBCPP_CODECS_TEST_SUPPORT_WIPE_RECORDER_HPP
#define WEBCPP_CODECS_TEST_SUPPORT_WIPE_RECORDER_HPP

#ifndef WEBCPP_SECURE_TEST_WIPE_RECORD
#error "the program is built with WEBCPP_SECURE_TEST_WIPE_RECORD (test/Jamfile)"
#endif

#include <webcpp/secure/detail/wipe.hpp>

#include <array>
#include <cstddef>
#include <functional>
#include <optional>

namespace webcpp::codecs::test {

/** One wipe. */
struct wipe_entry {
    /** The first byte wiped, or null for none. */
    void const* address = nullptr;
    /** How many bytes. */
    std::size_t size = 0;
    /** Whether every byte read zero when the wipe was reported. */
    bool zero = false;
};

/** The first 64 wipes since @ref clear_wipes was last called, and how many there were. */
struct wipe_log {
    /** The wipes, in order. */
    std::array<wipe_entry, 64> entries{};
    /** How many were reported, also past the entries kept. */
    std::size_t count = 0;
};

/** The seam's record, which secure's wipe reaches through the function below. */
// NOLINTNEXTLINE(cppcoreguidelines-avoid-non-const-global-variables): the seam's record
inline wipe_log wipes;

/** Forgets the wipes reported so far. */
inline void clear_wipes() noexcept {
    wipes = wipe_log{};
}

/** Whether a wipe of `size` bytes at `address`, all zero, was reported. */
inline bool wiped(void const* address, std::size_t size) noexcept {
    for (std::size_t index = 0; index < wipes.count && index < wipes.entries.size(); ++index) {
        wipe_entry const& entry = wipes.entries[index];
        if (entry.address == address && entry.size == size && entry.zero) {
            return true;
        }
    }
    return false;
}

/** The wipes of `size` bytes, every byte zero when reported, wherever they were. */
inline std::size_t wipes_of_size(std::size_t size) noexcept {
    std::size_t found = 0;
    for (std::size_t index = 0; index < wipes.count && index < wipes.entries.size(); ++index) {
        wipe_entry const& entry = wipes.entries[index];
        if (entry.size == size && entry.zero) {
            ++found;
        }
    }
    return found;
}

/** Whether a wipe of `size` bytes, all zero, was reported somewhere other than `kept`. */
inline bool wiped_elsewhere(void const* kept, std::size_t size) noexcept {
    for (std::size_t index = 0; index < wipes.count && index < wipes.entries.size(); ++index) {
        wipe_entry const& entry = wipes.entries[index];
        if (entry.address != kept && entry.size == size && entry.zero) {
            return true;
        }
    }
    return false;
}

/** Whether a wipe of `size` bytes, all zero, was reported, wherever it was. */
inline bool wiped_of_size(std::size_t size) noexcept {
    return wipes_of_size(size) != 0;
}

/**
 The wipes of `size` bytes, every byte zero when reported, whose first byte is inside the
 `object_size` bytes at `object`: an object's own storage, alive or destroyed.
*/
inline std::size_t wipes_inside(void const* object, std::size_t object_size, std::size_t size) {
    auto const* const first = static_cast<unsigned char const*>(object);
    auto const* const end = first + object_size;
    std::less<> const before;
    std::size_t found = 0;
    for (std::size_t index = 0; index < wipes.count && index < wipes.entries.size(); ++index) {
        wipe_entry const& entry = wipes.entries[index];
        if (entry.size == size && entry.zero && !before(entry.address, first) &&
            before(entry.address, end)) {
            ++found;
        }
    }
    return found;
}

/** The wipes of `size` bytes inside `object`, as @ref wipes_inside counts them. */
template <class T>
std::size_t wipes_in(T const& object, std::size_t size) {
    return wipes_inside(&object, sizeof(T), size);
}

/** The wipes of `size` bytes inside `held` at its destruction, which it is reset to. */
template <class T>
std::size_t wipes_at_destruction(std::optional<T>& held, std::size_t size) {
    void const* const object = &*held;
    clear_wipes();
    held.reset();
    return wipes_inside(object, sizeof(T), size);
}

}  // namespace webcpp::codecs::test

// The seam's one definition, in a header that one translation unit of a program includes.
// NOLINTNEXTLINE(misc-definitions-in-headers)
void webcpp::secure::test::wipe_record(void const* wiped_data, std::size_t byte_count) noexcept {
    bool all_zero = true;
    auto const* const wiped_bytes = static_cast<unsigned char const*>(wiped_data);
    for (std::size_t index = 0; index < byte_count; ++index) {
        all_zero = all_zero && wiped_bytes[index] == 0;
    }
    codecs::test::wipe_log& log = codecs::test::wipes;
    if (log.count < log.entries.size()) {
        log.entries[log.count] =
            codecs::test::wipe_entry{.address = wiped_data, .size = byte_count, .zero = all_zero};
    }
    ++log.count;
}

#endif  // WEBCPP_CODECS_TEST_SUPPORT_WIPE_RECORDER_HPP
