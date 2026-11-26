// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The allocators of the tests' own, as the standard library's rules see them (owner decision 23):
//
// - throwing_allocator<T> throws std::bad_alloc on its fail_at-th allocation, counted across
//   every copy and rebinding of it (a shared counter), and succeeds on every other; it counts the
//   blocks given back and those of them that did not read zero; a standard container's own block
//   (support/bookkeeping.hpp) is not counted; it is not declared when exceptions are off.
// - non_propagating_allocator<T> never propagates (on copy assignment, move assignment and swap)
//   and compares equal only to a copy of itself, so that a container's move between two of them
//   copies the bytes.
// - wipe_checking_allocator<T> counts allocations and deallocations and records whether every
//   byte it was given back read zero at deallocate; a standard container's own block
//   (support/bookkeeping.hpp), which holds no byte of a value, is not counted.
//
// A move of throwing_allocator or wipe_checking_allocator is a copy: the source keeps the shared
// count and stays equal to what it was, as the allocator requirements ask. Both give out blocks
// that read zero, so that a byte that does not read zero when its block is given back was written
// and not wiped, on every target: an allocator that reuses memory (Emscripten's dlmalloc) would
// otherwise hand out bytes nobody wrote, past the elements a container holds.

#ifndef WEBCPP_CODECS_TEST_SUPPORT_ALLOCATORS_HPP
#define WEBCPP_CODECS_TEST_SUPPORT_ALLOCATORS_HPP

#include "bookkeeping.hpp"

#include <webcpp/codecs/config.hpp>

#include <algorithm>
#include <cstddef>
#include <cstring>
#include <memory>
#include <new>
#include <type_traits>

namespace webcpp::codecs::test {

/** Whether the `count` bytes at `block` all read zero. */
inline bool reads_zero(void const* block, std::size_t count) noexcept {
    auto const* const first_byte = static_cast<unsigned char const*>(block);
    return std::all_of(first_byte, first_byte + count,
                       [](unsigned char byte_value) { return byte_value == 0; });
}

/**
 A block of `count` elements from `std::allocator<T>`, every byte zero, raw storage in which no
 element is constructed yet.
*/
template <class T>
[[nodiscard]] T* allocate_zeroed(std::size_t count) {
    T* const block = std::allocator<T>{}.allocate(count);
    std::memset(static_cast<void*>(block), 0, count * sizeof(T));
    return block;
}

#ifndef WEBCPP_CODECS_NO_EXCEPTIONS

/** The count a throwing_allocator and its copies share. */
struct throwing_state {
    /** The allocation that throws, counted from 1; 0 for none. */
    std::size_t fail_at = 0;
    /** The allocations made so far. */
    std::size_t allocations = 0;
    /** The blocks given back. */
    std::size_t deallocations = 0;
    /** The blocks given back with a byte that did not read zero. */
    std::size_t unwiped_deallocations = 0;
};

/** An allocator that throws `std::bad_alloc` on its `fail_at`-th allocation. */
template <class T>
class throwing_allocator {
public:
    /** The element type. */
    using value_type = T;

    /**
     Constructs an allocator whose `fail_at`-th allocation, counted from 1, throws; 0 is none.
    */
    explicit throwing_allocator(std::size_t fail_at)
        : state_(std::make_shared<throwing_state>(throwing_state{.fail_at = fail_at})) {}

    /** A copy shares the count. */
    throwing_allocator(throwing_allocator const& other) noexcept = default;

    /**
     A move is a copy: the source keeps the shared count and stays equal to what it was, as the
     allocator requirements ask; the implicit move would leave it with none.
    */
    // NOLINTNEXTLINE(cert-oop11-cpp,performance-move-constructor-init): the copy is the intent
    throwing_allocator(throwing_allocator&& other) noexcept : state_(other.state_) {}

    /** A copy shares the count. */
    throwing_allocator& operator=(throwing_allocator const& other) noexcept = default;

    /** A move is a copy, as the move constructor's. */
    throwing_allocator& operator=(throwing_allocator&& other) noexcept {
        state_ = other.state_;
        return *this;
    }

    /** Leaves the count to the other copies. */
    ~throwing_allocator() = default;

    /** Constructs the allocator of another element type that shares this one's count. */
    template <class Other>
    // NOLINTNEXTLINE(google-explicit-constructor,hicpp-explicit-conversions,misc-explicit-constructor)
    throwing_allocator(throwing_allocator<Other> const& other) noexcept : state_(other.state()) {}

    /** Allocates `count` elements, every byte zero, or throws on the allocation that is to fail. */
    [[nodiscard]] T* allocate(std::size_t count) {
        // A standard container's own block (the MSVC STL's debug proxy) is neither counted nor
        // failed: it is allocated in noexcept constructors, where a throw ends the program.
        if (!is_bookkeeping(count * sizeof(T), alignof(T))) {
            ++state_->allocations;
            if (state_->allocations == state_->fail_at) {
                throw std::bad_alloc();
            }
        }
        return allocate_zeroed<T>(count);
    }

    /** Counts the block, and whether a byte of it was not zero, and returns it. */
    void deallocate(T* pointer, std::size_t count) noexcept {
        if (!is_bookkeeping(count * sizeof(T), alignof(T))) {
            ++state_->deallocations;
            if (!reads_zero(pointer, count * sizeof(T))) {
                ++state_->unwiped_deallocations;
            }
        }
        std::allocator<T>{}.deallocate(pointer, count);
    }

    /**
     Starts the count over for every copy: the `fail_at`-th allocation from now, counted from 1,
     throws. A container built before the call is not counted.
    */
    void arm(std::size_t fail_at) const noexcept {
        state_->allocations = 0;
        state_->fail_at = fail_at;
    }

    /** The allocations made through this allocator and its copies. */
    [[nodiscard]] std::size_t allocations() const noexcept { return state_->allocations; }

    /** The shared count. */
    [[nodiscard]] std::shared_ptr<throwing_state> const& state() const noexcept { return state_; }

    /** Equal when the count is shared. */
    template <class Other>
    [[nodiscard]] bool operator==(throwing_allocator<Other> const& other) const noexcept {
        return state_ == other.state();
    }

private:
    std::shared_ptr<throwing_state> state_;
};

#endif  // WEBCPP_CODECS_NO_EXCEPTIONS

/** An allocator that never propagates and is equal only to its own copies. */
template <class T>
class non_propagating_allocator {
public:
    /** The element type. */
    using value_type = T;
    /** The allocator stays with its container on a copy assignment. */
    using propagate_on_container_copy_assignment = std::false_type;
    /** The allocator stays with its container on a move assignment. */
    using propagate_on_container_move_assignment = std::false_type;
    /** The allocator stays with its container on a swap. */
    using propagate_on_container_swap = std::false_type;
    /** Two of them are not equal unless they are copies. */
    using is_always_equal = std::false_type;

    /** Constructs the allocator numbered `identity`; two with another number are unequal. */
    explicit non_propagating_allocator(int identity) noexcept : identity_(identity) {}

    /** Constructs the allocator of another element type with this one's number. */
    template <class Other>
    // NOLINTNEXTLINE(google-explicit-constructor,hicpp-explicit-conversions,misc-explicit-constructor)
    non_propagating_allocator(non_propagating_allocator<Other> const& other) noexcept
        : identity_(other.identity()) {}

    /** Allocates `count` elements. */
    [[nodiscard]] T* allocate(std::size_t count) { return std::allocator<T>{}.allocate(count); }

    /** Returns the elements. */
    void deallocate(T* pointer, std::size_t count) noexcept {
        std::allocator<T>{}.deallocate(pointer, count);
    }

    /** The number. */
    [[nodiscard]] int identity() const noexcept { return identity_; }

    /** Equal when the numbers are. */
    template <class Other>
    [[nodiscard]] bool operator==(non_propagating_allocator<Other> const& other) const noexcept {
        return identity_ == other.identity();
    }

private:
    int identity_;
};

/** What a wipe_checking_allocator and its copies count. */
struct wipe_state {
    /** The allocations. */
    std::size_t allocations = 0;
    /** The deallocations. */
    std::size_t deallocations = 0;
    /** The deallocations whose every byte read zero. */
    std::size_t wiped_deallocations = 0;
};

/** An allocator that records whether each block was all zero when it was given back. */
template <class T>
class wipe_checking_allocator {
public:
    /** The element type. */
    using value_type = T;

    /** Constructs an allocator with a count of its own. */
    wipe_checking_allocator() : state_(std::make_shared<wipe_state>()) {}

    /** A copy shares the count. */
    wipe_checking_allocator(wipe_checking_allocator const& other) noexcept = default;

    /**
     A move is a copy: the source keeps the shared count and stays equal to what it was, as the
     allocator requirements ask; the implicit move would leave it with none.
    */
    // NOLINTNEXTLINE(cert-oop11-cpp,performance-move-constructor-init): the copy is the intent
    wipe_checking_allocator(wipe_checking_allocator&& other) noexcept : state_(other.state_) {}

    /** A copy shares the count. */
    wipe_checking_allocator& operator=(wipe_checking_allocator const& other) noexcept = default;

    /** A move is a copy, as the move constructor's. */
    wipe_checking_allocator& operator=(wipe_checking_allocator&& other) noexcept {
        state_ = other.state_;
        return *this;
    }

    /** Leaves the count to the other copies. */
    ~wipe_checking_allocator() = default;

    /** Constructs the allocator of another element type that shares this one's count. */
    template <class Other>
    // NOLINTNEXTLINE(google-explicit-constructor,hicpp-explicit-conversions,misc-explicit-constructor)
    wipe_checking_allocator(wipe_checking_allocator<Other> const& other) noexcept
        : state_(other.state()) {}

    /** Allocates `count` elements, every byte zero. */
    [[nodiscard]] T* allocate(std::size_t count) {
        if (!is_bookkeeping(count * sizeof(T), alignof(T))) {
            ++state_->allocations;
        }
        return allocate_zeroed<T>(count);
    }

    /** Counts the block, whether it is all zero, and returns it. */
    void deallocate(T* pointer, std::size_t count) noexcept {
        if (!is_bookkeeping(count * sizeof(T), alignof(T))) {
            ++state_->deallocations;
            if (reads_zero(pointer, count * sizeof(T))) {
                ++state_->wiped_deallocations;
            }
        }
        std::allocator<T>{}.deallocate(pointer, count);
    }

    /** The shared count. */
    [[nodiscard]] std::shared_ptr<wipe_state> const& state() const noexcept { return state_; }

    /** Equal when the count is shared. */
    template <class Other>
    [[nodiscard]] bool operator==(wipe_checking_allocator<Other> const& other) const noexcept {
        return state_ == other.state();
    }

private:
    std::shared_ptr<wipe_state> state_;
};

}  // namespace webcpp::codecs::test

#endif  // WEBCPP_CODECS_TEST_SUPPORT_ALLOCATORS_HPP
