// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// recording_resource, a memory resource of the tests' own for the allocator tests: every
// allocation of a container made over it lands in a buffer of 64 KiB (a monotonic buffer resource
// over it, which refuses what does not fit), and the resource counts and records each allocation's
// size and pointer, so that a test sees which allocations went through the allocator it gave. The
// records are in place: the resource allocates nothing through the global operator new once built,
// which a test that counts the global allocations relies on. A standard container's own block
// (support/bookkeeping.hpp, which the MSVC STL's debug containers allocate through their
// allocator) is not counted, recorded or owned-checked as one of an operation: it is no state of
// what a test measures; all_allocation_count() counts every block.

#ifndef WEBCPP_CODECS_TEST_SUPPORT_ARENA_HPP
#define WEBCPP_CODECS_TEST_SUPPORT_ARENA_HPP

#include "bookkeeping.hpp"

#include <array>
#include <cstddef>
#include <memory_resource>
#include <vector>

namespace webcpp::codecs::test {

/** A memory resource that records every allocation made through it. */
class recording_resource : public std::pmr::memory_resource {
public:
    /** The size of the buffer the allocations come from. */
    static constexpr std::size_t buffer_size = std::size_t{64} * 1024;
    /** The most allocations recorded; the count goes on past it. */
    static constexpr std::size_t most_records = 64;

    /** One allocation: its size and the pointer it returned. */
    struct record {
        /** The bytes asked for. */
        std::size_t size;
        /** What the resource returned. */
        void* pointer;
    };

    /**
     Constructs a resource over a buffer of its own. The buffer is on the heap, so that the
     resource is small on a stack; it is allocated here, not by an operation under test.
    */
    recording_resource()
        : buffer_(buffer_size),
          upstream_(buffer_.data(), buffer_.size(), std::pmr::null_memory_resource()) {
        static_cast<void>(bookkeeping());  // measured here, not inside a test's window
    }

    /** Every allocation made through this resource, a container's own block included. */
    [[nodiscard]] std::size_t all_allocation_count() const noexcept { return all_count_; }

    /** The allocations made through this resource so far, a container's own block left out. */
    [[nodiscard]] std::size_t allocation_count() const noexcept { return allocation_count_; }

    /** The deallocations made through this resource so far. */
    [[nodiscard]] std::size_t deallocation_count() const noexcept { return deallocation_count_; }

    /** The `index`th allocation, for an index below `allocation_count()` and `most_records`. */
    [[nodiscard]] record const& allocation(std::size_t index) const noexcept {
        return records_[index];
    }

    /** Whether `pointer` is inside the buffer: made by this resource, not by another one. */
    [[nodiscard]] bool owns(void const* pointer) const noexcept {
        auto const* const first_byte = buffer_.data();
        auto const* const byte_pointer = static_cast<std::byte const*>(pointer);
        return byte_pointer >= first_byte && byte_pointer < first_byte + buffer_size;
    }

private:
    void* do_allocate(std::size_t size, std::size_t alignment) override {
        void* const pointer = upstream_.allocate(size, alignment);
        ++all_count_;
        if (is_bookkeeping(size, alignment)) {
            return pointer;
        }
        if (allocation_count_ < most_records) {
            records_[allocation_count_] = record{.size = size, .pointer = pointer};
        }
        ++allocation_count_;
        return pointer;
    }

    void do_deallocate(void* pointer, std::size_t size, std::size_t alignment) override {
        if (!is_bookkeeping(size, alignment)) {
            ++deallocation_count_;
        }
        upstream_.deallocate(pointer, size, alignment);
    }

    [[nodiscard]] bool do_is_equal(std::pmr::memory_resource const& other) const noexcept override {
        return this == &other;
    }

    std::vector<std::byte> buffer_;
    std::pmr::monotonic_buffer_resource upstream_;
    std::array<record, most_records> records_{};
    std::size_t all_count_ = 0;
    std::size_t allocation_count_ = 0;
    std::size_t deallocation_count_ = 0;
};

}  // namespace webcpp::codecs::test

#endif  // WEBCPP_CODECS_TEST_SUPPORT_ARENA_HPP
