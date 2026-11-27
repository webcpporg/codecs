// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The fuzz target of over (D11, D15): every input is a text decoded in over{formats::hex,
// formats::hex}, through the buffer form with no heap and through its stream, a pipe of the two
// hex decoders, split where the input's bytes choose, which give the same bytes or the same error,
// the outer link's first; what decodes encodes to a text that decodes to the same bytes. Its text
// is not compared: the inner link takes upper case, which the chain never writes (pre-flight F8).
// A text's intermediate has no bound known at compile time, so over makes it with the chain's
// allocator (finding F17): here one over a buffer of the target's own, so that the global heap
// sees nothing, as the spec asks of the buffer form, and a use of another allocator would show.

#include "target.hpp"

#include <webcpp/codecs/hex.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <memory_resource>
#include <span>

namespace {

/**
 The longest text the target reads; a longer input is passed over. libFuzzer's inputs are 4096
 bytes at most unless its corpus holds a longer one, and the replay's are shorter.
*/
constexpr std::size_t longest_text = 16384;

/**
 The bytes of the intermediates of one input: each decode of a text and each encode of its bytes
 makes one of half the text's size at most, in its exact size and in its conversion, and the
 resource never reuses a block.
*/
constexpr std::size_t arena_size = 8 * longest_text;

}  // namespace

// NOLINTNEXTLINE(readability-identifier-naming): libFuzzer's name for the target
extern "C" int LLVMFuzzerTestOneInput(std::uint8_t const* data, std::size_t size) {
    namespace codecs = webcpp::codecs;
    if (size > longest_text) {
        return 0;
    }
    // In static storage, not on a stack (WebAssembly's is small), and used by one input at a time.
    alignas(std::max_align_t) static std::array<std::byte, arena_size> arena{};
    std::pmr::monotonic_buffer_resource resource{arena.data(), arena.size(),
                                                 std::pmr::null_memory_resource()};
    codecs::over const chain{codecs::formats::hex, codecs::formats::hex,
                             std::pmr::polymorphic_allocator<std::uint8_t>{&resource}};
    codecs::test::check_decoder(chain, std::span{data, size}, codecs::test::round_trip::same_bytes);
    return 0;
}
