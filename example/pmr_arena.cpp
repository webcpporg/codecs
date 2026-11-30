// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// Allocators: a memory resource of the program's own, on the stack, serves every allocation an
// operation makes. A token with an allocator gives a std::pmr::string, a secret operation gives
// the secret heap type over the same allocator, and an allocator that cannot give the memory
// throws, which reaches the caller unchanged: the library throws nothing of its own.

// tag::example[]
#include <webcpp/codecs.hpp>
#include <webcpp/codecs/hex.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <memory_resource>
#include <new>
#include <numeric>
#include <span>
#include <string>
#include <type_traits>
#include <vector>

namespace codecs = webcpp::codecs;
namespace formats = webcpp::codecs::formats;
namespace tokens = webcpp::codecs::tokens;

int main() {
    // 1 KiB on the stack, and no other memory behind it: past it, the resource throws.
    std::array<std::byte, 1024> storage{};
    std::pmr::monotonic_buffer_resource arena{storage.data(), storage.size(),
                                              std::pmr::null_memory_resource()};
    std::pmr::polymorphic_allocator<char> const allocator{&arena};

    std::vector<std::uint8_t> input(100);
    std::iota(input.begin(), input.end(), std::uint8_t{0});

    // return_string with an allocator gives a std::string over it; the heap is not touched.
    auto const text = codecs::encode(formats::hex, input, tokens::return_string(allocator));
    static_assert(std::is_same_v<std::remove_cvref_t<decltype(*text)>, std::pmr::string>);
    if (!text) {
        return 1;
    }
    std::cout << "pmr::string: " << text->size() << " characters, from the arena: "
              << (text->get_allocator().resource() == &arena ? "yes" : "no") << '\n';

    // A secret operation gives the secret heap type over the allocator: moved, never copied, and
    // wiped before its memory goes back.
    auto const secret = codecs::encode(formats::hex, input, tokens::secret(allocator));
    static_assert(
        std::is_same_v<std::remove_cvref_t<decltype(*secret)>, codecs::pmr::secret_string>);
    if (!secret) {
        return 1;
    }
    std::cout << "codecs::pmr::secret_string: " << secret->size() << " characters\n";

    // A container with its own allocator is a token too: append_to uses that container's.
    std::pmr::string line{"id=", allocator};
    if (!codecs::encode(formats::hex, std::span{input}.first(4), tokens::append_to(line))) {
        return 1;
    }
    std::cout << "append_to a pmr::string: " << line << '\n';

    // The arena holds 1 KiB, and 400 of it is gone: 500 bytes need 1000 characters. The allocator
    // throws std::bad_alloc, the call is not noexcept, and the exception reaches the caller as it
    // is. The token's container is as it was.
    std::vector<std::uint8_t> const big(500);
    std::pmr::string kept{"kept", allocator};
    try {
        auto const result = codecs::encode(formats::hex, big, tokens::append_to(kept));
        std::cout << "no throw: " << result.has_value() << '\n';
    } catch (std::bad_alloc const&) {
        std::cout << "std::bad_alloc reached the caller; the string still holds " << kept << '\n';
    }
}

// end::example[]
