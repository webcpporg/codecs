// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The fuzz target of over (D11, D15): every input is a text decoded in over{formats::hex,
// formats::hex}, through the buffer form with no heap and through its public and secret streams,
// each a pipe of the two hex decoders, split where the input's seed chooses, which give the same
// bytes or the same error, the outer link's first; what decodes encodes to a text that decodes to
// the same bytes. Its text is not compared: the inner link takes upper case, which the chain never
// writes (pre-flight F8). The input's bytes are also encoded, and their text checked alike
// (target.hpp). The text's first characters, up to 32, are also given as a std::span of a static
// size, whose intermediate is in place: they decode, and as bytes encode, as the same characters
// of a dynamic size do, and take nothing from the arena. A text's intermediate has no bound known
// at compile time, so over makes it with the chain's allocator (finding F17): here one over an
// arena of the target's own, so that the global heap sees nothing, as the spec asks of the buffer
// form, and a use of another allocator would show. The arena's resource never gives a byte twice
// in an input, records each block, checks that each release names a block it gave with its size
// and alignment, and that every block is given back by the input's end; under AddressSanitizer
// the arena is poisoned but for the blocks given and not yet released, so that a read of an
// intermediate after its release, or past its end, is the sanitizer's to see.

#include "target.hpp"

#include <webcpp/codecs/hex.hpp>

#ifdef __SANITIZE_ADDRESS__
#include <sanitizer/asan_interface.h>
#elif defined(__has_feature)
#if __has_feature(address_sanitizer)
#include <sanitizer/asan_interface.h>
#endif
#endif

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <memory_resource>
#include <span>
#include <string_view>
#include <utility>

namespace {

using webcpp::codecs::test::fuzz_detail::expect;

/**
 The longest input the target reads; a longer one is passed over. libFuzzer's inputs are 4096
 bytes at most unless its corpus holds a longer one, and the replay's are shorter.
*/
constexpr std::size_t longest_input = 16384;

/**
 The bytes of the intermediates of one input, which the resource never gives twice: the checks of
 an input of n bytes, the text's and those of its bytes' text of 4 n characters, make 17 blocks of
 about 23.5 n bytes in all (measured at n = 16384).
*/
constexpr std::size_t arena_size = 32 * longest_input;

/**
 The alignment of each block and the step its extent is rounded to: `alignof(std::max_align_t)`, 16
 bytes where that is, a multiple of AddressSanitizer's shadow granule of 8 bytes, so that the extent
 of a block (its bytes rounded up to this step) is a whole number of shadow granules and poisoning
 it leaves no tail byte accessible.
*/
constexpr std::size_t granule = alignof(std::max_align_t);
static_assert(granule % 8 == 0,
              "an extent is a whole number of AddressSanitizer's 8-byte granules");

/** The most blocks an input makes: 17 are made (measured). */
constexpr std::size_t most_blocks = 64;

/**
 Marks `size` bytes at `block` as not to be accessed, under AddressSanitizer.

 @param block The first byte.
 @param size The bytes.
*/
void poison(void const volatile* block, std::size_t size) noexcept {
#ifdef ASAN_POISON_MEMORY_REGION
    ASAN_POISON_MEMORY_REGION(block, size);
#else
    static_cast<void>(block);
    static_cast<void>(size);
#endif
}

/**
 Marks `size` bytes at `block` as accessible again, under AddressSanitizer.

 @param block The first byte.
 @param size The bytes.
*/
void unpoison(void const volatile* block, std::size_t size) noexcept {
#ifdef ASAN_UNPOISON_MEMORY_REGION
    ASAN_UNPOISON_MEMORY_REGION(block, size);
#else
    static_cast<void>(block);
    static_cast<void>(size);
#endif
}

/**
 A memory resource over an arena, for one input at a time: it gives each block once, at the next
 free granule, records it, and on its release checks it and poisons it; `start` begins an input
 with the whole arena free and poisoned.
*/
class arena_resource final : public std::pmr::memory_resource {
public:
    /**
     A resource over `arena`, whose start is aligned to `granule`.

     @param arena The arena.
    */
    explicit arena_resource(std::span<std::byte> arena) noexcept : arena_(arena) {
        poison(arena_.data(), arena_.size());
    }

    /** Begins an input: every block must have been released, and the arena is free again. */
    void start() noexcept {
        expect(live_blocks_ == 0, "a block of the arena was not released");
        poison(arena_.data(), used_);
        used_ = 0;
        block_count_ = 0;
    }

    /**
     The blocks given and not yet released.

     @return The count.
    */
    [[nodiscard]] std::size_t live_blocks() const noexcept { return live_blocks_; }

    /**
     The blocks given since `start`, released or not.

     @return The count.
    */
    [[nodiscard]] std::size_t given_blocks() const noexcept { return block_count_; }

private:
    /** A block given. */
    struct block {
        /** Its offset in the arena. */
        std::size_t offset;
        /** The bytes asked for. */
        std::size_t size;
        /** The alignment asked for. */
        std::size_t alignment;
        /** Whether it is not yet released. */
        bool live;
    };

    /**
     The extent of a block of `bytes`: they rounded up to a granule, at least one, as the next
     free offset leaves it.

     @param bytes The bytes asked for.
     @return The bytes the block's place takes.
    */
    [[nodiscard]] static std::size_t extent_of(std::size_t bytes) noexcept {
        return (std::max(bytes, std::size_t{1}) + granule - 1) / granule * granule;
    }

    void* do_allocate(std::size_t bytes, std::size_t alignment) override {
        expect(alignment != 0 && (alignment & (alignment - 1)) == 0,
               "an allocation's alignment is no power of two");
        std::size_t const step = std::max(alignment, granule);
        std::size_t const offset = (used_ + step - 1) / step * step;
        expect(offset <= arena_.size() && bytes <= arena_.size() - offset,
               "the arena is too small for the input");
        expect(block_count_ < blocks_.size(), "the input makes more blocks than the arena records");
        blocks_[block_count_] =
            block{.offset = offset, .size = bytes, .alignment = alignment, .live = true};
        ++block_count_;
        ++live_blocks_;
        // A block of no bytes takes a granule too, so that no two blocks share an address.
        used_ = offset + extent_of(bytes);
        std::byte* const given = arena_.data() + offset;
        unpoison(given, bytes);
        return given;
    }

    void do_deallocate(void* released, std::size_t bytes, std::size_t alignment) override {
        auto const recorded = std::span{blocks_}.first(block_count_);
        auto const found = std::ranges::find_if(recorded, [&](block const& given) {
            return given.live && arena_.data() + given.offset == released;
        });
        expect(found != recorded.end(), "a release of a block the arena did not give");
        expect(found->size == bytes && found->alignment == alignment,
               "a release names another size or alignment than its allocation");
        found->live = false;
        --live_blocks_;
        // The whole extent, so that a use after the release in the tail bytes of the block, which
        // its size does not cover, is as caught as one in its first.
        poison(released, extent_of(bytes));
    }

    [[nodiscard]] bool do_is_equal(std::pmr::memory_resource const& other) const noexcept override {
        return &other == this;
    }

    std::span<std::byte> arena_;
    std::array<block, most_blocks> blocks_{};
    std::size_t block_count_ = 0;
    std::size_t live_blocks_ = 0;
    std::size_t used_ = 0;
};

/** The chain of the target. */
using chain_type =
    webcpp::codecs::over<webcpp::codecs::formats::hex_t, webcpp::codecs::formats::hex_t,
                         std::pmr::polymorphic_allocator<std::uint8_t>>;

/** The longest text also checked through a type of a static size. */
constexpr std::size_t longest_static_text = 32;

/**
 Checks the chain's path whose intermediate is in place: the first `N` characters of `text`, given
 as a `std::span` of `N`, a size the type states, decode through the buffer form as the same
 characters given as a `std::string_view` do, the same bytes or the same error, and the same `N`
 bytes encode as they do through a dynamic span; the static forms take no block of the arena, and
 the global heap sees nothing of either form (target.hpp counts it).

 @tparam N The characters, and the bytes encoded.
 @param chain The chain.
 @param resource The chain's arena.
 @param text The text, at least `N` characters.
*/
template <std::size_t N>
void check_static_size(chain_type const& chain, arena_resource const& resource,
                       std::string_view text) {
    namespace codecs = webcpp::codecs;
    std::size_t const allocations_before = codecs::test::fuzz_allocations();
    std::span<char const> const characters{text};
    std::span<char const, N> const static_text = characters.template first<N>();
    std::array<std::uint8_t, N + 1> static_bytes{};
    std::array<std::uint8_t, N + 1> dynamic_bytes{};
    std::size_t const blocks_before = resource.given_blocks();
    auto const static_decoded = codecs::decode(chain, static_text, std::span{static_bytes});
    expect(resource.given_blocks() == blocks_before,
           "a decode of a text of a static size took a block of the arena");
    auto const dynamic_decoded = codecs::decode(chain, text.substr(0, N), std::span{dynamic_bytes});
    expect(static_decoded.has_value() == dynamic_decoded.has_value(),
           "the static size's decode verdict differs from the dynamic size's");
    if (static_decoded.has_value() && dynamic_decoded.has_value()) {
        expect(static_decoded.value() == dynamic_decoded.value() &&
                   std::ranges::equal(std::span{static_bytes}.first(static_decoded.value()),
                                      std::span{dynamic_bytes}.first(dynamic_decoded.value())),
               "the static size's bytes differ from the dynamic size's");
    } else if (!static_decoded.has_value() && !dynamic_decoded.has_value()) {
        expect(static_decoded.error() == dynamic_decoded.error(),
               "the static size's error differs from the dynamic size's");
    }
    // A char is read through an unsigned char, which may alias any object.
    auto const* const first_byte = reinterpret_cast<std::uint8_t const*>(characters.data());
    std::span<std::uint8_t const, N> const static_input{first_byte, N};
    std::array<char, (4 * N) + 1> static_characters{};
    std::array<char, (4 * N) + 1> dynamic_characters{};
    std::size_t const encode_blocks_before = resource.given_blocks();
    auto const static_encoded = codecs::encode(chain, static_input, std::span{static_characters});
    expect(resource.given_blocks() == encode_blocks_before,
           "an encode of bytes of a static size took a block of the arena");
    auto const dynamic_encoded = codecs::encode(chain, std::span<std::uint8_t const>{static_input},
                                                std::span{dynamic_characters});
    expect(static_encoded.has_value() && dynamic_encoded.has_value() &&
               static_encoded.value() == dynamic_encoded.value() &&
               std::ranges::equal(std::span{static_characters}.first(static_encoded.value()),
                                  std::span{dynamic_characters}.first(dynamic_encoded.value())),
           "the static size's text differs from the dynamic size's");
    expect(codecs::test::fuzz_allocations() == allocations_before,
           "a form of a static or a dynamic size allocated from the global heap");
}

/**
 The checks of the static sizes, one for each size up to `longest_static_text`.

 @tparam Sizes 0 to `longest_static_text`.
 @return Each size's check.
*/
template <std::size_t... Sizes>
constexpr auto static_size_checks(std::index_sequence<Sizes...> /*sizes*/) noexcept {
    using check = void (*)(chain_type const&, arena_resource const&, std::string_view);
    return std::array<check, sizeof...(Sizes)>{&check_static_size<Sizes>...};
}

}  // namespace

// NOLINTNEXTLINE(readability-identifier-naming): libFuzzer's name for the target
extern "C" int LLVMFuzzerTestOneInput(std::uint8_t const* data, std::size_t size) {
    namespace codecs = webcpp::codecs;
    if (size > longest_input) {
        return 0;
    }
    // In static storage, not on a stack (WebAssembly's is small), and used by one input at a time.
    alignas(granule) static std::array<std::byte, arena_size> arena{};
    static arena_resource resource{arena};
    resource.start();
    chain_type const chain{codecs::formats::hex, codecs::formats::hex,
                           std::pmr::polymorphic_allocator<std::uint8_t>{&resource}};
    codecs::test::check_decoder(chain, std::span{data, size}, codecs::test::round_trip::same_bytes);
    expect(resource.live_blocks() == 0, "a block of the arena is still given after the checks");
    // The path in place: the text after the split seed, as check_decoder reads it, up to
    // longest_static_text characters, given as a type of a static size.
    std::size_t const seed_size = std::min(size, codecs::test::split_seed_size);
    // A byte is read through a char, which may alias any object.
    std::string_view const text{reinterpret_cast<char const*>(data) + seed_size, size - seed_size};
    static constexpr auto checks =
        static_size_checks(std::make_index_sequence<longest_static_text + 1>{});
    checks[std::min(text.size(), longest_static_text)](chain, resource, text);
    expect(resource.live_blocks() == 0, "a block of the arena is still given after the checks");
    return 0;
}
