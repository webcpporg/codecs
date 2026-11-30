// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

/**
 The fixed results of webcpp::codecs: `text<N>` and `bytes<N>`, which hold their elements in
 place and are inputs too, and the core's one door to the storage and the size of every fixed
 result, the secret ones of secret_types.hpp included. The specialization point
 `fixed_byte_storage`, which lets a library's fixed type be the target of a typed decode, is
 declared in contract.hpp.
*/
#ifndef WEBCPP_CODECS_DETAIL_CORE_RESULTS_HPP
#define WEBCPP_CODECS_DETAIL_CORE_RESULTS_HPP

#include <webcpp/codecs/config.hpp>

#include <webcpp/codecs/detail/core/contract.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>

namespace webcpp::codecs {

template <std::size_t N>
class secret_text;

template <std::size_t N>
class secret_bytes;

namespace detail {

/** The core's writes into the fixed results: their storage and their size. */
struct fixed_access;

}  // namespace detail

/**
 The text of an encoding that fits `N` characters: the characters in place, and a size.

 It is a regular type that compares by content. The characters past `size()` are zero, so that a
 default-constructed `text` holds `N` zero characters and a size of 0. It converts implicitly to
 a `std::string_view` on an lvalue; the conversion of an rvalue is deleted, so that no view
 outlives the text it looks at.

 @tparam N The most characters it holds.
*/
template <std::size_t N>
class text {
public:
    /** Constructs a text of size 0 whose `N` characters are zero. */
    constexpr text() noexcept = default;

    /**
     The number of characters, at most `N`.

     @return The size.
    */
    [[nodiscard]] constexpr std::size_t size() const noexcept { return text_size_; }

    /**
     The characters, `N` of them, those past `size()` zero.

     @return A pointer to the first character.
    */
    [[nodiscard]] constexpr char const* data() const noexcept { return characters_.data(); }

    /**
     The most characters it holds, `N`.

     @return `N`.
    */
    [[nodiscard]] static constexpr std::size_t capacity() noexcept { return N; }

    /**
     The first `size()` characters, valid while this text is.

     @return A view of the characters.
    */
    [[nodiscard]] constexpr std::string_view view() const& noexcept {
        return {characters_.data(), text_size_};
    }

    /** Deleted on an rvalue: the view would dangle. */
    [[nodiscard]] std::string_view view() const&& = delete;

    /**
     The first `size()` characters; implicit, on an lvalue only (B8).

     @return A view of the characters.
    */
    // NOLINTNEXTLINE(google-explicit-constructor,hicpp-explicit-conversions,misc-explicit-constructor)
    constexpr operator std::string_view() const& noexcept { return view(); }

    /** Deleted on an rvalue: the view would dangle. */
    // NOLINTNEXTLINE(google-explicit-constructor,hicpp-explicit-conversions,misc-explicit-constructor)
    operator std::string_view() const&& = delete;

    /**
     Whether two texts hold the same characters.

     @param first_text A text.
     @param second_text Another text.
     @return Whether their characters are the same.
    */
    friend constexpr bool operator==(text const& first_text, text const& second_text) noexcept {
        return first_text.view() == second_text.view();
    }

private:
    friend struct detail::fixed_access;

    std::array<char, N> characters_{};
    std::size_t text_size_ = 0;
};

/**
 The bytes of a decoding that fit `N` bytes: the bytes in place, and a size.

 It is a regular type that compares by content. The bytes past `size()` are zero, so that a
 default-constructed `bytes` holds `N` zero bytes and a size of 0. It converts implicitly to a
 `std::span<std::uint8_t const>` on an lvalue; the conversion of an rvalue is deleted, so that no
 view outlives the bytes it looks at.

 @tparam N The most bytes it holds.
*/
template <std::size_t N>
class bytes {
public:
    /** Constructs bytes of size 0 whose `N` bytes are zero. */
    constexpr bytes() noexcept = default;

    /**
     The number of bytes, at most `N`.

     @return The size.
    */
    [[nodiscard]] constexpr std::size_t size() const noexcept { return bytes_size_; }

    /**
     The bytes, `N` of them, those past `size()` zero.

     @return A pointer to the first byte.
    */
    [[nodiscard]] constexpr std::uint8_t const* data() const noexcept { return held_bytes_.data(); }

    /**
     The most bytes it holds, `N`.

     @return `N`.
    */
    [[nodiscard]] static constexpr std::size_t capacity() noexcept { return N; }

    /**
     The first `size()` bytes, valid while these bytes are.

     @return A view of the bytes.
    */
    [[nodiscard]] constexpr std::span<std::uint8_t const> view() const& noexcept {
        return {held_bytes_.data(), bytes_size_};
    }

    /** Deleted on an rvalue: the view would dangle. */
    [[nodiscard]] std::span<std::uint8_t const> view() const&& = delete;

    /**
     The first `size()` bytes; implicit, on an lvalue only (B8).

     @return A view of the bytes.
    */
    // NOLINTNEXTLINE(google-explicit-constructor,hicpp-explicit-conversions,misc-explicit-constructor)
    constexpr operator std::span<std::uint8_t const>() const& noexcept { return view(); }

    /** Deleted on an rvalue: the view would dangle. */
    // NOLINTNEXTLINE(google-explicit-constructor,hicpp-explicit-conversions,misc-explicit-constructor)
    operator std::span<std::uint8_t const>() const&& = delete;

    /**
     Whether two values hold the same bytes.

     @param first_bytes Bytes.
     @param second_bytes Other bytes.
     @return Whether their bytes are the same.
    */
    friend constexpr bool operator==(bytes const& first_bytes, bytes const& second_bytes) noexcept {
        return std::ranges::equal(first_bytes.view(), second_bytes.view());
    }

private:
    friend struct detail::fixed_access;

    std::array<std::uint8_t, N> held_bytes_{};
    std::size_t bytes_size_ = 0;
};

namespace detail {

/** The core's writes into the fixed results: their storage and their size. */
struct fixed_access {
    /** The whole storage of a `text`, to write the first `size` characters of. */
    template <std::size_t N>
    [[nodiscard]] static constexpr std::span<char, N> writable(text<N>& fixed_text) noexcept {
        return std::span<char, N>{fixed_text.characters_};
    }

    /** The whole storage of a `bytes`, to write the first `size` bytes of. */
    template <std::size_t N>
    [[nodiscard]] static constexpr std::span<std::uint8_t, N> writable(
        bytes<N>& fixed_bytes) noexcept {
        return std::span<std::uint8_t, N>{fixed_bytes.held_bytes_};
    }

    /** Sets the size of a `text` whose first `new_size` characters were written. */
    template <std::size_t N>
    static constexpr void resize(text<N>& fixed_text, std::size_t new_size) noexcept {
        fixed_text.text_size_ = new_size;
    }

    /** Sets the size of a `bytes` whose first `new_size` bytes were written. */
    template <std::size_t N>
    static constexpr void resize(bytes<N>& fixed_bytes, std::size_t new_size) noexcept {
        fixed_bytes.bytes_size_ = new_size;
    }

    /** The whole storage of a `secret_text`, to write the first `size` characters of. */
    template <std::size_t N>
    [[nodiscard]] static std::span<char, N> writable(secret_text<N>& fixed_text) noexcept {
        return std::span<char, N>{fixed_text.characters_};
    }

    /** The whole storage of a `secret_bytes`, to write the first `size` bytes of. */
    template <std::size_t N>
    [[nodiscard]] static std::span<std::uint8_t, N> writable(
        secret_bytes<N>& fixed_bytes) noexcept {
        return std::span<std::uint8_t, N>{fixed_bytes.held_bytes_};
    }

    /** Sets the size of a `secret_text` whose first `new_size` characters were written. */
    template <std::size_t N>
    static void resize(secret_text<N>& fixed_text, std::size_t new_size) noexcept {
        fixed_text.text_size_ = new_size;
    }

    /** Sets the size of a `secret_bytes` whose first `new_size` bytes were written. */
    template <std::size_t N>
    static void resize(secret_bytes<N>& fixed_bytes, std::size_t new_size) noexcept {
        fixed_bytes.bytes_size_ = new_size;
    }
};

}  // namespace detail

}  // namespace webcpp::codecs

#endif  // WEBCPP_CODECS_DETAIL_CORE_RESULTS_HPP
