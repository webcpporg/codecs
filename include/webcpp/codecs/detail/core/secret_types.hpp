// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

/**
 The secret results of webcpp::codecs (D10, D22): `secret_text<N>` and `secret_bytes<N>`, which
 hold their elements in place, and `basic_secret_string<Allocator>` and
 `basic_secret_byte_vector<Allocator>`, which hold them on the heap through any allocator, with
 their `std::allocator` aliases `secret_string` and `secret_byte_vector` and their
 `codecs::pmr` aliases. Each is move-only, copied only by `clone()`, has no `operator==`, and
 wipes every byte it held by `secure::erase_secret` before its storage goes.
*/
#ifndef WEBCPP_CODECS_DETAIL_CORE_SECRET_TYPES_HPP
#define WEBCPP_CODECS_DETAIL_CORE_SECRET_TYPES_HPP

#include <webcpp/codecs/config.hpp>

#include <webcpp/codecs/detail/core/results.hpp>
#include <webcpp/codecs/detail/core/sizes.hpp>
#include <webcpp/secure/erase_secret.hpp>

#include <boost/assert.hpp>

#include <algorithm>
#include <array>
#include <concepts>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <memory_resource>
#include <span>
#include <string_view>
#include <type_traits>
#include <utility>

namespace webcpp::codecs {

/**
 The text of a secret encoding that fits `N` characters: the characters in place, and a size.

 It is move-only: a copy is asked for by name, with `clone()`. Its characters are wiped by
 `secure::erase_secret` when it is destroyed and, the source's, when it is moved from; a moved-from
 text is empty. It has no `operator==`, whose time would tell where two secrets differ. The
 characters past `size()` are zero. The wipe covers the object's own storage only: a move or a
 `clone` may leave copies of the characters in registers or temporaries, which the library does
 not reach.

 @tparam N The most characters it holds.
*/
template <std::size_t N>
class secret_text {
public:
    /** Constructs a text of size 0 whose `N` characters are zero. */
    secret_text() noexcept = default;

    /**
     Takes the characters of `moved_text`, which is wiped and left empty.

     @param moved_text The text to take the characters of.
    */
    secret_text(secret_text&& moved_text) noexcept
        : characters_(moved_text.characters_), text_size_(moved_text.text_size_) {
        moved_text.wipe();
    }

    /**
     Wipes these characters, then takes those of `moved_text`, which is wiped and left empty; a
     move to itself changes nothing.

     @param moved_text The text to take the characters of.
     @return This text.
    */
    secret_text& operator=(secret_text&& moved_text) noexcept {
        if (this != &moved_text) {
            wipe();
            characters_ = moved_text.characters_;
            text_size_ = moved_text.text_size_;
            moved_text.wipe();
        }
        return *this;
    }

    /** Not copyable: a copy is asked for by name, with `clone`. */
    secret_text(secret_text const&) = delete;
    /** Not copyable: a copy is asked for by name, with `clone`. */
    secret_text& operator=(secret_text const&) = delete;

    /** Wipes the characters. */
    ~secret_text() { wipe(); }

    /**
     The number of characters, at most `N`.

     @return The size.
    */
    [[nodiscard]] std::size_t size() const noexcept { return text_size_; }

    /**
     The characters, `N` of them, those past `size()` zero.

     @return A pointer to the first character.
    */
    [[nodiscard]] char const* data() const noexcept { return characters_.data(); }

    /**
     The most characters it holds, `N`.

     @return `N`.
    */
    [[nodiscard]] static constexpr std::size_t capacity() noexcept { return N; }

    /**
     The first `size()` characters, valid while this text is.

     @return A view of the characters.
    */
    [[nodiscard]] std::string_view view() const& noexcept {
        return {characters_.data(), text_size_};
    }

    /** Deleted on an rvalue: the view would dangle. */
    [[nodiscard]] std::string_view view() const&& = delete;

    /**
     A copy of the characters, which the caller then owns.

     @return A secret text of the same characters.
    */
    [[nodiscard]] secret_text clone() const noexcept {
        secret_text text_copy;
        text_copy.characters_ = characters_;
        text_copy.text_size_ = text_size_;
        return text_copy;
    }

private:
    friend struct detail::fixed_access;

    /** Zeroes every character, and the size. */
    void wipe() noexcept {
        secure::erase_secret(characters_);
        text_size_ = 0;
    }

    std::array<char, N> characters_{};
    std::size_t text_size_ = 0;
};

/**
 The bytes of a secret decoding that fit `N` bytes: the bytes in place, and a size.

 It is move-only: a copy is asked for by name, with `clone()`. Its bytes are wiped by
 `secure::erase_secret` when it is destroyed and, the source's, when it is moved from; moved-from
 bytes are empty. It has no `operator==`, whose time would tell where two secrets differ. The bytes
 past `size()` are zero. The wipe covers the object's own storage only: a move or a `clone` may
 leave copies of the bytes in registers or temporaries, which the library does not reach.

 @tparam N The most bytes it holds.
*/
template <std::size_t N>
class secret_bytes {
public:
    /** Constructs bytes of size 0 whose `N` bytes are zero. */
    secret_bytes() noexcept = default;

    /**
     Takes the bytes of `moved_bytes`, which are wiped and left empty.

     @param moved_bytes The bytes to take.
    */
    secret_bytes(secret_bytes&& moved_bytes) noexcept
        : held_bytes_(moved_bytes.held_bytes_), bytes_size_(moved_bytes.bytes_size_) {
        moved_bytes.wipe();
    }

    /**
     Wipes these bytes, then takes those of `moved_bytes`, which are wiped and left empty; a move
     to itself changes nothing.

     @param moved_bytes The bytes to take.
     @return These bytes.
    */
    secret_bytes& operator=(secret_bytes&& moved_bytes) noexcept {
        if (this != &moved_bytes) {
            wipe();
            held_bytes_ = moved_bytes.held_bytes_;
            bytes_size_ = moved_bytes.bytes_size_;
            moved_bytes.wipe();
        }
        return *this;
    }

    /** Not copyable: a copy is asked for by name, with `clone`. */
    secret_bytes(secret_bytes const&) = delete;
    /** Not copyable: a copy is asked for by name, with `clone`. */
    secret_bytes& operator=(secret_bytes const&) = delete;

    /** Wipes the bytes. */
    ~secret_bytes() { wipe(); }

    /**
     The number of bytes, at most `N`.

     @return The size.
    */
    [[nodiscard]] std::size_t size() const noexcept { return bytes_size_; }

    /**
     The bytes, `N` of them, those past `size()` zero.

     @return A pointer to the first byte.
    */
    [[nodiscard]] std::uint8_t const* data() const noexcept { return held_bytes_.data(); }

    /**
     The most bytes it holds, `N`.

     @return `N`.
    */
    [[nodiscard]] static constexpr std::size_t capacity() noexcept { return N; }

    /**
     The first `size()` bytes, valid while these bytes are.

     @return A view of the bytes.
    */
    [[nodiscard]] std::span<std::uint8_t const> view() const& noexcept {
        return {held_bytes_.data(), bytes_size_};
    }

    /** Deleted on an rvalue: the view would dangle. */
    [[nodiscard]] std::span<std::uint8_t const> view() const&& = delete;

    /**
     A copy of the bytes, which the caller then owns.

     @return Secret bytes of the same bytes.
    */
    [[nodiscard]] secret_bytes clone() const noexcept {
        secret_bytes bytes_copy;
        bytes_copy.held_bytes_ = held_bytes_;
        bytes_copy.bytes_size_ = bytes_size_;
        return bytes_copy;
    }

private:
    friend struct detail::fixed_access;

    /** Zeroes every byte, and the size. */
    void wipe() noexcept {
        secure::erase_secret(held_bytes_);
        bytes_size_ = 0;
    }

    std::array<std::uint8_t, N> held_bytes_{};
    std::size_t bytes_size_ = 0;
};

namespace detail {

/**
 The heap storage of the secret strings and byte vectors: `Element`s in one buffer of
 `Allocator`'s, used through `std::allocator_traits`, with the standard library's propagation.

 Every buffer is wiped by `secure::erase_secret`, its whole capacity, before it is given back to
 the allocator, and the elements cut off are wiped when the size goes down. A growth allocates the
 new buffer first, the only call that may throw, then copies the elements and wipes and gives back
 the old one: an allocation that throws leaves the value as it was, and no buffer of the growth
 has held a byte. The elements are bytes, written as `std::basic_string` writes its characters,
 with no call of the allocator's `construct`.

 @tparam Element `char` or `std::uint8_t`.
 @tparam Allocator An allocator of `Element`.
*/
template <class Element, class Allocator>
class secret_buffer {
    using traits = std::allocator_traits<Allocator>;
    using pointer = traits::pointer;

public:
    /** Constructs an empty buffer that allocates through `allocator_value`. */
    // The allocator is taken by reference to const and copied, as the standard containers take
    // it: an allocator's copy cannot throw, and is cheap.
    // NOLINTNEXTLINE(modernize-pass-by-value)
    explicit secret_buffer(Allocator const& allocator_value) noexcept
        : allocator_(allocator_value) {}

    /** Takes the buffer and the allocator of `moved_buffer`, which is left empty. */
    secret_buffer(secret_buffer&& moved_buffer) noexcept
        : allocator_(std::move(moved_buffer.allocator_)),
          elements_(std::exchange(moved_buffer.elements_, nullptr)),
          element_count_(std::exchange(moved_buffer.element_count_, 0)),
          element_capacity_(std::exchange(moved_buffer.element_capacity_, 0)) {}

    /**
     Gives back this buffer, wiped, and takes `moved_buffer`'s, with its allocator when the
     allocator propagates on move assignment; between unequal allocators that do not, copies the
     elements into this buffer (a new one of this allocator when they do not fit) and gives back
     `moved_buffer`'s, wiped. `moved_buffer` is left empty; a move to itself changes nothing. When
     the copy's allocation throws, neither changed.
    */
    // It is noexcept for allocators that propagate or are always equal, which take no copy, the
    // one path that allocates and so may throw what the allocator throws (owner decision 24).
    // NOLINTNEXTLINE(bugprone-exception-escape)
    secret_buffer& operator=(secret_buffer&& moved_buffer) noexcept(
        traits::propagate_on_container_move_assignment::value || traits::is_always_equal::value) {
        if (this == &moved_buffer) {
            return *this;
        }
        if constexpr (traits::propagate_on_container_move_assignment::value) {
            release();
            allocator_ = std::move(moved_buffer.allocator_);
            take(moved_buffer);
        } else {
            if (shares_allocator(moved_buffer)) {
                release();
                take(moved_buffer);
            } else {
                assign(moved_buffer.view());
                moved_buffer.release();
            }
        }
        return *this;
    }

    /** Not copyable: a copy is made by `clone`. */
    secret_buffer(secret_buffer const&) = delete;
    /** Not copyable: a copy is made by `clone`. */
    secret_buffer& operator=(secret_buffer const&) = delete;

    /** Wipes the buffer and gives it back. */
    ~secret_buffer() { release(); }

    /**
     Exchanges the buffers of this and `other_buffer`, and their allocators when the allocator
     propagates on swap; between allocators that do not, they must be equal, the standard
     containers' precondition. Nothing is copied, allocated or wiped.
    */
    void swap(secret_buffer& other_buffer) noexcept(traits::propagate_on_container_swap::value ||
                                                    traits::is_always_equal::value) {
        if constexpr (traits::propagate_on_container_swap::value) {
            using std::swap;
            swap(allocator_, other_buffer.allocator_);
        } else {
            // The standard's precondition: unequal allocators that stay could not give back each
            // other's buffer.
            BOOST_ASSERT(shares_allocator(other_buffer));
        }
        std::swap(elements_, other_buffer.elements_);
        std::swap(element_count_, other_buffer.element_count_);
        std::swap(element_capacity_, other_buffer.element_capacity_);
    }

    /** A buffer of the same elements, of the allocator the standard library gives a copy. */
    [[nodiscard]] secret_buffer clone() const {
        secret_buffer buffer_copy{traits::select_on_container_copy_construction(allocator_)};
        buffer_copy.append(view());
        return buffer_copy;
    }

    /** The number of elements. */
    [[nodiscard]] std::size_t size() const noexcept { return element_count_; }

    /** The number of elements the buffer holds without allocating. */
    [[nodiscard]] std::size_t capacity() const noexcept { return element_capacity_; }

    /** The elements, or null when there is no buffer. */
    [[nodiscard]] Element* data() noexcept { return std::to_address(elements_); }

    /** The elements, or null when there is no buffer. */
    [[nodiscard]] Element const* data() const noexcept { return std::to_address(elements_); }

    /** The elements, valid until the buffer changes. */
    [[nodiscard]] std::span<Element const> view() const noexcept {
        return {data(), element_count_};
    }

    /** A copy of the allocator. */
    [[nodiscard]] Allocator get_allocator() const noexcept { return allocator_; }

    /** Appends `appended`, which may be elements of this buffer. */
    void append(std::span<Element const> appended) {
        std::size_t const appended_count = appended.size();
        if (appended_count > element_capacity_ - element_count_) {
            move_to_new_buffer(grown_capacity(saturating_add(element_count_, appended_count)),
                               appended);
        } else {
            std::ranges::copy(appended, data() + element_count_);
        }
        element_count_ += appended_count;
    }

    /** Makes room for `new_capacity` elements; a smaller one changes nothing. */
    void reserve(std::size_t new_capacity) {
        if (new_capacity > element_capacity_) {
            move_to_new_buffer(new_capacity, {});
        }
    }

    /**
     Sets the size to `new_size`: the elements past the old size are left to be written, and those
     cut off are wiped.
    */
    void resize_for_overwrite(std::size_t new_size) {
        if (new_size > element_capacity_) {
            move_to_new_buffer(grown_capacity(new_size), {});
        } else if (new_size < element_count_) {
            secure::erase_secret(std::span<Element>{data() + new_size, element_count_ - new_size});
        }
        element_count_ = new_size;
    }

    /** Wipes the elements; the buffer stays. */
    void clear() noexcept {
        secure::erase_secret(std::span<Element>{data(), element_count_});
        element_count_ = 0;
    }

    /** Moves the elements to a buffer of their size, or gives the buffer back when empty. */
    void shrink_to_fit() {
        if (element_capacity_ == element_count_) {
            return;
        }
        if (element_count_ == 0) {
            release();
        } else {
            move_to_new_buffer(element_count_, {});
        }
    }

private:
    /** Whether `other`'s buffer may be given back through this allocator. */
    [[nodiscard]] bool shares_allocator(secret_buffer const& other) const noexcept {
        if constexpr (traits::is_always_equal::value) {
            return true;
        } else {
            return allocator_ == other.allocator_;
        }
    }

    /** The capacity of a growth to `needed` elements: twice the old one, or `needed` if more. */
    [[nodiscard]] std::size_t grown_capacity(std::size_t needed) const noexcept {
        std::size_t const doubled =
            element_capacity_ <= traits::max_size(allocator_) / 2 ? element_capacity_ * 2 : needed;
        return std::max(needed, doubled);
    }

    /**
     Allocates a buffer of `new_capacity` elements, copies the elements and then `appended` into
     it, and gives back the old one, wiped; the size is the caller's to set. The allocation comes
     first: when it throws, nothing changed.
    */
    void move_to_new_buffer(std::size_t new_capacity, std::span<Element const> appended) {
        pointer const fresh = traits::allocate(allocator_, new_capacity);
        Element* const fresh_elements = std::to_address(fresh);
        std::ranges::copy(view(), fresh_elements);
        std::ranges::copy(appended, fresh_elements + element_count_);
        std::size_t const kept_count = element_count_;
        release();
        elements_ = fresh;
        element_count_ = kept_count;
        element_capacity_ = new_capacity;
    }

    /**
     Copies `source`, elements of another buffer, into this one, in a new buffer when they do not
     fit, and wipes the elements of this one past them. The allocation comes first: when it throws,
     nothing changed.
    */
    void assign(std::span<Element const> source) {
        std::size_t const source_count = source.size();
        if (source_count > element_capacity_) {
            pointer const fresh = traits::allocate(allocator_, source_count);
            release();
            elements_ = fresh;
            element_capacity_ = source_count;
        } else if (element_count_ > source_count) {
            secure::erase_secret(
                std::span<Element>{data() + source_count, element_count_ - source_count});
        }
        std::ranges::copy(source, data());
        element_count_ = source_count;
    }

    /** Takes the buffer of `other`, which is left empty; this one has none. */
    void take(secret_buffer& other) noexcept {
        elements_ = std::exchange(other.elements_, nullptr);
        element_count_ = std::exchange(other.element_count_, 0);
        element_capacity_ = std::exchange(other.element_capacity_, 0);
    }

    /** Wipes the whole buffer, gives it back, and leaves this one empty. */
    void release() noexcept {
        if (elements_ != nullptr) {
            secure::erase_secret(std::span<Element>{data(), element_capacity_});
            traits::deallocate(allocator_, elements_, element_capacity_);
            elements_ = nullptr;
        }
        element_count_ = 0;
        element_capacity_ = 0;
    }

    Allocator allocator_;
    pointer elements_ = nullptr;
    std::size_t element_count_ = 0;
    std::size_t element_capacity_ = 0;
};

}  // namespace detail

/**
 A secret string on the heap, of any allocator: the text of a secret encoding whose size is not
 known at compile time.

 It is move-only: a copy is asked for by name, with `clone()`. Every buffer it held is wiped by
 `secure::erase_secret`, its whole capacity, before the allocator gets it back: on destruction, on
 `shrink_to_fit`, and the old buffer when it grows, with any allocator, an arena's included. It is
 never a `std::basic_string`, whose small buffer no allocator can wipe. The allocator is used
 through `std::allocator_traits` and propagates as the standard library's containers' does; a move
 assignment between unequal allocators that do not propagate copies the characters into the
 target's memory and wipes the source's. The allocating members may throw what the allocator
 throws, and then leave the value as it was; codecs throws nothing of its own. It has no
 `operator==`, whose time would tell where two secrets differ.

 @tparam Allocator An allocator of `char`; `std::allocator<char>` for `secret_string`.
*/
template <class Allocator = std::allocator<char>>
class basic_secret_string {
    static_assert(std::is_same_v<typename std::allocator_traits<Allocator>::value_type, char>,
                  "webcpp::codecs: the allocator of a basic_secret_string allocates char.");

public:
    /** The allocator type. */
    using allocator_type = Allocator;

    /**
     Constructs an empty string of a default-constructed allocator, which allocates nothing until
     it holds a character.

     It is not `explicit`, as the standard containers' default constructor (LWG 2193), so that
     `return {};` and a member initialized by `{}` make one; it exists when the allocator is
     default-constructible.
    */
    basic_secret_string() noexcept(std::is_nothrow_default_constructible_v<Allocator>)
        requires std::default_initializable<Allocator>
        : basic_secret_string(Allocator()) {}

    /**
     Constructs an empty string, which allocates nothing until it holds a character.

     @param allocator The allocator of its buffers.
    */
    explicit basic_secret_string(Allocator const& allocator) noexcept : buffer_(allocator) {}

    /**
     Takes the buffer and the allocator of `moved_string`, which is left empty.

     @param moved_string The string to take the buffer of.
    */
    basic_secret_string(basic_secret_string&& moved_string) noexcept = default;

    /**
     Gives back this buffer, wiped, and takes `moved_string`'s, as `std::allocator_traits` says.

     It takes the allocator too when the allocator propagates on move assignment; between unequal
     allocators that do not, it copies the characters into this string's memory and wipes
     `moved_string`'s. `moved_string` is left empty. The copy allocates, and may throw what the
     allocator throws, which leaves both strings as they were; it is `noexcept` for an allocator
     that propagates on move assignment or is always equal, `std::allocator` among them.

     @param moved_string The string to take the characters of.
     @return This string.
    */
    // It is noexcept for allocators that propagate or are always equal, which take no copy, the
    // one path that allocates and so may throw what the allocator throws (owner decision 24).
    // NOLINTNEXTLINE(bugprone-exception-escape)
    basic_secret_string& operator=(basic_secret_string&& moved_string) = default;

    /** Not copyable: a copy is asked for by name, with `clone`. */
    basic_secret_string(basic_secret_string const&) = delete;
    /** Not copyable: a copy is asked for by name, with `clone`. */
    basic_secret_string& operator=(basic_secret_string const&) = delete;

    /** Wipes the buffer, its whole capacity, and gives it back. */
    ~basic_secret_string() = default;

    /**
     A copy of the characters in a buffer of their size, which the caller then owns, of the
     allocator `std::allocator_traits` gives a copy.

     @return A secret string of the same characters.
    */
    [[nodiscard]] basic_secret_string clone() const { return basic_secret_string{buffer_.clone()}; }

    /**
     The number of characters.

     @return The size.
    */
    [[nodiscard]] std::size_t size() const noexcept { return buffer_.size(); }

    /**
     The number of characters the string holds without allocating.

     @return The capacity.
    */
    [[nodiscard]] std::size_t capacity() const noexcept { return buffer_.capacity(); }

    /**
     Whether there is no character.

     @return Whether the size is 0.
    */
    [[nodiscard]] bool empty() const noexcept { return buffer_.size() == 0; }

    /**
     The characters, or null when there is no buffer.

     @return A pointer to the first character, or null.
    */
    [[nodiscard]] char* data() noexcept { return buffer_.data(); }

    /**
     The characters, or null when there is no buffer.

     @return A pointer to the first character, or null.
    */
    [[nodiscard]] char const* data() const noexcept { return buffer_.data(); }

    /**
     The characters, valid until the string changes.

     @return A view of the characters.
    */
    [[nodiscard]] std::string_view view() const& noexcept {
        return {buffer_.data(), buffer_.size()};
    }

    /** Deleted on an rvalue: the view would dangle. */
    [[nodiscard]] std::string_view view() const&& = delete;

    /**
     The allocator.

     @return A copy of the allocator.
    */
    [[nodiscard]] Allocator get_allocator() const noexcept { return buffer_.get_allocator(); }

    /**
     Appends `appended`, which may be characters of this string.

     Past the capacity, a buffer at least twice as large is allocated, and the old one wiped and
     given back.

     @param appended The characters.
    */
    void append(std::string_view appended) {
        buffer_.append(std::span<char const>{appended.data(), appended.size()});
    }

    /**
     Makes room for `new_capacity` characters, in a new buffer, the old one wiped and given back; a
     smaller capacity changes nothing.

     @param new_capacity The characters to hold without allocating.
    */
    void reserve(std::size_t new_capacity) { buffer_.reserve(new_capacity); }

    /**
     Sets the size to `new_size`: the characters past the old size are left for the caller to
     write through `data()`, and those cut off are wiped.

     @param new_size The number of characters.
    */
    void resize_for_overwrite(std::size_t new_size) { buffer_.resize_for_overwrite(new_size); }

    /** Wipes the characters and sets the size to 0; the buffer stays. */
    void clear() noexcept { buffer_.clear(); }

    /** Moves the characters to a buffer of their size, the old one wiped and given back. */
    void shrink_to_fit() { buffer_.shrink_to_fit(); }

    /**
     Exchanges the characters and the buffers of this string and `other_string`, and their
     allocators when the allocator propagates on swap (`propagate_on_container_swap`); between
     allocators that do not, they must be equal, as the standard containers require. Nothing is
     copied, allocated or wiped.

     @param other_string The string to exchange with.
    */
    void swap(basic_secret_string& other_string) noexcept(
        noexcept(buffer_.swap(other_string.buffer_))) {
        buffer_.swap(other_string.buffer_);
    }

    /**
     Exchanges the characters of two strings, as their member `swap`.

     @param first_string A string.
     @param second_string Another string.
    */
    friend void swap(
        basic_secret_string& first_string,
        basic_secret_string& second_string) noexcept(noexcept(first_string.swap(second_string))) {
        first_string.swap(second_string);
    }

private:
    explicit basic_secret_string(detail::secret_buffer<char, Allocator>&& cloned_buffer) noexcept
        : buffer_(std::move(cloned_buffer)) {}

    detail::secret_buffer<char, Allocator> buffer_;
};

/**
 Secret bytes on the heap, of any allocator: the bytes of a secret decoding whose size is not
 known at compile time.

 It is move-only: a copy is asked for by name, with `clone()`. Every buffer it held is wiped by
 `secure::erase_secret`, its whole capacity, before the allocator gets it back: on destruction, on
 `shrink_to_fit`, and the old buffer when it grows, with any allocator, an arena's included. The
 allocator is used through `std::allocator_traits` and propagates as the standard library's
 containers' does; a move assignment between unequal allocators that do not propagate copies the
 bytes into the target's memory and wipes the source's. The allocating members may throw what the
 allocator throws, and then leave the value as it was; codecs throws nothing of its own. It has no
 `operator==`, whose time would tell where two secrets differ.

 @tparam Allocator An allocator of `std::uint8_t`; `std::allocator<std::uint8_t>` for
 `secret_byte_vector`.
*/
template <class Allocator = std::allocator<std::uint8_t>>
class basic_secret_byte_vector {
    static_assert(
        std::is_same_v<typename std::allocator_traits<Allocator>::value_type, std::uint8_t>,
        "webcpp::codecs: the allocator of a basic_secret_byte_vector allocates std::uint8_t.");

public:
    /** The allocator type. */
    using allocator_type = Allocator;

    /**
     Constructs empty bytes of a default-constructed allocator, which allocate nothing until they
     hold a byte.

     It is not `explicit`, as the standard containers' default constructor (LWG 2193), so that
     `return {};` and a member initialized by `{}` make one; it exists when the allocator is
     default-constructible.
    */
    basic_secret_byte_vector() noexcept(std::is_nothrow_default_constructible_v<Allocator>)
        requires std::default_initializable<Allocator>
        : basic_secret_byte_vector(Allocator()) {}

    /**
     Constructs empty bytes, which allocate nothing until they hold a byte.

     @param allocator The allocator of their buffers.
    */
    explicit basic_secret_byte_vector(Allocator const& allocator) noexcept : buffer_(allocator) {}

    /**
     Takes the buffer and the allocator of `moved_bytes`, which are left empty.

     @param moved_bytes The bytes to take the buffer of.
    */
    basic_secret_byte_vector(basic_secret_byte_vector&& moved_bytes) noexcept = default;

    /**
     Gives back this buffer, wiped, and takes `moved_bytes`'s, as `std::allocator_traits` says.

     It takes the allocator too when the allocator propagates on move assignment; between unequal
     allocators that do not, it copies the bytes into this vector's memory and wipes
     `moved_bytes`'s. `moved_bytes` are left empty. The copy allocates, and may throw what the
     allocator throws, which leaves both as they were; it is `noexcept` for an allocator that
     propagates on move assignment or is always equal, `std::allocator` among them.

     @param moved_bytes The bytes to take.
     @return These bytes.
    */
    // It is noexcept for allocators that propagate or are always equal, which take no copy, the
    // one path that allocates and so may throw what the allocator throws (owner decision 24).
    // NOLINTNEXTLINE(bugprone-exception-escape)
    basic_secret_byte_vector& operator=(basic_secret_byte_vector&& moved_bytes) = default;

    /** Not copyable: a copy is asked for by name, with `clone`. */
    basic_secret_byte_vector(basic_secret_byte_vector const&) = delete;
    /** Not copyable: a copy is asked for by name, with `clone`. */
    basic_secret_byte_vector& operator=(basic_secret_byte_vector const&) = delete;

    /** Wipes the buffer, its whole capacity, and gives it back. */
    ~basic_secret_byte_vector() = default;

    /**
     A copy of the bytes in a buffer of their size, which the caller then owns, of the allocator
     `std::allocator_traits` gives a copy.

     @return Secret bytes of the same bytes.
    */
    [[nodiscard]] basic_secret_byte_vector clone() const {
        return basic_secret_byte_vector{buffer_.clone()};
    }

    /**
     The number of bytes.

     @return The size.
    */
    [[nodiscard]] std::size_t size() const noexcept { return buffer_.size(); }

    /**
     The number of bytes the vector holds without allocating.

     @return The capacity.
    */
    [[nodiscard]] std::size_t capacity() const noexcept { return buffer_.capacity(); }

    /**
     Whether there is no byte.

     @return Whether the size is 0.
    */
    [[nodiscard]] bool empty() const noexcept { return buffer_.size() == 0; }

    /**
     The bytes, or null when there is no buffer.

     @return A pointer to the first byte, or null.
    */
    [[nodiscard]] std::uint8_t* data() noexcept { return buffer_.data(); }

    /**
     The bytes, or null when there is no buffer.

     @return A pointer to the first byte, or null.
    */
    [[nodiscard]] std::uint8_t const* data() const noexcept { return buffer_.data(); }

    /**
     The bytes, valid until the vector changes.

     @return A view of the bytes.
    */
    [[nodiscard]] std::span<std::uint8_t const> view() const& noexcept { return buffer_.view(); }

    /** Deleted on an rvalue: the view would dangle. */
    [[nodiscard]] std::span<std::uint8_t const> view() const&& = delete;

    /**
     The allocator.

     @return A copy of the allocator.
    */
    [[nodiscard]] Allocator get_allocator() const noexcept { return buffer_.get_allocator(); }

    /**
     Appends `appended`, which may be bytes of this vector.

     Past the capacity, a buffer at least twice as large is allocated, and the old one wiped and
     given back.

     @param appended The bytes.
    */
    void append(std::span<std::uint8_t const> appended) { buffer_.append(appended); }

    /**
     Makes room for `new_capacity` bytes, in a new buffer, the old one wiped and given back; a
     smaller capacity changes nothing.

     @param new_capacity The bytes to hold without allocating.
    */
    void reserve(std::size_t new_capacity) { buffer_.reserve(new_capacity); }

    /**
     Sets the size to `new_size`: the bytes past the old size are left for the caller to write
     through `data()`, and those cut off are wiped.

     @param new_size The number of bytes.
    */
    void resize_for_overwrite(std::size_t new_size) { buffer_.resize_for_overwrite(new_size); }

    /** Wipes the bytes and sets the size to 0; the buffer stays. */
    void clear() noexcept { buffer_.clear(); }

    /** Moves the bytes to a buffer of their size, the old one wiped and given back. */
    void shrink_to_fit() { buffer_.shrink_to_fit(); }

    /**
     Exchanges the bytes and the buffers of these bytes and `other_bytes`, and their allocators
     when the allocator propagates on swap (`propagate_on_container_swap`); between allocators that
     do not, they must be equal, as the standard containers require. Nothing is copied, allocated
     or wiped.

     @param other_bytes The bytes to exchange with.
    */
    void swap(basic_secret_byte_vector& other_bytes) noexcept(
        noexcept(buffer_.swap(other_bytes.buffer_))) {
        buffer_.swap(other_bytes.buffer_);
    }

    /**
     Exchanges the bytes of two byte vectors, as their member `swap`.

     @param first_bytes Bytes.
     @param second_bytes Other bytes.
    */
    friend void swap(
        basic_secret_byte_vector& first_bytes,
        basic_secret_byte_vector& second_bytes) noexcept(noexcept(first_bytes.swap(second_bytes))) {
        first_bytes.swap(second_bytes);
    }

private:
    explicit basic_secret_byte_vector(
        detail::secret_buffer<std::uint8_t, Allocator>&& cloned_buffer) noexcept
        : buffer_(std::move(cloned_buffer)) {}

    detail::secret_buffer<std::uint8_t, Allocator> buffer_;
};

/** A secret string of `std::allocator`. */
using secret_string = basic_secret_string<>;

/** Secret bytes of `std::allocator`. */
using secret_byte_vector = basic_secret_byte_vector<>;

/** The secret heap types over `std::pmr::polymorphic_allocator`, as `std::pmr`'s containers. */
namespace pmr {

/** A secret string of a memory resource. */
using secret_string = basic_secret_string<std::pmr::polymorphic_allocator<char>>;

/** Secret bytes of a memory resource. */
using secret_byte_vector = basic_secret_byte_vector<std::pmr::polymorphic_allocator<std::uint8_t>>;

}  // namespace pmr

}  // namespace webcpp::codecs

#endif  // WEBCPP_CODECS_DETAIL_CORE_SECRET_TYPES_HPP
