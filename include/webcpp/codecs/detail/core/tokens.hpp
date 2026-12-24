// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

/**
 The tokens of webcpp::codecs: the contract of a token that receives a result, which Boost.URL's
 string tokens also meet, and the tags of `codecs::tokens` that the core turns into the concrete
 token of the direction.
*/
#ifndef WEBCPP_CODECS_DETAIL_CORE_TOKENS_HPP
#define WEBCPP_CODECS_DETAIL_CORE_TOKENS_HPP

#include <webcpp/codecs/config.hpp>

#include <webcpp/codecs/detail/core/contract.hpp>
#include <webcpp/codecs/detail/core/results.hpp>
#include <webcpp/codecs/detail/core/size_maximum.hpp>
#include <webcpp/codecs/detail/core/sizes.hpp>
#include <webcpp/secure/erase_secret.hpp>

#include <boost/assert.hpp>

#include <algorithm>
#include <array>
#include <concepts>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <type_traits>
#include <utility>
#include <vector>

namespace webcpp::codecs {

namespace detail {

/** A pointer to a writable element of one byte: `char`, `unsigned char`, `std::uint8_t` or
 * `std::byte`. */
template <class T>
concept byte_pointer = std::is_pointer_v<T> && !std::is_const_v<std::remove_pointer_t<T>> &&
                       byte_element<std::remove_pointer_t<T>>;

/**
 A text token: `T::result_type`, `prepare(n)` returning a `char*` to `n` characters, and `result()`
 that gives the `result_type`. Boost.URL's `string_token` types are text tokens.
*/
template <class T>
concept text_token = requires(T& token_object, std::size_t size) {
    typename T::result_type;
    { token_object.prepare(size) } -> std::same_as<char*>;
    { token_object.result() } -> std::convertible_to<typename T::result_type>;
};

/**
 A byte token: a text token whose `prepare` may return a pointer to any element of one byte
 (`char`, `unsigned char`, `std::uint8_t` or `std::byte`), so that a Boost.URL token receives
 decoded bytes as a `std::string`.
*/
template <class T>
concept byte_token = requires(T& token_object, std::size_t size) {
    typename T::result_type;
    { token_object.prepare(size) } -> byte_pointer;
    { token_object.result() } -> std::convertible_to<typename T::result_type>;
};

/**
 Whether the token type states `static constexpr std::size_t capacity`: a constant, not a data
 member of an object.
*/
template <class T>
concept has_token_capacity =
    requires { typename std::integral_constant<std::size_t, T::capacity>; };

/** Whether the token can cut what `prepare` gave it back to the `written` elements written. */
template <class T>
concept shrinkable_token =
    requires(T& token_object, std::size_t written) { token_object.shrink_to(written); };

/** Whether the token can undo what `prepare` did, as if it had not been called. */
template <class T>
concept abandonable_token = requires(T& token_object) { token_object.abandon(); };

}  // namespace detail

/** The tags of the tokens that codecs turns into the concrete token of a direction (B6). */
namespace tokens {

/** The default token (B7): the result of `encode` and `decode` is the default result (D9). */
struct automatic {};

/** Explicitly select the default checked result and its exact sizing pass. */
inline constexpr automatic exact{};

/**
 A fresh one-pass byte vector with an optional initial capacity.

 @tparam Allocator The allocator to rebind to bytes.
*/
template <class Allocator = std::allocator<std::uint8_t>>
struct dynamic_t {
    /** The allocator of the result, rebound to bytes. */
    using byte_allocator = std::allocator_traits<Allocator>::template rebind_alloc<std::uint8_t>;

    /** The requested initial capacity, in bytes. */
    std::size_t initial_capacity{};

    /** The allocator used to construct the byte allocator. */
    Allocator allocator;

    /**
     Keeps the requested capacity and uses the given allocator.

     @tparam Other The allocator's type.
     @param other The allocator to rebind to bytes.
     @return A policy with the new allocator.
    */
    template <class Other>
    [[nodiscard]] constexpr dynamic_t<Other> operator()(Other const& other) const {
        return {initial_capacity, other};
    }
};

/** Request a fresh vector that grows while the value codec appends its bytes. */
inline constexpr dynamic_t<> dynamic{};

/**
 Requests a fresh one-pass byte vector with an initial capacity hint.

 @tparam Allocator The allocator to rebind to bytes.
 @param initial_capacity Minimum capacity in bytes to request before writing. A value above
 the vector's `max_size()` makes `encode` return @ref error::input_too_long.
 @param allocator The allocator of the returned vector, rebound to bytes.
 @return A policy that allows growth beyond the requested capacity.
*/
template <class Allocator = std::allocator<std::uint8_t>>
[[nodiscard]] constexpr dynamic_t<Allocator> reserve(std::size_t initial_capacity,
                                                     Allocator const& allocator = {}) {
    return {initial_capacity, allocator};
}

/**
 A one-pass append to a reusable byte vector.

 @tparam Allocator The vector's allocator.
*/
template <class Allocator>
struct reuse_t {
    /** The destination, which outlives the call. */
    std::vector<std::uint8_t, Allocator>& target;
};

/**
 Appends a value encoding to a byte vector without sizing the value first.

 The value codec must support `encode_append` and the operation must be public.
 A failed call restores the vector's contents and size, though its capacity may grow.
 Clear the vector before calling `encode` to reuse its storage for a new result.

 @tparam Allocator The vector's allocator.
 @param target A vector disjoint from the input.
 @return A policy that borrows the vector.
*/
template <class Allocator>
[[nodiscard]] constexpr reuse_t<Allocator> reuse(
    std::vector<std::uint8_t, Allocator>& target) noexcept {
    return {target};
}

/**
 The tag that gives the result as a `std::basic_string<char, std::char_traits<char>, A>`, both
 ways (the bytes of a decode as characters), `A` the allocator rebound to `char`; also callable
 with an allocator that it keeps (B40).

 @tparam Allocator The allocator of the string, `std::allocator<char>` for the object
 `return_string`.
*/
template <class Allocator = std::allocator<char>>
struct return_string_t {
    /** The allocator the string is constructed with. */
    Allocator allocator;

    /**
     A tag that gives the string over `other`, which is used through `std::allocator_traits`.

     @tparam Other The type of the allocator.
     @param other The allocator.
     @return The tag.
    */
    template <class Other>
        requires requires { typename std::allocator_traits<Other>::value_type; }
    [[nodiscard]] constexpr return_string_t<Other> operator()(Other const& other) const noexcept {
        return return_string_t<Other>{other};
    }
};

/** The tag `return_string`: a `std::string`, or with an allocator `return_string(allocator)`. */
inline constexpr return_string_t<> return_string{};

/**
 The tag that makes the operation secret (D10) and gives D9's secret result: `secret_text<N>` from
 `encode` (`secret_bytes<N>` for a value codec of bytes) and `secret_bytes<N>` from `decode` when
 the bound is known at compile time, ignoring the allocator, and otherwise
 `basic_secret_string<A>` (`basic_secret_byte_vector<A>` for bytes), `A` the allocator rebound to
 the element; also callable with an allocator that it keeps (B40).

 @tparam Allocator The allocator of a heap result, `std::allocator<char>` for the object `secret`.
*/
template <class Allocator = std::allocator<char>>
struct secret_t {
    /** The operation is secret (D8). */
    static constexpr bool secret = true;

    /** The allocator a heap result is constructed with, rebound to its element. */
    Allocator allocator;

    /**
     A tag that gives a heap result over `other`, which is used through `std::allocator_traits`.

     @tparam Other The type of the allocator.
     @param other The allocator.
     @return The tag.
    */
    template <class Other>
        requires requires { typename std::allocator_traits<Other>::value_type; }
    [[nodiscard]] constexpr secret_t<Other> operator()(Other const& other) const noexcept {
        return secret_t<Other>{other};
    }
};

/** The tag `secret`: a secret result, or with an allocator `secret(allocator)`. */
inline constexpr secret_t<> secret{};

/**
 The tag that gives `N` elements in place: `text<N>` from `encode`, `bytes<N>` from `decode`.

 A value codec of bytes encodes into `bytes<N>`. A result that does not fit is
 @ref error::output_too_small.

 @tparam N The most elements.
*/
template <std::size_t N>
struct fixed {
    /** The most elements. */
    static constexpr std::size_t capacity = N;
};

}  // namespace tokens

namespace detail {

/**
 A token that appends the result to a string or a vector; its result is the container.

 `append_to` gives the token of a public operation; in a secret one the core converts through
 `wiping()`, whose token wipes, by `secure::erase_secret`, the elements it takes back from the
 container: all those appended when the conversion fails, the tail past the written count on
 success.

 @tparam Container The string or the vector.
 @tparam Wiped Whether the operation is secret.
*/
template <class Container, bool Wiped = false>
class appending_token {
public:
    /** The container, by reference, as Boost.URL's `append_to` gives it. */
    using result_type = Container&;

    /** Constructs a token that appends to `target`, which outlives it. */
    explicit appending_token(Container& target) noexcept : target_(&target) {}

    /** The token of a secret operation that appends to the same container. */
    [[nodiscard]] appending_token<Container, true> wiping() const noexcept {
        return appending_token<Container, true>{*target_};
    }

    /** Grows the container by `size` elements and returns a pointer to the new ones. */
    [[nodiscard]] auto* prepare(std::size_t size) {
        old_size_ = target_->size();
        target_->resize(saturating_add(old_size_, size));
        return target_->data() + old_size_;
    }

    /**
     Cuts the container to the `written` elements appended, the cut ones wiped when `Wiped`; the
     core passes at most the count it prepared, so that the container only shrinks.
    */
    void shrink_to(std::size_t written) noexcept { cut_to(old_size_ + written); }

    /**
     Puts the container back as it was before `prepare`, the elements appended wiped when
     `Wiped`.
    */
    void abandon() noexcept { cut_to(old_size_); }

    /** The container. */
    [[nodiscard]] result_type result() noexcept { return *target_; }

private:
    /**
     Cuts the container to `kept` elements, at most its size, wiping the others first when `Wiped`.
     A string's or a vector's `resize` down to a smaller size erases the elements past it, bytes
     or characters, and neither allocates nor throws.
    */
    // NOLINTNEXTLINE(bugprone-exception-escape): a resize down cannot throw
    void cut_to(std::size_t kept) noexcept {
        BOOST_ASSERT(kept <= target_->size());
        if constexpr (Wiped) {
            secure::erase_secret(std::span{*target_}.subspan(kept));
        }
        target_->resize(kept);
    }

    Container* target_;
    std::size_t old_size_ = 0;
};

/**
 A token that replaces the content of a string or a vector with the result, and leaves it as it
 was when the operation fails (the owner's ruling): the conversion writes into a scratch, and the
 container gets the result only on success, by one copy.

 Through the token contract, the scratch is a container of the target's own type and allocator,
 which `prepare` allocates (an allocation that throws leaves the target untouched); `result`
 copies it into the target, which keeps its buffer when it holds the result, and gives the
 scratch back at once. When the bound is known at compile time and at most
 `in_place_scratch_limit` elements, the core converts into a scratch in place instead and gives
 the result to `assign`. `assign_to` gives the token of a public operation; in a secret one the
 core converts through `wiping()`, whose token wipes the scratch, by `secure::erase_secret`,
 before it gives it back, also when an allocation throws.

 @tparam Container The string or the vector.
 @tparam Wiped Whether the operation is secret.
*/
template <class Container, bool Wiped = false>
class assigning_token {
public:
    /** The container, by reference, as Boost.URL's `assign_to` gives it. */
    using result_type = Container&;

    /** The element of the container: `char` or `std::uint8_t`. */
    using element_type = Container::value_type;

    /** Constructs a token that assigns to `target`, which outlives it. */
    explicit assigning_token(Container& target) noexcept : target_(&target) {}

    /**
     A copy of a token takes its target alone and has no scratch: the scratch belongs to the
     operation that prepared it, and a copy would duplicate an engaged secret one. The core copies
     tokens that are not prepared yet.
    */
    assigning_token(assigning_token const& other) noexcept : target_(other.target_) {}

    /**
     A copy assignment takes the target of `other` and gives this token's own scratch back,
     wiped when `Wiped`: it belonged to the old target's operation; `other` keeps its own.
    */
    assigning_token& operator=(assigning_token const& other) noexcept {
        if (this != &other) {
            target_ = other.target_;
            release_scratch();
        }
        return *this;
    }

    /**
     A move takes the target alone, as a copy does: an engaged scratch stays with `other`, which
     gives it back when it goes, so that none is dropped or duplicated.
    */
    assigning_token(assigning_token&& other) noexcept : target_(other.target_) {}

    /** A move assignment takes the target alone, as the copy assignment does. */
    assigning_token& operator=(assigning_token&& other) noexcept {
        if (this != &other) {
            target_ = other.target_;
            release_scratch();
        }
        return *this;
    }

    /** Gives the scratch back, wiped when `Wiped`, if the operation did not. */
    ~assigning_token() { release_scratch(); }

    /** The token of a secret operation that assigns to the same container. */
    [[nodiscard]] assigning_token<Container, true> wiping() const noexcept {
        return assigning_token<Container, true>{*target_};
    }

    /**
     Makes a scratch of `size` elements, of the target's allocator, and returns them; the target is
     untouched.
    */
    [[nodiscard]] element_type* prepare(std::size_t size) {
        scratch_.emplace(target_->get_allocator());
        scratch_->resize(size);
        return scratch_->data();
    }

    /**
     Cuts the scratch to the `written` elements, the others wiped when `Wiped`; the core passes at
     most the count it prepared, so that the scratch only shrinks, which neither allocates nor
     throws.
    */
    // NOLINTNEXTLINE(bugprone-exception-escape): a resize down cannot throw
    void shrink_to(std::size_t written) noexcept {
        BOOST_ASSERT(written <= scratch().size());
        if constexpr (Wiped) {
            secure::erase_secret(std::span{scratch()}.subspan(written));
        }
        scratch().resize(written);
    }

    /** Gives the scratch back, wiped when `Wiped`: the target keeps its content. */
    void abandon() noexcept { release_scratch(); }

    /**
     Copies the scratch into the target and gives it back, wiped when `Wiped`; when the copy's
     allocation throws, the target is as it was.
    */
    [[nodiscard]] result_type result() {
        assign(std::span<element_type const>{scratch()});
        release_scratch();
        return *target_;
    }

    /**
     Replaces the content of the target with `written`, or leaves it as it was when the allocation
     this needs throws: in the target's own buffer when it holds them, else in a new container of
     its allocator, swapped in.

     @param written The elements of the result.
     @return The target.
    */
    result_type assign(std::span<element_type const> written) {
        // Through pointers, which every standard library copies directly: an iterator of another
        // type may be copied through a temporary container first (libc++ does so for a checked
        // iterator), an unwiped copy of a secret.
        element_type const* const first = written.data();
        element_type const* const last = first + written.size();
        if (written.size() <= target_->capacity()) {
            target_->assign(first, last);
        } else {
            Container fresh(target_->get_allocator());
            fresh.assign(first, last);
            target_->swap(fresh);
        }
        return *target_;
    }

private:
    /** The scratch, which `prepare` made: the core calls `prepare` before every other member. */
    [[nodiscard]] Container& scratch() noexcept {
        BOOST_ASSERT(scratch_.has_value());
        return *scratch_;
    }

    /** Wipes the scratch's whole buffer when `Wiped` and gives it back, if there is one. */
    // NOLINTNEXTLINE(bugprone-exception-escape): a resize within the capacity cannot throw
    void release_scratch() noexcept {
        if constexpr (Wiped) {
            if (scratch_) {
                // Within the capacity: no allocation, and every element a part of the container.
                scratch_->resize(scratch_->capacity());
                secure::erase_secret(*scratch_);
            }
        }
        scratch_.reset();
    }

    Container* target_;
    std::optional<Container> scratch_;
};

/**
 The scratch in place of an operation into `assign_to` whose bound, `N`, is known at compile
 time and at most `in_place_scratch_limit`: a token of `N` elements whose result is the elements
 written, wiped when it goes when `Wiped`, a secret operation's. Its elements are not zeroed when
 it is made: the conversion writes those it prepares before they are read.

 @tparam Element `char` or `std::uint8_t`.
 @tparam N The most elements.
 @tparam Wiped Whether the operation is secret.
*/
template <class Element, std::size_t N, bool Wiped>
class in_place_scratch {
public:
    /** The elements written. */
    using result_type = std::span<Element const>;

    /** The most elements. */
    static constexpr std::size_t capacity = N;

    /** An empty scratch, its elements not zeroed. */
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-member-init,hicpp-member-init): written before read
    in_place_scratch() noexcept = default;

    /** Not copyable: the elements are the operation's. */
    in_place_scratch(in_place_scratch const&) = delete;
    /** Not copyable: the elements are the operation's. */
    in_place_scratch& operator=(in_place_scratch const&) = delete;
    /** Not movable: the elements are the operation's. */
    in_place_scratch(in_place_scratch&&) = delete;
    /** Not movable: the elements are the operation's. */
    in_place_scratch& operator=(in_place_scratch&&) = delete;

    /** Wipes the elements prepared, when `Wiped`. */
    ~in_place_scratch() {
        if constexpr (Wiped) {
            secure::erase_secret(std::span<Element>{elements_}.first(prepared_));
        }
    }

    /** Returns `size` elements, which the core made sure fit. */
    [[nodiscard]] Element* prepare(std::size_t size) noexcept {
        prepared_ = size;
        written_ = size;
        return elements_.data();
    }

    /** Keeps the `written` elements. */
    void shrink_to(std::size_t written) noexcept { written_ = written; }

    /** The elements written. */
    [[nodiscard]] result_type result() const noexcept { return {elements_.data(), written_}; }

private:
    std::array<Element, N> elements_;
    std::size_t prepared_ = 0;
    std::size_t written_ = 0;
};

/** Whether `T` is the token of `assign_to`. */
template <class T>
inline constexpr bool is_assigning_token = false;

/** The token of `assign_to`. */
template <class Container, bool Wiped>
inline constexpr bool is_assigning_token<assigning_token<Container, Wiped>> = true;

/** Whether `T` is the token of `append_to` or `assign_to` of a public operation. */
template <class T>
inline constexpr bool is_public_container_token = false;

/** The token of `append_to` of a public operation. */
template <class Container>
inline constexpr bool is_public_container_token<appending_token<Container, false>> = true;

/** The token of `assign_to` of a public operation. */
template <class Container>
inline constexpr bool is_public_container_token<assigning_token<Container, false>> = true;

/**
 A token that gives a string of its own, made with the allocator it was constructed with.

 In a secret operation (`Wiped`) it wipes, by `secure::erase_secret`, what the caller does not get:
 the characters written when the conversion fails, the tail past the written count, and what its
 string still holds when it goes (a short string's characters stay in a moved-from one).

 @tparam String The string.
 @tparam Wiped Whether the operation is secret.
*/
template <class String, bool Wiped>
class returning_token {
public:
    /** The string. */
    using result_type = String;

    /** Constructs a token whose string is made with `allocator_value`. */
    explicit returning_token(String::allocator_type const& allocator_value) noexcept
        : value_(allocator_value) {}

    /** Not copyable: the string is the operation's. */
    returning_token(returning_token const&) = delete;
    /** Not copyable: the string is the operation's. */
    returning_token& operator=(returning_token const&) = delete;
    /** Not movable: the token is the operation's. */
    returning_token(returning_token&&) = delete;
    /** Not movable: the token is the operation's. */
    returning_token& operator=(returning_token&&) = delete;

    /** Wipes the whole buffer of the string, when `Wiped`. */
    // NOLINTNEXTLINE(bugprone-exception-escape): a resize within the capacity cannot throw
    ~returning_token() {
        if constexpr (Wiped) {
            // Within the capacity: no allocation, and every character a part of the string.
            value_.resize(value_.capacity());
            secure::erase_secret(value_);
        }
    }

    /** Resizes the string to `size` characters and returns a pointer to them. */
    [[nodiscard]] char* prepare(std::size_t size) {
        value_.resize(size);
        return value_.data();
    }

    /** Cuts the string to the `written` characters, the others wiped when `Wiped`. */
    void shrink_to(std::size_t written) {
        if constexpr (Wiped) {
            secure::erase_secret(std::span{value_}.subspan(written));
        }
        value_.resize(written);
    }

    /** Wipes the characters written, when `Wiped`: the caller gets none of them. */
    void abandon() noexcept {
        if constexpr (Wiped) {
            secure::erase_secret(value_);
        }
    }

    /** The string, moved out. */
    [[nodiscard]] result_type result() noexcept { return std::move(value_); }

private:
    String value_;
};

/**
 A token that gives `text<N>` or `bytes<N>`: the elements in place, nothing allocated.

 The elements past the written count are zero, as the result's own are. In a secret operation
 (`Wiped`) it wipes, by `secure::erase_secret`, the elements written when the conversion fails, the
 tail past the written count, and its own copy of the result when it goes.

 @tparam Fixed `text<N>` or `bytes<N>`.
 @tparam Wiped Whether the operation is secret.
*/
template <class Fixed, bool Wiped>
class fixed_token {
public:
    /** The fixed result. */
    using result_type = Fixed;

    /** The most elements. */
    static constexpr std::size_t capacity = Fixed::capacity();

    /** A token of no elements. */
    fixed_token() noexcept = default;

    /** Not copyable: the elements are the operation's. */
    fixed_token(fixed_token const&) = delete;
    /** Not copyable: the elements are the operation's. */
    fixed_token& operator=(fixed_token const&) = delete;
    /** Not movable: the token is the operation's. */
    fixed_token(fixed_token&&) = delete;
    /** Not movable: the token is the operation's. */
    fixed_token& operator=(fixed_token&&) = delete;

    /** Wipes the elements it holds, when `Wiped`. */
    ~fixed_token() {
        if constexpr (Wiped) {
            secure::erase_secret(fixed_access::writable(value_).first(held_));
        }
    }

    /** Sets the size and returns a pointer to the elements, which the core made sure fit. */
    [[nodiscard]] auto* prepare(std::size_t size) noexcept {
        held_ = size;
        fixed_access::resize(value_, size);
        return fixed_access::writable(value_).data();
    }

    /** Sets the size to the `written` elements, the others zeroed (wiped when `Wiped`). */
    void shrink_to(std::size_t written) noexcept {
        auto const cut = fixed_access::writable(value_).subspan(written, held_ - written);
        if constexpr (Wiped) {
            secure::erase_secret(cut);
        } else {
            std::ranges::fill(cut, 0);
        }
        held_ = written;
        fixed_access::resize(value_, written);
    }

    /** Wipes the elements written, when `Wiped`: the caller gets none of them. */
    void abandon() noexcept {
        if constexpr (Wiped) {
            secure::erase_secret(fixed_access::writable(value_).first(held_));
        }
        held_ = 0;
        fixed_access::resize(value_, 0);
    }

    /** The fixed result. */
    [[nodiscard]] result_type result() noexcept { return value_; }

private:
    Fixed value_{};
    std::size_t held_ = 0;
};

/** Whether `T` is a `return_string_t`. */
template <class T>
inline constexpr bool is_return_string = false;

/** A `return_string_t`. */
template <class Allocator>
inline constexpr bool is_return_string<tokens::return_string_t<Allocator>> = true;

/** Whether `T` is a `tokens::fixed`. */
template <class T>
inline constexpr bool is_fixed_tag = false;

/** A `tokens::fixed`. */
template <std::size_t N>
inline constexpr bool is_fixed_tag<tokens::fixed<N>> = true;

/** Whether `T` is a `tokens::secret_t`. */
template <class T>
inline constexpr bool is_secret_tag = false;

/** A `tokens::secret_t`. */
template <class Allocator>
inline constexpr bool is_secret_tag<tokens::secret_t<Allocator>> = true;

/** A tag of `codecs::tokens` that is no token of itself: the core makes the token of it. */
template <class T>
concept token_tag = std::same_as<T, tokens::automatic> || is_return_string<T> || is_fixed_tag<T> ||
                    is_secret_tag<T>;

/** What `encode` and `decode` take as a token: a tag, or an object of the token contract. */
template <class T>
concept token_argument =
    token_tag<std::remove_cvref_t<T>> || byte_token<std::remove_reference_t<T>>;

/**
 The concrete token of a `return_string`: the string made with the tag's allocator, rebound to
 `char`, which wipes what the caller does not get when `Secret`.
*/
template <bool Bytes, bool Secret, class Allocator>
[[nodiscard]] auto concrete_token(tokens::return_string_t<Allocator> const& tag_value) {
    using string_allocator = std::allocator_traits<Allocator>::template rebind_alloc<char>;
    using string_type = std::basic_string<char, std::char_traits<char>, string_allocator>;
    return returning_token<string_type, Secret>{string_allocator{tag_value.allocator}};
}

/**
 The concrete token of `fixed<N>`: `text<N>` for text, `bytes<N>` for bytes, which wipes what the
 caller does not get when `Secret`.
*/
template <bool Bytes, bool Secret, std::size_t N>
[[nodiscard]] auto concrete_token(tokens::fixed<N> const& /*tag_value*/) noexcept {
    if constexpr (Bytes) {
        return fixed_token<bytes<N>, Secret>{};
    } else {
        return fixed_token<text<N>, Secret>{};
    }
}

/**
 The token of `append_to` or `assign_to` in a secret operation: the one of the same container that
 wipes what the container does not get.
*/
template <bool Bytes, bool Secret, class Token>
    requires(Secret && is_public_container_token<Token>)
[[nodiscard]] auto concrete_token(Token& token_object) noexcept {
    return token_object.wiping();
}

/** A token that is one already: used as given. */
template <bool Bytes, bool Secret, class Token>
    requires(byte_token<Token> && !token_tag<Token> &&
             !(Secret && is_public_container_token<Token>))
[[nodiscard]] constexpr Token& concrete_token(Token& token_object) noexcept {
    return token_object;
}

/**
 The type of the concrete token of `Token`, the argument of the operation as it was passed, in an
 operation that is secret when `Secret`.
*/
template <bool Bytes, bool Secret, class Token>
using concrete_token_t = std::remove_cvref_t<decltype(concrete_token<Bytes, Secret>(
    std::declval<std::remove_reference_t<Token>&>()))>;

/** Whether using `Token`, a concrete token, cannot throw: its `prepare` and `result` do not. */
template <class Token>
inline constexpr bool token_is_noexcept =
    noexcept(std::declval<Token&>().prepare(std::size_t{0})) &&
    noexcept(std::declval<Token&>().result());

}  // namespace detail

namespace tokens {

/**
 The tag that appends the result to `target`, a string of any traits and allocator.

 The string's own allocator is used. The operation returns `target` by reference, as Boost.URL's
 does; the bytes of a decode are appended as characters. The input must not be a part of
 `target`. In a secret operation the characters the string does not keep (all those appended when
 the operation fails) are wiped before it is cut.

 @tparam Traits The string's character traits.
 @tparam Allocator The string's allocator.
 @param target The string to append to.
 @return The token.
*/
template <class Traits, class Allocator>
[[nodiscard]] auto append_to(std::basic_string<char, Traits, Allocator>& target) noexcept {
    return detail::appending_token<std::basic_string<char, Traits, Allocator>>{target};
}

/**
 The tag that appends the bytes of a decode (or of a value codec of bytes) to `target`, a vector of
 any allocator.

 The vector's own allocator is used. The operation returns `target` by reference.

 @tparam Allocator The vector's allocator.
 @param target The vector to append to.
 @return The token.
*/
template <class Allocator>
[[nodiscard]] auto append_to(std::vector<std::uint8_t, Allocator>& target) noexcept {
    return detail::appending_token<std::vector<std::uint8_t, Allocator>>{target};
}

/**
 The tag that replaces the content of `target`, a string of any traits and allocator, with the
 result.

 The string's own allocator is used. The operation returns `target` by reference, and leaves it as
 it was when it fails, also after the conversion began (a value codec's own error) and when an
 allocation throws: the conversion writes into a scratch, in place when the bound is known at
 compile time and at most 4096 characters, else of the string's allocator (one allocation), and the
 string gets the result only on success, by one copy, so that the input may be a part of
 `target`. The string keeps its buffer when it holds the result. In a secret operation the scratch
 is wiped before it is given back.

 @tparam Traits The string's character traits.
 @tparam Allocator The string's allocator.
 @param target The string to assign to.
 @return The token.
*/
template <class Traits, class Allocator>
[[nodiscard]] auto assign_to(std::basic_string<char, Traits, Allocator>& target) noexcept {
    return detail::assigning_token<std::basic_string<char, Traits, Allocator>>{target};
}

/**
 The tag that replaces the content of `target`, a vector of any allocator, with the bytes of a
 decode (or of a value codec of bytes).

 The vector's own allocator is used. The operation returns `target` by reference, and leaves it as
 it was when it fails, as `assign_to` of a string does.

 @tparam Allocator The vector's allocator.
 @param target The vector to assign to.
 @return The token.
*/
template <class Allocator>
[[nodiscard]] auto assign_to(std::vector<std::uint8_t, Allocator>& target) noexcept {
    return detail::assigning_token<std::vector<std::uint8_t, Allocator>>{target};
}

}  // namespace tokens

}  // namespace webcpp::codecs

#endif  // WEBCPP_CODECS_DETAIL_CORE_TOKENS_HPP
