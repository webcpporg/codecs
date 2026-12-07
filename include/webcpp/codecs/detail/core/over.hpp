// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

/**
 The composition of webcpp::codecs (D11): `over`, a format that encodes with its inner link and
 then with its outer one, and decodes with the outer link and then the inner one, holding the
 bytes between them in an intermediate of its own.
*/
#ifndef WEBCPP_CODECS_DETAIL_CORE_OVER_HPP
#define WEBCPP_CODECS_DETAIL_CORE_OVER_HPP

#include <webcpp/codecs/config.hpp>

#include <webcpp/codecs/detail/core/contract.hpp>
#include <webcpp/codecs/detail/core/error.hpp>
#include <webcpp/codecs/detail/core/secrecy.hpp>
#include <webcpp/codecs/detail/core/secret_types.hpp>
#include <webcpp/codecs/detail/core/size_maximum.hpp>
#include <webcpp/codecs/detail/core/sizes.hpp>
#include <webcpp/secure/erase_secret.hpp>

#include <algorithm>
#include <array>
#include <concepts>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <memory>
#include <optional>
#include <span>
#include <string_view>
#include <type_traits>
#include <utility>
#include <vector>

namespace webcpp::codecs {

namespace detail {

/**
 The name of the chain of `Outer` over `Inner`, joined in a static array that lives as long as
 the program.
*/
template <class Outer, class Inner>
struct over_name {
    /** The separator between the two names. */
    static constexpr std::string_view separator = " over ";

    /** The characters of the joined name. */
    static constexpr std::size_t size = std::string_view{Outer::name}.size() + separator.size() +
                                        std::string_view{Inner::name}.size();

    /** The joined name's characters. */
    static constexpr std::array<char, size> characters = [] {
        std::array<char, size> joined{};
        std::size_t position = 0;
        for (std::string_view const part :
             {std::string_view{Outer::name}, separator, std::string_view{Inner::name}}) {
            for (char const character : part) {
                joined[position++] = character;
            }
        }
        return joined;
    }();

    /** The name, which views `characters`. */
    static constexpr std::string_view value{characters.data(), size};
};

}  // namespace detail

/**
 The composition of two formats: encoding encodes with `inner` and then encodes that output with
 `outer`, decoding decodes with `outer` and then decodes that output with `inner`.

 `Outer` is a format with a `codec` (text feeds it as bytes); `Inner` is a format with a `codec`, or
 one a `value_codec` converts a value in. Both are constrained by the concept `format`: a value
 codec's format is copyable and has a `name` as every format has. `over` is a format whose `name` is
 the name of the outer link, then the characters " over ", then the name of the inner link, and
 class template argument deduction builds it from the two links, with or without the allocator as a
 third argument. A chain is constant time when both links are, and secret when any link's operation
 is: the core runs the links' secret overloads (ruling R7) and the intermediate is wiped by
 `secure::erase_secret`, in place or before its allocator gets it back.

 The intermediate, the bytes between the links, is held in place when its bound is known at
 compile time, which is when the input's type states its size (`std::array`, `std::span` of a
 static extent, `secure::secret`, `text<N>`, `bytes<N>`), the value codec of an encode states
 `max_encoded_size`, or the value codec of a decode states its decode bound,
 `max_decode_input_size`, of at most 4096 bytes (`detail::in_place_scratch_limit`, owner decision
 30), the smaller bound then held; it is otherwise made with `allocator`, which is used for nothing
 else, so that `over<Outer, Inner>` allocates through `std::allocator`. A decode of a value
 refuses an intermediate longer than the inner value codec's decode bound with
 `error::input_too_long` before it is made, after the outer link's own error, as a direct decode
 refuses that input (owner decision 29): nothing is written, allocated or wiped; so a value codec
 with a bound of at most 4096 bytes is decoded from a `std::string_view` with no heap, and one with
 a bound above it from the allocator, of exactly the written size. `over`'s own value codec states
 no decode bound (design R8): a link may decode a text longer than the longest it writes, so in a
 chain of chains only the level whose inner link is that value codec holds its intermediate in
 place for a text of a dynamic size. The exact `encoded_size` and
 `decoded_size` run the inner link into the intermediate (ruling R3): with a heap intermediate they
 allocate, so those, `encode` and `decode` are not `noexcept` and an exception of the allocator
 reaches the caller, the buffer forms of the core among them (the one allocating buffer form),
 and with a bound known at compile time they are `noexcept` and allocate nothing. A fault of a
 link's configuration is the chain's, the outer link's first: every form reports it before it
 reads any data, in either link. A fault of a link's encode (its codec's `encode_fault`) is the
 chain's too, before the core's size check and any token's `prepare`: the inner link's always, and
 the outer link's on the intermediate when that is in place; with a heap intermediate the outer
 link's is found by its `encode`, after `prepare` (detail::encode_probe). Its transformers,
 `encoder(chain)` and `decoder(chain)`, stream through a pipe of the links' streams when both links
 stream natively (format_transformer.hpp).

 An intermediate in place is held for every bound an input's static size or an encoded bound
 gives, with no cap, so that `over` with a static bound allocates nothing, as the spec's Allocation
 requirement says; a decode bound is held in place up to the cap alone. Its cost is the stack: an
 array of the middle bound (the inner link's bound on the input's size for an encode, the smaller
 of the outer link's bound on the text's size and the decode bound for a decode) in the frame of
 each of `over`'s functions, one for each level of a chain of chains. A caller with a large input
 of a static size who wants the intermediate on the heap passes it as a view of a dynamic extent
 (`std::span<std::uint8_t const>`, `std::string_view`), whose intermediate comes from `allocator`
 unless a decode bound of at most 4096 bytes holds it in place; the allocator of a result or a
 token is not the intermediate's.

 @tparam Outer The format that writes the final text and reads it first.
 @tparam Inner The format whose bytes the outer link encodes and decodes.
 @tparam Allocator The allocator of the heap intermediate.
*/
template <format Outer, format Inner, class Allocator = std::allocator<std::uint8_t>>
struct over {
    /** The outer link. */
    Outer outer;
    /** The inner link. */
    Inner inner;
    /** The allocator of the heap intermediate, used for nothing else. */
    Allocator allocator;

    /** The name: the outer link's, " over ", and the inner link's. */
    static constexpr std::string_view name = detail::over_name<Outer, Inner>::value;

    /**
     Makes a chain of the two links and the allocator of its heap intermediate.

     @param outer_link The outer link.
     @param inner_link The inner link.
     @param allocator_value The allocator of the heap intermediate.
    */
    // The allocator is taken by reference to const and copied, as the standard containers take
    // it: an allocator's copy cannot throw, and is cheap.
    // NOLINTBEGIN(modernize-pass-by-value)
    constexpr over(Outer outer_link, Inner inner_link,
                   Allocator const& allocator_value =
                       Allocator{}) noexcept(std::is_nothrow_move_constructible_v<Outer> &&
                                             std::is_nothrow_move_constructible_v<Inner> &&
                                             std::is_nothrow_copy_constructible_v<Allocator>)
        : outer(std::move(outer_link)), inner(std::move(inner_link)), allocator(allocator_value) {}

    // NOLINTEND(modernize-pass-by-value)

    /** A copy of a chain: the links and the allocator, `noexcept` when their copies are. */
    constexpr over(over const&) = default;

    /** A move of a chain: the links and the allocator, `noexcept` when their moves are. */
    constexpr over(over&&) = default;

    /**
     Takes the links and the allocator of `other`.

     An allocator that cannot be assigned, as `std::pmr::polymorphic_allocator`, is made again
     from `other`'s: a chain is a value, whatever its allocator, and a format is copyable.

     @param other The chain to copy.
     @return This chain.
    */
    constexpr over& operator=(over const& other) noexcept(
        std::is_nothrow_copy_assignable_v<Outer> && std::is_nothrow_copy_assignable_v<Inner> &&
        nothrow_take_allocator<Allocator const&>) {
        if (this != &other) {
            outer = other.outer;
            inner = other.inner;
            take_allocator(other.allocator);
        }
        return *this;
    }

    /**
     Takes the links and the allocator of `other`, as the copy assignment does.

     @param other The chain to take.
     @return This chain.
    */
    constexpr over& operator=(over&& other) noexcept(std::is_nothrow_move_assignable_v<Outer> &&
                                                     std::is_nothrow_move_assignable_v<Inner> &&
                                                     nothrow_take_allocator<Allocator&&>) {
        if (this != &other) {
            outer = std::move(other.outer);
            inner = std::move(other.inner);
            take_allocator(std::move(other.allocator));
        }
        return *this;
    }

    /** Destroys the chain. */
    constexpr ~over() = default;

private:
    /**
     Whether taking an allocator from a `Source` cannot throw: its assignment, or where it has
     none, its construction.
    */
    template <class Source>
    static constexpr bool nothrow_take_allocator =
        std::is_assignable_v<Allocator&, Source>
            ? std::is_nothrow_assignable_v<Allocator&, Source>
            : std::is_nothrow_constructible_v<Allocator, Source>;

    /** Assigns `source` to the allocator, or makes it again where it has no assignment. */
    template <class Source>
    constexpr void take_allocator(Source&& source) noexcept(nothrow_take_allocator<Source&&>) {
        if constexpr (std::is_assignable_v<Allocator&, Source>) {
            allocator = std::forward<Source>(source);
        } else {
            // An allocator's copy and move cannot throw: the chain is never left with none.
            std::destroy_at(&allocator);
            std::construct_at(&allocator, std::forward<Source>(source));
        }
    }
};

/**
 Deduces `over<Outer, Inner>` from the two links.

 @tparam Outer The outer link's type.
 @tparam Inner The inner link's type.
*/
template <class Outer, class Inner>
over(Outer, Inner) -> over<Outer, Inner>;

/**
 Deduces `over<Outer, Inner, Allocator>` from the two links and the allocator of the heap
 intermediate.

 @tparam Outer The outer link's type.
 @tparam Inner The inner link's type.
 @tparam Allocator The allocator's type.
*/
template <class Outer, class Inner, class Allocator>
over(Outer, Inner, Allocator) -> over<Outer, Inner, Allocator>;

/** Forwards operation entry once to each link before any composed preflight.
 @tparam Outer The outer representation.
 @tparam Inner The inner value representation.
 @tparam Allocator The intermediate allocator.
*/
template <format Outer, format Inner, class Allocator>
struct operation_entry<over<Outer, Inner, Allocator>> {
    /** Enters both links without running their conversions or size calculations.
     @param chain The configured format composition.
    */
    static void begin(over<Outer, Inner, Allocator> const& chain) noexcept {
        detail::enter_operation(chain.outer);
        detail::enter_operation(chain.inner);
    }
};

namespace detail {

/**
 A chain's inner link, through which a value type that declares its formats composes (design D9):
 the pair of a chain the type does not list converts when its inner link's does.

 @tparam Outer The outer link's type.
 @tparam Inner The inner link's type.
 @tparam Allocator The allocator's type.
*/
template <class Outer, class Inner, class Allocator>
struct composition_inner<over<Outer, Inner, Allocator>> {
    /** The inner link's type. */
    using type = Inner;
};

/**
 The fault of a chain's configuration: the outer link's, else the inner link's, a link that is a
 chain asked in turn. It is the core's probe of every chain, of a value codec's link too, which
 has no `codec` to ask, so that every form of `over` reports it before it reads any data (B23).

 @tparam Outer The outer link's type.
 @tparam Inner The inner link's type.
 @tparam Allocator The allocator's type.
*/
template <class Outer, class Inner, class Allocator>
struct configuration_probe<over<Outer, Inner, Allocator>> {
    /**
     The fault of `chain`'s configuration.

     @param chain The chain.
     @return The outer link's fault, else the inner link's, or `std::nullopt` when neither has one.
    */
    [[nodiscard]] static constexpr std::optional<error> fault(
        over<Outer, Inner, Allocator> const& chain) noexcept {
        if (std::optional<error> const outer_fault = configuration_fault_of(chain.outer)) {
            return outer_fault;
        }
        return configuration_fault_of(chain.inner);
    }
};

/** The most bytes the intermediate of a link's encode holds when its input holds `Bound`. */
template <class Link, std::size_t Bound>
[[nodiscard]] constexpr std::size_t encoded_bound() noexcept {
    if constexpr (Bound == std::dynamic_extent) {
        return std::dynamic_extent;
    } else {
        // A bound that saturates is SIZE_MAX, which is std::dynamic_extent: no size to hold in
        // place.
        return codec<Link>::max_encoded_size(Bound);
    }
}

/** The most bytes the intermediate of a link's decode holds when its text holds `Bound`. */
template <class Link, std::size_t Bound>
[[nodiscard]] constexpr std::size_t decoded_bound() noexcept {
    if constexpr (Bound == std::dynamic_extent) {
        return std::dynamic_extent;
    } else {
        return codec<Link>::max_decoded_size(Bound);
    }
}

/**
 Whether `size` is no size to hold an intermediate of: past `Bound`, a bound known at compile
 time, or `SIZE_MAX`, which a link's size says when it does not fit.
*/
template <std::size_t Bound>
[[nodiscard]] constexpr bool past_bound(std::size_t size) noexcept {
    if constexpr (Bound == std::dynamic_extent) {
        return size == detail::size_maximum;
    } else {
        return size > Bound;
    }
}

/** The bytes of an intermediate of at most `Bound` bytes, as the view the next link is given. */
template <std::size_t Bound>
using intermediate_bytes = std::conditional_t<Bound == std::dynamic_extent,
                                              std::span<std::uint8_t const>, bounded_bytes<Bound>>;

/** The characters of an intermediate of at most `Bound` characters, as the next link is given. */
template <std::size_t Bound>
using intermediate_text =
    std::conditional_t<Bound == std::dynamic_extent, std::string_view, bounded_text<Bound>>;

/**
 The intermediate of a chain whose bound is known at compile time: `Bound` bytes in place, wiped
 when it goes if `Secret`. Its bytes are not zeroed when it is made: the first link writes those
 it asks for before the second reads them.

 @tparam Bound The most bytes.
 @tparam Secret Whether the chain is secret.
*/
template <std::size_t Bound, bool Secret>
class in_place_intermediate {
public:
    /**
     Makes an intermediate of `byte_count` bytes, at most `Bound`; the allocator is not used.

     @param byte_count The bytes the first link writes.
    */
    template <class Allocator>
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-member-init,hicpp-member-init): written before read
    in_place_intermediate(std::size_t byte_count, Allocator const& /*allocator*/) noexcept
        : size_(byte_count) {}

    /** Not copyable: the bytes are the operation's. */
    in_place_intermediate(in_place_intermediate const&) = delete;
    /** Not copyable: the bytes are the operation's. */
    in_place_intermediate& operator=(in_place_intermediate const&) = delete;
    /** Not movable: the bytes are the operation's. */
    in_place_intermediate(in_place_intermediate&&) = delete;
    /** Not movable: the bytes are the operation's. */
    in_place_intermediate& operator=(in_place_intermediate&&) = delete;

    /** Wipes the bytes, when `Secret`. */
    ~in_place_intermediate() {
        if constexpr (Secret) {
            secure::erase_secret(bytes());
        }
    }

    /** The bytes, which the first link writes. */
    [[nodiscard]] std::span<std::uint8_t> bytes() noexcept { return {elements_.data(), size_}; }

private:
    std::array<std::uint8_t, Bound> elements_;
    std::size_t size_;
};

/**
 The intermediate of a chain whose bound is not known at compile time: bytes from the chain's
 allocator, wiped before it gets them back if `Secret`, also when an allocation throws.

 @tparam Secret Whether the chain is secret.
 @tparam Allocator The chain's allocator.
*/
template <bool Secret, class Allocator>
class heap_intermediate {
    using byte_allocator = std::allocator_traits<Allocator>::template rebind_alloc<std::uint8_t>;
    using storage_type = std::conditional_t<Secret, basic_secret_byte_vector<byte_allocator>,
                                            std::vector<std::uint8_t, byte_allocator>>;

public:
    /**
     Makes an intermediate of `byte_count` bytes with `allocator_value`, which may throw what the
     allocator throws.

     @param byte_count The bytes the first link writes.
     @param allocator_value The allocator.
    */
    heap_intermediate(std::size_t byte_count, Allocator const& allocator_value)
        : storage_(byte_allocator(allocator_value)), size_(byte_count) {
        if constexpr (Secret) {
            storage_.resize_for_overwrite(byte_count);
        } else {
            storage_.resize(byte_count);
        }
    }

    /** The bytes, which the first link writes. */
    [[nodiscard]] std::span<std::uint8_t> bytes() noexcept { return {storage_.data(), size_}; }

private:
    storage_type storage_;
    std::size_t size_;
};

/**
 The intermediate of a chain: in place when `Bound` is known, else from `Allocator`.

 @tparam Bound The most bytes, or `std::dynamic_extent` when not known at compile time.
 @tparam Secret Whether the chain is secret.
 @tparam Allocator The chain's allocator.
*/
template <std::size_t Bound, bool Secret, class Allocator>
using over_intermediate =
    std::conditional_t<Bound != std::dynamic_extent, in_place_intermediate<Bound, Secret>,
                       heap_intermediate<Secret, Allocator>>;

/**
 The first `count` bytes of `intermediate`, given to the next link as bytes: a `bounded_bytes` of
 `Bound` when it is known.
*/
template <std::size_t Bound, class Intermediate>
[[nodiscard]] intermediate_bytes<Bound> next_bytes(Intermediate& intermediate,
                                                   std::size_t count) noexcept {
    std::span<std::uint8_t const> const written =
        intermediate.bytes().first((std::min)(count, intermediate.bytes().size()));
    return intermediate_bytes<Bound>{written};
}

/**
 The first `count` bytes of `intermediate`, given to the next link as characters: a
 `bounded_text` of `Bound` when it is known.
*/
template <std::size_t Bound, class Intermediate>
[[nodiscard]] intermediate_text<Bound> next_text(Intermediate& intermediate,
                                                 std::size_t count) noexcept {
    std::span<std::uint8_t> const written = intermediate.bytes();
    // A byte is read through a char, which may alias any object.
    auto const* const first_character = reinterpret_cast<char const*>(written.data());
    std::string_view const characters{first_character, (std::min)(count, written.size())};
    return intermediate_text<Bound>{characters};
}

/** The intermediate's bytes as the characters the first link of an encode writes. */
template <class Intermediate>
[[nodiscard]] std::span<char> intermediate_characters(Intermediate& intermediate) noexcept {
    std::span<std::uint8_t> const written = intermediate.bytes();
    // A byte is written through a char, which may alias any object.
    return {reinterpret_cast<char*>(written.data()), written.size()};
}

/**
 Whether the functions of the links an encode of `View` through `Outer` over `Inner` calls cannot
 throw, and the intermediate is in place: `over`'s exact sizes, `encode` and `decode` are `noexcept`
 exactly then (ruling R3).
*/
template <bool Secret, class Outer, class Inner, class View>
[[nodiscard]] constexpr bool over_encode_is_noexcept() {
    constexpr std::size_t middle_bound = encoded_bound<Inner, view_bound_v<View>>();
    using middle_view = intermediate_bytes<middle_bound>;
    return middle_bound != std::dynamic_extent &&
           codec_encoded_size_is_noexcept<Secret, Inner, View>() &&
           codec_encode_is_noexcept<Secret, Inner, View>() &&
           codec_encoded_size_is_noexcept<Secret, Outer, middle_view>() &&
           codec_encode_is_noexcept<Secret, Outer, middle_view>();
}

/** Whether a decode of `View` through `Outer` over `Inner` cannot throw, as for an encode. */
template <bool Secret, class Outer, class Inner, class View>
[[nodiscard]] constexpr bool over_decode_is_noexcept() {
    constexpr std::size_t middle_bound = decoded_bound<Outer, view_bound_v<View>>();
    using middle_view = intermediate_text<middle_bound>;
    return middle_bound != std::dynamic_extent &&
           codec_decoded_size_is_noexcept<Secret, Outer, View>() &&
           codec_decode_is_noexcept<Secret, Outer, View>() &&
           codec_decoded_size_is_noexcept<Secret, Inner, middle_view>() &&
           codec_decode_is_noexcept<Secret, Inner, middle_view>();
}

/**
 The size a chain gives for an input its inner link refuses, as every size does: `SIZE_MAX` for a
 refusal for its size, 0 for any other.
*/
[[nodiscard]] inline std::size_t refused_link_size(
    boost::system::error_code const& refusal) noexcept {
    return refusal == error::input_too_long ? detail::size_maximum : 0;
}

/**
 The exact size of the text `chain` encodes `input_view` to: the inner link runs into the
 intermediate (ruling R3), then the outer link sizes what it holds, with the one rule of every size
 for an input a link refuses (`SIZE_MAX` for its size, 0 for any other fault). A chain whose
 configuration is at fault is 0, as the core's `encoded_size` is, and no link runs.
*/
template <bool Secret, class Outer, class Inner, class Allocator, byte_view View>
[[nodiscard]] std::size_t over_encoded_size(
    over<Outer, Inner, Allocator> const& chain,
    View input_view) noexcept(over_encode_is_noexcept<Secret, Outer, Inner, View>()) {
    if (configuration_fault_of(chain)) {
        // A link's functions are called only for a configuration without a fault (D3).
        return 0;
    }
    constexpr std::size_t middle_bound = encoded_bound<Inner, view_bound_v<View>>();
    std::size_t const middle_size = codec_encoded_size<Secret>(chain.inner, input_view);
    if (past_bound<middle_bound>(middle_size)) {
        // The input is past the bound its type stated, or its encoding does not fit: no size.
        return detail::size_maximum;
    }
    over_intermediate<middle_bound, Secret, Allocator> middle{middle_size, chain.allocator};
    result<std::size_t> const written =
        codec_encode<Secret>(chain.inner, input_view, intermediate_characters(middle));
    if (!written) {
        return refused_link_size(written.error());
    }
    // Read unchecked: the error was returned above.
    return codec_encoded_size<Secret>(chain.outer,
                                      next_bytes<middle_bound>(middle, written.unsafe_value()));
}

/** Writes the text `chain` encodes `input_view` to into `output_span`. */
template <bool Secret, class Outer, class Inner, class Allocator, byte_view View>
[[nodiscard]] result<std::size_t> over_encode(
    over<Outer, Inner, Allocator> const& chain, View input_view,
    std::span<char> output_span) noexcept(over_encode_is_noexcept<Secret, Outer, Inner, View>()) {
    constexpr std::size_t middle_bound = encoded_bound<Inner, view_bound_v<View>>();
    std::size_t const middle_size = codec_encoded_size<Secret>(chain.inner, input_view);
    if (past_bound<middle_bound>(middle_size)) {
        return error::input_too_long;
    }
    over_intermediate<middle_bound, Secret, Allocator> middle{middle_size, chain.allocator};
    result<std::size_t> const written =
        codec_encode<Secret>(chain.inner, input_view, intermediate_characters(middle));
    if (!written) {
        return written;
    }
    // Read unchecked: the error was returned above.
    return codec_encode<Secret>(
        chain.outer, next_bytes<middle_bound>(middle, written.unsafe_value()), output_span);
}

/**
 The exact size of the bytes `chain` decodes `text_characters` to: the outer link decodes into the
 intermediate (ruling R3), then the inner link sizes what it holds; the outer link's error is
 reported before the inner link's.
*/
template <bool Secret, class Outer, class Inner, class Allocator, character_view View>
[[nodiscard]] result<std::size_t> over_decoded_size(
    over<Outer, Inner, Allocator> const& chain,
    View text_characters) noexcept(over_decode_is_noexcept<Secret, Outer, Inner, View>()) {
    constexpr std::size_t middle_bound = decoded_bound<Outer, view_bound_v<View>>();
    result<std::size_t> const middle_size =
        codec_decoded_size<Secret>(chain.outer, text_characters);
    if (!middle_size) {
        return middle_size;
    }
    // Read unchecked: the error was returned above.
    if (past_bound<middle_bound>(middle_size.unsafe_value())) {
        return error::input_too_long;
    }
    std::size_t const middle_count = middle_size.unsafe_value();
    over_intermediate<middle_bound, Secret, Allocator> middle{middle_count, chain.allocator};
    result<std::size_t> const written =
        codec_decode<Secret>(chain.outer, text_characters, middle.bytes());
    if (!written) {
        return written;
    }
    return codec_decoded_size<Secret>(chain.inner,
                                      next_text<middle_bound>(middle, written.unsafe_value()));
}

/** Writes the bytes `chain` decodes `text_characters` to into `output_span`. */
template <bool Secret, class Outer, class Inner, class Allocator, character_view View>
[[nodiscard]] result<std::size_t> over_decode(
    over<Outer, Inner, Allocator> const& chain, View text_characters,
    std::span<std::uint8_t>
        output_span) noexcept(over_decode_is_noexcept<Secret, Outer, Inner, View>()) {
    constexpr std::size_t middle_bound = decoded_bound<Outer, view_bound_v<View>>();
    result<std::size_t> const middle_size =
        codec_decoded_size<Secret>(chain.outer, text_characters);
    if (!middle_size) {
        return middle_size;
    }
    // Read unchecked: the error was returned above.
    if (past_bound<middle_bound>(middle_size.unsafe_value())) {
        return error::input_too_long;
    }
    std::size_t const middle_count = middle_size.unsafe_value();
    over_intermediate<middle_bound, Secret, Allocator> middle{middle_count, chain.allocator};
    result<std::size_t> const written =
        codec_decode<Secret>(chain.outer, text_characters, middle.bytes());
    if (!written) {
        return written;
    }
    return codec_decode<Secret>(
        chain.inner, next_text<middle_bound>(middle, written.unsafe_value()), output_span);
}

}  // namespace detail

/**
 The codec of `over<Outer, Inner, Allocator>` when both links have a codec.

 Its bounds compose the links', its functions run the links through the core's dispatchers, and
 its overloads that take `detail::secret_tag` first run their secret arithmetic and wipe the
 intermediate (ruling R7). Its `configuration_fault` is the outer link's, else the inner link's,
 which the core checks before any data, so that the functions run on links whose configurations
 have no fault. They are `noexcept` exactly when the intermediate is in place (ruling
 R3), which is when the view of the input or of the text is a `detail::bounded_bytes` or a
 `detail::bounded_text`, the core's way to give a codec the bound its input's type states.

 @tparam Outer The outer link's type.
 @tparam Inner The inner link's type.
 @tparam Allocator The allocator's type.
*/
template <class Outer, class Inner, class Allocator>
    requires(detail::has_codec<Outer> && detail::has_codec<Inner>)
struct codec<over<Outer, Inner, Allocator>> {
    /** The chain's format. */
    using format_type = over<Outer, Inner, Allocator>;

    /** A chain is constant time when both links are. */
    static constexpr bool constant_time =
        codec<Outer>::constant_time && codec<Inner>::constant_time;

    /**
     The outer link's bound on the inner link's, saturated at `SIZE_MAX`.

     @param input_byte_count The bytes of the input.
     @return The bound on the text, `SIZE_MAX` when it does not fit.
    */
    static constexpr std::size_t max_encoded_size(std::size_t input_byte_count) noexcept {
        std::size_t const middle_size = codec<Inner>::max_encoded_size(input_byte_count);
        return middle_size == detail::size_maximum ? middle_size
                                                   : codec<Outer>::max_encoded_size(middle_size);
    }

    /**
     The inner link's bound on the outer link's, saturated at `SIZE_MAX`.

     @param text_character_count The characters of the text.
     @return The bound on the bytes, `SIZE_MAX` when it does not fit.
    */
    static constexpr std::size_t max_decoded_size(std::size_t text_character_count) noexcept {
        std::size_t const middle_size = codec<Outer>::max_decoded_size(text_character_count);
        return middle_size == detail::size_maximum ? middle_size
                                                   : codec<Inner>::max_decoded_size(middle_size);
    }

    /**
     The fault of the chain's configuration, which the core checks before any data: the outer
     link's, else the inner link's.

     @param chain The chain.
     @return The fault, or `std::nullopt` when neither link's configuration has one.
    */
    [[nodiscard]] static constexpr std::optional<error> configuration_fault(
        format_type const& chain) noexcept {
        return detail::configuration_probe<format_type>::fault(chain);
    }

    /**
     The fault an encode of `input_bytes` has, which the core asks before its size check: the
     inner link's, else the outer link's on the intermediate when that is in place (over.hpp's
     `encode_probe`); a `std::span` states no bound, so only the inner link's here.

     The core calls `encode_probe<over>`, which is secret-aware; this function probes with
     `Secret` false, so a direct caller with secret bytes must not use it.

     @param chain The chain.
     @param input_bytes The bytes.
     @return The fault, or `std::nullopt`.
    */
    [[nodiscard]] static std::optional<error> encode_fault(
        format_type const& chain, std::span<std::uint8_t const> input_bytes) noexcept {
        return detail::encode_probe<format_type>::template fault<false>(chain, input_bytes);
    }

    /**
     The exact size of the text of `input_view`, the inner link run into the intermediate.

     @tparam View A `std::span` of the bytes, or a `detail::bounded_bytes` of them.
     @param chain The chain.
     @param input_view The bytes.
     @return The size; for an input a link refuses `SIZE_MAX` when it is refused for its size, else
     0, as for a chain whose configuration is at fault, which no link then sees.
    */
    template <detail::byte_view View>
    [[nodiscard]] static std::size_t encoded_size(
        format_type const& chain,
        View input_view) noexcept(detail::over_encode_is_noexcept<false, Outer, Inner, View>()) {
        return detail::over_encoded_size<false>(chain, input_view);
    }

    /**
     The exact size of the text of `input_view`, in a secret operation.

     @tparam View A `std::span` of the bytes, or a `detail::bounded_bytes` of them.
     @param chain The chain.
     @param input_view The bytes.
     @return The size, as the overload without the tag gives it.
    */
    template <detail::byte_view View>
    [[nodiscard]] static std::size_t encoded_size(
        detail::secret_tag /*secret*/, format_type const& chain,
        View input_view) noexcept(detail::over_encode_is_noexcept<true, Outer, Inner, View>()) {
        return detail::over_encoded_size<true>(chain, input_view);
    }

    /**
     The exact size of the bytes of `text_characters`, the whole text checked.

     @tparam View A `std::string_view` of the text, or a `detail::bounded_text` of it.
     @param chain The chain.
     @param text_characters The text.
     @return The size, or the outer link's error, else the inner link's.
    */
    template <detail::character_view View>
    [[nodiscard]] static result<std::size_t>
    decoded_size(format_type const& chain, View text_characters) noexcept(
        detail::over_decode_is_noexcept<false, Outer, Inner, View>()) {
        return detail::over_decoded_size<false>(chain, text_characters);
    }

    /**
     The exact size of the bytes of `text_characters`, in a secret operation.

     @tparam View A `std::string_view` of the text, or a `detail::bounded_text` of it.
     @param chain The chain.
     @param text_characters The text.
     @return The size, or the error, as the overload without the tag gives it.
    */
    template <detail::character_view View>
    [[nodiscard]] static result<std::size_t> decoded_size(
        detail::secret_tag /*secret*/, format_type const& chain,
        View
            text_characters) noexcept(detail::over_decode_is_noexcept<true, Outer, Inner, View>()) {
        return detail::over_decoded_size<true>(chain, text_characters);
    }

    /**
     Writes the text of `input_view` into `output_characters`.

     @tparam View A `std::span` of the bytes, or a `detail::bounded_bytes` of them.
     @param chain The chain.
     @param input_view The bytes.
     @param output_characters The buffer the text is written to.
     @return The number of characters written, or the error.
    */
    template <detail::byte_view View>
    [[nodiscard]] static result<std::size_t>
    encode(format_type const& chain, View input_view, std::span<char> output_characters) noexcept(
        detail::over_encode_is_noexcept<false, Outer, Inner, View>()) {
        return detail::over_encode<false>(chain, input_view, output_characters);
    }

    /**
     Writes the text of `input_view` into `output_characters`, in a secret operation.

     @tparam View A `std::span` of the bytes, or a `detail::bounded_bytes` of them.
     @param chain The chain.
     @param input_view The bytes.
     @param output_characters The buffer the text is written to.
     @return The number of characters written, or the error.
    */
    template <detail::byte_view View>
    [[nodiscard]] static result<std::size_t> encode(
        detail::secret_tag /*secret*/, format_type const& chain, View input_view,
        std::span<char>
            output_characters) noexcept(detail::over_encode_is_noexcept<true, Outer, Inner,
                                                                        View>()) {
        return detail::over_encode<true>(chain, input_view, output_characters);
    }

    /**
     Writes the bytes of `text_characters` into `output_bytes`.

     @tparam View A `std::string_view` of the text, or a `detail::bounded_text` of it.
     @param chain The chain.
     @param text_characters The text.
     @param output_bytes The buffer the bytes are written to.
     @return The number of bytes written, or the error.
    */
    template <detail::character_view View>
    [[nodiscard]] static result<std::size_t> decode(
        format_type const& chain, View text_characters,
        std::span<std::uint8_t>
            output_bytes) noexcept(detail::over_decode_is_noexcept<false, Outer, Inner, View>()) {
        return detail::over_decode<false>(chain, text_characters, output_bytes);
    }

    /**
     Writes the bytes of `text_characters` into `output_bytes`, in a secret operation.

     @tparam View A `std::string_view` of the text, or a `detail::bounded_text` of it.
     @param chain The chain.
     @param text_characters The text.
     @param output_bytes The buffer the bytes are written to.
     @return The number of bytes written, or the error.
    */
    template <detail::character_view View>
    [[nodiscard]] static result<std::size_t> decode(
        detail::secret_tag /*secret*/, format_type const& chain, View text_characters,
        std::span<std::uint8_t>
            output_bytes) noexcept(detail::over_decode_is_noexcept<true, Outer, Inner, View>()) {
        return detail::over_decode<true>(chain, text_characters, output_bytes);
    }
};

namespace detail {

/** Whether `value_codec<Inner, Value>` is specialized. */
template <class Inner, class Value>
concept inner_value_codec = requires { sizeof(value_codec<Inner, Value>); };

/** The bound `value_codec<Inner, Value>` states on its encoding, else `std::dynamic_extent`. */
template <class Inner, class Value>
[[nodiscard]] constexpr std::size_t inner_value_bound() noexcept {
    if constexpr (requires {
                      {
                          value_codec<Inner, Value>::max_encoded_size
                      } -> std::convertible_to<std::size_t>;
                  }) {
        return value_codec<Inner, Value>::max_encoded_size;
    } else {
        return std::dynamic_extent;
    }
}

/**
 Whether a chain of values of `Value` over `Inner` is secret of its own: the value is, or its link
 says so. An operation made secret by its token calls the overloads that take `secret_tag` instead.
*/
template <class Inner, class Value>
inline constexpr bool over_value_is_secret =
    is_secret_v<Value> || value_codec_is_secret<Inner, Value>();

/**
 Whether the functions an encode of a `Value` through `Outer` over the value codec of `Inner`
 calls cannot throw and the intermediate is in place.
*/
template <bool Secret, class Outer, class Inner, class Value>
[[nodiscard]] constexpr bool over_value_encode_is_noexcept() {
    constexpr std::size_t middle_bound = inner_value_bound<Inner, Value>();
    using middle_view = intermediate_bytes<middle_bound>;
    return middle_bound != std::dynamic_extent &&
           value_encoded_size_is_noexcept<Secret, Inner, Value>() &&
           value_encode_is_noexcept<Secret, Inner, Value>() &&
           codec_encoded_size_is_noexcept<Secret, Outer, middle_view>() &&
           codec_encode_is_noexcept<Secret, Outer, middle_view>();
}

/**
 The bound the intermediate of a decode of `View` into a `Value` through `Outer` over `Inner` is
 held in place under (design D2): the smaller of the outer link's bound on a text of a static size
 and the inner value codec's decode bound when that is at most `in_place_scratch_limit` (owner
 decision 30); `std::dynamic_extent` when neither is known, the intermediate then from the chain's
 allocator. `std::dynamic_extent` is `SIZE_MAX`, so the smaller of two is `(std::min)` of them.
*/
template <class Outer, class Inner, class Value, class View>
[[nodiscard]] consteval std::size_t over_value_middle_bound() noexcept {
    constexpr std::size_t text_bound = decoded_bound<Outer, view_bound_v<View>>();
    constexpr std::size_t value_bound = value_decode_bound<Inner, Value>();
    if constexpr (value_bound <= in_place_scratch_limit) {
        return (std::min)(text_bound, value_bound);
    } else {
        return text_bound;
    }
}

/**
 Whether a decode of `View` into a `Value` through `Outer` over `Inner` cannot throw: the
 intermediate is in place under over_value_middle_bound and the links' calls cannot throw.
*/
template <bool Secret, class Outer, class Inner, class Value, class View>
[[nodiscard]] constexpr bool over_value_decode_is_noexcept() {
    using inner_codec = value_codec<Inner, Value>;
    constexpr std::size_t middle_bound = over_value_middle_bound<Outer, Inner, Value, View>();
    using middle_view =
        std::conditional_t<inner_codec::output == output_kind::bytes,
                           intermediate_bytes<middle_bound>, intermediate_text<middle_bound>>;
    return middle_bound != std::dynamic_extent &&
           codec_decoded_size_is_noexcept<Secret, Outer, View>() &&
           codec_decode_is_noexcept<Secret, Outer, View>() &&
           value_decode_is_noexcept<Secret, Inner, Value, middle_view>();
}

/** Runs an optional side-effect-free intermediate write during an exact size query. */
template <bool Sizing, bool Secret, class Format, class Value>
[[nodiscard]] result<std::size_t> value_encode_phase(
    Format const& format_value, Value const& held_value,
    value_output_span<Format, Value>
        output_span) noexcept(value_encode_is_noexcept<Secret, Format, Value>()) {
    if constexpr (Sizing && Secret && has_secret_value_encode<Format, Value> && requires {
                      value_codec<Format, Value>::encode_for_size(format_value, held_value,
                                                                  output_span);
                  }) {
        static_assert(
            requires {
                value_codec<Format, Value>::encode_for_size(secret_tag{}, format_value, held_value,
                                                            output_span);
            },
            "webcpp::codecs: encode_for_size requires a secret_tag overload when encode has "
            "distinct "
            "secret arithmetic");
    }
    if constexpr (Sizing && Secret && requires {
                      value_codec<Format, Value>::encode_for_size(secret_tag{}, format_value,
                                                                  held_value, output_span);
                  }) {
        static_assert(!value_encode_is_noexcept<Secret, Format, Value>() ||
                          noexcept(value_codec<Format, Value>::encode_for_size(
                              secret_tag{}, format_value, held_value, output_span)),
                      "webcpp::codecs: encode_for_size must preserve encode's noexcept");
        return value_codec<Format, Value>::encode_for_size(secret_tag{}, format_value, held_value,
                                                           output_span);
    } else if constexpr (Sizing && (!Secret || !has_secret_value_encode<Format, Value>) &&
                         requires {
                             value_codec<Format, Value>::encode_for_size(format_value, held_value,
                                                                         output_span);
                         }) {
        static_assert(!value_encode_is_noexcept<Secret, Format, Value>() ||
                          noexcept(value_codec<Format, Value>::encode_for_size(
                              format_value, held_value, output_span)),
                      "webcpp::codecs: encode_for_size must preserve encode's noexcept");
        return value_codec<Format, Value>::encode_for_size(format_value, held_value, output_span);
    } else {
        return value_encode<Secret>(format_value, held_value, output_span);
    }
}

/**
 Runs the value codec of `Inner` into `middle`, as the span its output kind writes: its secret
 overload when `Secret` and it has one (R7).
*/
template <bool Secret, bool Sizing = false, class Inner, class Value, class Intermediate>
[[nodiscard]] result<std::size_t> encode_value_into(
    Inner const& inner_format, Value const& held_value,
    Intermediate& middle) noexcept(value_encode_is_noexcept<Secret, Inner, Value>()) {
    if constexpr (value_codec<Inner, Value>::output == output_kind::bytes) {
        return value_encode_phase<Sizing, Secret>(inner_format, held_value, middle.bytes());
    } else {
        return value_encode_phase<Sizing, Secret>(inner_format, held_value,
                                                  intermediate_characters(middle));
    }
}

/**
 The exact size of the text of `held_value`: its value codec runs into the intermediate (R3). A
 chain whose configuration is at fault is 0, and no link runs.
*/
template <bool Secret, class Outer, class Inner, class Allocator, class Value>
[[nodiscard]] std::size_t over_value_encoded_size(
    over<Outer, Inner, Allocator> const& chain,
    Value const&
        held_value) noexcept(over_value_encode_is_noexcept<Secret, Outer, Inner, Value>()) {
    if (configuration_fault_of(chain)) {
        // A link's functions are called only for a configuration without a fault (D3).
        return 0;
    }
    constexpr std::size_t middle_bound = inner_value_bound<Inner, Value>();
    std::size_t const middle_size = value_encoded_size<Secret>(chain.inner, held_value);
    if (past_bound<middle_bound>(middle_size)) {
        return detail::size_maximum;
    }
    over_intermediate<middle_bound, Secret, Allocator> middle{middle_size, chain.allocator};
    result<std::size_t> const written =
        encode_value_into<Secret, true>(chain.inner, held_value, middle);
    if (!written) {
        return refused_link_size(written.error());
    }
    // Read unchecked: the error was returned above.
    return codec_encoded_size<Secret>(chain.outer,
                                      next_bytes<middle_bound>(middle, written.unsafe_value()));
}

/** Writes the text of `held_value` into `output_characters`. */
template <bool Secret, bool Sizing = false, class Outer, class Inner, class Allocator, class Value>
[[nodiscard]] result<std::size_t> over_value_encode(
    over<Outer, Inner, Allocator> const& chain, Value const& held_value,
    std::span<char>
        output_characters) noexcept(over_value_encode_is_noexcept<Secret, Outer, Inner, Value>()) {
    constexpr std::size_t middle_bound = inner_value_bound<Inner, Value>();
    std::size_t const middle_size = value_encoded_size<Secret>(chain.inner, held_value);
    if (past_bound<middle_bound>(middle_size)) {
        return error::input_too_long;
    }
    over_intermediate<middle_bound, Secret, Allocator> middle{middle_size, chain.allocator};
    result<std::size_t> const written =
        encode_value_into<Secret, Sizing>(chain.inner, held_value, middle);
    if (!written) {
        return written;
    }
    // Read unchecked: the error was returned above.
    return codec_encode<Secret>(
        chain.outer, next_bytes<middle_bound>(middle, written.unsafe_value()), output_characters);
}

/**
 The value `chain` decodes `text_characters` to: the outer link into the intermediate, then the
 value codec of the inner link (design D3). The outer link's `decoded_size` checks the whole text
 first, and its error is the chain's; an exact size past the inner value codec's decode bound
 (`max_decode_input_size`) is then @ref error::input_too_long, the same error as a direct decode's
 (owner decision 29), before the intermediate is made: nothing is written, allocated or wiped. The
 intermediate is in place under over_value_middle_bound (the smaller of the outer link's bound on a
 text of a static size and the decode bound when that is at most `in_place_scratch_limit`, 4096
 bytes), else from the chain's allocator, of exactly the written size; when the chain is secret it
 is wiped on every path that makes it.
*/
template <bool Secret, class Outer, class Inner, class Allocator, class Value, character_view View>
[[nodiscard]] result<Value>
over_value_decode(over<Outer, Inner, Allocator> const& chain, View text_characters) noexcept(
    over_value_decode_is_noexcept<Secret, Outer, Inner, Value, View>()) {
    constexpr std::size_t middle_bound = over_value_middle_bound<Outer, Inner, Value, View>();
    result<std::size_t> const middle_size =
        codec_decoded_size<Secret>(chain.outer, text_characters);
    if (!middle_size) {
        return middle_size.error();
    }
    // Read unchecked: the error was returned above.
    if constexpr (has_decode_input_bound<value_codec<Inner, Value>>) {
        if (middle_size.unsafe_value() > value_decode_bound<Inner, Value>()) {
            return error::input_too_long;
        }
    }
    if (past_bound<middle_bound>(middle_size.unsafe_value())) {
        return error::input_too_long;
    }
    std::size_t const middle_count = middle_size.unsafe_value();
    over_intermediate<middle_bound, Secret, Allocator> middle{middle_count, chain.allocator};
    result<std::size_t> const written =
        codec_decode<Secret>(chain.outer, text_characters, middle.bytes());
    if (!written) {
        return written.error();
    }
    if constexpr (value_codec<Inner, Value>::output == output_kind::bytes) {
        return value_decode<Secret, Value>(
            chain.inner, next_bytes<middle_bound>(middle, written.unsafe_value()));
    } else {
        return value_decode<Secret, Value>(chain.inner,
                                           next_text<middle_bound>(middle, written.unsafe_value()));
    }
}

/** The bound a chain of `Value` over `Inner` states on its text, when the inner link states one. */
template <class Outer, class Inner, class Value>
struct over_value_bound {};

/** The chain's bound is the outer link's on the inner link's, when that fits in place. */
template <class Outer, class Inner, class Value>
    requires(inner_value_bound<Inner, Value>() != std::dynamic_extent &&
             codec<Outer>::max_encoded_size(inner_value_bound<Inner, Value>()) !=
                 detail::size_maximum)
struct over_value_bound<Outer, Inner, Value> {
    /** The most characters the text has. */
    static constexpr std::size_t max_encoded_size =
        codec<Outer>::max_encoded_size(inner_value_bound<Inner, Value>());
};

/** The encoding half of a chain's value codec, which exists when the inner value codec encodes. */
template <class Outer, class Inner, class Allocator, class Value>
struct over_value_encoding {};

/** The inner value codec encodes: the chain's `encoded_size` and `encode`. */
template <class Outer, class Inner, class Allocator, class Value>
    requires value_encodable<Value, Inner>
struct over_value_encoding<Outer, Inner, Allocator, Value> {
    /**
     The exact size of the text of `held_value`, 0 for a chain whose configuration is at fault.
    */
    [[nodiscard]] static std::size_t
    encoded_size(over<Outer, Inner, Allocator> const& chain, Value const& held_value) noexcept(
        over_value_encode_is_noexcept<over_value_is_secret<Inner, Value>, Outer, Inner, Value>()) {
        return over_value_encoded_size<over_value_is_secret<Inner, Value>>(chain, held_value);
    }

    /** Writes the text of `held_value` into `output_characters`. */
    [[nodiscard]] static result<std::size_t> encode(
        over<Outer, Inner, Allocator> const& chain, Value const& held_value,
        std::span<char>
            output_characters) noexcept(over_value_encode_is_noexcept<over_value_is_secret<Inner,
                                                                                           Value>,
                                                                      Outer, Inner, Value>()) {
        return over_value_encode<over_value_is_secret<Inner, Value>>(chain, held_value,
                                                                     output_characters);
    }

    /**
     The exact size of the text of `held_value` in a secret operation, also one made secret by its
     token alone: the intermediate wiped, both links' secret overloads run (R7).
    */
    [[nodiscard]] static std::size_t encoded_size(
        secret_tag /*secret*/, over<Outer, Inner, Allocator> const& chain,
        Value const&
            held_value) noexcept(over_value_encode_is_noexcept<true, Outer, Inner, Value>()) {
        return over_value_encoded_size<true>(chain, held_value);
    }

    /** Writes the text of `held_value` into `output_characters` in a secret operation. */
    [[nodiscard]] static result<std::size_t> encode(
        secret_tag /*secret*/, over<Outer, Inner, Allocator> const& chain, Value const& held_value,
        std::span<char> output_characters) noexcept(over_value_encode_is_noexcept<true, Outer,
                                                                                  Inner, Value>()) {
        return over_value_encode<true>(chain, held_value, output_characters);
    }

    /** Writes an intermediate for an exact size query without publishing conversion diagnostics. */
    [[nodiscard]] static result<std::size_t> encode_for_size(
        over<Outer, Inner, Allocator> const& chain, Value const& held_value,
        std::span<char>
            output_characters) noexcept(over_value_encode_is_noexcept<over_value_is_secret<Inner,
                                                                                           Value>,
                                                                      Outer, Inner, Value>()) {
        return over_value_encode<over_value_is_secret<Inner, Value>, true>(chain, held_value,
                                                                           output_characters);
    }

    /** Preserves secret arithmetic and intermediate wiping during a size-only write. */
    [[nodiscard]] static result<std::size_t> encode_for_size(
        secret_tag /*unused*/, over<Outer, Inner, Allocator> const& chain, Value const& held_value,
        std::span<char> output_characters) noexcept(over_value_encode_is_noexcept<true, Outer,
                                                                                  Inner, Value>()) {
        return over_value_encode<true, true>(chain, held_value, output_characters);
    }
};

/** The decoding half of a chain's value codec, which exists when the inner value codec decodes. */
template <class Outer, class Inner, class Allocator, class Value>
struct over_value_decoding {};

/** The inner value codec decodes: the chain's `decode`. */
template <class Outer, class Inner, class Allocator, class Value>
    requires value_decodable<Value, Inner>
struct over_value_decoding<Outer, Inner, Allocator, Value> {
    /** The value `text_characters` decodes to. */
    template <character_view View>
    [[nodiscard]] static result<Value>
    decode(over<Outer, Inner, Allocator> const& chain, View text_characters) noexcept(
        over_value_decode_is_noexcept<over_value_is_secret<Inner, Value>, Outer, Inner, Value,
                                      View>()) {
        return over_value_decode<over_value_is_secret<Inner, Value>, Outer, Inner, Allocator,
                                 Value>(chain, text_characters);
    }

    /** The value `text_characters` decodes to, in a secret operation: the intermediate wiped. */
    template <character_view View>
    [[nodiscard]] static result<Value> decode(
        secret_tag /*secret*/, over<Outer, Inner, Allocator> const& chain,
        View text_characters) noexcept(over_value_decode_is_noexcept<true, Outer, Inner, Value,
                                                                     View>()) {
        return over_value_decode<true, Outer, Inner, Allocator, Value>(chain, text_characters);
    }
};

/**
 The fault an encode through a chain has, which the core asks before its size check and before any
 token is prepared: the inner link's (a chain asked in turn), else the outer link's on the
 intermediate, found by running the inner link into it, when the intermediate is in place and the
 links' calls cannot throw. With a heap intermediate the probe allocates nothing, so the outer
 link's fault of the intermediate's bytes (an outer bech32 with no human-readable part or past its
 longest, an outer armor with no label) is found by the outer link's `encode`, after the core's
 `prepare`: a token of codecs' is then put back or untouched, a token of a program's own is left
 as `prepare` made it, as for a value codec's own error.

 @tparam Outer The outer link's type.
 @tparam Inner The inner link's type.
 @tparam Allocator The allocator's type.
*/
template <class Outer, class Inner, class Allocator>
struct encode_probe<over<Outer, Inner, Allocator>> {
    /** The chain's type. */
    using chain_type = over<Outer, Inner, Allocator>;

    /**
     Whether the probe asks the outer link about the intermediate of an encode of `View`: the
     intermediate is in place and the links' calls cannot throw (a constant, so that the probe's
     body calls no function whose `noexcept` operand names an allocating one).
    */
    template <bool Secret, class View>
    static constexpr bool probes_outer_link = over_encode_is_noexcept<Secret, Outer, Inner, View>();

    /** Whether the probe asks the outer link about the intermediate of an encode of a `Value`. */
    template <bool Secret, class Value>
    static constexpr bool probes_outer_link_of_value = [] {
        if constexpr (has_codec<Outer> && inner_value_codec<Inner, Value> &&
                      value_encodable<Value, Inner>) {
            return over_value_encode_is_noexcept<Secret, Outer, Inner, Value>();
        } else {
            return false;
        }
    }();

    /**
     The fault an encode of the bytes `input_view` through `chain` has.

     @tparam Secret Whether the operation is secret: the links' secret arithmetic runs, and the
     intermediate is wiped (R7).
     @tparam View A `std::span` of the bytes, or a `bounded_bytes` of them.
     @param chain The chain, whose configuration has no fault.
     @param input_view The bytes.
     @return The inner link's fault, else the outer link's, or `std::nullopt`.
    */
    template <bool Secret, class View>
    [[nodiscard]] static std::optional<error> fault(chain_type const& chain,
                                                    View input_view) noexcept {
        if (std::optional<error> const inner_fault =
                encode_probe<Inner>::template fault<Secret>(chain.inner, input_view)) {
            return inner_fault;
        }
        if constexpr (probes_outer_link<Secret, View>) {
            constexpr std::size_t middle_bound = encoded_bound<Inner, view_bound_v<View>>();
            std::size_t const middle_size = codec_encoded_size<Secret>(chain.inner, input_view);
            if (past_bound<middle_bound>(middle_size)) {
                // The core's size check reports it.
                return std::nullopt;
            }
            over_intermediate<middle_bound, Secret, Allocator> middle{middle_size, chain.allocator};
            result<std::size_t> const written =
                codec_encode<Secret>(chain.inner, input_view, intermediate_characters(middle));
            if (!written) {
                // The inner link's encode reports its own error.
                return std::nullopt;
            }
            // Read unchecked: the error was returned above.
            return encode_probe<Outer>::template fault<Secret>(
                chain.outer, next_bytes<middle_bound>(middle, written.unsafe_value()));
        } else {
            return std::nullopt;
        }
    }

    /**
     The fault an encode of the value `held_value` through `chain` has: the inner chain's, when the
     inner link is a chain, else the outer link's on the intermediate when that is in place.

     @tparam Secret Whether the operation is secret.
     @tparam Value The value's type.
     @param chain The chain, whose configuration has no fault.
     @param held_value The value.
     @return The fault, or `std::nullopt`.
    */
    template <bool Secret, class Value>
    [[nodiscard]] static std::optional<error> value_fault(
        [[maybe_unused]] chain_type const& chain,
        [[maybe_unused]] Value const& held_value) noexcept {
        if constexpr (has_codec<Outer> && inner_value_codec<Inner, Value> &&
                      value_encodable<Value, Inner>) {
            if (std::optional<error> const inner_fault =
                    encode_probe<Inner>::template value_fault<Secret>(chain.inner, held_value)) {
                return inner_fault;
            }
            if constexpr (probes_outer_link_of_value<Secret, Value>) {
                constexpr std::size_t middle_bound = inner_value_bound<Inner, Value>();
                std::size_t const middle_size = value_encoded_size<Secret>(chain.inner, held_value);
                if (past_bound<middle_bound>(middle_size)) {
                    return std::nullopt;
                }
                using intermediate_type = over_intermediate<middle_bound, Secret, Allocator>;
                intermediate_type middle{middle_size, chain.allocator};
                result<std::size_t> const written =
                    encode_value_into<Secret, true>(chain.inner, held_value, middle);
                if (!written) {
                    return std::nullopt;
                }
                // Read unchecked: the error was returned above.
                return encode_probe<Outer>::template fault<Secret>(
                    chain.outer, next_bytes<middle_bound>(middle, written.unsafe_value()));
            } else {
                return std::nullopt;
            }
        } else {
            return std::nullopt;
        }
    }
};

}  // namespace detail

/**
 The value codec of `over<Outer, Inner, Allocator>` for a `Value` the value codec of `Inner`
 converts.

 It exists when `Outer` has a codec: the value codec of `Inner` runs into the intermediate and
 `Outer` encodes that, or `Outer` decodes into the intermediate and the value codec of `Inner`
 reads that. Its encoding is text. It states `max_encoded_size` when the inner value codec does
 and the outer link's bound on it fits, so that the default result is in place, and it is secret
 when the value is (`is_secret_v`) or the inner value codec says so, which wipes the intermediate
 and runs both links' secret arithmetic. Its overloads that take `detail::secret_tag` first do the
 same, and the core calls them in every secret operation (ruling R7), one made secret by its token
 alone (`tokens::secret`, a token whose `secret` is true) included. Its functions are `noexcept`
 exactly when the intermediate is in place (ruling R3), as `codec<over<...>>`'s are; its decode's
 intermediate is in place also for a text of a dynamic size when the inner value codec states a
 decode bound (`max_decode_input_size`) of at most 4096 bytes, and an intermediate past that bound
 is refused with `error::input_too_long` before it is made. It states no `max_decode_input_size`
 of its own (design R8): a codec's decoder may accept a text longer than the longest it writes
 (the armor's CRLF lines), so no bound on the chain's text follows from its links' contracts, and
 in a chain of chains only the level whose inner link is that value codec is in place for a text
 of a dynamic size.

 @tparam Outer The outer link's type.
 @tparam Inner The inner link's type.
 @tparam Allocator The allocator's type.
 @tparam Value The value's type.
*/
template <class Outer, class Inner, class Allocator, class Value>
    requires(detail::has_codec<Outer> && detail::inner_value_codec<Inner, Value>)
struct value_codec<over<Outer, Inner, Allocator>, Value>
    : detail::over_value_bound<Outer, Inner, Value>,
      detail::over_value_encoding<Outer, Inner, Allocator, Value>,
      detail::over_value_decoding<Outer, Inner, Allocator, Value> {
    /** Text: the outer link writes characters. */
    static constexpr output_kind output = output_kind::text;
    /** Secret when the value is or the inner value codec says so. */
    static constexpr bool secret = detail::over_value_is_secret<Inner, Value>;
};

}  // namespace webcpp::codecs

#endif  // WEBCPP_CODECS_DETAIL_CORE_OVER_HPP
