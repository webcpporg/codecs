// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

/**
 A one-shot transformer as a stream (D19, D22): `each`, which converts each input element on its
 own, as a whole unit, and `buffered`, which accumulates the whole input and converts it at
 `flush`; each in place, with `codecs::capacity<N>`, or with an allocator; each secret, guarded and
 wiped, when its transformer is (D21).
*/
#ifndef WEBCPP_CODECS_DETAIL_CORE_ADAPTERS_HPP
#define WEBCPP_CODECS_DETAIL_CORE_ADAPTERS_HPP

#include <webcpp/codecs/config.hpp>

#include <webcpp/codecs/detail/core/error.hpp>
#include <webcpp/codecs/detail/core/secrecy.hpp>
#include <webcpp/codecs/detail/core/size_maximum.hpp>
#include <webcpp/codecs/detail/core/sizes.hpp>
#include <webcpp/codecs/detail/core/transformer.hpp>
#include <webcpp/secure/erase_secret.hpp>
#include <webcpp/secure/timing_guard.hpp>

#include <boost/system/error_code.hpp>

#include <algorithm>
#include <array>
#include <concepts>
#include <cstddef>
#include <limits>
#include <memory>
#include <optional>
#include <span>
#include <type_traits>
#include <utility>
#include <vector>

namespace webcpp::codecs {

namespace detail {

/** Whether a storage is a capacity in place, `capacity_t<N>`, rather than an allocator. */
template <class Storage>
inline constexpr bool is_capacity_v = false;

/** `capacity_t<N>` is a capacity in place. */
template <std::size_t N>
inline constexpr bool is_capacity_v<capacity_t<N>> = true;

/** Whether `T` states the exact size of its output, `transformer.output_size(input)`. */
template <class T>
concept has_output_size = requires(T& transformer, std::span<typename T::input_type const> input) {
    { transformer.output_size(input) } -> std::convertible_to<std::size_t>;
};

/** Whether `T`'s `transform` cannot throw. */
template <class T>
concept nothrow_transform = requires(T& transformer, std::span<typename T::input_type const> input,
                                     std::span<typename T::output_type> output) {
    { transformer.transform(input, output) } noexcept;
};

/**
 Whether one item's output of `T` fits in `N` elements in place: `T` states `max_output_size(1)` as
 a constant expression, and `N` is at least that.
*/
template <class T, std::size_t N>
concept item_fits_in_place = has_constant_max_output_size<T> && (T::max_output_size(1) <= N);

/**
 Whether `T`'s bound for `N` input elements is not the saturated `SIZE_MAX` of an `N` past the
 transformer's bound; true too where `T` does not state the bound as a constant expression, which
 buffered's other check refuses.
*/
template <class T, std::size_t N>
concept output_bound_within_capacity =
    !has_constant_max_output_size<T, N> || (T::max_output_size(N) != detail::size_maximum);

/**
 The output elements `buffered<T, capacity_t<N>>` holds in place: `T::max_output_size(N)`, or none
 when `T` does not state it as a constant expression or states it saturated (`SIZE_MAX`, an `N`
 past the transformer's bound), which the class refuses.
*/
template <class T, std::size_t N>
constexpr std::size_t in_place_output_size() noexcept {
    if constexpr (has_constant_max_output_size<T, N>) {
        constexpr std::size_t bound = T::max_output_size(N);
        return bound == detail::size_maximum ? 0 : bound;
    } else {
        return 0;
    }
}

/** The first size of a heap output for `input`: the exact size, else the bound, else the input's.
 */
template <class T>
std::size_t first_output_size(T& transformer, std::span<typename T::input_type const> input) {
    if constexpr (has_output_size<T>) {
        return transformer.output_size(input);
    } else if constexpr (has_max_output_size<T>) {
        return T::max_output_size(input.size());
    } else {
        return input.size();
    }
}

/** An output of `Size` elements in place, which a transformer writes into. */
template <class Element, std::size_t Size>
class in_place_output {
public:
    /** An output for the capacity in place `capacity_t<N>`. */
    template <std::size_t N>
    explicit in_place_output(capacity_t<N> /*capacity*/) noexcept(
        std::is_nothrow_default_constructible_v<Element>) {}

    /**
     Transforms `input` into the output.

     @param transformer The one-shot transformer.
     @param input The elements to convert.
     @return The elements written, or the transformer's error.
    */
    template <class T>
    [[nodiscard]] result<std::size_t> transform(
        T& transformer,
        std::span<typename T::input_type const> input) noexcept(nothrow_transform<T>) {
        return transformer.transform(input, std::span<Element>{elements_});
    }

    /** The output's elements. */
    [[nodiscard]] std::span<Element const> elements() const noexcept { return elements_; }

    /** Wipes every element by `secure::erase_secret`: a secret stream's storage (D21). */
    void wipe() noexcept { secure::erase_secret(elements_); }

private:
    /** The elements. */
    std::array<Element, Size> elements_{};
};

/**
 An output from `Allocator`, rebound to `Element`, which grows for each conversion as D19 says: to
 the transformer's exact size when it states one, else to its static bound, else to the input's
 size, and then doubles while `transform` reports `output_too_small`. It never shrinks, so that a
 later conversion reuses its memory. When `Wiped`, a secret stream's (D21), its elements are wiped
 by `secure::erase_secret` before it grows, so that the memory the allocator gets back holds none
 of them.
*/
template <class Element, class Allocator, bool Wiped = false>
class heap_output {
    /** The allocator of the elements. */
    using element_allocator = std::allocator_traits<Allocator>::template rebind_alloc<Element>;

public:
    /** An empty output that allocates from `allocator`. */
    explicit heap_output(Allocator const& allocator) noexcept
        : elements_(element_allocator(allocator)) {}

    /**
     Transforms `input` into the output, growing it as the class says.

     @param transformer The one-shot transformer.
     @param input The elements to convert.
     @return The elements written, the transformer's error, or `input_too_long` when the output
     would exceed what the allocator can hold.
    */
    template <class T>
    [[nodiscard]] result<std::size_t> transform(T& transformer,
                                                std::span<typename T::input_type const> input) {
        std::size_t const largest = elements_.max_size();
        std::size_t wanted = first_output_size(transformer, input);
        for (;;) {
            if (elements_.size() < wanted) {
                if (wanted > largest) {
                    return error::input_too_long;
                }
                if constexpr (Wiped) {
                    // The old memory goes back wiped; the elements it moves over are zero.
                    secure::erase_secret(elements_);
                }
                elements_.resize(wanted);
            }
            auto const written = transformer.transform(input, std::span<Element>{elements_});
            if (written || written.error() != error::output_too_small) {
                return written;
            }
            std::size_t const held = elements_.size();
            if (held >= largest) {
                // The largest output the allocator holds was too small: there is none to try.
                return error::input_too_long;
            }
            // Doubling, an output between half of the largest and the largest tried at the largest.
            wanted = held == 0 ? 1 : (std::min)(saturating_multiply(held, 2), largest);
        }
    }

    /** The output's elements, as many as it has grown to. */
    [[nodiscard]] std::span<Element const> elements() const noexcept { return elements_; }

    /**
     Wipes every element it has grown to by `secure::erase_secret`, keeping the memory; past them
     the memory holds nothing written.
    */
    void wipe() noexcept { secure::erase_secret(elements_); }

    /** The allocator, as given. */
    [[nodiscard]] Allocator get_allocator() const noexcept {
        return Allocator(elements_.get_allocator());
    }

private:
    /** The elements. */
    std::vector<Element, element_allocator> elements_;
};

/** An input of at most `Capacity` elements in place, which records an input past it. */
template <class Element, std::size_t Capacity>
class in_place_input {
public:
    /** An empty input for the capacity in place `capacity_t<Capacity>`. */
    explicit in_place_input(capacity_t<Capacity> /*capacity*/) noexcept(
        std::is_nothrow_default_constructible_v<Element>) {}

    /**
     Appends `input`, or records that the input is past the capacity and keeps nothing more.

     @param input The elements to append.
    */
    void append(std::span<Element const> input) noexcept(
        std::is_nothrow_copy_assignable_v<Element>) {
        if (too_long_ || input.size() > Capacity - size_) {
            too_long_ = true;
            return;
        }
        std::ranges::copy(input, std::span{elements_}.subspan(size_).begin());
        size_ += input.size();
    }

    /** Whether an input past the capacity was appended. */
    [[nodiscard]] bool too_long() const noexcept { return too_long_; }

    /** The elements appended. */
    [[nodiscard]] std::span<Element const> elements() const noexcept {
        return std::span{elements_}.first(size_);
    }

    /** Empties the input. */
    void clear() noexcept {
        size_ = 0;
        too_long_ = false;
    }

    /** Wipes every element by `secure::erase_secret`: a secret stream's storage (D21). */
    void wipe() noexcept { secure::erase_secret(elements_); }

private:
    /** The elements. */
    std::array<Element, Capacity> elements_{};
    /** The elements appended. */
    std::size_t size_ = 0;
    /** Whether an input past the capacity was appended. */
    bool too_long_ = false;
};

/**
 Erases the elements of a vector past a size it kept, when a scope is left by an exception, so
 that a failed append leaves the vector as it was.
*/
template <class Vector>
class truncation_guard {
public:
    /** Guards `elements`, keeping its first `kept` elements. */
    truncation_guard(Vector& elements, std::size_t kept) noexcept
        : elements_(elements), kept_(kept) {}

    /** Not copyable: one guard for one scope. */
    truncation_guard(truncation_guard const&) = delete;
    /** Not copyable: one guard for one scope. */
    truncation_guard& operator=(truncation_guard const&) = delete;
    /** Not movable: the guard is the scope's. */
    truncation_guard(truncation_guard&&) = delete;
    /** Not movable: the guard is the scope's. */
    truncation_guard& operator=(truncation_guard&&) = delete;

    /** Erases the elements past the kept ones, unless the scope completed. */
    ~truncation_guard() {
        if (engaged_) {
            elements_.erase(elements_.begin() + static_cast<std::ptrdiff_t>(kept_),
                            elements_.end());
        }
    }

    /** The scope completed: the elements stay. */
    void release() noexcept { engaged_ = false; }

private:
    /** The vector guarded. */
    Vector& elements_;
    /** The elements it kept. */
    std::size_t kept_;
    /** Whether the scope is still running. */
    bool engaged_ = true;
};

/**
 An input from `Allocator`, rebound to `Element`, grown geometrically as it is appended to; it
 records an input past what the allocator can hold. A failed append keeps what it held. When
 `Wiped`, a secret stream's (D21), it grows by copying its elements into new memory and wiping the
 old by `secure::erase_secret` before the allocator gets it back.
*/
template <class Element, class Allocator, bool Wiped = false>
class heap_input {
    /** The allocator of the elements. */
    using element_allocator = std::allocator_traits<Allocator>::template rebind_alloc<Element>;

public:
    /** An empty input that allocates from `allocator`. */
    explicit heap_input(Allocator const& allocator) noexcept
        : elements_(element_allocator(allocator)) {}

    /**
     Appends `input`, or records that the input is past what the allocator can hold and keeps
     nothing more. When the allocator or an element's copy throws, the input is as it was.

     @param input The elements to append.
    */
    void append(std::span<Element const> input) {
        std::size_t const kept = elements_.size();
        if (too_long_ || input.size() > elements_.max_size() - kept) {
            too_long_ = true;
            return;
        }
        if (input.size() > elements_.capacity() - kept) {
            // Geometric growth, so that many small sends copy each element a bounded number of
            // times; reserve keeps the elements as they were when it throws.
            std::size_t const doubled =
                (std::min)(saturating_multiply(elements_.capacity(), 2), elements_.max_size());
            std::size_t const grown_capacity = (std::max)(kept + input.size(), doubled);
            if constexpr (Wiped) {
                // The elements are copied into the new memory, and the old memory goes back
                // wiped; when the allocation throws, the elements are as they were.
                std::vector<Element, element_allocator> grown(elements_.get_allocator());
                grown.reserve(grown_capacity);
                grown.insert(grown.end(), elements_.begin(), elements_.end());
                secure::erase_secret(elements_);
                elements_.swap(grown);
            } else {
                elements_.reserve(grown_capacity);
            }
        }
        truncation_guard<std::vector<Element, element_allocator>> guard{elements_, kept};
        elements_.insert(elements_.end(), input.begin(), input.end());
        guard.release();
    }

    /** Whether an input past what the allocator can hold was appended. */
    [[nodiscard]] bool too_long() const noexcept { return too_long_; }

    /** The elements appended. */
    [[nodiscard]] std::span<Element const> elements() const noexcept { return elements_; }

    /** Empties the input and keeps its memory. */
    void clear() noexcept {
        elements_.clear();
        too_long_ = false;
    }

    /**
     Wipes the elements appended by `secure::erase_secret`, keeping them and the memory; past them
     the memory holds nothing appended since it was last wiped.
    */
    void wipe() noexcept { secure::erase_secret(elements_); }

    /** The allocator, as given. */
    [[nodiscard]] Allocator get_allocator() const noexcept {
        return Allocator(elements_.get_allocator());
    }

private:
    /** The elements. */
    std::vector<Element, element_allocator> elements_;
    /** Whether an input past what the allocator can hold was appended. */
    bool too_long_ = false;
};

/** The item storage of `each<T, Storage>`: one item's output from the allocator `Storage`. */
template <class T, class Storage>
struct each_storage {
    /** The output of one item, wiped as it grows when `T` is secret. */
    using output = heap_output<typename T::output_type, Storage, is_secret_v<T>>;
};

/** The item storage of `each<T, capacity_t<N>>`: one item's output, `N` elements in place. */
template <class T, std::size_t N>
struct each_storage<T, capacity_t<N>> {
    /** The output of one item. */
    using output = in_place_output<typename T::output_type, N>;

    // After the alias: clang leaves a member declared after a failed check undeclared, and the
    // class's use of it would add a second error to the refusal.
    static_assert(detail::item_fits_in_place<T, N>,
                  "webcpp::codecs: each(transformer, capacity<N>) needs T::max_output_size(1) as a "
                  "constant expression and N >= it; declare max_output_size, raise N, or pass an "
                  "allocator");
};

/** The storage of `buffered<T, Storage>`: the input and the output from the allocator `Storage`. */
template <class T, class Storage>
struct buffered_storage {
    /** The input accumulated, wiped as it grows when `T` is secret. */
    using input = heap_input<typename T::input_type, Storage, is_secret_v<T>>;
    /** The output of the whole input, wiped as it grows when `T` is secret. */
    using output = heap_output<typename T::output_type, Storage, is_secret_v<T>>;
};

/**
 The storage of `buffered<T, capacity_t<N>>`: `N` input elements and `T::max_output_size(N)`
 output elements, in place.
*/
template <class T, std::size_t N>
struct buffered_storage<T, capacity_t<N>> {
    /** The input accumulated. */
    using input = in_place_input<typename T::input_type, N>;
    /** The output of the whole input. */
    using output = in_place_output<typename T::output_type, in_place_output_size<T, N>()>;

    // After the aliases, as each_storage's check.
    static_assert(detail::has_constant_max_output_size<T, N>,
                  "webcpp::codecs: buffered(transformer, capacity<N>) needs T::max_output_size(N) "
                  "as a constant expression; declare it, or pass an allocator");
    static_assert(detail::output_bound_within_capacity<T, N>,
                  "webcpp::codecs: buffered(transformer, capacity<N>): the capacity is past the "
                  "transformer's bound; choose a capacity within it or a larger instance");
};

}  // namespace detail

/**
 A stream transformer that converts each input element on its own, as a whole unit, through the
 one-shot transformer `T` (D19): a decoded video frame to an image, the stream of frames becoming
 a stream of images, with nothing accumulated.

 It is made by `codecs::each(transformer)`, `codecs::each(transformer, codecs::capacity<N>)` or
 `codecs::each(transformer, allocator)`.

 `send` accepts one element, the item, which it borrows until the item is delivered
 (`{1, flow::output_pending}`). `receive` transforms the item straight into the caller's span when
 `T` states a static `max_output_size(1)` and the span has that room, and otherwise into its own
 storage for one item's output, which it delivers over as many receives as the caller's spans
 need: a short span is never an error. A `receive` never writes from two items, and
 `completed_items()` counts the items fully delivered, so that a caller whose output is bytes sees
 each item's boundary. An item's error is reported by the `receive` that transforms it, which
 writes nothing, and every later call returns it until `reset`. A fault of `T`'s configuration (a
 format's transformer's, `codecs::each(codecs::decoder(formats::bech32(part)))` with a bad part) is
 asked when the stream is made and reported by its first call, whatever it is, and by every call
 after, also after `reset`, before any item is read. `flush` has nothing to gather: it
 returns `flow::output_pending` while an item is pending and `flow::finished` once the last item is
 received.

 With `codecs::capacity<N>`, the storage holds `N` elements in place, which requires `T` to state
 `max_output_size(1)` as a constant expression no larger than `N` (a `static_assert` names the fix
 otherwise), and nothing is allocated; every member is `noexcept` when `T`'s `transform` and the
 copy of its output elements are. With an allocator, the only form for a `T` with no constant
 bound, the storage comes from it, rebound through `std::allocator_traits`, and grows as an item
 needs: to `T`'s exact `output_size(input)` when it states one, else to its static
 `max_output_size(1)`, else by doubling while `transform` reports `output_too_small`. A bound of
 the object's own (a non-static `max_output_size`, as a configured format's may be) is not read,
 and such a `T` is sized by doubling, up to the most the allocator holds. `reset` keeps that
 memory. Construction allocates nothing; `receive` may allocate and is not `noexcept`, and an
 allocator's exception propagates: a `receive` that throws leaves the item pending, and the stream
 valid and resettable.

 It is constant time when `T` is. A move takes the item, its output and the state, and leaves the
 moved-from `each` in the state `reset` leaves, so that it converts a new input from the start;
 the item stays the caller's, and a move never carries a borrow away from it. The moved-from
 stream still calls its `T`, which the move left as `T`'s own move leaves it, so it converts anew
 only when a moved-from `T` still transforms (a requirement of @ref one_shot_transformer).

 It is secret when `T` is (`codecs::is_secret_v`, D21): then it is move-only, each of its calls,
 `reset` included, holds an engaged `secure::timing_guard`, which nests with `T`'s own, and its item
 storage, whose elements must then be trivially copyable, is wiped by `secure::erase_secret` on
 `reset`, on destruction, in the moved-from stream on a move, in the stream a move assigns to
 before it takes the other's, and, from an allocator, before the memory it outgrows goes back.

 @tparam T The one-shot transformer.
 @tparam Storage `codecs::capacity_t<N>`, the storage in place, or an allocator.
*/
template <one_shot_transformer T, class Storage = std::allocator<typename T::output_type>>
class each {
    /** Whether the storage is in place. */
    static constexpr bool in_place = detail::is_capacity_v<Storage>;

    /** One item's output. */
    using output_storage = detail::each_storage<T, Storage>::output;

    /** Whether the stream is secret: `T` is. */
    static constexpr bool secret = is_secret_v<T>;

    // After the alias, as each_storage's check.
    static_assert(detail::wipeable_elements_v<secret, typename T::output_type>,
                  "webcpp::codecs: a secret each wipes its item storage with secure::erase_secret, "
                  "so T's output_type is trivially copyable");

    /** Whether making the storage from `Storage` cannot throw: an allocator is only copied. */
    static constexpr bool nothrow_construction =
        std::is_nothrow_move_constructible_v<T> &&
        std::is_nothrow_constructible_v<output_storage, Storage const&>;

    /** Whether `receive` cannot throw. */
    static constexpr bool nothrow_receive =
        in_place && detail::nothrow_transform<T> &&
        std::is_nothrow_copy_assignable_v<typename T::output_type>;

public:
    /** The elements read: `T`'s. */
    using input_type = T::input_type;
    /** The elements written: `T`'s. */
    using output_type = T::output_type;

    /** The stream runs in a time that does not depend on its data when `T` does. */
    static constexpr bool constant_time = is_constant_time_v<T>;

    /**
     Makes a stream of `transformer`, in `flow::needs_input`, with a default `Storage`.

     @param transformer The one-shot transformer.
    */
    explicit each(T transformer) noexcept(nothrow_construction &&
                                          std::is_nothrow_default_constructible_v<Storage>)
        : each(std::move(transformer), Storage{}) {}

    /**
     Makes a stream of `transformer`, in `flow::needs_input`.

     @param transformer The one-shot transformer.
     @param storage `codecs::capacity<N>`, or the allocator of the item storage.
    */
    each(T transformer, Storage const& storage) noexcept(nothrow_construction)
        : transformer_(std::move(transformer)),
          configuration_fault_(detail::transformer_configuration_probe<T>::fault(transformer_)),
          output_(storage) {}

    /**
     A copy borrows the item `other` borrows; a secret stream is not copyable (D21).

     @param other The stream copied.
    */
    each(each const& other)
        requires(!secret)
    = default;

    /**
     A copy borrows the item `other` borrows; a secret stream is not copyable (D21).

     @param other The stream copied.
     @return This stream.
    */
    each& operator=(each const& other)
        requires(!secret)
    = default;

    /**
     Takes `other`'s transformer, item, output and state, and leaves `other` as `reset` does.

     @param other The stream moved from.
    */
    each(each&& other) noexcept(std::is_nothrow_move_constructible_v<T> &&
                                std::is_nothrow_move_constructible_v<output_storage>)
        : transformer_(std::move(other.transformer_)),
          configuration_fault_(other.configuration_fault_),
          output_(std::move(other.output_)),
          item_(other.item_),
          stored_(other.stored_),
          delivered_(other.delivered_),
          transformed_(other.transformed_),
          completed_(other.completed_),
          flushed_(other.flushed_),
          error_(other.error_) {
        other.reset();
    }

    /**
     Takes `other`'s transformer, item, output and state, and leaves `other` as `reset` does.

     @param other The stream moved from.
     @return This stream.
    */
    each& operator=(each&& other) noexcept(std::is_nothrow_move_assignable_v<T> &&
                                           std::is_nothrow_move_assignable_v<output_storage>) {
        if (this != &other) {
            // The output this stream held goes before it takes the other's.
            wipe_storage();
            transformer_ = std::move(other.transformer_);
            configuration_fault_ = other.configuration_fault_;
            output_ = std::move(other.output_);
            item_ = other.item_;
            stored_ = other.stored_;
            delivered_ = other.delivered_;
            transformed_ = other.transformed_;
            completed_ = other.completed_;
            flushed_ = other.flushed_;
            error_ = other.error_;
            other.reset();
        }
        return *this;
    }

    /** Destroys the transformer and the storage, wiped first: a secret stream's. */
    ~each()
        requires secret
    {
        wipe_storage();
    }

    /** Destroys the transformer and the storage; a public stream wipes nothing. */
    ~each() = default;

    /**
     Accepts the first element of `input` as the item in `flow::needs_input`; accepts nothing in
     another state, or from an empty span.

     @param input The elements to convert, the first borrowed until it is delivered.
     @return `{1, flow::output_pending}`, `{0, state}`, or the stream's error.
    */
    [[nodiscard]] result<step> send(std::span<input_type const> input) noexcept {
        secure::timing_guard const timing_scope{secret};
        if (configuration_fault_) {
            return *configuration_fault_;
        }
        if (error_) {
            return error_;
        }
        if (state() != flow::needs_input || input.empty()) {
            return step{.count = 0, .flow = state()};
        }
        item_ = input.first(1);
        return step{.count = 1, .flow = flow::output_pending};
    }

    /**
     Writes the item's output into `output`: transformed straight into it when it has room for
     `T`'s bound, else through the storage, delivered over as many receives as it takes.

     @param output The span to write into.
     @return The elements written and the state after, or the stream's error, which the receive
     that transforms the item reports, writing nothing.
    */
    [[nodiscard]] result<step> receive(std::span<output_type> output) noexcept(nothrow_receive) {
        secure::timing_guard const timing_scope{secret};
        if (configuration_fault_) {
            return *configuration_fault_;
        }
        if (error_) {
            return error_;
        }
        if (item_.empty() || output.empty()) {
            return step{.count = 0, .flow = state()};
        }
        if (!transformed_) {
            if constexpr (detail::has_max_output_size<T>) {
                if (output.size() >= T::max_output_size(1)) {
                    auto const written = transformer_.transform(item_, output);
                    if (!written) {
                        error_ = written.error();
                        return error_;
                    }
                    complete_item();
                    return step{.count = written.unsafe_value(), .flow = state()};
                }
            }
            auto const stored = output_.transform(transformer_, item_);
            if (!stored) {
                error_ = stored.error();
                return error_;
            }
            stored_ = stored.unsafe_value();
            delivered_ = 0;
            transformed_ = true;
        }
        std::span<output_type const> const pending =
            output_.elements().subspan(delivered_, stored_ - delivered_);
        std::size_t const count = (std::min)(pending.size(), output.size());
        std::ranges::copy(pending.first(count), output.begin());
        delivered_ += count;
        if (delivered_ == stored_) {
            complete_item();
        }
        return step{.count = count, .flow = state()};
    }

    /**
     Ends the input: there is nothing to gather.

     @return `flow::output_pending` while an item is pending, `flow::finished` when none is, or the
     stream's error.
    */
    [[nodiscard]] result<flow> flush() noexcept {
        secure::timing_guard const timing_scope{secret};
        if (configuration_fault_) {
            return *configuration_fault_;
        }
        if (error_) {
            return error_;
        }
        flushed_ = true;
        return state();
    }

    /**
     Returns to `flow::needs_input` with no item, no error and a count of zero; the allocated
     storage is kept for the next stream, wiped when the stream is secret.
    */
    void reset() noexcept {
        secure::timing_guard const timing_scope{secret};
        wipe_storage();
        item_ = {};
        stored_ = 0;
        delivered_ = 0;
        transformed_ = false;
        completed_ = 0;
        flushed_ = false;
        error_.clear();
    }

    /**
     The items fully delivered since the stream started or was reset.

     @return The count of items whose output was received whole.
    */
    [[nodiscard]] std::size_t completed_items() const noexcept { return completed_; }

    /**
     The allocator of the item storage: the heap form alone.

     @return The allocator, as given.
    */
    [[nodiscard]] Storage get_allocator() const noexcept
        requires(!in_place)
    {
        return output_.get_allocator();
    }

private:
    /** The state the next call sees. */
    [[nodiscard]] flow state() const noexcept {
        if (!item_.empty()) {
            return flow::output_pending;
        }
        return flushed_ ? flow::finished : flow::needs_input;
    }

    /** Wipes the item storage when the stream is secret (D21). */
    void wipe_storage() noexcept {
        if constexpr (secret) {
            output_.wipe();
        }
    }

    /** The item is delivered: the caller's input is free, and the count grows. */
    void complete_item() noexcept {
        item_ = {};
        stored_ = 0;
        delivered_ = 0;
        transformed_ = false;
        ++completed_;
    }

    /** The one-shot transformer. */
    T transformer_;
    /** The fault of `T`'s configuration, which every call returns, also after `reset`. */
    std::optional<error> configuration_fault_;
    /** The storage of one item's output. */
    output_storage output_;
    /** The item `send` accepted, the caller's until it is delivered; empty when none is. */
    std::span<input_type const> item_;
    /** The elements of the item's output in the storage. */
    std::size_t stored_ = 0;
    /** The elements of the stored output already delivered. */
    std::size_t delivered_ = 0;
    /** Whether the item's output is in the storage. */
    bool transformed_ = false;
    /** The items fully delivered. */
    std::size_t completed_ = 0;
    /** Whether `flush` ended the input. */
    bool flushed_ = false;
    /** The stream's error, which every call returns until `reset`. */
    boost::system::error_code error_;
};

/**
 Deduces `each<T>`, the heap form with `std::allocator`, from `each(transformer)`.

 @tparam T The one-shot transformer's type.
*/
template <class T>
each(T) -> each<T>;

/**
 Deduces `each<T, capacity_t<N>>`, the form in place, from
 `each(transformer, codecs::capacity<N>)`.

 @tparam T The one-shot transformer's type.
 @tparam N The capacity, in elements.
*/
template <class T, std::size_t N>
each(T, capacity_t<N>) -> each<T, capacity_t<N>>;

/**
 Deduces `each<T, Allocator>`, the heap form with the allocator, from
 `each(transformer, allocator)`.

 @tparam T The one-shot transformer's type.
 @tparam Allocator The allocator's type.
*/
template <class T, class Allocator>
each(T, Allocator) -> each<T, Allocator>;

// The reference's check (tools/doc/doc_comments.py) keys the partial specializations of one
// template by its name, so that every @tparam of them must name a parameter of the first: these
// state their parameters in their text.

/** `each` is secret when its transformer `T` is (D21), whatever its storage. */
template <one_shot_transformer T, class Storage>
struct is_secret<each<T, Storage>> : std::bool_constant<is_secret_v<T>> {};

/**
 A stream transformer that accumulates its whole input and converts it at `flush` through the
 one-shot transformer `T` (D19): a conversion that cannot stream, as base58's, has the whole input
 as its minimal state.

 It is made by `codecs::buffered(transformer)`,
 `codecs::buffered(transformer, codecs::capacity<N>)` or `codecs::buffered(transformer, allocator)`.

 `send` copies what it accepts into its storage, so that it never borrows, and returns
 `flow::needs_input`; every `receive` before `flush` gives nothing. `flush` runs `transform` over
 the whole input into the output storage and returns `flow::output_pending` while output remains,
 `flow::finished` when none does; `receive` then delivers the output over as many receives as the
 caller's spans need. A fault, `T`'s or the input's length, is reported by `flush`, and every later
 call returns it until `reset`. A fault of `T`'s configuration (a format's transformer's,
 `codecs::buffered(codecs::encoder(formats::armor(label)))` with a bad label) is asked when the
 stream is made and reported by its first call, whatever it is, and by every call after, also
 after `reset`, before any input is accepted.

 With `codecs::capacity<N>`, the storage holds `N` input elements and `T::max_output_size(N)`
 output elements in place, which `T` must state as a constant expression at `N` (a `static_assert`
 names the fix otherwise), and nothing is allocated; an input past `N` is accepted, counted, and
 reported at `flush` as `error::input_too_long`; every member is `noexcept` when `T`'s `transform`
 and the copies of its elements are. With an allocator, the storage comes from it, rebound through
 `std::allocator_traits` for each element type: the input grows as `send` accepts, and the output
 is sized at `flush` by `T`'s exact `output_size(input)` when it states one, else by its static
 `max_output_size`, else by doubling while `transform` reports `output_too_small`. A bound of the
 object's own (a non-static `max_output_size`, as a configured format's may be) is not read, and
 such a `T` is sized by doubling, up to the most the allocator holds. `reset` keeps that memory.
 Construction allocates nothing; `send` and `flush` may allocate and are not `noexcept`, and an
 allocator's exception propagates: a `send` that throws accepts nothing and leaves the stream as it
 was, and a `flush` that throws leaves it as it was before the flush, valid and resettable.
 `receive` allocates nothing in either form.

 It is constant time when `T` is. A move takes the input, the output and the state, and leaves the
 moved-from `buffered` in the state `reset` leaves, so that it converts a new input from the start,
 provided that a moved-from `T` still transforms (a requirement of @ref one_shot_transformer), since
 it keeps calling the `T` the move left it.

 It is secret when `T` is (`codecs::is_secret_v`, D21): then it is move-only, each of its calls,
 `reset` included, holds an engaged `secure::timing_guard`, which nests with `T`'s own, and its
 storage, the input and the output, whose elements must then be trivially copyable, is wiped by
 `secure::erase_secret` on `reset`, on destruction, in the moved-from stream on a move, in the
 stream a move assigns to before it takes the other's, and, from an allocator, before the memory
 it outgrows goes back. Over a secret format's encoder, its `flush` runs the format's secret
 arithmetic (base58's, ruling R7).

 @tparam T The one-shot transformer.
 @tparam Storage `codecs::capacity_t<N>`, the storage in place, or an allocator.
*/
template <one_shot_transformer T, class Storage = std::allocator<typename T::input_type>>
class buffered {
    /** Whether the storage is in place. */
    static constexpr bool in_place = detail::is_capacity_v<Storage>;

    /** The input accumulated. */
    using input_storage = detail::buffered_storage<T, Storage>::input;
    /** The output of the whole input. */
    using output_storage = detail::buffered_storage<T, Storage>::output;

    /** Whether the stream is secret: `T` is. */
    static constexpr bool secret = is_secret_v<T>;

    // After the aliases, as buffered_storage's check.
    static_assert(detail::wipeable_elements_v<secret, typename T::input_type> &&
                      detail::wipeable_elements_v<secret, typename T::output_type>,
                  "webcpp::codecs: a secret buffered wipes its storage with secure::erase_secret, "
                  "so T's input_type and output_type are trivially copyable");

    /** Whether making the storage from `Storage` cannot throw: an allocator is only copied. */
    static constexpr bool nothrow_construction =
        std::is_nothrow_move_constructible_v<T> &&
        std::is_nothrow_constructible_v<input_storage, Storage const&> &&
        std::is_nothrow_constructible_v<output_storage, Storage const&>;

    /** Whether `send` cannot throw. */
    static constexpr bool nothrow_send =
        in_place && std::is_nothrow_copy_assignable_v<typename T::input_type>;

    /** Whether `receive` cannot throw. */
    static constexpr bool nothrow_receive =
        std::is_nothrow_copy_assignable_v<typename T::output_type>;

    /** Whether `flush` cannot throw. */
    static constexpr bool nothrow_flush = in_place && detail::nothrow_transform<T>;

public:
    /** The elements read: `T`'s. */
    using input_type = T::input_type;
    /** The elements written: `T`'s. */
    using output_type = T::output_type;

    /** The stream runs in a time that does not depend on its data when `T` does. */
    static constexpr bool constant_time = is_constant_time_v<T>;

    /**
     Makes a stream of `transformer`, in `flow::needs_input`, with a default `Storage`.

     @param transformer The one-shot transformer.
    */
    explicit buffered(T transformer) noexcept(nothrow_construction &&
                                              std::is_nothrow_default_constructible_v<Storage>)
        : buffered(std::move(transformer), Storage{}) {}

    /**
     Makes a stream of `transformer`, in `flow::needs_input`.

     @param transformer The one-shot transformer.
     @param storage `codecs::capacity<N>`, or the allocator of the storage.
    */
    buffered(T transformer, Storage const& storage) noexcept(nothrow_construction)
        : transformer_(std::move(transformer)),
          configuration_fault_(detail::transformer_configuration_probe<T>::fault(transformer_)),
          input_(storage),
          output_(storage) {}

    /**
     A copy holds what `other` holds; a secret stream is not copyable (D21).

     @param other The stream copied.
    */
    buffered(buffered const& other)
        requires(!secret)
    = default;

    /**
     A copy holds what `other` holds; a secret stream is not copyable (D21).

     @param other The stream copied.
     @return This stream.
    */
    buffered& operator=(buffered const& other)
        requires(!secret)
    = default;

    /**
     Takes `other`'s transformer, input, output and state, and leaves `other` as `reset` does.

     @param other The stream moved from.
    */
    buffered(buffered&& other) noexcept(std::is_nothrow_move_constructible_v<T> &&
                                        std::is_nothrow_move_constructible_v<input_storage> &&
                                        std::is_nothrow_move_constructible_v<output_storage>)
        : transformer_(std::move(other.transformer_)),
          configuration_fault_(other.configuration_fault_),
          input_(std::move(other.input_)),
          output_(std::move(other.output_)),
          stored_(other.stored_),
          delivered_(other.delivered_),
          flushed_(other.flushed_),
          error_(other.error_) {
        other.reset();
    }

    /**
     Takes `other`'s transformer, input, output and state, and leaves `other` as `reset` does.

     @param other The stream moved from.
     @return This stream.
    */
    buffered& operator=(buffered&& other) noexcept(
        std::is_nothrow_move_assignable_v<T> && std::is_nothrow_move_assignable_v<input_storage> &&
        std::is_nothrow_move_assignable_v<output_storage>) {
        if (this != &other) {
            // The storage this stream held goes before it takes the other's.
            wipe_storage();
            transformer_ = std::move(other.transformer_);
            configuration_fault_ = other.configuration_fault_;
            input_ = std::move(other.input_);
            output_ = std::move(other.output_);
            stored_ = other.stored_;
            delivered_ = other.delivered_;
            flushed_ = other.flushed_;
            error_ = other.error_;
            other.reset();
        }
        return *this;
    }

    /** Destroys the transformer and the storage, wiped first: a secret stream's. */
    ~buffered()
        requires secret
    {
        wipe_storage();
    }

    /** Destroys the transformer and the storage; a public stream wipes nothing. */
    ~buffered() = default;

    /**
     Copies all of `input` into the storage in `flow::needs_input`, and accepts nothing in another
     state.

     An input past the storage's capacity is accepted and counted, and reported at `flush`.

     @param input The elements to convert, copied.
     @return The elements accepted and `flow::needs_input`, `{0, state}`, or the stream's error.
    */
    [[nodiscard]] result<step> send(std::span<input_type const> input) noexcept(nothrow_send) {
        secure::timing_guard const timing_scope{secret};
        if (configuration_fault_) {
            return *configuration_fault_;
        }
        if (error_) {
            return error_;
        }
        if (state() != flow::needs_input) {
            return step{.count = 0, .flow = state()};
        }
        input_.append(input);
        return step{.count = input.size(), .flow = flow::needs_input};
    }

    /**
     Writes the output of the whole input into `output`, after `flush`; nothing before it.

     @param output The span to write into.
     @return The elements written and the state after, or the stream's error.
    */
    [[nodiscard]] result<step> receive(std::span<output_type> output) noexcept(nothrow_receive) {
        secure::timing_guard const timing_scope{secret};
        if (configuration_fault_) {
            return *configuration_fault_;
        }
        if (error_) {
            return error_;
        }
        if (!flushed_ || output.empty()) {
            return step{.count = 0, .flow = state()};
        }
        std::span<output_type const> const pending =
            output_.elements().subspan(delivered_, stored_ - delivered_);
        std::size_t const count = (std::min)(pending.size(), output.size());
        std::ranges::copy(pending.first(count), output.begin());
        delivered_ += count;
        return step{.count = count, .flow = state()};
    }

    /**
     Ends the input and converts it whole; a second call returns the state.

     @return `flow::output_pending` while output remains, `flow::finished` when none does, or the
     stream's error: `T`'s, or `error::input_too_long` for an input past the storage's capacity.
    */
    [[nodiscard]] result<flow> flush() noexcept(nothrow_flush) {
        secure::timing_guard const timing_scope{secret};
        if (configuration_fault_) {
            return *configuration_fault_;
        }
        if (error_) {
            return error_;
        }
        if (flushed_) {
            return state();
        }
        if (input_.too_long()) {
            error_ = error::input_too_long;
            return error_;
        }
        auto const written = output_.transform(transformer_, input_.elements());
        if (!written) {
            error_ = written.error();
            return error_;
        }
        stored_ = written.unsafe_value();
        delivered_ = 0;
        flushed_ = true;
        return state();
    }

    /**
     Returns to `flow::needs_input` with nothing held, pending or in error; the allocated storage is
     kept for the next stream, wiped when the stream is secret.
    */
    void reset() noexcept {
        secure::timing_guard const timing_scope{secret};
        wipe_storage();
        input_.clear();
        stored_ = 0;
        delivered_ = 0;
        flushed_ = false;
        error_.clear();
    }

    /**
     The allocator of the storage: the heap form alone.

     @return The allocator, as given.
    */
    [[nodiscard]] Storage get_allocator() const noexcept
        requires(!in_place)
    {
        return input_.get_allocator();
    }

private:
    /** The state the next call sees. */
    [[nodiscard]] flow state() const noexcept {
        if (!flushed_) {
            return flow::needs_input;
        }
        return delivered_ < stored_ ? flow::output_pending : flow::finished;
    }

    /** Wipes the input and the output when the stream is secret (D21). */
    void wipe_storage() noexcept {
        if constexpr (secret) {
            input_.wipe();
            output_.wipe();
        }
    }

    /** The one-shot transformer. */
    T transformer_;
    /** The fault of `T`'s configuration, which every call returns, also after `reset`. */
    std::optional<error> configuration_fault_;
    /** The input accumulated. */
    input_storage input_;
    /** The output of the whole input, after `flush`. */
    output_storage output_;
    /** The elements of the output. */
    std::size_t stored_ = 0;
    /** The elements of the output already delivered. */
    std::size_t delivered_ = 0;
    /** Whether `flush` converted the input. */
    bool flushed_ = false;
    /** The stream's error, which every call returns until `reset`. */
    boost::system::error_code error_;
};

/**
 Deduces `buffered<T>`, the heap form with `std::allocator`, from `buffered(transformer)`.

 @tparam T The one-shot transformer's type.
*/
template <class T>
buffered(T) -> buffered<T>;

/**
 Deduces `buffered<T, capacity_t<N>>`, the form in place, from
 `buffered(transformer, codecs::capacity<N>)`.

 @tparam T The one-shot transformer's type.
 @tparam N The capacity, in elements.
*/
template <class T, std::size_t N>
buffered(T, capacity_t<N>) -> buffered<T, capacity_t<N>>;

/**
 Deduces `buffered<T, Allocator>`, the heap form with the allocator, from
 `buffered(transformer, allocator)`.

 @tparam T The one-shot transformer's type.
 @tparam Allocator The allocator's type.
*/
template <class T, class Allocator>
buffered(T, Allocator) -> buffered<T, Allocator>;

/** `buffered` is secret when its transformer `T` is (D21), whatever its storage. */
template <one_shot_transformer T, class Storage>
struct is_secret<buffered<T, Storage>> : std::bool_constant<is_secret_v<T>> {};

}  // namespace webcpp::codecs

#endif  // WEBCPP_CODECS_DETAIL_CORE_ADAPTERS_HPP
