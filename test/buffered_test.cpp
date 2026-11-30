// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// buffered (D19, D22): a one-shot transformer as a stream that accumulates the whole input and
// converts it at flush. 40 bytes through buffered(letters_one_shot, capacity<64>) in chunks of 7
// give nothing before flush and the one-shot text after, with no allocation (the spec's scenario
// "Accumulating", on letters; Task 19 adds base58's); an input past the capacity is
// input_too_long at flush; the heap form takes its storage from its allocator and sizes its output
// by output_size, then max_output_size, then doubling; a transformer's error is reported at flush;
// a moved-from buffered converts from the start (Review Focus 5).

#include "support/counting.hpp"

#include "support/arena.hpp"
#include "support/letters.hpp"
#include "support/limits.hpp"
#include "support/steps.hpp"
#include "support/toy_media.hpp"

#include <webcpp/codecs.hpp>
#include <webcpp/codecs/armor.hpp>
#include <webcpp/codecs/base58.hpp>
#include <webcpp/codecs/bech32.hpp>

#include <boost/core/lightweight_test.hpp>
#include <boost/system/error_code.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <memory>
#include <memory_resource>
#include <span>
#include <string>
#include <type_traits>
#include <utility>
#include <vector>

namespace {

namespace codecs = webcpp::codecs;
namespace test = webcpp::codecs::test;
namespace tokens = webcpp::codecs::tokens;

/** The bytes of the format letters' text, as a one-shot transformer: letters' codec, forwarded. */
struct letters_one_shot {
    /** The bytes read. */
    using input_type = std::uint8_t;
    /** The letters written. */
    using output_type = char;

    /** Two letters a byte: letters' bound. */
    static constexpr std::size_t max_output_size(std::size_t input_size) noexcept {
        return codecs::codec<test::letters_t>::max_encoded_size(input_size);
    }

    /** letters' encode. */
    static codecs::result<std::size_t> transform(std::span<std::uint8_t const> input,
                                                 std::span<char> output) noexcept {
        return codecs::codec<test::letters_t>::encode(test::letters, input, output);
    }
};

/**
 letters' encode with no static bound, counting its calls: its bound is the object's (as a
 configured format's may depend on its label or its part), or it states the exact size, or
 nothing, by `Sizing`.
*/
enum class sizing : unsigned char { exact, object_bound, static_bound, none };

/** letters' encode, sized as `Sizing` says, counting the calls of `transform` in `*calls`. */
template <sizing Sizing>
struct counted_letters {
    /** The bytes read. */
    using input_type = std::uint8_t;
    /** The letters written. */
    using output_type = char;

    /** Where the calls of `transform` are counted. */
    std::size_t* calls;

    /** The exact size of `input`'s text, when `Sizing` is `exact`. */
    [[nodiscard]] std::size_t output_size(std::span<std::uint8_t const> input) const noexcept
        requires(Sizing == sizing::exact)
    {
        return codecs::codec<test::letters_t>::encoded_size(test::letters, input);
    }

    /** A bound of this object's, which a static check does not see, when `Sizing` says so. */
    [[nodiscard]] std::size_t max_output_size(std::size_t input_size) const noexcept
        requires(Sizing == sizing::object_bound)
    {
        return codecs::codec<test::letters_t>::max_encoded_size(input_size);
    }

    /** A static bound, the heap form's second choice, when `Sizing` is `static_bound`. */
    [[nodiscard]] static constexpr std::size_t max_output_size(std::size_t input_size) noexcept
        requires(Sizing == sizing::static_bound)
    {
        return codecs::codec<test::letters_t>::max_encoded_size(input_size);
    }

    /** letters' encode, counted. */
    [[nodiscard]] codecs::result<std::size_t> transform(std::span<std::uint8_t const> input,
                                                        std::span<char> output) const noexcept {
        ++*calls;
        return codecs::codec<test::letters_t>::encode(test::letters, input, output);
    }
};

/** letters' encode that refuses a byte 0xFF with `invalid_character`, writing nothing. */
struct refusing_letters : letters_one_shot {
    /** letters' encode, or the refusal. */
    static codecs::result<std::size_t> transform(std::span<std::uint8_t const> input,
                                                 std::span<char> output) noexcept {
        if (std::ranges::find(input, std::uint8_t{0xFF}) != input.end()) {
            return codecs::error::invalid_character;
        }
        return letters_one_shot::transform(input, output);
    }
};

static_assert(codecs::one_shot_transformer<letters_one_shot>);
static_assert(codecs::one_shot_transformer<counted_letters<sizing::exact>>);
static_assert(codecs::one_shot_transformer<counted_letters<sizing::object_bound>>);
static_assert(codecs::one_shot_transformer<counted_letters<sizing::static_bound>>);
static_assert(codecs::one_shot_transformer<counted_letters<sizing::none>>);
static_assert(codecs::one_shot_transformer<refusing_letters>);
// The object's bound is not a static one: buffered's heap form sizes such a transformer by
// doubling (review note (a) of Task 8).
static_assert(!codecs::detail::has_max_output_size<counted_letters<sizing::object_bound>>);
static_assert(codecs::detail::has_max_output_size<counted_letters<sizing::static_bound>>);

/** `count` bytes, each its index times 37 plus 1. */
std::vector<std::uint8_t> bytes_of(std::size_t count) {
    std::vector<std::uint8_t> held_bytes(count);
    for (std::size_t index = 0; index < count; ++index) {
        held_bytes[index] = static_cast<std::uint8_t>((index * 37U) + 1U);
    }
    return held_bytes;
}

/** letters' text of `input`, the one-shot form. */
std::string letters_of(std::span<std::uint8_t const> input) {
    return codecs::encode(test::letters, input, tokens::return_string).value();
}

/** What stream_into returns when a call fails or a state is not the protocol's. */
constexpr std::size_t stream_failed = static_cast<std::size_t>(-1);

/**
 Sends `input` to `adapter` in chunks of `chunk_size`, each accepted whole with needs_input and
 every receive before flush giving nothing; flushes, and receives into spans of `span_size` of
 `text` until finished. Returns the characters written into `text`, or stream_failed when a call
 fails, a state is not the protocol's or `text` is full; it allocates nothing of its own.
*/
template <class Adapter>
std::size_t stream_into(Adapter& adapter, std::span<std::uint8_t const> input,
                        std::size_t chunk_size, std::size_t span_size, std::span<char> text) {
    std::span<std::uint8_t const> rest = input;
    while (!rest.empty()) {
        std::span<std::uint8_t const> const chunk = rest.first(std::min(chunk_size, rest.size()));
        if (!test::is_step(adapter.send(chunk), chunk.size(), codecs::flow::needs_input) ||
            !test::is_step(adapter.receive(text.first(std::min(span_size, text.size()))), 0,
                           codecs::flow::needs_input)) {
            return stream_failed;
        }
        rest = rest.subspan(chunk.size());
    }
    auto const flushed = adapter.flush();
    if (!flushed.has_value()) {
        return stream_failed;
    }
    std::size_t written = 0;
    codecs::flow state = *flushed;
    while (state == codecs::flow::output_pending) {
        std::span<char> const room = text.subspan(written);
        auto const received = adapter.receive(room.first(std::min(span_size, room.size())));
        if (!received.has_value() || received->count == 0) {
            return stream_failed;
        }
        written += received->count;
        state = received->flow;
    }
    return state == codecs::flow::finished ? written : stream_failed;
}

/** stream_into a text of its own, returned, or "<failed>". */
template <class Adapter>
std::string stream(Adapter& adapter, std::span<std::uint8_t const> input, std::size_t chunk_size,
                   std::size_t span_size) {
    std::vector<char> text(4096);
    std::size_t const written = stream_into(adapter, input, chunk_size, span_size, text);
    if (written == stream_failed) {
        return "<failed>";
    }
    return {text.data(), written};
}

/** The deduction guides and the types: the heap form by default, in place with a capacity. */
void types() {
    using heap_form = decltype(codecs::buffered(letters_one_shot{}));
    static_assert(std::is_same_v<heap_form, codecs::buffered<letters_one_shot>>);
    static_assert(std::is_same_v<heap_form,
                                 codecs::buffered<letters_one_shot, std::allocator<std::uint8_t>>>);
    static_assert(codecs::stream_transformer<heap_form>);
    static_assert(std::is_same_v<heap_form::input_type, std::uint8_t>);
    static_assert(std::is_same_v<heap_form::output_type, char>);
    using in_place = decltype(codecs::buffered(letters_one_shot{}, codecs::capacity<64>));
    static_assert(
        std::is_same_v<in_place, codecs::buffered<letters_one_shot, codecs::capacity_t<64>>>);
    static_assert(codecs::stream_transformer<in_place>);
    using pmr_form = decltype(codecs::buffered(letters_one_shot{},
                                               std::pmr::polymorphic_allocator<std::uint8_t>{}));
    static_assert(
        std::is_same_v<pmr_form, codecs::buffered<letters_one_shot,
                                                  std::pmr::polymorphic_allocator<std::uint8_t>>>);
    static_assert(!codecs::is_constant_time_v<in_place>);
    // The bound is read at the capacity, constant there.
    static_assert(codecs::detail::has_constant_max_output_size<letters_one_shot, 64>);
}

/**
 The spec's scenario "Accumulating", on letters: 40 bytes sent to buffered(letters_one_shot,
 capacity<64>) in chunks of 7, then flushed and received: every receive before flush gives
 nothing, the text after flush equals the one-shot form, and no allocation is counted.
*/
void accumulating() {
    std::vector<std::uint8_t> const input = bytes_of(40);
    std::string const expected = letters_of(input);
    std::array<char, 80> first_text{};
    std::array<char, 80> second_text{};
    std::size_t first_size = 0;
    std::size_t second_size = 0;
    std::size_t const before = test::allocations();
    {
        auto adapter = codecs::buffered(letters_one_shot{}, codecs::capacity<64>);
        first_size = stream_into(adapter, input, 7, 16, first_text);
        adapter.reset();
        second_size = stream_into(adapter, input, 7, 1024, second_text);
    }
    std::size_t const allocated = test::allocations() - before;
    if (allocated != 0) {
        std::printf("allocated: buffered(letters_one_shot, capacity<64>)\n");
    }
    BOOST_TEST_EQ(allocated, 0U);
    BOOST_TEST_EQ(first_size, expected.size());
    BOOST_TEST_EQ(second_size, expected.size());
    BOOST_TEST_EQ((std::string{first_text.data(), first_text.size()}), expected);
    BOOST_TEST_EQ((std::string{second_text.data(), second_text.size()}), expected);
    // Every chunking and every span size gives the same.
    for (std::size_t const chunk_size : {std::size_t{1}, std::size_t{3}, std::size_t{40}}) {
        for (std::size_t const span_size : {std::size_t{1}, std::size_t{5}, std::size_t{80}}) {
            auto adapter = codecs::buffered(letters_one_shot{}, codecs::capacity<64>);
            BOOST_TEST_EQ(stream(adapter, input, chunk_size, span_size), expected);
        }
    }
    // Frames to images, elements of no byte: five frames, five images at flush.
    auto images = codecs::buffered(test::frame_to_image{}, codecs::capacity<8>);
    std::array<test::frame, 5> frames{};
    for (std::size_t index = 0; index < frames.size(); ++index) {
        frames[index] = test::make_frame(static_cast<std::uint32_t>(index));
    }
    BOOST_TEST(
        test::is_step(images.send(std::span{frames}.first(2)), 2, codecs::flow::needs_input));
    BOOST_TEST(
        test::is_step(images.send(std::span{frames}.subspan(2)), 3, codecs::flow::needs_input));
    BOOST_TEST(test::is_flow(images.flush(), codecs::flow::output_pending));
    std::array<test::image, 8> received{};
    BOOST_TEST(test::is_step(images.receive(received), 5, codecs::flow::finished));
    BOOST_TEST_EQ(received[4].index, 4U);
}

/**
 An input past the capacity is accepted and counted, and flush reports input_too_long, as does
 every call after it until reset; the capacity itself is accepted.
*/
void past_the_capacity() {
    std::vector<std::uint8_t> const input = bytes_of(65);
    auto adapter = codecs::buffered(letters_one_shot{}, codecs::capacity<64>);
    BOOST_TEST(
        test::is_step(adapter.send(std::span{input}.first(60)), 60, codecs::flow::needs_input));
    BOOST_TEST(
        test::is_step(adapter.send(std::span{input}.subspan(60)), 5, codecs::flow::needs_input));
    BOOST_TEST(
        test::is_step(adapter.send(std::span{input}.subspan(60)), 5, codecs::flow::needs_input));
    BOOST_TEST(test::failed_with(adapter.flush(), codecs::error::input_too_long));
    std::array<char, 8> output{};
    BOOST_TEST(test::failed_with(adapter.receive(output), codecs::error::input_too_long));
    BOOST_TEST(test::failed_with(adapter.send(input), codecs::error::input_too_long));
    BOOST_TEST(test::failed_with(adapter.flush(), codecs::error::input_too_long));
    adapter.reset();
    BOOST_TEST_EQ(stream(adapter, std::span{input}.first(64), 7, 32),
                  letters_of(std::span{input}.first(64)));
    // 65 bytes in one send.
    adapter.reset();
    BOOST_TEST(test::is_step(adapter.send(input), 65, codecs::flow::needs_input));
    BOOST_TEST(test::failed_with(adapter.flush(), codecs::error::input_too_long));
}

/**
 The protocol's edges: flush with nothing sent finishes at once, with the empty text (Review Focus
 3); an empty send accepts nothing; after flush nothing is accepted, and an empty receive returns
 the state.
*/
void protocol_edges() {
    auto adapter = codecs::buffered(letters_one_shot{}, codecs::capacity<8>);
    std::array<char, 16> output{};
    BOOST_TEST(
        test::is_step(adapter.send(std::span<std::uint8_t const>{}), 0, codecs::flow::needs_input));
    BOOST_TEST(test::is_flow(adapter.flush(), codecs::flow::finished));
    BOOST_TEST(test::is_step(adapter.receive(output), 0, codecs::flow::finished));
    adapter.reset();
    std::vector<std::uint8_t> const input = bytes_of(3);
    BOOST_TEST(test::is_step(adapter.send(input), 3, codecs::flow::needs_input));
    BOOST_TEST(test::is_flow(adapter.flush(), codecs::flow::output_pending));
    BOOST_TEST(test::is_flow(adapter.flush(), codecs::flow::output_pending));
    BOOST_TEST(test::is_step(adapter.send(input), 0, codecs::flow::output_pending));
    BOOST_TEST(test::is_step(adapter.receive(std::span<char>{}), 0, codecs::flow::output_pending));
    BOOST_TEST(test::is_step(adapter.receive(std::span{output}.first(4)), 4,
                             codecs::flow::output_pending));
    BOOST_TEST(test::is_step(adapter.receive(output), 2, codecs::flow::finished));
    BOOST_TEST_EQ((std::string{output.data(), 2}), letters_of(input).substr(4));
    BOOST_TEST(test::is_step(adapter.send(input), 0, codecs::flow::finished));
    BOOST_TEST(test::is_flow(adapter.flush(), codecs::flow::finished));
}

/** A transformer's error is reported at flush, and by every call after it until reset. */
void transformer_error() {
    std::vector<std::uint8_t> input = bytes_of(10);
    input[6] = 0xFF;
    auto adapter = codecs::buffered(refusing_letters(), codecs::capacity<16>);
    BOOST_TEST(test::is_step(adapter.send(input), 10, codecs::flow::needs_input));
    BOOST_TEST(test::failed_with(adapter.flush(), codecs::error::invalid_character));
    std::array<char, 32> output{};
    output.fill('-');
    BOOST_TEST(test::failed_with(adapter.receive(output), codecs::error::invalid_character));
    BOOST_TEST_EQ(output[0], '-');
    BOOST_TEST(test::failed_with(adapter.send(input), codecs::error::invalid_character));
    adapter.reset();
    input[6] = 0;
    BOOST_TEST_EQ(stream(adapter, input, 3, 4), letters_of(input));
}

/**
 A fault of the configuration of a format's transformer is reported by buffered's first call,
 whatever it is, and by every call after, also after reset and in a moved stream, before any input
 is accepted; a format with no fault converts.
*/
void configuration_fault_first() {
    namespace formats = codecs::formats;
    std::array<std::uint8_t, 3> const input{1, 2, 3};
    std::array<char, 64> output{};
    output.fill('-');
    auto by_receive = codecs::buffered(codecs::encoder(formats::armor("BAD\x01")));
    BOOST_TEST(test::failed_with(by_receive.receive(output), codecs::error::invalid_prefix));
    BOOST_TEST(test::failed_with(by_receive.send(input), codecs::error::invalid_prefix));
    BOOST_TEST(test::failed_with(by_receive.flush(), codecs::error::invalid_prefix));
    by_receive.reset();
    BOOST_TEST(test::failed_with(by_receive.send(input), codecs::error::invalid_prefix));
    BOOST_TEST_EQ(output[0], '-');
    auto moved = std::move(by_receive);
    BOOST_TEST(test::failed_with(moved.send(input), codecs::error::invalid_prefix));
    BOOST_TEST(test::failed_with(by_receive.send(input), codecs::error::invalid_prefix));
    // By send, by flush, in place, secret, and a decoder.
    auto by_send = codecs::buffered(codecs::encoder(formats::armor(std::string(65, 'A'))),
                                    codecs::capacity<8>);
    BOOST_TEST(test::failed_with(by_send.send(input), codecs::error::invalid_prefix));
    auto by_flush = codecs::buffered(codecs::decoder(formats::bech32(std::string(84, 'a'))));
    BOOST_TEST(test::failed_with(by_flush.flush(), codecs::error::invalid_prefix));
    auto secret = codecs::buffered(
        codecs::encoder(formats::bech32m("a\x7f"), codecs::secret_operation), codecs::capacity<8>);
    BOOST_TEST(test::failed_with(secret.send(input), codecs::error::invalid_prefix));
    // A chain's configuration is its links': base58 over a bad armor, through buffered.
    auto chain =
        codecs::buffered(codecs::encoder(codecs::over{formats::armor("BAD\x01"), formats::base58}));
    BOOST_TEST(test::failed_with(chain.send(input), codecs::error::invalid_prefix));
    // A good configuration converts.
    auto good = codecs::buffered(codecs::encoder(formats::armor("X")));
    BOOST_TEST(test::is_step(good.send(input), 3, codecs::flow::needs_input));
    BOOST_TEST(test::is_flow(good.flush(), codecs::flow::output_pending));
}

/**
 The heap form: every allocation goes to the arena, the output sized by the transformer's bound;
 reset keeps the storage, so that the same input again allocates nothing more.
*/
void heap_form() {
    std::vector<std::uint8_t> const input = bytes_of(1000);
    std::string const expected = letters_of(input);
    test::recording_resource arena;
    std::pmr::polymorphic_allocator<std::uint8_t> const allocator{&arena};
    auto adapter = codecs::buffered(letters_one_shot{}, allocator);
    BOOST_TEST(adapter.get_allocator() == allocator);
    BOOST_TEST_EQ(stream(adapter, input, 7, 64), expected);
    std::size_t const allocated = arena.allocation_count();
    BOOST_TEST_GE(allocated, 2U);
    for (std::size_t index = 0; index < std::min(allocated, test::recording_resource::most_records);
         ++index) {
        BOOST_TEST(arena.owns(arena.allocation(index).pointer));
    }
    adapter.reset();
    BOOST_TEST_EQ(stream(adapter, input, 7, 64), expected);
    BOOST_TEST_EQ(arena.allocation_count(), allocated);
    // With std::allocator, by default.
    auto by_default = codecs::buffered(letters_one_shot{});
    static_assert(
        std::is_same_v<decltype(by_default.get_allocator()), std::allocator<std::uint8_t>>);
    BOOST_TEST_EQ(stream(by_default, input, 13, 1024), expected);
}

/**
 The heap form sizes its output by the exact size when the transformer states one, then by its
 static bound, then by doubling while transform reports output_too_small: one call of transform
 for the first two, more for the last. A bound of the object's own is not a static one, and is
 sized by doubling (D19 allows it; review note (a) of Task 8).
*/
void heap_growth() {
    std::vector<std::uint8_t> const input = bytes_of(100);
    std::string const expected = letters_of(input);
    {
        std::size_t calls = 0;
        auto adapter = codecs::buffered(counted_letters<sizing::exact>{.calls = &calls});
        BOOST_TEST_EQ(stream(adapter, input, 9, 1024), expected);
        BOOST_TEST_EQ(calls, 1U);
    }
    {
        std::size_t calls = 0;
        auto adapter = codecs::buffered(counted_letters<sizing::static_bound>{.calls = &calls});
        BOOST_TEST_EQ(stream(adapter, input, 9, 1024), expected);
        BOOST_TEST_EQ(calls, 1U);
    }
    {
        std::size_t calls = 0;
        auto adapter = codecs::buffered(counted_letters<sizing::object_bound>{.calls = &calls});
        BOOST_TEST_EQ(stream(adapter, input, 9, 1024), expected);
        BOOST_TEST_GT(calls, 1U);
        // The storage is kept: the same input again needs one call.
        calls = 0;
        adapter.reset();
        BOOST_TEST_EQ(stream(adapter, input, 9, 1024), expected);
        BOOST_TEST_EQ(calls, 1U);
    }
    {
        std::size_t calls = 0;
        auto adapter = codecs::buffered(counted_letters<sizing::none>{.calls = &calls});
        BOOST_TEST_EQ(stream(adapter, input, 9, 1024), expected);
        BOOST_TEST_GT(calls, 1U);
    }
}

/**
 The heap form's limits (Review Focus 2): an output wanted past what the allocator holds is
 input_too_long at flush, with nothing allocated for it, and a doubling that reaches the most the
 allocator holds tries that most before giving up.
*/
void heap_limits() {
    std::array<std::uint8_t, 5> const input{1, 2, 3, 4, 5};
    std::array<std::uint8_t, 8> output{};
    {
        // A static bound saturated past 4 input elements: wanted exceeds max_size().
        auto adapter = codecs::buffered(test::saturated_bound<4>{});
        BOOST_TEST(test::is_step(adapter.send(input), 5, codecs::flow::needs_input));
        test::expect_no_allocation("a flush past max_size", [&] {
            BOOST_TEST(test::failed_with(adapter.flush(), codecs::error::input_too_long));
            BOOST_TEST(test::failed_with(adapter.receive(output), codecs::error::input_too_long));
        });
        // Within the bound the same transformer converts.
        adapter.reset();
        BOOST_TEST(
            test::is_step(adapter.send(std::span{input}.first(4)), 4, codecs::flow::needs_input));
        BOOST_TEST(test::is_flow(adapter.flush(), codecs::flow::output_pending));
        BOOST_TEST(test::is_step(adapter.receive(output), 4, codecs::flow::finished));
    }
    // An allocator that holds 10 elements, a transformer with no bound that writes `Need` bytes:
    // doubling goes 1, 2, 4, 8 and is then clamped to the 10 that fit.
    using ten = test::limited_allocator<std::uint8_t, 10>;
    {
        auto adapter = codecs::buffered(test::needs_bytes<9>{}, ten{});
        BOOST_TEST(
            test::is_step(adapter.send(std::span{input}.first(1)), 1, codecs::flow::needs_input));
        std::array<std::uint8_t, 16> wide{};
        BOOST_TEST(test::is_flow(adapter.flush(), codecs::flow::output_pending));
        BOOST_TEST(test::is_step(adapter.receive(wide), 9, codecs::flow::finished));
    }
    {
        auto adapter = codecs::buffered(test::needs_bytes<10>{}, ten{});
        BOOST_TEST(
            test::is_step(adapter.send(std::span{input}.first(1)), 1, codecs::flow::needs_input));
        BOOST_TEST(test::is_flow(adapter.flush(), codecs::flow::output_pending));
    }
    {
        auto adapter = codecs::buffered(test::needs_bytes<11>{}, ten{});
        BOOST_TEST(
            test::is_step(adapter.send(std::span{input}.first(1)), 1, codecs::flow::needs_input));
        BOOST_TEST(test::failed_with(adapter.flush(), codecs::error::input_too_long));
        BOOST_TEST(test::failed_with(adapter.receive(output), codecs::error::input_too_long));
    }
}

/**
 A moved-from buffered is in reset's state and converts from the start (Review Focus 5), moved by
 construction mid-input or by assignment mid-output; the moved-to one carries on.
*/
template <class Adapter>
void moved_mid_stream(Adapter source, Adapter target) {
    std::vector<std::uint8_t> const input = bytes_of(40);
    std::string const expected = letters_of(input);
    BOOST_TEST(
        test::is_step(source.send(std::span{input}.first(20)), 20, codecs::flow::needs_input));
    Adapter moved{std::move(source)};
    BOOST_TEST(
        test::is_step(moved.send(std::span{input}.subspan(20)), 20, codecs::flow::needs_input));
    BOOST_TEST(test::is_flow(moved.flush(), codecs::flow::output_pending));
    std::array<char, 80> output{};
    BOOST_TEST(test::is_step(moved.receive(output), 80, codecs::flow::finished));
    BOOST_TEST_EQ((std::string{output.data(), output.size()}), expected);
    // NOLINTNEXTLINE(bugprone-use-after-move,hicpp-invalid-access-moved): the case under test
    BOOST_TEST(test::is_step(source.receive(output), 0, codecs::flow::needs_input));
    BOOST_TEST_EQ(stream(source, input, 7, 16), expected);
    // By assignment, mid-output.
    source.reset();
    BOOST_TEST(test::is_step(source.send(input), 40, codecs::flow::needs_input));
    BOOST_TEST(test::is_flow(source.flush(), codecs::flow::output_pending));
    BOOST_TEST(test::is_step(source.receive(std::span{output}.first(30)), 30,
                             codecs::flow::output_pending));
    target = std::move(source);
    BOOST_TEST(test::is_step(target.receive(output), 50, codecs::flow::finished));
    BOOST_TEST_EQ((std::string{output.data(), 50}), expected.substr(30));
    // NOLINTNEXTLINE(bugprone-use-after-move,hicpp-invalid-access-moved): the case under test
    BOOST_TEST_EQ(stream(source, input, 40, 3), expected);
}

void moved_from() {
    moved_mid_stream(codecs::buffered(letters_one_shot{}, codecs::capacity<64>),
                     codecs::buffered(letters_one_shot{}, codecs::capacity<64>));
    moved_mid_stream(codecs::buffered(letters_one_shot{}), codecs::buffered(letters_one_shot{}));
    // A buffered that has reported an error: the moved-to one keeps it, the moved-from starts
    // again.
    std::vector<std::uint8_t> const input = bytes_of(65);
    auto too_long = codecs::buffered(letters_one_shot{}, codecs::capacity<64>);
    BOOST_TEST(test::is_step(too_long.send(input), 65, codecs::flow::needs_input));
    BOOST_TEST(test::failed_with(too_long.flush(), codecs::error::input_too_long));
    auto moved{std::move(too_long)};
    BOOST_TEST(test::failed_with(moved.flush(), codecs::error::input_too_long));
    // NOLINTNEXTLINE(bugprone-use-after-move,hicpp-invalid-access-moved): the case under test
    BOOST_TEST_EQ(stream(too_long, std::span{input}.first(10), 3, 7),
                  letters_of(std::span{input}.first(10)));
}

}  // namespace

int main() {
    types();
    accumulating();
    past_the_capacity();
    protocol_edges();
    transformer_error();
    configuration_fault_first();
    heap_form();
    heap_growth();
    heap_limits();
    moved_from();
    return boost::report_errors();
}
