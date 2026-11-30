// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// each (D19, D22): a one-shot transformer as a stream that converts each input element as a whole
// unit. Five frames through each(frame_to_image) give five images, one a receive (the spec's
// scenario "Per item"); frames through each(frame_to_bytes_bounded, capacity<64>) into spans of 3
// bytes give each frame's bytes with no receive mixing two frames, completed_items() counting the
// boundaries, and neither allocates; an item's error is reported by the receive that transforms
// it; the heap form of a transformer with no constant bound takes its storage from its allocator;
// a moved-from each converts from the start (Review Focus 5).

#include "support/counting.hpp"

#include "support/arena.hpp"
#include "support/limits.hpp"
#include "support/steps.hpp"
#include "support/toy_media.hpp"

#include <webcpp/codecs.hpp>
#include <webcpp/codecs/bech32.hpp>
#include <webcpp/codecs/hex.hpp>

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
#include <string_view>
#include <type_traits>
#include <utility>

namespace {

namespace codecs = webcpp::codecs;
namespace test = webcpp::codecs::test;

/** frame_to_bytes_bounded that refuses frame 3 with `invalid_character`, writing nothing. */
struct refusing_frame_three : test::frame_to_bytes_bounded {
    /** Writes each frame's bytes, or refuses frame 3. */
    static codecs::result<std::size_t> transform(std::span<test::frame const> input,
                                                 std::span<std::uint8_t> output) noexcept {
        if (std::ranges::any_of(
                input, [](test::frame const& input_frame) { return input_frame.index == 3; })) {
            return codecs::error::invalid_character;
        }
        return test::frame_to_bytes::transform(input, output);
    }
};

/** Copies bytes, one a byte, in a time that does not depend on them. */
struct copy_bytes {
    /** The bytes read. */
    using input_type = std::uint8_t;
    /** The bytes written. */
    using output_type = std::uint8_t;

    /** The copy runs in a time that does not depend on its data. */
    static constexpr bool constant_time = true;

    /** One byte a byte. */
    static constexpr std::size_t max_output_size(std::size_t input_size) noexcept {
        return input_size;
    }

    /** Copies `input` into `output`, or writes nothing when `output` is short. */
    static codecs::result<std::size_t> transform(std::span<std::uint8_t const> input,
                                                 std::span<std::uint8_t> output) noexcept {
        if (output.size() < input.size()) {
            return codecs::error::output_too_small;
        }
        std::ranges::copy(input, output.begin());
        return input.size();
    }
};

static_assert(codecs::one_shot_transformer<refusing_frame_three>);
static_assert(codecs::one_shot_transformer<copy_bytes>);

/** The frames 0 to 4, whose bytes number 2, 3, 4, 2 and 3. */
std::array<test::frame, 5> five_frames() {
    std::array<test::frame, 5> frames{};
    for (std::size_t index = 0; index < frames.size(); ++index) {
        frames[index] = test::make_frame(static_cast<std::uint32_t>(index));
    }
    return frames;
}

/**
 The bytes of up to eight items, each of up to eight bytes, held in place, so that a test that
 counts the heap's allocations sees none of the test's own.
*/
struct item_bytes {
    /** The most items held. */
    static constexpr std::size_t most_items = 8;
    /** The most bytes an item holds. */
    static constexpr std::size_t most_bytes = 8;

    /** Each item's bytes. */
    std::array<std::array<std::uint8_t, most_bytes>, most_items> bytes{};
    /** Each item's size. */
    std::array<std::size_t, most_items> sizes{};
    /** The items held. */
    std::size_t count = 0;

    /** Starts a new item; false when there is no room for one. */
    bool start_item() noexcept {
        if (count == most_items) {
            return false;
        }
        ++count;
        return true;
    }

    /** Appends `piece` to the last item; false when it has no room for it. */
    bool append(std::span<std::uint8_t const> piece) noexcept {
        std::size_t& size = sizes[count - 1];
        if (piece.size() > most_bytes - size) {
            return false;
        }
        std::ranges::copy(piece, std::span{bytes[count - 1]}.subspan(size).begin());
        size += piece.size();
        return true;
    }

    /** The same items, of the same bytes. */
    bool operator==(item_bytes const& other) const = default;
};

/** The bytes of each frame, as frame_to_bytes writes one frame alone. */
item_bytes expected_items(std::span<test::frame const> frames) {
    item_bytes items;
    for (test::frame const& input_frame : frames) {
        std::array<std::uint8_t, item_bytes::most_bytes> written_bytes{};
        auto const written =
            test::frame_to_bytes::transform(std::span{&input_frame, 1}, written_bytes);
        BOOST_TEST(items.start_item());
        BOOST_TEST(items.append(std::span{written_bytes}.first(written.value())));
    }
    return items;
}

/** Whether `actual` is the error `invalid_character`. */
template <class Result>
bool is_invalid_character(Result const& actual) {
    return !actual.has_value() && actual.error() == codecs::error::invalid_character;
}

/**
 Receives the item `adapter` holds into spans of `span_size`, appending its bytes to the last of
 `items`, until it reports needs_input; false when a call fails, makes no progress or the bytes
 have no room. completed_items() stays `completed_before` and the items before this one.
*/
template <class Adapter>
bool receive_item(Adapter& adapter, std::size_t span_size, std::size_t completed_before,
                  item_bytes& items) {
    std::array<std::uint8_t, 64> buffer{};
    for (;;) {
        BOOST_TEST_EQ(adapter.completed_items(), completed_before + items.count - 1);
        auto const received = adapter.receive(std::span{buffer}.first(span_size));
        if (!BOOST_TEST(received.has_value()) ||
            !BOOST_TEST(items.append(std::span{buffer}.first(received->count)))) {
            return false;
        }
        if (received->flow != codecs::flow::output_pending) {
            return BOOST_TEST(received->flow == codecs::flow::needs_input);
        }
        if (!BOOST_TEST(received->count > 0)) {
            return false;
        }
    }
}

/**
 Sends `frames` to `adapter` with every frame left in the span, as a caller does, and receives into
 spans of `span_size` until each item is delivered; returns the bytes of each receive, grouped by
 item. Checks the protocol on the way: one frame accepted a send, every receive of an item but its
 last reporting output_pending with progress, and completed_items() counting each boundary.
*/
template <class Adapter>
item_bytes items_through(Adapter& adapter, std::span<test::frame const> frames,
                         std::size_t span_size) {
    item_bytes items;
    std::span<test::frame const> rest = frames;
    std::size_t const completed_before = adapter.completed_items();
    while (!rest.empty()) {
        if (!BOOST_TEST(test::is_step(adapter.send(rest), 1, codecs::flow::output_pending)) ||
            !BOOST_TEST(items.start_item())) {
            return items;
        }
        // Output is pending: nothing more is accepted.
        BOOST_TEST(test::is_step(adapter.send(rest), 0, codecs::flow::output_pending));
        rest = rest.subspan(1);
        if (!receive_item(adapter, span_size, completed_before, items)) {
            return items;
        }
        BOOST_TEST_EQ(adapter.completed_items(), completed_before + items.count);
    }
    return items;
}

/** The deduction guides and the types: the heap form by default, in place with a capacity. */
void types() {
    using images = decltype(codecs::each(test::frame_to_image{}));
    static_assert(std::is_same_v<images, codecs::each<test::frame_to_image>>);
    static_assert(
        std::is_same_v<images, codecs::each<test::frame_to_image, std::allocator<test::image>>>);
    static_assert(codecs::stream_transformer<images>);
    static_assert(std::is_same_v<images::input_type, test::frame>);
    static_assert(std::is_same_v<images::output_type, test::image>);
    using in_place = decltype(codecs::each(test::frame_to_bytes_bounded(), codecs::capacity<64>));
    static_assert(
        std::is_same_v<in_place,
                       codecs::each<test::frame_to_bytes_bounded, codecs::capacity_t<64>>>);
    static_assert(codecs::stream_transformer<in_place>);
    using pmr_form = decltype(codecs::each(test::frame_to_bytes{},
                                           std::pmr::polymorphic_allocator<std::uint8_t>{}));
    static_assert(
        std::is_same_v<pmr_form, codecs::each<test::frame_to_bytes,
                                              std::pmr::polymorphic_allocator<std::uint8_t>>>);
    static_assert(codecs::stream_transformer<pmr_form>);
    // Constant time exactly when the transformer is.
    static_assert(!codecs::is_constant_time_v<images>);
    static_assert(codecs::is_constant_time_v<codecs::each<copy_bytes, codecs::capacity_t<1>>>);
    static_assert(codecs::is_constant_time_v<codecs::each<copy_bytes>>);
}

/**
 The spec's scenario "Per item", first part: five frames streamed through each(frame_to_image) into
 a span of one image at a time give five images in order, each receive giving one, and flush after
 the last item gives finished at once; nothing allocates, in the heap form (the item goes straight
 into the caller's span) and in place.
*/
template <class Adapter>
void images_one_a_receive(Adapter& adapter) {
    std::array<test::frame, 5> const frames = five_frames();
    std::array<test::image, 1> received_image{};
    for (std::size_t index = 0; index < frames.size(); ++index) {
        BOOST_TEST(test::is_step(adapter.send(std::span{frames}.subspan(index)), 1,
                                 codecs::flow::output_pending));
        BOOST_TEST(test::is_step(adapter.receive(received_image), 1, codecs::flow::needs_input));
        BOOST_TEST_EQ(received_image[0].index, index);
        std::array<test::image, 1> expected_image{};
        BOOST_TEST(
            test::frame_to_image::transform(std::span{frames}.subspan(index, 1), expected_image)
                .has_value());
        BOOST_TEST_EQ(received_image[0].checksum, expected_image[0].checksum);
        BOOST_TEST_EQ(adapter.completed_items(), index + 1);
    }
    BOOST_TEST(test::is_flow(adapter.flush(), codecs::flow::finished));
    BOOST_TEST(test::is_step(adapter.receive(received_image), 0, codecs::flow::finished));
    BOOST_TEST(test::is_step(adapter.send(frames), 0, codecs::flow::finished));
}

void per_item_images() {
    // The heap form is made outside the count: a container may allocate when it is constructed
    // (the MSVC STL's debug proxy), and its calls allocate nothing here.
    auto heap_adapter = codecs::each(test::frame_to_image{});
    test::expect_no_allocation("each(frame_to_image)", [&] { images_one_a_receive(heap_adapter); });
    test::expect_no_allocation("each(frame_to_image, capacity<1>)", [] {
        auto adapter = codecs::each(test::frame_to_image{}, codecs::capacity<1>);
        images_one_a_receive(adapter);
    });
}

/**
 The spec's scenario "Per item", second part: frames through each(frame_to_bytes_bounded,
 capacity<64>) into spans of 3 bytes give each frame's bytes, no receive mixing two frames, and
 completed_items() counting 1 to 5 at the boundaries; flush after the last item gives finished at
 once; nothing allocates. Spans of 1, 4 (the bound, straight into the span) and 64 give the same,
 and so does a storage of exactly the bound.
*/
void per_item_bytes() {
    std::array<test::frame, 5> const frames = five_frames();
    auto const expected = expected_items(frames);
    for (std::size_t const span_size :
         {std::size_t{3}, std::size_t{1}, std::size_t{4}, std::size_t{64}}) {
        test::expect_no_allocation("each(frame_to_bytes_bounded, capacity<64>)", [&] {
            auto adapter = codecs::each(test::frame_to_bytes_bounded(), codecs::capacity<64>);
            BOOST_TEST(items_through(adapter, frames, span_size) == expected);
            BOOST_TEST_EQ(adapter.completed_items(), 5U);
            BOOST_TEST(test::is_flow(adapter.flush(), codecs::flow::finished));
            BOOST_TEST(test::is_flow(adapter.flush(), codecs::flow::finished));
            std::array<std::uint8_t, 4> after{};
            BOOST_TEST(test::is_step(adapter.receive(after), 0, codecs::flow::finished));
            // Reset: the count starts again, and so does the stream.
            adapter.reset();
            BOOST_TEST_EQ(adapter.completed_items(), 0U);
            BOOST_TEST(items_through(adapter, frames, span_size) == expected);
        });
        auto exact = codecs::each(test::frame_to_bytes_bounded(), codecs::capacity<4>);
        BOOST_TEST(items_through(exact, frames, span_size) == expected);
    }
}

/**
 The protocol's edges: an empty send accepts nothing; an empty receive returns the state; a flush
 while an item is pending returns output_pending, and finished once the item is received; flush
 with nothing sent finishes at once (Review Focus 3).
*/
void protocol_edges() {
    std::array<test::frame, 5> const frames = five_frames();
    auto adapter = codecs::each(test::frame_to_bytes_bounded(), codecs::capacity<8>);
    std::array<std::uint8_t, 8> output{};
    BOOST_TEST(test::is_step(adapter.receive(output), 0, codecs::flow::needs_input));
    BOOST_TEST(
        test::is_step(adapter.send(std::span<test::frame const>{}), 0, codecs::flow::needs_input));
    BOOST_TEST(
        test::is_step(adapter.send(std::span{frames}.subspan(2)), 1, codecs::flow::output_pending));
    BOOST_TEST(
        test::is_step(adapter.receive(std::span<std::uint8_t>{}), 0, codecs::flow::output_pending));
    BOOST_TEST(test::is_flow(adapter.flush(), codecs::flow::output_pending));
    BOOST_TEST(test::is_step(adapter.send(frames), 0, codecs::flow::output_pending));
    BOOST_TEST(test::is_step(adapter.receive(std::span{output}.first(3)), 3,
                             codecs::flow::output_pending));
    BOOST_TEST(test::is_step(adapter.receive(output), 1, codecs::flow::finished));
    BOOST_TEST_EQ(adapter.completed_items(), 1U);
    BOOST_TEST(test::is_step(adapter.send(frames), 0, codecs::flow::finished));
    adapter.reset();
    BOOST_TEST(test::is_flow(adapter.flush(), codecs::flow::finished));
    BOOST_TEST(test::is_step(adapter.receive(output), 0, codecs::flow::finished));
    BOOST_TEST_EQ(adapter.completed_items(), 0U);
}

/**
 An item's error is reported by the receive that transforms it, which writes nothing: frames 0 to
 2 are delivered, frame 3 is refused, and every call returns the error until reset; whether the
 item goes straight into the caller's span or through the storage.
*/
template <class Adapter>
void refuses_frame_three(Adapter& adapter, std::size_t span_size) {
    std::array<test::frame, 5> const frames = five_frames();
    auto const delivered = items_through(adapter, std::span{frames}.first(3), span_size);
    BOOST_TEST(delivered == expected_items(std::span{frames}.first(3)));
    BOOST_TEST(
        test::is_step(adapter.send(std::span{frames}.subspan(3)), 1, codecs::flow::output_pending));
    std::array<std::uint8_t, 64> output{};
    output.fill(0xAA);
    BOOST_TEST(is_invalid_character(adapter.receive(std::span{output}.first(span_size))));
    BOOST_TEST(std::ranges::all_of(output, [](std::uint8_t value) { return value == 0xAA; }));
    BOOST_TEST_EQ(adapter.completed_items(), 3U);
    BOOST_TEST(is_invalid_character(adapter.receive(output)));
    BOOST_TEST(is_invalid_character(adapter.receive(std::span<std::uint8_t>{})));
    BOOST_TEST(is_invalid_character(adapter.send(frames)));
    BOOST_TEST(is_invalid_character(adapter.flush()));
    // Reset forgets it, and the stream converts frames that are not refused.
    adapter.reset();
    BOOST_TEST_EQ(adapter.completed_items(), 0U);
    BOOST_TEST(items_through(adapter, std::span{frames}.first(2), span_size) ==
               expected_items(std::span{frames}.first(2)));
}

void item_errors() {
    for (std::size_t const span_size : {std::size_t{3}, std::size_t{64}}) {
        auto in_place = codecs::each(refusing_frame_three(), codecs::capacity<4>);
        refuses_frame_three(in_place, span_size);
        auto heap = codecs::each(refusing_frame_three());
        refuses_frame_three(heap, span_size);
    }
}

/**
 each(frame_to_bytes, allocator), the only form of a transformer with no constant bound: its item
 storage comes from the allocator, growing by doubling, and every allocation goes to the arena;
 reset keeps the storage, so that the same frames again allocate nothing more.
*/
void heap_form() {
    std::array<test::frame, 5> const frames = five_frames();
    auto const expected = expected_items(frames);
    test::recording_resource arena;
    std::pmr::polymorphic_allocator<std::uint8_t> const allocator{&arena};
    auto adapter = codecs::each(test::frame_to_bytes{}, allocator);
    BOOST_TEST(adapter.get_allocator() == allocator);
    for (std::size_t const span_size : {std::size_t{3}, std::size_t{1}, std::size_t{64}}) {
        adapter.reset();
        BOOST_TEST(items_through(adapter, frames, span_size) == expected);
    }
    std::size_t const allocated = arena.allocation_count();
    BOOST_TEST_GE(allocated, 1U);
    for (std::size_t index = 0; index < std::min(allocated, test::recording_resource::most_records);
         ++index) {
        BOOST_TEST(arena.owns(arena.allocation(index).pointer));
    }
    adapter.reset();
    BOOST_TEST(items_through(adapter, frames, 3) == expected);
    BOOST_TEST_EQ(arena.allocation_count(), allocated);
    // With std::allocator, by default.
    auto by_default = codecs::each(test::frame_to_bytes{});
    static_assert(
        std::is_same_v<decltype(by_default.get_allocator()), std::allocator<std::uint8_t>>);
    BOOST_TEST(items_through(by_default, frames, 2) == expected);
}

/**
 The heap form's limits (Review Focus 2): an item whose output is wanted past what the allocator
 holds is input_too_long at the receive, with nothing allocated for it, and a doubling that reaches
 the most the allocator holds tries that most before giving up.
*/
void heap_limits() {
    std::array<std::uint8_t, 1> const item{7};
    std::array<std::uint8_t, 16> output{};
    {
        // A static bound saturated for any item: wanted exceeds max_size().
        auto adapter = codecs::each(test::saturated_bound<0>{});
        BOOST_TEST(test::is_step(adapter.send(item), 1, codecs::flow::output_pending));
        test::expect_no_allocation("a receive past max_size", [&] {
            BOOST_TEST(test::failed_with(adapter.receive(output), codecs::error::input_too_long));
            BOOST_TEST(test::failed_with(adapter.receive(output), codecs::error::input_too_long));
        });
    }
    // An allocator that holds 10 elements, a transformer with no bound that writes `Need` bytes.
    using ten = test::limited_allocator<std::uint8_t, 10>;
    {
        auto adapter = codecs::each(test::needs_bytes<9>{}, ten{});
        BOOST_TEST(test::is_step(adapter.send(item), 1, codecs::flow::output_pending));
        BOOST_TEST(test::is_step(adapter.receive(output), 9, codecs::flow::needs_input));
    }
    {
        auto adapter = codecs::each(test::needs_bytes<10>{}, ten{});
        BOOST_TEST(test::is_step(adapter.send(item), 1, codecs::flow::output_pending));
        BOOST_TEST(test::is_step(adapter.receive(output), 10, codecs::flow::needs_input));
    }
    {
        auto adapter = codecs::each(test::needs_bytes<11>{}, ten{});
        BOOST_TEST(test::is_step(adapter.send(item), 1, codecs::flow::output_pending));
        BOOST_TEST(test::failed_with(adapter.receive(output), codecs::error::input_too_long));
    }
}

/**
 A moved-from each is in reset's state and converts from the start (Review Focus 5), moved by
 construction or by assignment mid-item, its item's bytes partly delivered from the storage; the
 moved-to each delivers the rest of that item and carries on. The same for the heap form, and for
 an each that has reported an error.
*/
template <class Adapter>
void moved_mid_item(Adapter source, Adapter target) {
    std::array<test::frame, 5> const frames = five_frames();
    auto const expected = expected_items(frames);
    std::array<std::uint8_t, 2> output{};
    // Frame 2's four bytes, two delivered.
    BOOST_TEST(
        test::is_step(source.send(std::span{frames}.subspan(2)), 1, codecs::flow::output_pending));
    BOOST_TEST(test::is_step(source.receive(output), 2, codecs::flow::output_pending));
    BOOST_TEST(output[0] == expected.bytes[2][0] && output[1] == expected.bytes[2][1]);
    Adapter moved{std::move(source)};
    BOOST_TEST(test::is_step(moved.receive(output), 2, codecs::flow::needs_input));
    BOOST_TEST(output[0] == expected.bytes[2][2] && output[1] == expected.bytes[2][3]);
    BOOST_TEST_EQ(moved.completed_items(), 1U);
    BOOST_TEST(items_through(moved, std::span{frames}.subspan(3), 3) ==
               expected_items(std::span{frames}.subspan(3)));
    // NOLINTNEXTLINE(bugprone-use-after-move,hicpp-invalid-access-moved): the case under test
    BOOST_TEST_EQ(source.completed_items(), 0U);
    BOOST_TEST(test::is_step(source.receive(output), 0, codecs::flow::needs_input));
    BOOST_TEST(items_through(source, frames, 3) == expected);
    // By assignment, mid-item.
    BOOST_TEST(
        test::is_step(source.send(std::span{frames}.subspan(2)), 1, codecs::flow::output_pending));
    BOOST_TEST(test::is_step(source.receive(output), 2, codecs::flow::output_pending));
    target = std::move(source);
    BOOST_TEST(test::is_step(target.receive(output), 2, codecs::flow::needs_input));
    BOOST_TEST(output[0] == expected.bytes[2][2] && output[1] == expected.bytes[2][3]);
    BOOST_TEST_EQ(target.completed_items(), 6U);
    // NOLINTNEXTLINE(bugprone-use-after-move,hicpp-invalid-access-moved): the case under test
    BOOST_TEST(items_through(source, frames, 64) == expected);
}

void moved_from() {
    moved_mid_item(codecs::each(test::frame_to_bytes_bounded(), codecs::capacity<8>),
                   codecs::each(test::frame_to_bytes_bounded(), codecs::capacity<8>));
    moved_mid_item(codecs::each(test::frame_to_bytes{}), codecs::each(test::frame_to_bytes{}));
    // An each that has reported an error: the moved-to one keeps it, the moved-from starts again.
    std::array<test::frame, 5> const frames = five_frames();
    auto refusing = codecs::each(refusing_frame_three(), codecs::capacity<4>);
    std::array<std::uint8_t, 4> output{};
    BOOST_TEST(test::is_step(refusing.send(std::span{frames}.subspan(3)), 1,
                             codecs::flow::output_pending));
    BOOST_TEST(is_invalid_character(refusing.receive(output)));
    auto moved{std::move(refusing)};
    BOOST_TEST(is_invalid_character(moved.receive(output)));
    // NOLINTNEXTLINE(bugprone-use-after-move,hicpp-invalid-access-moved): the case under test
    BOOST_TEST(items_through(refusing, std::span{frames}.first(3), 1) ==
               expected_items(std::span{frames}.first(3)));
}

}  // namespace

/**
 A fault of the configuration of a format's transformer is reported by each's first call, whatever
 it is, and by every call after, also after reset and in a moved stream, before any item is read.
*/
void configuration_fault_first() {
    namespace formats = codecs::formats;
    std::array<std::uint8_t, 2> const items{1, 2};
    std::array<char, 128> output{};
    output.fill('-');
    auto by_send = codecs::each(codecs::encoder(formats::bech32(std::string(84, 'a'))));
    BOOST_TEST(test::failed_with(by_send.send(items), codecs::error::invalid_prefix));
    BOOST_TEST(test::failed_with(by_send.receive(output), codecs::error::invalid_prefix));
    BOOST_TEST(test::failed_with(by_send.flush(), codecs::error::invalid_prefix));
    by_send.reset();
    BOOST_TEST(test::failed_with(by_send.send(items), codecs::error::invalid_prefix));
    BOOST_TEST_EQ(output[0], '-');
    auto moved = std::move(by_send);
    BOOST_TEST(test::failed_with(moved.send(items), codecs::error::invalid_prefix));
    BOOST_TEST(test::failed_with(by_send.send(items), codecs::error::invalid_prefix));
    auto by_flush =
        codecs::each(codecs::encoder(formats::bech32m("a\x7f"), codecs::secret_operation),
                     codecs::capacity<128>);
    BOOST_TEST(test::failed_with(by_flush.flush(), codecs::error::invalid_prefix));
    // A format with no configuration converts each item.
    auto good = codecs::each(codecs::encoder(formats::hex), codecs::capacity<2>);
    BOOST_TEST(test::is_step(good.send(items), 1, codecs::flow::output_pending));
    BOOST_TEST(test::is_step(good.receive(output), 2, codecs::flow::needs_input));
    BOOST_TEST_EQ(std::string_view(output.data(), 2), "01");
}

int main() {
    types();
    per_item_images();
    per_item_bytes();
    protocol_edges();
    item_errors();
    heap_form();
    heap_limits();
    moved_from();
    configuration_fault_first();
    return boost::report_errors();
}
