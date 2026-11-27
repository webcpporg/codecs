// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The toy media types (support/toy_media.hpp) satisfy the contract with no byte or character as
// their elements (D17, the spec's "A toy media transformer satisfies the contract"): the packet
// decoder is a stream transformer whose frames come out in index order, the frame held back
// until the next packet or flush; the frame encoders are one-shot transformers whose outputs are
// checked for frame 4, and which write nothing into a short output. Through a pipe and each, the
// packet decoder and the frame-to-image encoder turn packets into images, allocating nothing; and
// the spec's pipeline, the packet decoder piped into each frame's bytes, from its allocator and in
// place, piped into encoder(hex), gives the hex of the frames' bytes in order, the one in place
// allocating nothing.

#include "support/counting.hpp"

#include "support/toy_media.hpp"

#include <webcpp/codecs.hpp>
#include <webcpp/codecs/hex.hpp>

#include <boost/core/lightweight_test.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <vector>

namespace {

namespace codecs = webcpp::codecs;
namespace test = webcpp::codecs::test;

static_assert(codecs::stream_transformer<test::packets_to_frames>);
static_assert(!codecs::one_shot_transformer<test::packets_to_frames>);
static_assert(codecs::one_shot_transformer<test::frame_to_bytes>);
static_assert(codecs::one_shot_transformer<test::frame_to_bytes_bounded>);
static_assert(codecs::one_shot_transformer<test::frame_to_image>);
static_assert(!codecs::stream_transformer<test::frame_to_image>);

// The bounds: frame_to_bytes states none, the other two a constant expression.
static_assert(!codecs::detail::has_max_output_size<test::frame_to_bytes>);
static_assert(codecs::detail::has_constant_max_output_size<test::frame_to_bytes_bounded>);
static_assert(test::frame_to_bytes_bounded::max_output_size(3) == 12);
static_assert(codecs::detail::has_constant_max_output_size<test::frame_to_image>);
static_assert(test::frame_to_image::max_output_size(3) == 3);

// None is constant time.
static_assert(!codecs::is_constant_time_v<test::packets_to_frames>);
static_assert(!codecs::is_constant_time_v<test::frame_to_bytes>);
static_assert(!codecs::is_constant_time_v<test::frame_to_image>);

/** Five packets of 1, 0, 2, 1 and 2 frames. */
constexpr std::array<test::packet, 5> packets{
    test::packet{.index = 0, .frames = 1}, test::packet{.index = 1, .frames = 0},
    test::packet{.index = 2, .frames = 2}, test::packet{.index = 3, .frames = 1},
    test::packet{.index = 4, .frames = 2},
};

/** Whether `actual` is a value of `expected_count` elements and `expected_flow`. */
bool is_step(codecs::result<codecs::step> const& actual, std::size_t expected_count,
             codecs::flow expected_flow) {
    return actual.has_value() && actual->count == expected_count && actual->flow == expected_flow;
}

/** Whether `actual` is the value `expected_flow`. */
bool is_flow(codecs::result<codecs::flow> const& actual, codecs::flow expected_flow) {
    return actual.has_value() && *actual == expected_flow;
}

/** Whether `actual` is frame `expected_index`, its pixels the index and the three that follow. */
bool is_frame(test::frame const& actual, std::uint32_t expected_index) {
    bool same = actual.index == expected_index;
    for (std::size_t pixel = 0; pixel < actual.pixels.size(); ++pixel) {
        same = same && actual.pixels[pixel] == static_cast<std::uint16_t>(expected_index + pixel);
    }
    return same;
}

/** Sends one packet a send and receives one frame a receive, until each send's needs_input. */
std::vector<test::frame> decode_one_by_one(test::packets_to_frames& decoder) {
    std::vector<test::frame> frames;
    test::frame received{};
    for (test::packet const& input_packet : packets) {
        auto const sent = decoder.send(std::span{&input_packet, 1});
        BOOST_TEST(sent.has_value() && sent->count == 1);
        while (true) {
            auto const got = decoder.receive(std::span{&received, 1});
            BOOST_TEST(got.has_value());
            if (!got.has_value() || got->count == 0) {
                break;
            }
            frames.push_back(received);
        }
    }
    return frames;
}

/** Five packets streamed one a send give frames 0, 4, 5, 6 and 8 before flush, 9 after. */
void check_packets_to_frames() {
    test::packets_to_frames decoder;
    std::vector<test::frame> const before_flush = decode_one_by_one(decoder);
    BOOST_TEST_EQ(before_flush.size(), 5U);
    std::array<std::uint32_t, 5> const expected_before{0, 4, 5, 6, 8};
    for (std::size_t index = 0; index < std::min(before_flush.size(), expected_before.size());
         ++index) {
        BOOST_TEST(is_frame(before_flush[index], expected_before[index]));
    }

    // The hold-back delays frame 9 until flush.
    test::frame received{};
    BOOST_TEST(is_flow(decoder.flush(), codecs::flow::output_pending));
    BOOST_TEST(is_step(decoder.receive(std::span{&received, 1}), 1, codecs::flow::finished));
    BOOST_TEST(is_frame(received, 9));
    BOOST_TEST(is_step(decoder.receive(std::span{&received, 1}), 0, codecs::flow::finished));
    BOOST_TEST(is_step(decoder.send(std::span{packets}.first(1)), 0, codecs::flow::finished));
}

/** Packets 0 to 3 one by one: a packet of one frame gives nothing until the next packet. */
void step_through_first_packets(test::packets_to_frames& decoder) {
    std::array<test::frame, 4> output{};
    std::span<test::packet const> const all{packets};

    // Packet 0's frame 0 is held: absorbed, nothing to receive.
    BOOST_TEST(is_step(decoder.send(all), 1, codecs::flow::needs_input));
    BOOST_TEST(is_step(decoder.receive(output), 0, codecs::flow::needs_input));
    // Packet 1, of no frame, releases frame 0.
    BOOST_TEST(is_step(decoder.send(all.subspan(1)), 1, codecs::flow::output_pending));
    BOOST_TEST(is_step(decoder.send(all.subspan(2)), 0, codecs::flow::output_pending));
    BOOST_TEST(is_step(decoder.receive(output), 1, codecs::flow::needs_input));
    BOOST_TEST(is_frame(output[0], 0));
    // Packet 2: frame 4 at once, frame 5 held; packet 3 releases 5 and holds 6.
    BOOST_TEST(is_step(decoder.send(all.subspan(2)), 1, codecs::flow::output_pending));
    BOOST_TEST(is_step(decoder.send(all.subspan(3)), 0, codecs::flow::output_pending));
    BOOST_TEST(is_step(decoder.receive(std::span<test::frame>{}), 0, codecs::flow::output_pending));
    BOOST_TEST(is_step(decoder.receive(output), 1, codecs::flow::needs_input));
    BOOST_TEST(is_frame(output[0], 4));
    BOOST_TEST(is_step(decoder.send(all.subspan(3)), 1, codecs::flow::output_pending));
}

/** Packet 4 and flush, after step_through_first_packets: frames 5, 6, 8, then 9 after flush. */
void step_through_last_packet(test::packets_to_frames& decoder) {
    std::array<test::frame, 4> output{};
    std::span<test::packet const> const last = std::span{packets}.subspan(4);

    // Packet 4 before frame 5 is received is refused; then it releases 6 and gives 8, holding 9.
    BOOST_TEST(is_step(decoder.send(last), 0, codecs::flow::output_pending));
    BOOST_TEST(is_step(decoder.receive(output), 1, codecs::flow::needs_input));
    BOOST_TEST(is_frame(output[0], 5));
    BOOST_TEST(is_step(decoder.send(last), 1, codecs::flow::output_pending));
    BOOST_TEST(is_step(decoder.receive(output), 2, codecs::flow::needs_input));
    BOOST_TEST(is_frame(output[0], 6));
    BOOST_TEST(is_frame(output[1], 8));
    // flush releases 9; a second flush returns the state.
    BOOST_TEST(is_flow(decoder.flush(), codecs::flow::output_pending));
    BOOST_TEST(is_flow(decoder.flush(), codecs::flow::output_pending));
    BOOST_TEST(is_step(decoder.receive(output), 1, codecs::flow::finished));
    BOOST_TEST(is_frame(output[0], 9));
}

/** The steps one by one, then reset, after which the stream starts again. */
void check_packets_to_frames_steps() {
    test::packets_to_frames decoder;
    step_through_first_packets(decoder);
    step_through_last_packet(decoder);

    std::array<test::frame, 1> output{};
    decoder.reset();
    BOOST_TEST(is_step(decoder.receive(output), 0, codecs::flow::needs_input));
    std::vector<test::frame> const again = decode_one_by_one(decoder);
    BOOST_TEST_EQ(again.size(), 5U);
}

/** A flush with nothing sent finishes at once; a moved-from decoder starts from the beginning. */
void check_packets_to_frames_empty_and_moved() {
    test::packets_to_frames decoder;
    std::array<test::frame, 2> output{};
    BOOST_TEST(is_flow(decoder.flush(), codecs::flow::finished));
    BOOST_TEST(is_step(decoder.receive(output), 0, codecs::flow::finished));

    test::packets_to_frames source;
    BOOST_TEST(
        is_step(source.send(std::span{packets}.subspan(2)), 1, codecs::flow::output_pending));
    test::packets_to_frames target{std::move(source)};
    BOOST_TEST(is_step(target.receive(output), 1, codecs::flow::needs_input));
    BOOST_TEST(is_frame(output[0], 4));
    // NOLINTNEXTLINE(bugprone-use-after-move): a moved-from transformer is reused (Review Focus 5)
    BOOST_TEST(is_step(source.receive(output), 0, codecs::flow::needs_input));
    std::vector<test::frame> const frames = decode_one_by_one(source);
    BOOST_TEST_EQ(frames.size(), 5U);
    if (!frames.empty()) {
        BOOST_TEST(is_frame(frames.front(), 0));
    }
}

/** The one-shot transformers' outputs for frame 4, and frames 5 and 6 for each byte count. */
void check_one_shot_outputs() {
    std::array<test::frame, 3> const frames{
        test::make_frame(4),
        test::make_frame(5),
        test::make_frame(6),
    };

    // frame_to_bytes: frame 4 writes 2 + 4 % 3 = 3 bytes, its index's low byte, then two pixels.
    std::array<std::uint8_t, 16> bytes{};
    auto const written = test::frame_to_bytes::transform(std::span{frames}.first(1), bytes);
    BOOST_TEST(written.has_value() && *written == 3);
    BOOST_TEST((std::array<std::uint8_t, 3>{bytes[0], bytes[1], bytes[2]} ==
                std::array<std::uint8_t, 3>{4, 4, 5}));

    // Three frames at once: 3, 4 and 2 bytes.
    auto const all_written = test::frame_to_bytes::transform(frames, bytes);
    BOOST_TEST(all_written.has_value() && *all_written == 9);
    std::array<std::uint8_t, 9> const expected_bytes{4, 4, 5, 5, 5, 6, 7, 6, 6};
    BOOST_TEST(std::ranges::equal(expected_bytes, std::span{bytes}.first(expected_bytes.size())));

    // A short output: output_too_small, nothing written.
    std::array<std::uint8_t, 8> short_bytes{};
    short_bytes.fill(0xAA);
    auto const refused = test::frame_to_bytes::transform(frames, short_bytes);
    BOOST_TEST(!refused.has_value() && refused.error() == codecs::error::output_too_small);
    BOOST_TEST(std::ranges::all_of(short_bytes, [](std::uint8_t value) { return value == 0xAA; }));

    // The bounded one writes the same.
    std::array<std::uint8_t, test::frame_to_bytes_bounded::max_output_size(1)> bounded{};
    auto const bounded_written =
        test::frame_to_bytes_bounded::transform(std::span{frames}.first(1), bounded);
    BOOST_TEST(bounded_written.has_value() && *bounded_written == 3);
    BOOST_TEST((std::array<std::uint8_t, 3>{bounded[0], bounded[1], bounded[2]} ==
                std::array<std::uint8_t, 3>{4, 4, 5}));

    // frame_to_image: frame 4 is image 4, its four pixels packed.
    std::array<test::image, 3> images{};
    auto const imaged =
        test::frame_to_image::transform(std::span{frames}.first(1), std::span{images}.first(1));
    BOOST_TEST(imaged.has_value() && *imaged == 1);
    BOOST_TEST_EQ(images[0].index, 4U);
    BOOST_TEST_EQ(images[0].checksum, 0x0007'0006'0005'0004ULL);
    auto const too_few = test::frame_to_image::transform(frames, std::span{images}.first(2));
    BOOST_TEST(!too_few.has_value() && too_few.error() == codecs::error::output_too_small);
    BOOST_TEST_EQ(images[1].index, 0U);
    auto const all_images = test::frame_to_image::transform(frames, images);
    BOOST_TEST(all_images.has_value() && *all_images == 3);
    BOOST_TEST_EQ(images[2].index, 6U);
    BOOST_TEST_EQ(images[2].checksum, 0x0009'0008'0007'0006ULL);

    // Empty spans: nothing written, a count of zero (Review Focus 3).
    auto const none =
        test::frame_to_bytes::transform(std::span<test::frame const>{}, std::span<std::uint8_t>{});
    BOOST_TEST(none.has_value() && *none == 0);
    auto const no_image =
        test::frame_to_image::transform(std::span<test::frame const>{}, std::span<test::image>{});
    BOOST_TEST(no_image.has_value() && *no_image == 0);
}

/**
 Five packets through pipe(packets_to_frames, each(frame_to_image, capacity<1>)) into a span of
 one image at a time give an image of each frame, 0, 4, 5, 6, 8 and 9, in order, each receive
 giving one, and nothing is allocated once the pipe is made.
*/
void packets_to_images() {
    auto piped = codecs::pipe(test::packets_to_frames{},
                              codecs::each(test::frame_to_image{}, codecs::capacity<1>));
    static_assert(std::is_same_v<decltype(piped)::input_type, test::packet>);
    static_assert(std::is_same_v<decltype(piped)::output_type, test::image>);
    std::array<test::image, 6> images{};
    std::size_t received_count = 0;
    bool protocol_kept = true;
    std::size_t const before = test::allocations();
    // Receives one image a receive until the pipe stops reporting output_pending.
    auto const receive_all = [&] {
        for (;;) {
            if (received_count == images.size()) {
                protocol_kept = false;
                return;
            }
            auto const received = piped.receive(std::span{images}.subspan(received_count, 1));
            if (!received.has_value()) {
                protocol_kept = false;
                return;
            }
            received_count += received->count;
            if (received->flow != codecs::flow::output_pending) {
                return;
            }
        }
    };
    for (test::packet const& input_packet : packets) {
        auto const sent = piped.send(std::span{&input_packet, 1});
        protocol_kept = protocol_kept && sent.has_value() && sent->count == 1;
        receive_all();
    }
    auto const flushed = piped.flush();
    protocol_kept = protocol_kept && flushed.has_value();
    receive_all();
    auto const finished = piped.receive(std::span<test::image>{});
    protocol_kept =
        protocol_kept && finished.has_value() && finished->flow == codecs::flow::finished;
    std::size_t const allocated = test::allocations() - before;
    if (allocated != 0) {
        std::printf("allocated: pipe(packets_to_frames, each(frame_to_image, capacity<1>))\n");
    }
    BOOST_TEST_EQ(allocated, 0U);
    BOOST_TEST(protocol_kept);
    BOOST_TEST_EQ(received_count, images.size());
    std::array<std::uint32_t, 6> const expected_indices{0, 4, 5, 6, 8, 9};
    for (std::size_t index = 0; index < images.size(); ++index) {
        std::array<test::image, 1> expected{};
        BOOST_TEST(
            test::frame_to_image::transform(
                std::array<test::frame, 1>{test::make_frame(expected_indices[index])}, expected)
                .has_value());
        BOOST_TEST_EQ(images[index].index, expected_indices[index]);
        BOOST_TEST_EQ(images[index].checksum, expected[0].checksum);
    }
}

/**
 Streams the five packets through `piped`, one a send, receiving into spans of at most 5
 characters of `text` until the pipe stops reporting output_pending, then flushes and receives
 until it finishes.

 @return The characters written, or nothing when a call failed or `text` was too short.
*/
template <class Pipe>
std::optional<std::size_t> stream_packets_into(Pipe& piped, std::span<char> text) {
    std::size_t written = 0;
    auto const receive_all = [&]() -> std::optional<codecs::flow> {
        for (;;) {
            std::span<char> const span =
                text.subspan(written, std::min<std::size_t>(5, text.size() - written));
            auto const received = piped.receive(span);
            if (!received.has_value()) {
                return std::nullopt;
            }
            written += received->count;
            if (received->flow != codecs::flow::output_pending) {
                return received->flow;
            }
            if (received->count == 0) {
                return std::nullopt;
            }
        }
    };
    for (test::packet const& input_packet : packets) {
        auto const sent = piped.send(std::span{&input_packet, 1});
        if (!sent.has_value() || sent->count != 1 || !receive_all().has_value()) {
            return std::nullopt;
        }
    }
    if (!piped.flush().has_value() || receive_all() != codecs::flow::finished) {
        return std::nullopt;
    }
    return written;
}

/**
 The spec's scenario "A toy media transformer satisfies the contract": five packets through
 pipe(pipe(packets_to_frames, each(frame_to_bytes)), encoder(hex)), each frame's bytes from the
 allocator, and through the same pipeline with each(frame_to_bytes_bounded, capacity<16>) in
 place, give the hex of the bytes of frames 0, 4, 5, 6, 8 and 9 in order; the one in place
 allocates nothing once it is made.
*/
void packets_to_hex() {
    std::vector<std::uint8_t> bytes;
    for (std::uint32_t const index : {0U, 4U, 5U, 6U, 8U, 9U}) {
        std::array<std::uint8_t, 4> frame_bytes{};
        auto const written = test::frame_to_bytes::transform(
            std::array<test::frame, 1>{test::make_frame(index)}, frame_bytes);
        BOOST_TEST(written.has_value());
        bytes.insert(bytes.end(), frame_bytes.begin(),
                     frame_bytes.begin() + static_cast<std::ptrdiff_t>(written.value()));
    }
    std::string const expected = codecs::encode(codecs::formats::hex, bytes).value();
    // Frames 0, 4, 5, 6, 8 and 9 have 2, 3, 4, 2, 4 and 2 bytes: each index's low byte, then its
    // pixels' low bytes.
    BOOST_TEST_EQ(expected, std::string{"00000404050505060706060808090a0909"});
    std::array<char, 64> text{};

    auto heap_pipeline =
        codecs::pipe(codecs::pipe(test::packets_to_frames{}, codecs::each(test::frame_to_bytes{})),
                     codecs::encoder(codecs::formats::hex));
    static_assert(std::is_same_v<decltype(heap_pipeline)::input_type, test::packet>);
    static_assert(std::is_same_v<decltype(heap_pipeline)::output_type, char>);
    std::optional<std::size_t> const from_heap = stream_packets_into(heap_pipeline, text);
    BOOST_TEST(from_heap.has_value() &&
               std::string_view(text.data(), from_heap.value_or(0)) == expected);

    text.fill(0);
    auto bounded_pipeline = codecs::pipe(
        codecs::pipe(test::packets_to_frames{},
                     codecs::each(test::frame_to_bytes_bounded(), codecs::capacity<16>)),
        codecs::encoder(codecs::formats::hex));
    static_assert(std::is_same_v<decltype(bounded_pipeline)::input_type, test::packet>);
    static_assert(std::is_same_v<decltype(bounded_pipeline)::output_type, char>);
    std::size_t const before = test::allocations();
    std::optional<std::size_t> const in_place = stream_packets_into(bounded_pipeline, text);
    std::size_t const allocated = test::allocations() - before;
    if (allocated != 0) {
        std::printf(
            "allocated: pipe(pipe(packets_to_frames, each(frame_to_bytes_bounded, "
            "capacity<16>)), encoder(hex))\n");
    }
    BOOST_TEST_EQ(allocated, 0U);
    BOOST_TEST(in_place.has_value() &&
               std::string_view(text.data(), in_place.value_or(0)) == expected);
}

}  // namespace

int main() {
    check_packets_to_frames();
    check_packets_to_frames_steps();
    check_packets_to_frames_empty_and_moved();
    check_one_shot_outputs();
    packets_to_images();
    packets_to_hex();
    return boost::report_errors();
}
