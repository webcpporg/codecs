// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The toy media types (support/toy_media.hpp) satisfy the contract with no byte or character as
// their elements (D17, the spec's "A toy media transformer satisfies the contract"): the packet
// decoder is a stream transformer whose frames come out in index order, the frame held back
// until the next packet or flush; the frame encoders are one-shot transformers whose outputs are
// checked for frame 4, and which write nothing into a short output.

#include "support/toy_media.hpp"

#include <webcpp/codecs.hpp>

#include <boost/core/lightweight_test.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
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
constexpr std::array<test::packet, 5> packets{{{0, 1}, {1, 0}, {2, 2}, {3, 1}, {4, 2}}};

/** Whether `actual` is a value of `expected_count` elements and `expected_flow`. */
bool is_step(codecs::result<codecs::step> const& actual, std::size_t expected_count,
             codecs::flow expected_flow) {
    return actual.has_value() && actual->count == expected_count && actual->flow == expected_flow;
}

/** Whether `actual` is frame `expected_index`, its pixels the index and the three that follow. */
bool is_frame(test::frame const& actual, std::uint32_t expected_index) {
    return actual.index == expected_index &&
           actual.pixels ==
               std::array<std::uint16_t, 4>{static_cast<std::uint16_t>(expected_index),
                                            static_cast<std::uint16_t>(expected_index + 1),
                                            static_cast<std::uint16_t>(expected_index + 2),
                                            static_cast<std::uint16_t>(expected_index + 3)};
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
    auto const flushed = decoder.flush();
    BOOST_TEST(flushed.has_value() && *flushed == codecs::flow::output_pending);
    BOOST_TEST(is_step(decoder.receive(std::span{&received, 1}), 1, codecs::flow::finished));
    BOOST_TEST(is_frame(received, 9));
    BOOST_TEST(is_step(decoder.receive(std::span{&received, 1}), 0, codecs::flow::finished));
    BOOST_TEST(is_step(decoder.send(std::span{packets}.first(1)), 0, codecs::flow::finished));
}

/** The steps one by one: a packet of one frame gives nothing until the next packet. */
void check_packets_to_frames_steps() {
    test::packets_to_frames decoder;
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
    // Packet 4 before frame 5 is received is refused; then it releases 6 and gives 8, holding 9.
    BOOST_TEST(is_step(decoder.send(all.subspan(4)), 0, codecs::flow::output_pending));
    BOOST_TEST(is_step(decoder.receive(output), 1, codecs::flow::needs_input));
    BOOST_TEST(is_frame(output[0], 5));
    BOOST_TEST(is_step(decoder.send(all.subspan(4)), 1, codecs::flow::output_pending));
    BOOST_TEST(is_step(decoder.receive(output), 2, codecs::flow::needs_input));
    BOOST_TEST(is_frame(output[0], 6));
    BOOST_TEST(is_frame(output[1], 8));
    // flush releases 9; a second flush returns the state.
    auto const flushed = decoder.flush();
    BOOST_TEST(flushed.has_value() && *flushed == codecs::flow::output_pending);
    auto const flushed_again = decoder.flush();
    BOOST_TEST(flushed_again.has_value() && *flushed_again == codecs::flow::output_pending);
    BOOST_TEST(is_step(decoder.receive(output), 1, codecs::flow::finished));
    BOOST_TEST(is_frame(output[0], 9));

    // reset: the stream starts again.
    decoder.reset();
    BOOST_TEST(is_step(decoder.receive(output), 0, codecs::flow::needs_input));
    std::vector<test::frame> const again = decode_one_by_one(decoder);
    BOOST_TEST_EQ(again.size(), 5U);
}

/** A flush with nothing sent finishes at once; a moved-from decoder starts from the beginning. */
void check_packets_to_frames_empty_and_moved() {
    test::packets_to_frames decoder;
    std::array<test::frame, 2> output{};
    auto const flushed = decoder.flush();
    BOOST_TEST(flushed.has_value() && *flushed == codecs::flow::finished);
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
    std::array<test::frame, 3> const frames{test::make_frame(4), test::make_frame(5),
                                            test::make_frame(6)};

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
    BOOST_TEST(std::equal(expected_bytes.begin(), expected_bytes.end(), bytes.begin()));

    // A short output: output_too_small, nothing written.
    std::array<std::uint8_t, 8> short_bytes{};
    short_bytes.fill(0xAA);
    auto const refused = test::frame_to_bytes::transform(frames, short_bytes);
    BOOST_TEST(!refused.has_value() && refused.error() == codecs::error::output_too_small);
    BOOST_TEST(std::all_of(short_bytes.begin(), short_bytes.end(),
                           [](std::uint8_t value) { return value == 0xAA; }));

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

}  // namespace

int main() {
    check_packets_to_frames();
    check_packets_to_frames_steps();
    check_packets_to_frames_empty_and_moved();
    check_one_shot_outputs();
    return boost::report_errors();
}
