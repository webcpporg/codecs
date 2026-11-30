// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The toy media types (D17, the spec's "A toy media transformer satisfies the contract"): a
// compressed `packet`, a decoded `frame` of four pixels and an encoded `image`, none of whose
// elements is a byte or a character, and the transformers between them that prove the contract
// is about any data:
//
// - packets_to_frames, a stateful stream transformer of packets to frames, as a video decoder:
//   each packet yields `frames` frames, the last of which it holds back until the next packet or
//   flush (a B-frame's reordering), so that frames come out in index order. Like FFmpeg's
//   avcodec_send_packet, `send` accepts one packet and copies what it needs, so that the caller's
//   input is free at once (D18 allows it);
// - frame_to_bytes, a one-shot transformer of frames to bytes of a variable size and no bound;
// - frame_to_bytes_bounded, the same with a bound stated as a constant expression;
// - frame_to_image, a one-shot transformer of one image a frame.
//
// None of them allocates, fails on valid data, is constant time or is secret. A moved-from
// packets_to_frames is in the state `reset` leaves (Review Focus 5).

#ifndef WEBCPP_CODECS_TEST_SUPPORT_TOY_MEDIA_HPP
#define WEBCPP_CODECS_TEST_SUPPORT_TOY_MEDIA_HPP

#include <webcpp/codecs.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

namespace webcpp::codecs::test {

/** A compressed packet: its index and how many frames it decodes to (0, 1 or 2). */
struct packet {
    /** The packet's place in the stream. */
    std::uint32_t index;
    /** The frames it decodes to: 0, 1 or 2. */
    std::uint8_t frames;
};

/** A decoded frame: its index and four pixels. */
struct frame {
    /** The frame's place in the stream. */
    std::uint32_t index;
    /** The pixels: `index`, `index + 1`, `index + 2` and `index + 3`, truncated to 16 bits. */
    std::array<std::uint16_t, 4> pixels;
};

/** An encoded image: its frame's index and a checksum of the frame's pixels. */
struct image {
    /** The frame's index. */
    std::uint32_t index;
    /** The four pixels packed, the first in the low 16 bits. */
    std::uint64_t checksum;
};

/** The frame of index `frame_index`, whose pixels are `frame_index` and the three that follow. */
constexpr frame make_frame(std::uint32_t frame_index) noexcept {
    frame made{.index = frame_index, .pixels = {}};
    for (std::size_t pixel = 0; pixel < made.pixels.size(); ++pixel) {
        made.pixels[pixel] = static_cast<std::uint16_t>(frame_index + pixel);
    }
    return made;
}

/** Decodes packets into frames, as a stream, holding the last frame back. */
class packets_to_frames {
public:
    /** The packets read. */
    using input_type = packet;
    /** The frames written. */
    using output_type = frame;

    /** A decoder in `needs_input`. */
    packets_to_frames() noexcept = default;

    /** A copy holds the frames `other` holds. */
    packets_to_frames(packets_to_frames const& other) noexcept = default;

    /** Takes `other`'s frames and leaves `other` as `reset` does. */
    packets_to_frames(packets_to_frames&& other) noexcept
        : queued_(other.queued_),
          queued_count_(other.queued_count_),
          ready_count_(other.ready_count_),
          flushed_(other.flushed_) {
        other.reset();
    }

    /** A copy holds the frames `other` holds. */
    packets_to_frames& operator=(packets_to_frames const& other) noexcept = default;

    /** Takes `other`'s frames and leaves `other` as `reset` does. */
    packets_to_frames& operator=(packets_to_frames&& other) noexcept {
        if (this != &other) {
            queued_ = other.queued_;
            queued_count_ = other.queued_count_;
            ready_count_ = other.ready_count_;
            flushed_ = other.flushed_;
            other.reset();
        }
        return *this;
    }

    ~packets_to_frames() = default;

    /**
     Accepts the first packet of `input` in `needs_input`, which releases the frame held back and
     holds back the last frame of this packet; accepts nothing in another state. A count of frames
     above two is read as two.
    */
    result<step> send(std::span<packet const> input) noexcept {
        if (state() != flow::needs_input || input.empty()) {
            return step{.count = 0, .flow = state()};
        }
        packet const accepted = input.front();
        auto const frame_count = std::min<std::size_t>(accepted.frames, most_frames);
        for (std::size_t rank = 0; rank < frame_count; ++rank) {
            queued_[queued_count_++] =
                make_frame((accepted.index * 2U) + static_cast<std::uint32_t>(rank));
        }
        // The next packet releases the frame held back, even a packet of no frame; this packet's
        // last frame is held back in its turn.
        ready_count_ = frame_count == 0 ? queued_count_ : queued_count_ - 1;
        return step{.count = 1, .flow = state()};
    }

    /** Writes the frames that are not held back, as far as `output` has room. */
    result<step> receive(std::span<frame> output) noexcept {
        std::size_t const written = std::min(ready_count_, output.size());
        if (written == 0) {
            return step{.count = 0, .flow = state()};
        }
        std::copy_n(queued_.begin(), written, output.begin());
        // The frames left move to the front: a copy to the left, which std::copy allows.
        std::copy(queued_.begin() + static_cast<std::ptrdiff_t>(written),
                  queued_.begin() + static_cast<std::ptrdiff_t>(queued_count_), queued_.begin());
        queued_count_ -= written;
        ready_count_ -= written;
        return step{.count = written, .flow = state()};
    }

    /** Ends the input, which releases the frame held back. */
    result<flow> flush() noexcept {
        flushed_ = true;
        ready_count_ = queued_count_;
        return state();
    }

    /** Back to `needs_input`, no frame held. */
    void reset() noexcept {
        queued_ = {};
        queued_count_ = 0;
        ready_count_ = 0;
        flushed_ = false;
    }

private:
    /** The most frames a packet decodes to. */
    static constexpr std::size_t most_frames = 2;

    /** The state the next call sees. */
    [[nodiscard]] flow state() const noexcept {
        if (ready_count_ != 0) {
            return flow::output_pending;
        }
        return flushed_ ? flow::finished : flow::needs_input;
    }

    /** The frames decoded and not yet received: the one held back and a packet's. */
    std::array<frame, most_frames + 1> queued_{};
    /** How many of `queued_` are decoded. */
    std::size_t queued_count_ = 0;
    /** How many of `queued_`, from the first, are not held back. */
    std::size_t ready_count_ = 0;
    /** Whether `flush` ended the input. */
    bool flushed_ = false;
};

/**
 Encodes frames into bytes, a variable number a frame: `2 + index % 3` bytes, the index's low byte
 and then the pixels' low bytes, with no bound stated.
*/
struct frame_to_bytes {
    /** The frames read. */
    using input_type = frame;
    /** The bytes written. */
    using output_type = std::uint8_t;

    /** The bytes of one frame. */
    static constexpr std::size_t bytes_of(frame const& input_frame) noexcept {
        return 2 + (input_frame.index % 3);
    }

    /** Writes every frame's bytes, or nothing and `output_too_small` when `output` is short. */
    static result<std::size_t> transform(std::span<frame const> input,
                                         std::span<std::uint8_t> output) noexcept {
        std::size_t total = 0;
        for (frame const& input_frame : input) {
            total += bytes_of(input_frame);
        }
        if (output.size() < total) {
            return error::output_too_small;
        }
        std::size_t written = 0;
        for (frame const& input_frame : input) {
            output[written++] = static_cast<std::uint8_t>(input_frame.index & 0xFFU);
            for (std::size_t pixel = 0; pixel + 1 < bytes_of(input_frame); ++pixel) {
                output[written++] = static_cast<std::uint8_t>(input_frame.pixels[pixel] & 0xFFU);
            }
        }
        return written;
    }
};

/** frame_to_bytes with its bound stated as a constant expression: four bytes a frame. */
struct frame_to_bytes_bounded : frame_to_bytes {
    /** Four bytes a frame, saturated at `SIZE_MAX`. */
    static constexpr std::size_t max_output_size(std::size_t input_size) noexcept {
        return detail::saturating_multiply(input_size, 4);
    }
};

/** Encodes each frame into one image. */
struct frame_to_image {
    /** The frames read. */
    using input_type = frame;
    /** The images written. */
    using output_type = image;

    /** One image a frame. */
    static constexpr std::size_t max_output_size(std::size_t input_size) noexcept {
        return input_size;
    }

    /** Writes one image a frame, or nothing and `output_too_small` when `output` is short. */
    static result<std::size_t> transform(std::span<frame const> input,
                                         std::span<image> output) noexcept {
        if (output.size() < input.size()) {
            return error::output_too_small;
        }
        std::size_t written = 0;
        for (frame const& input_frame : input) {
            std::uint64_t checksum = 0;
            for (std::size_t pixel = 0; pixel < input_frame.pixels.size(); ++pixel) {
                checksum |= std::uint64_t{input_frame.pixels[pixel]} << (16U * pixel);
            }
            output[written++] = image{.index = input_frame.index, .checksum = checksum};
        }
        return written;
    }
};

/** The frames 0 to 4, whose bytes number 2, 3, 4, 2 and 3. */
inline std::array<frame, 5> five_frames() {
    std::array<frame, 5> frames{};
    for (std::size_t index = 0; index < frames.size(); ++index) {
        frames[index] = make_frame(static_cast<std::uint32_t>(index));
    }
    return frames;
}

}  // namespace webcpp::codecs::test

#endif  // WEBCPP_CODECS_TEST_SUPPORT_TOY_MEDIA_HPP
