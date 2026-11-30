// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// A transformer of data that is no text: packets of a toy video format become frames, frames become
// bytes, bytes become hex. Neither element type is a byte or a character; the contract is about
// any data. packets_to_frames is a stream transformer that holds each frame back until the next
// packet, as a decoder that reorders does; frame_to_bytes is a one-shot transformer.

// tag::main[]
#include <webcpp/codecs.hpp>
#include <webcpp/codecs/hex.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <span>
#include <string>
#include <utility>

namespace codecs = webcpp::codecs;
namespace formats = webcpp::codecs::formats;

namespace {

// The elements: a compressed packet and a decoded frame. Neither is a byte.
struct packet {
    std::uint32_t index;
};

struct frame {
    std::uint32_t index;
    std::array<std::uint16_t, 2> pixels;
};

// ... stream: shown in its own section of the page
// end::main[]
// tag::stream[]
// A stream transformer of packets to frames. Each send accepts one packet, copies what it needs
// and holds its frame back: the frame of the previous packet is released, and the last one at
// flush.
class packets_to_frames {
public:
    using input_type = packet;
    using output_type = frame;

    packets_to_frames() noexcept = default;
    packets_to_frames(packets_to_frames const&) = delete;
    packets_to_frames& operator=(packets_to_frames const&) = delete;
    ~packets_to_frames() = default;

    // A moved-from transformer is in the state reset leaves, so that it converts a new input.
    packets_to_frames(packets_to_frames&& other) noexcept
        : state_(std::exchange(other.state_, {})) {}

    packets_to_frames& operator=(packets_to_frames&& other) noexcept {
        state_ = std::exchange(other.state_, {});
        return *this;
    }

    // Accepts the first packet in needs_input, and nothing in another state.
    codecs::result<codecs::step> send(std::span<packet const> input) noexcept {
        if (flow_state() != codecs::flow::needs_input || input.empty()) {
            return codecs::step{.count = 0, .flow = flow_state()};
        }
        state_.ready = state_.held;
        state_.has_ready = state_.has_held;
        std::uint32_t const index = input.front().index;
        auto const first_pixel = static_cast<std::uint16_t>(index * 10);
        auto const second_pixel = static_cast<std::uint16_t>(first_pixel + 1);
        state_.held = frame{.index = index, .pixels = {first_pixel, second_pixel}};
        state_.has_held = true;
        return codecs::step{.count = 1, .flow = flow_state()};
    }

    // Writes the frame that is ready, if the span has room.
    codecs::result<codecs::step> receive(std::span<frame> output) noexcept {
        if (!state_.has_ready || output.empty()) {
            return codecs::step{.count = 0, .flow = flow_state()};
        }
        output.front() = state_.ready;
        state_.has_ready = false;
        return codecs::step{.count = 1, .flow = flow_state()};
    }

    // Ends the input, which releases the frame held back.
    codecs::result<codecs::flow> flush() noexcept {
        state_.flushed = true;
        state_.ready = state_.held;
        state_.has_ready = state_.has_held;
        state_.has_held = false;
        return flow_state();
    }

    // Back to needs_input with nothing held.
    void reset() noexcept { state_ = {}; }

private:
    struct state {
        frame held{};
        frame ready{};
        bool has_held = false;
        bool has_ready = false;
        bool flushed = false;
    };

    [[nodiscard]] codecs::flow flow_state() const noexcept {
        if (state_.has_ready) {
            return codecs::flow::output_pending;
        }
        return state_.flushed ? codecs::flow::finished : codecs::flow::needs_input;
    }

    state state_;
};

// end::stream[]
// tag::main[]
// ... one_shot: shown in its own section of the page
// end::main[]
// tag::one_shot[]
// A one-shot transformer of frames to bytes: six bytes a frame, the index's low 16 bits and the two
// pixels, big endian. It writes all its output or nothing.
struct frame_to_bytes {
    using input_type = frame;
    using output_type = std::uint8_t;

    // A bound on the output, a constant expression, so that each can hold one frame's output in
    // place.
    static constexpr std::size_t max_output_size(std::size_t frames) noexcept { return frames * 6; }

    static codecs::result<std::size_t> transform(std::span<frame const> input,
                                                 std::span<std::uint8_t> output) noexcept {
        if (output.size() < max_output_size(input.size())) {
            return codecs::error::output_too_small;
        }
        std::size_t written = 0;
        for (frame const& item : input) {
            for (std::uint32_t const value :
                 {item.index, std::uint32_t{item.pixels[0]}, std::uint32_t{item.pixels[1]}}) {
                output[written++] = static_cast<std::uint8_t>(value >> 8U);
                output[written++] = static_cast<std::uint8_t>(value);
            }
        }
        return written;
    }
};

// end::one_shot[]
// tag::main[]

}  // namespace

static_assert(codecs::stream_transformer<packets_to_frames>);
static_assert(codecs::one_shot_transformer<frame_to_bytes>);

int main() {
    std::array<packet, 4> const packets{packet{0}, packet{1}, packet{2}, packet{3}};

    // The stream by hand: a frame comes out one packet late, and the last one at flush.
    packets_to_frames decoder;
    auto const print = [](std::span<frame const> frames) {
        for (frame const& item : frames) {
            std::cout << "frame " << item.index << ": " << item.pixels[0] << ' ' << item.pixels[1]
                      << '\n';
        }
    };
    for (packet const& item : packets) {
        if (!decoder.send(std::span{&item, 1})) {
            return 1;
        }
        if (!codecs::drain(decoder, print)) {
            return 1;
        }
    }
    if (!decoder.flush() || !codecs::drain(decoder, print)) {
        return 1;
    }

    // The pipeline: each turns the one-shot transformer into a stream (one frame in place, six
    // bytes), and the pipe joins three streams by their element types alone.
    decoder.reset();
    auto pipeline =
        codecs::pipe(std::move(decoder), codecs::each(frame_to_bytes{}, codecs::capacity<6>),
                     codecs::encoder(formats::hex));
    std::string hex_text;
    auto const collect = [&hex_text](std::span<char const> piece) {
        hex_text.append(piece.data(), piece.size());
    };
    for (packet const& item : packets) {
        if (!pipeline.send(std::span{&item, 1}) || !codecs::drain(pipeline, collect)) {
            return 1;
        }
    }
    if (!pipeline.flush() || !codecs::drain(pipeline, collect)) {
        return 1;
    }
    std::cout << "hex of the frames: " << hex_text << '\n';
}

// end::main[]
