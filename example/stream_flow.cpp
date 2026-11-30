// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The stream protocol, step by step: send borrows the caller's input and reports the state,
// receive writes at most the span it is given, flush ends the input, and the state is never an
// error. A stream decoder reports a fault after flush.

// tag::example[]
#include <webcpp/codecs.hpp>
#include <webcpp/codecs/hex.hpp>

#include <array>
#include <cstdint>
#include <iostream>
#include <span>
#include <string_view>

namespace codecs = webcpp::codecs;
namespace formats = webcpp::codecs::formats;

namespace {

char const* name_of(codecs::flow state) {
    switch (state) {
        case codecs::flow::needs_input: return "needs_input";
        case codecs::flow::output_pending: return "output_pending";
        case codecs::flow::finished: return "finished";
    }
    return "?";
}

}  // namespace

int main() {
    auto encoder = codecs::encoder(formats::hex);
    std::array<std::uint8_t, 64> const first{};
    std::array<std::uint8_t, 4> const second{1, 2, 3, 4};

    // send accepts input only in needs_input, and borrows it until the stream says it is done.
    auto sent = encoder.send(first);
    std::cout << "send 64: accepted " << sent.value().count << ", " << name_of(sent.value().flow)
              << '\n';
    sent = encoder.send(second);
    std::cout << "send 4 more: accepted " << sent.value().count << ", "
              << name_of(sent.value().flow) << '\n';

    // receive writes at most the span it is given, here 50 characters of the 128 waiting.
    std::array<char, 50> output{};
    int receives = 0;
    codecs::step got{.count = 0, .flow = codecs::flow::needs_input};
    do {
        got = encoder.receive(output).value();
        ++receives;
    } while (got.flow == codecs::flow::output_pending);
    std::cout << "receives of 50 characters until needs_input: " << receives << '\n';
    sent = encoder.send(second);
    std::cout << "send 4 again: accepted " << sent.value().count << ", "
              << name_of(sent.value().flow) << '\n';

    // flush ends the input; after the last receive the stream is finished.
    auto flushed = encoder.flush();
    std::cout << "flush: " << name_of(flushed.value()) << '\n';
    got = encoder.receive(output).value();
    std::cout << "receive: wrote " << got.count << ", " << name_of(got.flow) << '\n';
    sent = encoder.send(second);
    std::cout << "send after flush: accepted " << sent.value().count << ", "
              << name_of(sent.value().flow) << '\n';

    // reset starts again.
    encoder.reset();
    sent = encoder.send(second);
    std::cout << "send after reset: accepted " << sent.value().count << ", "
              << name_of(sent.value().flow) << '\n';

    // A decoder's fault comes after flush; every call after it returns the same error.
    auto decoder = codecs::decoder(formats::hex);
    std::string_view const text = "0g12";
    std::array<std::uint8_t, 4> bytes{};
    auto const decoder_sent = decoder.send(std::span{text.data(), text.size()});
    std::cout << "decoder send: " << name_of(decoder_sent.value().flow) << '\n';
    auto const first_receive = decoder.receive(std::span{bytes}.first(1));
    std::cout << "receive before flush: wrote " << first_receive.value().count << " byte, "
              << name_of(first_receive.value().flow) << '\n';
    std::cout << "flush: " << name_of(decoder.flush().value()) << '\n';
    auto const refused = decoder.receive(bytes);
    std::cout << "receive after flush: " << refused.error().message() << '\n';
    auto const again = decoder.receive(bytes);
    std::cout << "receive again: " << again.error().message() << '\n';
}

// end::example[]
