// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// A file through a stream transformer: read a chunk, send it, drain what comes out, and flush at
// the end of the file. The files here are in-memory streams, so that the program runs on every
// target; a std::ifstream is read the same way. A stream's error comes after flush, and what was
// delivered before it is discarded.

// tag::example[]
#include <webcpp/codecs.hpp>
#include <webcpp/codecs/base64.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <iterator>
#include <span>
#include <sstream>
#include <string>
#include <vector>

namespace codecs = webcpp::codecs;
namespace formats = webcpp::codecs::formats;

namespace {

// Sends `input` in chunks of `chunk_size`, draining after each send and after flush, and gives
// everything the transformer wrote, or its first error. What was delivered before an error is not
// returned: a caller discards it, and `delivered` says how much of it the sink had received.
template <codecs::stream_transformer Transformer>
codecs::result<std::vector<typename Transformer::output_type>> convert(
    Transformer& transformer, std::span<typename Transformer::input_type const> input,
    std::size_t chunk_size, std::size_t& delivered) {
    std::vector<typename Transformer::output_type> output;
    delivered = 0;
    auto const sink = [&output,
                       &delivered](std::span<typename Transformer::output_type const> piece) {
        output.insert(output.end(), piece.begin(), piece.end());
        delivered = output.size();
    };
    for (std::size_t offset = 0; offset < input.size(); offset += chunk_size) {
        auto const sent =
            transformer.send(input.subspan(offset, std::min(chunk_size, input.size() - offset)));
        if (!sent) {
            return sent.error();
        }
        // The input is borrowed until the transformer reports needs_input again: drain first.
        auto const drained = codecs::drain(transformer, sink);
        if (!drained) {
            return drained.error();
        }
    }
    auto const flushed = transformer.flush();
    if (!flushed) {
        return flushed.error();
    }
    auto const drained = codecs::drain(transformer, sink);
    if (!drained) {
        return drained.error();
    }
    return output;
}

// Reads a std::istream in chunks, as a program reads a file.
std::vector<std::uint8_t> read_all(std::istream& file, std::size_t chunk_size,
                                   std::size_t& chunks) {
    std::vector<std::uint8_t> content;
    std::vector<char> chunk(chunk_size);
    while (file.read(chunk.data(), static_cast<std::streamsize>(chunk.size())) ||
           file.gcount() > 0) {
        content.insert(content.end(), chunk.begin(), chunk.begin() + file.gcount());
        ++chunks;
    }
    return content;
}

}  // namespace

int main() {
    // A file of 3000 bytes.
    std::string file_content(3000, '\0');
    for (std::size_t index = 0; index < file_content.size(); ++index) {
        file_content[index] = static_cast<char>(index % 251);
    }
    std::istringstream file{file_content};
    std::size_t chunks = 0;
    std::vector<std::uint8_t> const content = read_all(file, 700, chunks);
    std::cout << "read " << content.size() << " bytes in " << chunks << " chunks of at most 700\n";

    std::size_t delivered = 0;

    // base64 streams natively: the encoder holds at most two bytes between sends.
    auto encoder = codecs::encoder(formats::base64);
    auto const text = convert(encoder, std::span<std::uint8_t const>{content}, 700, delivered);
    if (!text) {
        return 1;
    }
    std::cout << "encoded: " << text->size() << " characters\n";

    // Chunks of 997 characters end inside a group of four: the decoder holds the rest.
    auto decoder = codecs::decoder(formats::base64);
    auto const back =
        convert(decoder, std::span<char const>{text->data(), text->size()}, 997, delivered);
    if (!back) {
        return 1;
    }
    std::cout << "decoded: " << back->size() << " bytes in " << (text->size() + 996) / 997
              << " chunks, equal to the input: " << (*back == content ? "yes" : "no") << '\n';

    // A fault is reported after flush; the bytes the decoder delivered before are not kept.
    decoder.reset();
    std::vector<char> corrupted(text->begin(), text->end());
    corrupted[1500] = '*';
    auto const refused = convert(decoder, std::span<char const>{corrupted}, 997, delivered);
    std::cout << "one character changed: "
              << (refused.error() == codecs::error::invalid_character ? "invalid_character" : "?")
              << " after flush, " << delivered << " bytes had reached the sink, none kept\n";

    // A text cut inside a group has no encoding: the error is the one-shot form's.
    decoder.reset();
    corrupted.assign(text->begin(), text->end() - 1);
    auto const cut = convert(decoder, std::span<char const>{corrupted}, 997, delivered);
    std::cout << "a text cut inside a group: "
              << (cut.error() == codecs::error::invalid_length ? "invalid_length" : "?")
              << " after flush\n";
}

// end::example[]
