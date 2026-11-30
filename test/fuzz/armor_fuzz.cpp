// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The fuzz target of the armor (D15): every input is a text decoded in formats::armor, which
// accepts any label, through the buffer form with no heap and through its public and secret stream
// decoders, each split where the input's seed chooses, which give the same bytes or the same error;
// what decodes encodes back, under the label its parts decode returned, to the same text, its lines
// ended by a line feed alone and the last one by one (pre-flight F8: decode takes a carriage return
// before each line feed and no final line ending, encode writes neither); the input's bytes are
// also armored under "FUZZ", and their text checked alike (target.hpp).

#include "target.hpp"

#include <webcpp/codecs/armor.hpp>

#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>
#include <vector>

namespace {

namespace codecs = webcpp::codecs;
namespace formats = webcpp::codecs::formats;

/**
 The armor's encoding policy for target.hpp's check_decoder: the format with no label decodes any,
 and the bytes of a text that decodes are armored again under the label its parts decode returned;
 every byte string is the payload of an armor under "FUZZ".
*/
struct armor_encoding {
    /** The format, with no label. */
    formats::armor_t format;

    /**
     The format of the label a text's parts decode returned, which encodes its bytes back.

     @param text The text, which decoded.
     @return The format with that label.
    */
    [[nodiscard]] formats::armor_t reencoding(std::string_view text) const {
        auto const parts = codecs::decode<formats::armor_parts>(format, text);
        codecs::test::fuzz_detail::expect(parts.has_value(), "a text that decodes has no parts");
        return format(parts.value().label.view());
    }

    /**
     The format of the texts made from the input's bytes.

     @return The format with the label "FUZZ".
    */
    [[nodiscard]] formats::armor_t generating() const noexcept { return format("FUZZ"); }

    /**
     The input's bytes, every one of which an armor holds.

     @param input_bytes The input's bytes.
     @param storage Unused.
     @return The bytes themselves.
    */
    [[nodiscard]] static std::span<std::uint8_t const> valid_bytes(
        std::span<std::uint8_t const> input_bytes, std::vector<std::uint8_t>& storage) {
        static_cast<void>(storage);
        return input_bytes;
    }
};

}  // namespace

// NOLINTNEXTLINE(readability-identifier-naming): libFuzzer's name for the target
extern "C" int LLVMFuzzerTestOneInput(std::uint8_t const* data, std::size_t size) {
    codecs::test::check_decoder(formats::armor, codecs::decoder(formats::armor),
                                codecs::decoder(formats::armor, codecs::secret_operation),
                                std::span{data, size}, codecs::test::round_trip::same_lines,
                                armor_encoding{.format = formats::armor});
    return 0;
}
