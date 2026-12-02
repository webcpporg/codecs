// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The fuzz target of a value decoded through over under its value codec's decode bound (design
// D7): the input's first byte, the split seed's first (preflight F15), chooses the outer link,
// over{formats::hex, test::bounded} when it is even and over{formats::armor("RECORD"),
// test::bounded} when it is odd; the bytes after the seed (target.hpp's split_seed_size) are the
// text, a std::string_view. The reference is made first, outside the counted region: the outer
// link's own decode of the text into a std::vector, whose error is the chain's; then more than 16
// bytes are input_too_long, and 16 or fewer what a model of short_record's value codec written
// here reads (its two forms, invalid_length, invalid_prefix); the direct decode of the reference's
// bytes, codecs::decode<short_record>(test::bounded, bytes), gives the same. Then, with no
// allocation counted (fuzz_allocations before and after equal), the chain decodes the text into a
// short_record and into a sealed_record (secret, its intermediate wiped); both equal the
// reference, the same record or the same error (its value and its category). A record that
// decodes encodes through the chain to a text that decodes to the same record, also with no
// allocation.

#include "target.hpp"

#include "../support/bounded_records.hpp"

#include <webcpp/codecs/armor.hpp>
#include <webcpp/codecs/hex.hpp>

#include <boost/system/error_code.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>
#include <vector>

namespace {

namespace codecs = webcpp::codecs;
namespace test = webcpp::codecs::test;
using test::fuzz_detail::expect;

/**
 The longest input the target reads; a longer one is passed over. libFuzzer's inputs are 4096
 bytes at most unless its corpus holds a longer one, and the replay's are shorter.
*/
constexpr std::size_t longest_input = 16384;

/** The bytes of a short record's two forms and its decode bound, spelled here for the model. */
constexpr std::size_t model_version_1_size = 12;
/** The bytes of the form of version 2. */
constexpr std::size_t model_version_2_size = 16;
/** The prefix of the form of version 1. */
constexpr std::array<std::uint8_t, 4> model_version_1_prefix{0x30, 0x0a, 0x02, 0x00};
/** The prefix of the form of version 2. */
constexpr std::array<std::uint8_t, 4> model_version_2_prefix{0x30, 0x0e, 0x02, 0x01};

/**
 The model of short_record's value codec under its decode bound: more than 16 bytes are
 input_too_long (the core's refusal, before the codec), 12 bytes the form of version 1, 16 the
 form of version 2 (`a1 02` and the record's first two bytes after it), another length
 invalid_length, another byte invalid_prefix.

 @param bytes The bytes the outer link decoded.
 @return The record, or the error.
*/
codecs::result<test::short_record> modeled_record(std::span<std::uint8_t const> bytes) {
    if (bytes.size() > model_version_2_size) {
        return codecs::error::input_too_long;
    }
    if (bytes.size() != model_version_1_size && bytes.size() != model_version_2_size) {
        return codecs::error::invalid_length;
    }
    bool const version_1 = bytes.size() == model_version_1_size;
    auto const prefix = bytes.first(4);
    bool const valid = version_1 ? std::ranges::equal(prefix, model_version_1_prefix)
                                 : std::ranges::equal(prefix, model_version_2_prefix) &&
                                       bytes[12] == 0xa1 && bytes[13] == 0x02 &&
                                       bytes[14] == bytes[4] && bytes[15] == bytes[5];
    if (!valid) {
        return codecs::error::invalid_prefix;
    }
    test::short_record record{};
    std::ranges::copy(bytes.subspan(4, 8), record.held_bytes.begin());
    return record;
}

/**
 Whether `decoded`, a record of `Record` or an error, equals `expected`: the same 8 bytes, or the
 same error, its value and its category.

 @param decoded The chain's result.
 @param expected The reference.
 @return Whether they agree.
*/
template <class Record>
bool agrees(codecs::result<Record> const& decoded,
            codecs::result<test::short_record> const& expected) {
    if (decoded.has_value() != expected.has_value()) {
        return false;
    }
    if (!expected.has_value()) {
        boost::system::error_code const decoded_error = decoded.error();
        boost::system::error_code const expected_error = expected.error();
        return decoded_error.value() == expected_error.value() &&
               decoded_error.category() == expected_error.category();
    }
    return std::ranges::equal(test::record_bytes(decoded.value()),
                              test::record_bytes(expected.value()));
}

/**
 Encodes `record` through `chain` and decodes the text back, with no allocation: the same record.

 @param chain The chain.
 @param record The record decoded, a short_record or a sealed_record.
*/
template <class Chain, class Record>
void check_round_trip(Chain const& chain, Record const& record) {
    std::size_t const before = test::fuzz_allocations();
    auto const encoded = codecs::encode(chain, record);
    expect(encoded.has_value(), "a decoded record does not encode through the chain");
    if (!encoded.has_value()) {
        return;
    }
    auto const decoded = codecs::decode<Record>(chain, encoded.value().view());
    expect(test::fuzz_allocations() == before, "the round trip through the chain allocated");
    expect(decoded.has_value() &&
               std::ranges::equal(test::record_bytes(decoded.value()), test::record_bytes(record)),
           "a decoded record's text does not decode to the same record");
}

/**
 The checks of one input's text through `chain`, whose outer link is `outer`.

 @param outer The outer link alone, for the reference.
 @param chain The chain over test::bounded.
 @param text The text.
*/
template <class Outer, class Chain>
void check_text(Outer const& outer, Chain const& chain, std::string_view text) {
    // The reference, outside the counted region.
    auto const outer_bytes = codecs::decode<std::vector<std::uint8_t>>(outer, text);
    codecs::result<test::short_record> const expected =
        outer_bytes.has_value() ? modeled_record(std::span<std::uint8_t const>{outer_bytes.value()})
                                : codecs::result<test::short_record>{outer_bytes.error()};
    if (outer_bytes.has_value()) {
        std::span<std::uint8_t const> const bytes{outer_bytes.value()};
        expect(agrees(codecs::decode<test::short_record>(test::bounded, bytes), expected),
               "the direct decode differs from the model");
    }
    // The chain's decodes, with no allocation.
    std::size_t const before = test::fuzz_allocations();
    auto const record = codecs::decode<test::short_record>(chain, text);
    auto const sealed = codecs::decode<test::sealed_record>(chain, text);
    expect(test::fuzz_allocations() == before, "a decode of a value through the chain allocated");
    expect(agrees(record, expected), "the chain's short_record differs from the reference");
    expect(agrees(sealed, expected), "the chain's sealed_record differs from the reference");
    if (record.has_value()) {
        check_round_trip(chain, record.value());
    }
    if (sealed.has_value()) {
        check_round_trip(chain, sealed.value());
    }
}

}  // namespace

// NOLINTNEXTLINE(readability-identifier-naming): libFuzzer's name for the target
extern "C" int LLVMFuzzerTestOneInput(std::uint8_t const* data, std::size_t size) {
    if (size > longest_input) {
        return 0;
    }
    std::size_t const seed_size = std::min(size, test::split_seed_size);
    // An input of no byte is a seed of zeros (target.hpp): even, the hex chain.
    bool const armored = size != 0 && (data[0] % 2) != 0;
    // A byte is read through a char, which may alias any object.
    std::string_view const text{reinterpret_cast<char const*>(data) + seed_size, size - seed_size};
    if (armored) {
        auto const outer = codecs::formats::armor("RECORD");
        check_text(outer, codecs::over{outer, test::bounded}, text);
    } else {
        check_text(codecs::formats::hex, codecs::over{codecs::formats::hex, test::bounded}, text);
    }
    return 0;
}
