// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The forms of codecs that allocate nothing leave the count where it was: every call is made
// under support/counting.hpp's replacement of every form of operator new (and the C library's
// allocator where a program can count it). A control first calls each form of operator new once
// and checks that each is counted, so a zero is not a replacement that never ran. Later tasks
// add their rows, except percent's, whose program links Boost.URL: allocation_percent_test.cpp.

#include "support/counting.hpp"

#include "support/allocation_checks.hpp"
#include "support/be16.hpp"
#include "support/bookkeeping.hpp"
#include "support/bounded_records.hpp"
#include "support/doubler.hpp"
#include "support/letters.hpp"
#include "support/samples.hpp"
#include "support/saturating.hpp"
#include "support/toy_media.hpp"

#include <webcpp/codecs.hpp>
#include <webcpp/codecs/armor.hpp>
#include <webcpp/codecs/base32.hpp>
#include <webcpp/codecs/base58.hpp>
#include <webcpp/codecs/base64.hpp>
#include <webcpp/codecs/bech32.hpp>
#include <webcpp/codecs/hex.hpp>
#include <webcpp/codecs/zbase32.hpp>
#include <webcpp/secure/secret.hpp>

#include <boost/core/lightweight_test.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <memory>
#include <new>
#include <random>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {

namespace codecs = webcpp::codecs;
namespace test = webcpp::codecs::test;

/** A library's fixed type of two bytes, a typed decode's target. */
struct key_pair {
    /** The bytes. */
    std::array<std::uint8_t, 2> held_bytes{};
};
}  // namespace

namespace webcpp::codecs {

/** key_pair is a decode's target of exactly two bytes. */
template <>
struct fixed_byte_storage<::key_pair> {
    /** The size. */
    static constexpr std::size_t size = 2;

    /** The bytes a decode fills. */
    static std::span<std::uint8_t, size> writable(::key_pair& target_key) noexcept {
        return target_key.held_bytes;
    }
};

}  // namespace webcpp::codecs

namespace {

/** The sizes and the buffer forms (Task 2): each call of sizes_test, on every path. */
void check_buffer_forms() {
    std::array<std::uint8_t, 2> const input{0x01, 0xff};
    std::array<std::uint8_t, 32> const wide_input{};
    std::vector<std::uint8_t> const heap_input(3);  // built before the window
    std::array<char, 64> output{};
    std::array<std::uint8_t, 32> decoded{};
    std::size_t volatile sink = 0;
    bool volatile verdict = false;
    test::expect_no_allocation("encoded_size", [&] {
        sink = codecs::encoded_size(test::letters, input);
        sink = codecs::encoded_size(test::letters, heap_input);
    });
    test::expect_no_allocation("max_decoded_size", [&] {
        sink = codecs::max_decoded_size(test::letters, std::string_view{"abpp"});
        sink = codecs::max_decoded_size(test::letters, "abpp");
    });
    test::expect_no_allocation("encode into a buffer", [&] {
        verdict = codecs::encode(test::letters, input, output).has_value();
    });
    BOOST_TEST(verdict);
    test::expect_no_allocation("decode into a buffer", [&] {
        verdict = codecs::decode(test::letters, std::string_view{"abpp"}, decoded).has_value();
    });
    BOOST_TEST(verdict);
    test::expect_no_allocation("encode into a short buffer", [&] {
        verdict = codecs::encode(test::letters, wide_input, std::span<char>{output}.first(63))
                      .has_value();
    });
    BOOST_TEST(!verdict);
    test::expect_no_allocation("decode into a short buffer", [&] {
        verdict = codecs::decode(test::letters, std::string_view{"abab"},
                                 std::span<std::uint8_t>{decoded}.first(1))
                      .has_value();
    });
    BOOST_TEST(!verdict);
    test::expect_no_allocation("decode of a refused text", [&] {
        verdict = codecs::decode(test::letters, std::string_view{"abq"}, decoded).has_value();
    });
    BOOST_TEST(!verdict);
    test::expect_no_allocation("empty inputs", [&] {
        verdict = codecs::encode(test::letters, std::span<std::uint8_t const>{}, std::span<char>{})
                      .has_value() &&
                  codecs::decode(test::letters, std::string_view{}, std::span<std::uint8_t>{})
                      .has_value();
    });
    BOOST_TEST(verdict);
    std::array<std::uint8_t, test::saturating_t::most_bytes + 1> const long_input{};
    std::array<char, test::saturating_t::most_characters + 1> long_text{};
    long_text.fill('a');
    test::expect_no_allocation("an input whose bound saturates", [&] {
        sink = codecs::encoded_size(test::saturating, long_input);
        sink = codecs::max_decoded_size(test::saturating, long_text);
        verdict = codecs::encode(test::saturating, long_input, output).has_value() ||
                  codecs::decode(test::saturating, long_text, decoded).has_value();
    });
    BOOST_TEST(!verdict);
    test::expect_no_allocation("input_size_fault", [&] {
        verdict = codecs::detail::input_size_fault(test::letters, SIZE_MAX).has_value();
    });
    BOOST_TEST(verdict);
    static_cast<void>(sink);
}

/** The fixed results, the default results that are fixed, and the typed decodes into fixed types
 (Task 3): nothing is allocated, on any path. */
void check_fixed_results() {
    std::array<std::uint8_t, 32> const wide_input{};
    std::array<std::uint8_t, 2> const input{0x01, 0xff};
    std::array<std::uint8_t, 2> output_bytes{};
    std::size_t volatile sink = 0;
    bool volatile verdict = false;
    test::expect_no_allocation("encode to a fixed text", [&] {
        auto const encoded = codecs::encode(test::letters, wide_input);
        verdict = encoded.has_value();
        sink = encoded.value().size();
    });
    BOOST_TEST(verdict);
    test::expect_no_allocation("the fixed results", [&] {
        codecs::text<8> const first_text;
        codecs::text<8> const second_text = first_text;
        codecs::bytes<4> const first_bytes;
        verdict = first_text == second_text && first_bytes == codecs::bytes<4>{} &&
                  first_text.view().empty() && first_bytes.view().empty();
    });
    BOOST_TEST(verdict);
    auto const fixed_text = codecs::encode(test::letters, input);  // built before the window
    BOOST_TEST(fixed_text.has_value());
    test::expect_no_allocation("decode of a fixed text", [&] {
        auto const decoded = codecs::decode(test::letters, fixed_text.value());
        verdict = decoded.has_value();
        sink = decoded.value().size();
    });
    BOOST_TEST(verdict);
    test::expect_no_allocation("typed decode into an array", [&] {
        verdict = codecs::decode<std::array<std::uint8_t, 2>>(test::letters, "abpp").has_value();
    });
    BOOST_TEST(verdict);
    test::expect_no_allocation("typed decode into fixed bytes", [&] {
        verdict = codecs::decode<codecs::bytes<4>>(test::letters, "abpp").has_value();
    });
    BOOST_TEST(verdict);
    test::expect_no_allocation("typed decode into a library's fixed type", [&] {
        verdict = codecs::decode<key_pair>(test::letters, "abpp").has_value();
    });
    BOOST_TEST(verdict);
    test::expect_no_allocation("typed decodes that are refused", [&] {
        verdict = codecs::decode<std::array<std::uint8_t, 2>>(test::letters, "ab").has_value() ||
                  codecs::decode<codecs::bytes<1>>(test::letters, "abpp").has_value() ||
                  codecs::decode<key_pair>(test::letters, "abpq").has_value();
    });
    BOOST_TEST(!verdict);
    test::expect_no_allocation("a value codec's default result and buffer forms", [&] {
        auto const encoded = codecs::encode(test::be16, test::number{0x1234});
        verdict = encoded.has_value() &&
                  codecs::encode(test::be16, test::number{0x1234}, output_bytes).has_value() &&
                  codecs::decode<test::number>(test::be16, input).has_value();
        sink = encoded.value().size();
    });
    BOOST_TEST(verdict);
    test::expect_no_allocation("a value codec's refused buffer", [&] {
        verdict =
            codecs::encode(test::be16, test::number{0x1234},
                           std::span<std::uint8_t>{output_bytes}.first(1))
                .has_value() ||
            codecs::decode<test::number>(test::be16, std::array<std::uint8_t, 3>{}).has_value();
    });
    BOOST_TEST(!verdict);
    // The buffer form of a value codec of text (F16): characters, nothing allocated.
    std::array<char, 8> output_characters{};
    test::expect_no_allocation("a value codec of text's buffer form", [&] {
        verdict =
            codecs::encode(test::be16, test::hex_number{0x1234}, output_characters).has_value();
    });
    BOOST_TEST(verdict);
    test::expect_no_allocation("a value codec of text's refused buffer", [&] {
        verdict = codecs::encode(test::be16, test::hex_number{0x1234},
                                 std::span<char>{output_characters}.first(3))
                      .has_value();
    });
    BOOST_TEST(!verdict);
    static_cast<void>(sink);
}

/** The token forms that hold their result in place (Task 4): `tokens::fixed<N>` allocates nothing,
 on every path. */
void check_fixed_tokens() {
    std::array<std::uint8_t, 2> const input{0x01, 0xff};
    std::vector<std::uint8_t> const heap_input{0x01, 0xff};  // built before the window
    bool volatile verdict = false;
    test::expect_no_allocation("encode into fixed<N>", [&] {
        auto const from_array = codecs::encode(test::letters, input, codecs::tokens::fixed<8>{});
        auto const from_heap =
            codecs::encode(test::letters, heap_input, codecs::tokens::fixed<8>{});
        verdict = from_array.has_value() && from_heap.has_value() &&
                  from_array.value() == from_heap.value();
    });
    BOOST_TEST(verdict);
    test::expect_no_allocation("decode into fixed<N>", [&] {
        auto const decoded = codecs::decode(test::letters, "abpp", codecs::tokens::fixed<8>{});
        verdict = decoded.has_value() && decoded.value().size() == 2;
    });
    BOOST_TEST(verdict);
    test::expect_no_allocation("a value codec into fixed<N>", [&] {
        auto const encoded =
            codecs::encode(test::be16, test::number{0x1234}, codecs::tokens::fixed<2>{});
        auto const text_encoded =
            codecs::encode(test::be16, test::hex_number{0x1234}, codecs::tokens::fixed<4>{});
        verdict = encoded.has_value() && text_encoded.has_value();
    });
    BOOST_TEST(verdict);
    test::expect_no_allocation("fixed<N> too small, and refused", [&] {
        verdict = codecs::encode(test::letters, input, codecs::tokens::fixed<3>{}).has_value() ||
                  codecs::decode(test::letters, "abpp", codecs::tokens::fixed<1>{}).has_value() ||
                  codecs::decode(test::letters, "abpq", codecs::tokens::fixed<8>{}).has_value();
    });
    BOOST_TEST(!verdict);
    test::expect_no_allocation("the default token of a fixed result", [&] {
        verdict = codecs::encode(test::letters, input, codecs::tokens::automatic{}).has_value() &&
                  codecs::decode(test::letters, codecs::text<4>{}, codecs::tokens::automatic{})
                      .has_value();
    });
    BOOST_TEST(verdict);
}

/** The secret results in place (Task 5) allocate nothing, nor does a heap one that holds nothing.
 */
void check_secret_results() {
    bool volatile verdict = false;
    test::expect_no_allocation("the fixed secret results", [&] {
        codecs::secret_text<64> held_text;
        codecs::detail::fixed_access::writable(held_text)[0] = 's';
        codecs::detail::fixed_access::resize(held_text, 1);
        codecs::secret_text<64> const moved_text{std::move(held_text)};
        codecs::secret_text<64> const cloned_text = moved_text.clone();
        codecs::secret_bytes<32> held_bytes;
        codecs::detail::fixed_access::writable(held_bytes)[0] = 0x5a;
        codecs::detail::fixed_access::resize(held_bytes, 1);
        codecs::secret_bytes<32> moved_bytes;
        moved_bytes = std::move(held_bytes);
        codecs::secret_bytes<32> const cloned_bytes = moved_bytes.clone();
        verdict = cloned_text.view() == "s" && cloned_bytes.view()[0] == 0x5a;
    });
    BOOST_TEST(verdict);
    test::expect_no_allocation("an empty secret on the heap", [&] {
        codecs::secret_byte_vector empty_bytes;
        empty_bytes.append(std::span<std::uint8_t const>{});
        codecs::secret_string empty_text;
        empty_text.clear();
        codecs::secret_string const moved_text{std::move(empty_text)};
        verdict = empty_bytes.empty() && moved_text.empty() && empty_bytes.clone().empty();
    });
    BOOST_TEST(verdict);
}

/** The fixed secret operations (Task 6) allocate nothing: the secret results in place, secure's
 secret as a decode's target, tokens::secret of a static bound. */
void check_secret_operations() {
    webcpp::secure::secret<2> const key;
    std::array<std::uint8_t, 2> const input{0x01, 0xff};
    bool volatile verdict = false;
    test::expect_no_allocation("the fixed secret operations", [&] {
        auto const encoded = codecs::encode(test::letters, key);
        auto const through_token = codecs::encode(test::letters, input, codecs::tokens::secret);
        auto const decoded = codecs::decode<webcpp::secure::secret<2>>(test::letters, "abpp");
        auto const into_bytes = codecs::decode<codecs::secret_bytes<2>>(test::letters, "abpp");
        auto const fixed_back =
            codecs::decode(test::letters, codecs::text<4>{}, codecs::tokens::secret);
        std::array<char, 4> buffer{};
        auto const buffered = codecs::encode(test::letters, key, std::span{buffer});
        verdict = encoded.has_value() && through_token.has_value() && decoded.has_value() &&
                  into_bytes.has_value() && fixed_back.has_value() && buffered.has_value() &&
                  codecs::encoded_size(test::letters, key) == 4;
    });
    BOOST_TEST(verdict);
}

/** Runs `body` and returns how many times operator new was called in it. */
template <class Body>
std::size_t allocations_of(Body body) {
    std::size_t const before = test::counted_new.load();
    body();
    return test::counted_new.load() - before;
}

/** assign_to (the owner's ruling): a scratch in place when the bound is known at compile time and
 at most 4096 elements, else a scratch of the target's allocator, one allocation; the result is
 copied into the target, which keeps its buffer when it holds the result. */
void check_assign_to_scratch() {
    std::array<std::uint8_t, 2048> const at_the_limit{};    // 4096 letters
    std::array<std::uint8_t, 2049> const past_the_limit{};  // 4098 letters
    std::vector<std::uint8_t> const heap_input(100);        // a size known at run time
    std::array<char, 8192> at_the_limit_text{};             // 4096 bytes
    std::array<char, 8194> past_the_limit_text{};           // 4097 bytes
    at_the_limit_text.fill('a');
    past_the_limit_text.fill('a');
    std::string text_target;
    text_target.reserve(8192);
    char const* const text_buffer = text_target.data();
    std::vector<std::uint8_t> byte_target;
    byte_target.reserve(8192);
    std::uint8_t const* const byte_buffer = byte_target.data();
    // The scratch container's own bookkeeping block (support/bookkeeping.hpp) is one more where
    // the standard library allocates one: the MSVC STL's debug proxy.
    std::size_t const one_scratch = test::bookkeeping().bytes != 0 ? 2U : 1U;
    bool volatile verdict = false;
    test::expect_no_allocation("assign_to of a static bound of 4096, in place", [&] {
        verdict =
            codecs::encode(test::letters, at_the_limit, codecs::tokens::assign_to(text_target))
                .has_value() &&
            codecs::decode(test::letters, at_the_limit_text, codecs::tokens::assign_to(byte_target))
                .has_value();
    });
    BOOST_TEST(verdict);
    BOOST_TEST_EQ(text_target.size(), 4096U);
    BOOST_TEST_EQ(byte_target.size(), 4096U);
    // Past it, and of a size known at run time: one allocation each, the heap scratch.
    BOOST_TEST_EQ(allocations_of([&] {
                      verdict = codecs::encode(test::letters, past_the_limit,
                                               codecs::tokens::assign_to(text_target))
                                    .has_value();
                  }),
                  one_scratch);
    BOOST_TEST(verdict);
    BOOST_TEST_EQ(text_target.size(), 4098U);
    BOOST_TEST_EQ(allocations_of([&] {
                      verdict = codecs::decode(test::letters, past_the_limit_text,
                                               codecs::tokens::assign_to(byte_target))
                                    .has_value();
                  }),
                  one_scratch);
    BOOST_TEST(verdict);
    BOOST_TEST_EQ(byte_target.size(), 4097U);
    BOOST_TEST_EQ(allocations_of([&] {
                      verdict = codecs::encode(test::letters, heap_input,
                                               codecs::tokens::assign_to(text_target))
                                    .has_value();
                  }),
                  one_scratch);
    BOOST_TEST(verdict);
    BOOST_TEST_EQ(text_target.size(), 200U);
    // Each time the target kept its buffer.
    BOOST_TEST(text_target.data() == text_buffer);
    BOOST_TEST(byte_target.data() == byte_buffer);
}

/** over with a bound known at compile time (Task 7, spec "Allocation"): its intermediate is in
 place, so every form allocates nothing, a secret chain and a value codec's included; with a heap
 intermediate the exact sizes, encode and decode allocate (ruling R3, finding F17), the buffer forms
 among them, which the control below counts. */
void check_over() {
    constexpr codecs::over chain{test::letters, test::letters};
    constexpr codecs::over value_chain{test::letters, test::be16};
    std::array<std::uint8_t, 16> const input{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
    std::vector<std::uint8_t> const heap_input(input.begin(), input.end());
    webcpp::secure::secret<32> key;
    std::array<char, 128> output{};
    std::array<std::uint8_t, 32> decoded{};
    std::size_t volatile sink = 0;
    bool volatile verdict = false;
    test::expect_no_allocation("over, the default results", [&] {
        auto const encoded = codecs::encode(chain, input);
        auto const bytes_back = codecs::decode(chain, encoded.value());
        verdict = encoded.has_value() && bytes_back.has_value() &&
                  std::ranges::equal(bytes_back.value().view(), input);
    });
    BOOST_TEST(verdict);
    test::expect_no_allocation("over, the sizes", [&] {
        sink = codecs::encoded_size(chain, input);
        sink = codecs::encoded_size(chain, key);
    });
    test::expect_no_allocation("over, the buffer forms", [&] {
        // The decode reads the 64 letters of the input, a text<64>: its intermediate is in place.
        auto const written = codecs::decode(chain, codecs::encode(chain, input).value(), decoded);
        verdict = codecs::encode(chain, input, output).has_value() && written.has_value() &&
                  written.value() == input.size() &&
                  std::ranges::equal(std::span{decoded}.first(input.size()), input);
    });
    BOOST_TEST(verdict);
    test::expect_no_allocation("over, a typed decode and the tokens", [&] {
        auto const text_value = codecs::encode(chain, input);
        auto const as_array =
            codecs::decode<std::array<std::uint8_t, 16>>(chain, text_value.value());
        auto const fixed = codecs::encode(chain, input, codecs::tokens::fixed<64>{});
        verdict = as_array.has_value() && fixed.has_value();
    });
    BOOST_TEST(verdict);
    test::expect_no_allocation("over, a secret chain", [&] {
        auto const secret_text = codecs::encode(chain, key);
        // The text's size is known at compile time: a text of 128 characters in an array.
        std::array<char, 128> text_array{};
        std::ranges::copy(secret_text.value().view(), text_array.begin());
        auto const secret_back = codecs::decode<codecs::secret_bytes<32>>(chain, text_array);
        verdict = secret_text.has_value() && secret_back.has_value();
    });
    BOOST_TEST(verdict);
    test::expect_no_allocation("over, a value codec", [&] {
        auto const encoded = codecs::encode(value_chain, test::number{0x1234});
        auto const number_back = codecs::decode<test::number>(value_chain, encoded.value());
        // Made secret by its token: the intermediate in place, wiped, the result a secret_text<4>.
        auto const secret_text =
            codecs::encode(value_chain, test::number{0x1234}, codecs::tokens::secret);
        verdict = encoded.has_value() && number_back.has_value() && secret_text.has_value();
    });
    BOOST_TEST(verdict);
    test::expect_no_allocation("over, an input whose bound saturates and the empty input", [&] {
        constexpr codecs::over saturating_chain{test::letters, test::saturating};
        std::array<std::uint8_t, test::saturating_t::most_bytes + 1> const long_input{};
        verdict = codecs::encode(saturating_chain, long_input).has_value() ||
                  codecs::encode(chain, std::array<std::uint8_t, 0>{}).value().size() != 0;
    });
    BOOST_TEST(!verdict);
    // The heap intermediate allocates, in the sizes and in the buffer forms: the form that counts.
    BOOST_TEST_GE(allocations_of([&] { sink = codecs::encoded_size(chain, heap_input); }), 1U);
    BOOST_TEST_GE(
        allocations_of([&] { verdict = codecs::encode(chain, heap_input, output).has_value(); }),
        2U);
    BOOST_TEST(verdict);
    std::string const heap_text =
        codecs::encode(chain, heap_input, codecs::tokens::return_string).value();
    std::array<std::uint8_t, 32> wide_decoded{};
    BOOST_TEST_GE(allocations_of([&] {
                      verdict = codecs::decode(chain, heap_text, wide_decoded).has_value();
                  }),
                  2U);
    BOOST_TEST(verdict);
    static_cast<void>(sink);
}

/** over's decode of a value from a text of a dynamic size (the spec's Allocation requirement,
 design D2): the inner value codec's decode bound (16) holds the intermediate in place, through hex
 and through the armor, for the 12-byte and the 16-byte forms, from a string view and a string. */
void check_over_value_decode_bound() {
    constexpr codecs::over hex_chain{codecs::formats::hex, test::bounded};
    codecs::over const armor_chain{codecs::formats::armor("RECORD"), test::bounded};
    for (std::span<std::uint8_t const> const form : {
             std::span<std::uint8_t const>{test::record_version_1_example},
             std::span<std::uint8_t const>{test::record_version_2_example},
         }) {
        std::string const hex_text =
            codecs::encode(codecs::formats::hex, form, codecs::tokens::return_string).value();
        std::string const armor_text =
            codecs::encode(codecs::formats::armor("RECORD"), form, codecs::tokens::return_string)
                .value();
        bool volatile verdict = false;
        test::expect_no_allocation("over hex, a value from a run-time text", [&] {
            auto const from_view =
                codecs::decode<test::short_record>(hex_chain, std::string_view{hex_text});
            auto const from_string = codecs::decode<test::short_record>(hex_chain, hex_text);
            verdict = from_view.has_value() && from_string.has_value() &&
                      from_view.value().held_bytes == test::record_example_content &&
                      from_string.value() == from_view.value();
        });
        BOOST_TEST(verdict);
        verdict = false;
        test::expect_no_allocation("over the armor, a value from a run-time text", [&] {
            auto const from_view =
                codecs::decode<test::short_record>(armor_chain, std::string_view{armor_text});
            auto const from_string = codecs::decode<test::short_record>(armor_chain, armor_text);
            verdict = from_view.has_value() && from_string.has_value() &&
                      from_view.value().held_bytes == test::record_example_content &&
                      from_string.value() == from_view.value();
        });
        BOOST_TEST(verdict);
    }
}

/** The transformers of the tests' own, a stream and the one-shots of the toy media, convert in the
 caller's spans and allocate nothing (D17, D18). */
void check_transformers() {
    std::array<test::packet, 3> const packets{
        test::packet{.index = 0, .frames = 1},
        test::packet{.index = 1, .frames = 2},
        test::packet{.index = 2, .frames = 0},
    };
    std::array<test::frame, 4> frames{};
    std::array<std::uint8_t, 16> frame_bytes{};
    std::array<test::image, 4> images{};
    std::array<char, 8> doubled{};
    std::size_t volatile sink = 0;
    bool volatile verdict = false;
    test::expect_no_allocation("doubler, a stream", [&] {
        test::doubler transformer;
        bool streamed = transformer.send(std::string_view{"abc"}).has_value();
        auto const received = transformer.receive(doubled);
        streamed = streamed && received.has_value() && received->count == 6 &&
                   transformer.flush().has_value();
        test::doubler moved{std::move(transformer)};
        moved.reset();
        verdict = streamed && std::string_view{doubled.data(), 6} == "aabbcc";
    });
    BOOST_TEST(verdict);
    test::expect_no_allocation("packets_to_frames, a stream", [&] {
        test::packets_to_frames decoder;
        std::size_t received_count = 0;
        for (test::packet const& input_packet : packets) {
            auto const sent = decoder.send(std::span{&input_packet, 1});
            auto const received = decoder.receive(std::span{frames}.subspan(received_count));
            received_count += sent.has_value() && received.has_value() ? received->count : 0;
        }
        auto const flushed = decoder.flush();
        auto const tail = decoder.receive(std::span{frames}.subspan(received_count));
        received_count += flushed.has_value() && tail.has_value() ? tail->count : 0;
        test::packets_to_frames moved{std::move(decoder)};
        moved.reset();
        verdict = received_count == 3 && frames[0].index == 0 && frames[1].index == 2 &&
                  frames[2].index == 3;
    });
    BOOST_TEST(verdict);
    test::expect_no_allocation("frame_to_bytes and frame_to_image, one-shot", [&] {
        auto const written =
            test::frame_to_bytes::transform(std::span{frames}.first(3), frame_bytes);
        auto const bounded =
            test::frame_to_bytes_bounded::transform(std::span{frames}.first(3), frame_bytes);
        auto const imaged = test::frame_to_image::transform(std::span{frames}.first(3), images);
        sink = written.has_value() ? written.value() : 0;
        verdict =
            written.has_value() && bounded.has_value() && imaged.has_value() && imaged.value() == 3;
    });
    BOOST_TEST(verdict);
    static_cast<void>(sink);
}

/**
 pipe and drain allocate nothing (D21): a pipe made, streamed, flushed, moved and reset, and
 drains through drain's own buffer, a capacity and the caller's span.
*/
void check_pipe_and_drain() {
    std::array<char, 64> piped_output{};
    std::array<char, 5> drain_buffer{};
    bool volatile verdict = false;
    test::expect_no_allocation("pipe of two doublers", [&] {
        auto piped = codecs::pipe(test::doubler{}, test::doubler{}, codecs::capacity<3>);
        bool streamed = piped.send(std::string_view{"abc"}).has_value();
        auto const received = piped.receive(piped_output);
        streamed =
            streamed && received.has_value() && received->count == 12 && piped.flush().has_value();
        auto moved{std::move(piped)};
        moved.reset();
        verdict = streamed && std::string_view{piped_output.data(), 12} == "aaaabbbbcccc";
    });
    BOOST_TEST(verdict);
    test::expect_no_allocation("drain of a pipe of three doublers", [&] {
        auto piped = codecs::pipe(test::doubler{}, test::doubler{}, test::doubler{});
        std::size_t total = 0;
        auto sink = [&total](std::span<char const> piece) noexcept { total += piece.size(); };
        bool drained = piped.send(std::string_view{"abc"}).has_value() &&
                       codecs::drain(piped, sink).has_value();
        drained = drained && piped.send(std::string_view{"de"}).has_value() &&
                  codecs::drain(piped, sink, codecs::capacity<3>).has_value();
        drained =
            drained && piped.send(std::string_view{"f"}).has_value() && piped.flush().has_value();
        auto const last = codecs::drain(piped, sink, std::span{drain_buffer});
        verdict =
            drained && last.has_value() && last.value() == codecs::flow::finished && total == 48;
    });
    BOOST_TEST(verdict);
}

/**
 A format's transformers allocate nothing in a stream call (D21): letters' encoder and decoder,
 sent in chunks, received into short spans, flushed, drained, moved and reset, their one-shot
 transform, and over's stream, a pipe of its links' streams.
*/
void check_format_transformers() {
    std::array<std::uint8_t, 6> const bytes{0x01, 0x23, 0x45, 0x67, 0x89, 0xab};
    std::array<char, 12> text{};
    std::array<std::uint8_t, 6> decoded{};
    bool volatile verdict = false;
    test::expect_no_allocation("encoder(letters) and decoder(letters)", [&] {
        auto encoder = codecs::encoder(test::letters);
        bool streamed = encoder.send(std::span{bytes}.first(2)).has_value();
        auto const first = encoder.receive(std::span{text}.first(3));
        auto const second = encoder.receive(std::span{text}.subspan(3, 1));
        streamed = streamed && first.has_value() && second.has_value() &&
                   encoder.send(std::span{bytes}.subspan(2)).has_value() &&
                   encoder.flush().has_value();
        std::size_t written = 4;
        auto sink = [&](std::span<char const> piece) noexcept {
            std::ranges::copy(piece, text.begin() + static_cast<std::ptrdiff_t>(written));
            written += piece.size();
        };
        streamed = streamed && codecs::drain(encoder, sink, codecs::capacity<5>).has_value();
        auto moved{std::move(encoder)};
        moved.reset();
        auto decoder = codecs::decoder(test::letters);
        streamed = streamed && written == text.size() &&
                   decoder.send(std::span<char const>{text}.first(5)).has_value() &&
                   decoder.receive(decoded).has_value() &&
                   decoder.send(std::span<char const>{text}.subspan(5)).has_value() &&
                   decoder.flush().has_value();
        auto const last = decoder.receive(std::span{decoded}.subspan(2));
        auto moved_decoder{std::move(decoder)};
        moved_decoder.reset();
        auto const transformed = moved.transform(bytes, text);
        verdict = streamed && last.has_value() && last->flow == codecs::flow::finished &&
                  decoded == bytes && transformed.has_value();
    });
    BOOST_TEST(verdict);
    test::expect_no_allocation("encoder(over{letters, letters}) as a stream", [&] {
        std::array<char, 24> chain_text{};
        auto encoder = codecs::encoder(codecs::over{test::letters, test::letters});
        bool streamed = encoder.send(bytes).has_value() && encoder.flush().has_value();
        auto const received = encoder.receive(chain_text);
        auto decoder = codecs::decoder(codecs::over{test::letters, test::letters});
        streamed = streamed && received.has_value() && received->count == chain_text.size() &&
                   decoder.send(std::span<char const>{chain_text}).has_value() &&
                   decoder.flush().has_value();
        auto const decoded_chain = decoder.receive(decoded);
        auto moved{std::move(decoder)};
        moved.reset();
        verdict = streamed && decoded_chain.has_value() &&
                  decoded_chain->flow == codecs::flow::finished && decoded == bytes;
    });
    BOOST_TEST(verdict);
    test::expect_no_allocation("a fault of the configuration, in every stream call", [&] {
        auto encoder = codecs::encoder(codecs::over{test::letters, test::letters(true)});
        bool faulted = !encoder.send(bytes).has_value() && !encoder.receive(text).has_value() &&
                       !encoder.flush().has_value();
        encoder.reset();
        auto decoder = codecs::decoder(test::letters(true));
        faulted = faulted && !decoder.send(std::span<char const>{text}).has_value() &&
                  !decoder.receive(decoded).has_value() && !decoder.flush().has_value() &&
                  !decoder.transform(std::span<char const>{text}, decoded).has_value();
        verdict = faulted;
    });
    BOOST_TEST(verdict);
}

/**
 Receives the item `adapter` holds into spans of `span_size` of `output` from `total` on, adding
 what it receives to `total`; false when a call fails.
*/
template <class Adapter>
bool receive_item(Adapter& adapter, std::span<std::uint8_t> output, std::size_t span_size,
                  std::size_t& total) {
    for (;;) {
        auto const received = adapter.receive(output.subspan(total, span_size));
        if (!received.has_value()) {
            return false;
        }
        total += received->count;
        if (received->flow != codecs::flow::output_pending) {
            return true;
        }
    }
}

/**
 each and buffered in place allocate nothing (D21): each made, streamed into spans shorter than an
 item's output and into spans that take it whole, flushed, moved and reset; buffered made, sent in
 chunks, flushed, received, moved and reset.
*/
void check_each_and_buffered() {
    std::array<test::frame, 5> const frames = test::five_frames();
    std::array<std::uint8_t, 32> frame_bytes{};
    std::array<test::image, 8> images{};
    bool volatile verdict = false;
    test::expect_no_allocation("each(frame_to_bytes_bounded, capacity<4>)", [&] {
        auto adapter = codecs::each(test::frame_to_bytes_bounded(), codecs::capacity<4>);
        std::size_t total = 0;
        bool streamed = true;
        for (std::size_t index = 0; index < frames.size(); ++index) {
            // Spans of 3, then 4: through the storage, then straight into the span.
            streamed = streamed && adapter.send(std::span{frames}.subspan(index)).has_value() &&
                       receive_item(adapter, frame_bytes, index % 2 == 0 ? 3 : 4, total);
        }
        streamed = streamed && adapter.flush().has_value();
        auto moved{std::move(adapter)};
        moved.reset();
        verdict = streamed && total == 14 && moved.completed_items() == 0;
    });
    BOOST_TEST(verdict);
    test::expect_no_allocation("buffered(frame_to_image, capacity<8>)", [&] {
        auto adapter = codecs::buffered(test::frame_to_image{}, codecs::capacity<8>);
        bool streamed = adapter.send(std::span{frames}.first(2)).has_value() &&
                        adapter.send(std::span{frames}.subspan(2)).has_value() &&
                        adapter.flush().has_value();
        auto const received = adapter.receive(images);
        streamed = streamed && received.has_value() && received->count == 5;
        auto moved{std::move(adapter)};
        moved.reset();
        verdict = streamed && images[4].index == 4;
    });
    BOOST_TEST(verdict);
}

/**
 A secret stream allocates nothing either (D21): its guard and its wipes are in place. A secret
 encoder and decoder of letters, sent, received into short spans, drained, moved, reset and
 destroyed; a pipe of two secret encoders and over's secret stream; each and buffered in place
 over a secret encoder.
*/
void check_secret_streams() {
    std::array<std::uint8_t, 6> const bytes{0x01, 0x23, 0x45, 0x67, 0x89, 0xab};
    std::array<char, 24> text{};
    std::array<std::uint8_t, 6> decoded{};
    bool volatile verdict = false;
    test::expect_no_allocation("encoder(letters, secret_operation) and its decoder", [&] {
        auto encoder = codecs::encoder(test::letters, codecs::secret_operation);
        bool streamed = encoder.send(bytes).has_value() &&
                        encoder.receive(std::span{text}.first(3)).has_value();
        auto moved{std::move(encoder)};
        std::size_t written = 3;
        auto sink = [&](std::span<char const> piece) noexcept {
            std::ranges::copy(piece, text.begin() + static_cast<std::ptrdiff_t>(written));
            written += piece.size();
        };
        streamed = streamed && moved.flush().has_value() &&
                   codecs::drain(moved, sink, codecs::capacity<5>).has_value() && written == 12;
        moved.reset();
        auto decoder = codecs::decoder(test::letters, codecs::secret_operation);
        streamed = streamed && decoder.send(std::span<char const>{text}.first(12)).has_value() &&
                   decoder.flush().has_value() && decoder.receive(decoded).has_value();
        auto moved_decoder{std::move(decoder)};
        moved_decoder.reset();
        verdict = streamed && decoded == bytes;
    });
    BOOST_TEST(verdict);
    test::expect_no_allocation("pipe of two secret encoders, and over's secret stream", [&] {
        auto piped = codecs::pipe(codecs::encoder(test::letters, codecs::secret_operation),
                                  codecs::encoder(test::letters, codecs::secret_operation));
        bool streamed = piped.send(bytes).has_value() && piped.flush().has_value();
        auto const received = piped.receive(text);
        auto moved{std::move(piped)};
        moved.reset();
        auto chain =
            codecs::encoder(codecs::over{test::letters, test::letters}, codecs::secret_operation);
        std::array<char, 24> chain_text{};
        streamed = streamed && received.has_value() && received->count == text.size() &&
                   chain.send(bytes).has_value() && chain.flush().has_value() &&
                   chain.receive(chain_text).has_value();
        chain.reset();
        verdict = streamed && chain_text == text;
    });
    BOOST_TEST(verdict);
    test::expect_no_allocation("each and buffered in place over a secret encoder", [&] {
        auto each = codecs::each(codecs::encoder(test::letters, codecs::secret_operation),
                                 codecs::capacity<2>);
        bool streamed = each.send(bytes).has_value() &&
                        each.receive(std::span{text}.first(1)).has_value() &&
                        each.receive(std::span{text}.subspan(1, 1)).has_value();
        auto moved_each{std::move(each)};
        moved_each.reset();
        auto buffered = codecs::buffered(codecs::encoder(test::letters, codecs::secret_operation),
                                         codecs::capacity<6>);
        streamed = streamed && buffered.send(bytes).has_value() && buffered.flush().has_value() &&
                   buffered.receive(text).has_value();
        auto moved_buffered{std::move(buffered)};
        moved_buffered.reset();
        verdict = streamed && text[0] == 'a' && text[11] == 'l';
    });
    BOOST_TEST(verdict);
}

/** A pipe of packets_to_frames into each(frame_to_image, capacity<1>) allocates nothing (D21). */
void check_pipe_of_packets_into_each() {
    std::array<test::image, 8> images{};
    bool volatile verdict = false;
    std::array<test::packet, 2> const packets{
        test::packet{.index = 0, .frames = 1},
        test::packet{.index = 1, .frames = 2},
    };
    test::expect_no_allocation("pipe(packets_to_frames, each(frame_to_image, capacity<1>))", [&] {
        auto piped = codecs::pipe(test::packets_to_frames{},
                                  codecs::each(test::frame_to_image{}, codecs::capacity<1>));
        std::size_t total = 0;
        bool streamed = true;
        for (test::packet const& input_packet : packets) {
            streamed = streamed && piped.send(std::span{&input_packet, 1}).has_value();
            auto const received = piped.receive(std::span{images}.subspan(total));
            streamed = streamed && received.has_value();
            total += received.has_value() ? received->count : 0;
        }
        streamed = streamed && piped.flush().has_value();
        auto const last = piped.receive(std::span{images}.subspan(total));
        total += last.has_value() ? last->count : 0;
        verdict = streamed && total == 3 && images[2].index == 3;
    });
    BOOST_TEST(verdict);
}

/** The default and typed forms refuse an input whose bound saturates (Review Focus 2) before they
 allocate anything: the heap results are never built. */
void check_saturating_refusals() {
    std::vector<std::uint8_t> const long_bytes(test::saturating_t::most_bytes + 1);
    std::string const long_text(test::saturating_t::most_characters + 1, 'a');
    std::array<std::uint8_t, test::saturating_t::most_bytes + 1> const long_array{};
    std::array<char, test::saturating_t::most_characters + 1> long_characters{};
    long_characters.fill('a');
    bool volatile verdict = true;
    test::expect_no_allocation("default encode of an input whose bound saturates", [&] {
        verdict = codecs::encode(test::saturating, long_bytes).has_value() ||
                  codecs::encode(test::saturating, long_array).has_value();
    });
    BOOST_TEST(!verdict);
    test::expect_no_allocation("default decode of a text whose bound saturates", [&] {
        verdict = codecs::decode(test::saturating, long_text).has_value() ||
                  codecs::decode(test::saturating, long_characters).has_value();
    });
    BOOST_TEST(!verdict);
    test::expect_no_allocation("typed decode of a text whose bound saturates", [&] {
        verdict =
            codecs::decode<std::vector<std::uint8_t>>(test::saturating, long_text).has_value() ||
            codecs::decode<std::string>(test::saturating, long_text).has_value() ||
            codecs::decode<std::array<std::uint8_t, 2>>(test::saturating, long_text).has_value() ||
            codecs::decode<codecs::bytes<2>>(test::saturating, long_text).has_value() ||
            codecs::decode<key_pair>(test::saturating, long_text).has_value();
    });
    BOOST_TEST(!verdict);
    // The refusals are input_too_long, so that none of the format's own functions ran.
    BOOST_TEST(codecs::encode(test::saturating, long_bytes).error() ==
               codecs::error::input_too_long);
    BOOST_TEST(codecs::decode(test::saturating, long_text).error() ==
               codecs::error::input_too_long);
    BOOST_TEST(codecs::decode<std::string>(test::saturating, long_text).error() ==
               codecs::error::input_too_long);
}

/** hex's buffer forms, fixed results, typed decodes into fixed types and secret fixed results
 (Task 13) allocate nothing, on every path. */
void check_hex_one_shot_forms() {
    namespace formats = codecs::formats;
    std::array<std::uint8_t, 32> const digest = test::digest_bytes();
    webcpp::secure::secret<32> const key;
    std::array<char, 64> text{};
    std::array<std::uint8_t, 32> decoded{};
    auto const fixed_text = codecs::encode(formats::hex, digest);  // built before the windows
    std::size_t volatile sink = 0;
    bool volatile verdict = false;
    test::expect_no_allocation("hex's buffer forms and sizes", [&] {
        sink = codecs::encoded_size(formats::hex, digest);
        sink = codecs::max_decoded_size(formats::hex, fixed_text.value().view());
        verdict =
            codecs::encode(formats::hex, digest, text).has_value() &&
            codecs::decode(formats::hex, std::string_view{text.data(), text.size()}, decoded)
                .has_value() &&
            codecs::encode(formats::hex(formats::letter_case::upper), digest, text).has_value() &&
            codecs::decode(formats::hex, std::string_view{text.data(), text.size()}, decoded)
                .has_value() &&
            decoded == digest;
    });
    BOOST_TEST(verdict);
    test::expect_no_allocation("hex's refused buffer forms", [&] {
        verdict =
            codecs::encode(formats::hex, digest, std::span{text}.first(63)).has_value() ||
            codecs::decode(formats::hex, std::string_view{"abc"}, decoded).has_value() ||
            codecs::decode(formats::hex, std::string_view{"ag"}, decoded).has_value() ||
            codecs::decode(formats::hex, std::string_view{"abcd"}, std::span{decoded}.first(1))
                .has_value();
    });
    BOOST_TEST(!verdict);
    test::expect_no_allocation("hex's fixed results and tokens", [&] {
        auto const encoded = codecs::encode(formats::hex, digest);
        auto const back = codecs::decode(formats::hex, encoded.value());
        auto const into_array =
            codecs::decode<std::array<std::uint8_t, 32>>(formats::hex, fixed_text.value().view());
        auto const into_bytes =
            codecs::decode<codecs::bytes<32>>(formats::hex, fixed_text.value().view());
        auto const into_key = codecs::decode<key_pair>(formats::hex, "abcd");
        auto const through_fixed =
            codecs::encode(formats::hex, digest, codecs::tokens::fixed<64>{});
        auto const fixed_back =
            codecs::decode(formats::hex, fixed_text.value(), codecs::tokens::fixed<32>{});
        verdict = encoded.has_value() && back.has_value() && into_array.has_value() &&
                  into_bytes.has_value() && into_key.has_value() && through_fixed.has_value() &&
                  fixed_back.has_value() && back.value().size() == 32;
    });
    BOOST_TEST(verdict);
    test::expect_no_allocation("hex's secret fixed results", [&] {
        auto const from_key = codecs::encode(formats::hex, key);
        auto const through_token = codecs::encode(formats::hex, digest, codecs::tokens::secret);
        auto const into_secret =
            codecs::decode<webcpp::secure::secret<32>>(formats::hex, fixed_text.value().view());
        auto const into_secret_bytes =
            codecs::decode<codecs::secret_bytes<32>>(formats::hex, fixed_text.value().view());
        auto const secret_back =
            codecs::decode(formats::hex, fixed_text.value(), codecs::tokens::secret);
        std::array<char, 64> secret_text{};
        auto const secret_buffer = codecs::encode(formats::hex, key, std::span{secret_text});
        verdict = from_key.has_value() && through_token.has_value() && into_secret.has_value() &&
                  into_secret_bytes.has_value() && secret_back.has_value() &&
                  secret_buffer.has_value() && codecs::encoded_size(formats::hex, key) == 64;
    });
    BOOST_TEST(verdict);
    static_cast<void>(sink);
}

/**
 hex's streams allocate nothing once made (the spec's "Streams allocate nothing", on hex): 1 MiB of
 random bytes in random chunks through encoder(hex) piped into decoder(hex), drained into a fixed
 span and compared as it goes; encoder(hex) and decoder(hex), public and secret, streamed, moved
 and reset; and each and buffered in place over encoder(hex).
*/
void check_hex_streams() {
    namespace formats = codecs::formats;
    std::vector<std::uint8_t> input(std::size_t{1024} * 1024);
    // A fixed seed, so that every lane and every run sees the same bytes.
    // NOLINTNEXTLINE(bugprone-random-generator-seed,cert-msc32-c,cert-msc51-cpp)
    std::mt19937_64 generator{20261126};
    std::ranges::generate(input, [&] { return static_cast<std::uint8_t>(generator()); });
    bool volatile verdict = false;
    test::expect_no_allocation(
        "1 MiB through pipe(encoder(hex), decoder(hex)) in random chunks", [&] {
            auto piped = codecs::pipe(codecs::encoder(formats::hex), codecs::decoder(formats::hex));
            verdict =
                test::stream_in_random_chunks<777>(piped, std::span<std::uint8_t const>{input},
                                                   std::span<std::uint8_t const>{input}, generator);
        });
    BOOST_TEST(verdict);

    std::array<std::uint8_t, 6> const bytes{0x01, 0x23, 0x45, 0x67, 0x89, 0xab};
    std::array<char, 12> text{};
    std::array<std::uint8_t, 6> decoded{};
    test::expect_no_allocation("encoder(hex) and decoder(hex), public and secret", [&] {
        auto encoder = codecs::encoder(formats::hex(formats::letter_case::upper));
        bool streamed = encoder.send(bytes).has_value() &&
                        encoder.receive(std::span{text}.first(3)).has_value() &&
                        encoder.receive(std::span{text}.subspan(3)).has_value() &&
                        encoder.flush().has_value();
        auto moved{std::move(encoder)};
        moved.reset();
        auto secret_decoder = codecs::decoder(formats::hex, codecs::secret_operation);
        streamed = streamed &&
                   secret_decoder.send(std::span<char const>{text}.first(5)).has_value() &&
                   secret_decoder.receive(decoded).has_value() &&
                   secret_decoder.send(std::span<char const>{text}.subspan(5)).has_value() &&
                   secret_decoder.flush().has_value() &&
                   secret_decoder.receive(std::span{decoded}.subspan(2)).has_value();
        auto moved_decoder{std::move(secret_decoder)};
        moved_decoder.reset();
        auto secret_encoder = codecs::encoder(formats::hex, codecs::secret_operation);
        streamed = streamed && secret_encoder.send(bytes).has_value() &&
                   secret_encoder.receive(std::span{text}.first(1)).has_value();
        auto moved_secret{std::move(secret_encoder)};
        moved_secret.reset();
        verdict = streamed && decoded == bytes && text[0] == '0' && text[11] == 'B';
    });
    BOOST_TEST(verdict);
    test::expect_no_allocation("each and buffered in place over encoder(hex)", [&] {
        auto each = codecs::each(codecs::encoder(formats::hex), codecs::capacity<2>);
        bool streamed = each.send(bytes).has_value() &&
                        each.receive(std::span{text}.first(1)).has_value() &&
                        each.receive(std::span{text}.subspan(1, 1)).has_value();
        auto buffered = codecs::buffered(codecs::encoder(formats::hex, codecs::secret_operation),
                                         codecs::capacity<6>);
        streamed = streamed && buffered.send(bytes).has_value() && buffered.flush().has_value() &&
                   buffered.receive(text).has_value();
        auto moved_buffered{std::move(buffered)};
        moved_buffered.reset();
        verdict = streamed && text[0] == '0' && text[11] == 'b';
    });
    BOOST_TEST(verdict);
}

/**
 base64's and base64url's buffer forms, fixed results, typed decodes into fixed types and secret
 fixed results allocate nothing, in the window of each.
*/
void check_base64_one_shot_forms() {
    namespace formats = codecs::formats;
    std::array<std::uint8_t, 32> const digest = test::digest_bytes();
    webcpp::secure::secret<32> const key;
    std::array<char, 44> text{};
    std::array<std::uint8_t, 33> decoded{};
    auto const fixed_text = codecs::encode(formats::base64, digest);  // built before the windows
    auto const url_text = codecs::encode(formats::base64url, digest);
    std::size_t volatile sink = 0;
    bool volatile verdict = false;
    test::expect_no_allocation("base64's buffer forms and sizes", [&] {
        sink = codecs::encoded_size(formats::base64, digest);
        sink = codecs::max_decoded_size(formats::base64, fixed_text.value().view());
        auto const written = codecs::encode(formats::base64, digest, text);
        auto const back = codecs::decode(formats::base64,
                                         std::string_view{text.data(), written.value()}, decoded);
        auto const url_written =
            codecs::encode(formats::base64url(formats::padding::written), digest, text);
        auto const url_back =
            codecs::decode(formats::base64url(formats::padding::written),
                           std::string_view{text.data(), url_written.value()}, decoded);
        verdict = written.has_value() && written.value() == 44 && back.has_value() &&
                  back.value() == 32 && url_written.has_value() && url_back.has_value() &&
                  std::ranges::equal(std::span{decoded}.first(32), digest);
    });
    BOOST_TEST(verdict);
    test::expect_no_allocation("base64's refused buffer forms", [&] {
        verdict = codecs::encode(formats::base64, digest, std::span{text}.first(43)).has_value() ||
                  codecs::decode(formats::base64, std::string_view{"Zm9"}, decoded).has_value() ||
                  codecs::decode(formats::base64, std::string_view{"Zh=="}, decoded).has_value() ||
                  codecs::decode(formats::base64, std::string_view{"Zm9\n"}, decoded).has_value() ||
                  codecs::decode(formats::base64, std::string_view{"Zm9vYmFy"},
                                 std::span{decoded}.first(1))
                      .has_value();
    });
    BOOST_TEST(!verdict);
    test::expect_no_allocation("base64's fixed results and tokens", [&] {
        auto const encoded = codecs::encode(formats::base64, digest);
        auto const back = codecs::decode(formats::base64, encoded.value());
        auto const into_array = codecs::decode<std::array<std::uint8_t, 32>>(
            formats::base64, fixed_text.value().view());
        auto const into_bytes =
            codecs::decode<codecs::bytes<33>>(formats::base64url, url_text.value().view());
        auto const into_key = codecs::decode<key_pair>(formats::base64, "AQI=");
        auto const through_fixed =
            codecs::encode(formats::base64, digest, codecs::tokens::fixed<44>{});
        auto const fixed_back =
            codecs::decode(formats::base64, fixed_text.value(), codecs::tokens::fixed<33>{});
        verdict = encoded.has_value() && back.has_value() && into_array.has_value() &&
                  into_bytes.has_value() && into_key.has_value() && through_fixed.has_value() &&
                  fixed_back.has_value() && back.value().size() == 32;
    });
    BOOST_TEST(verdict);
    test::expect_no_allocation("base64's secret fixed results", [&] {
        auto const from_key = codecs::encode(formats::base64, key);
        auto const through_token = codecs::encode(formats::base64, digest, codecs::tokens::secret);
        auto const into_secret =
            codecs::decode<webcpp::secure::secret<32>>(formats::base64, fixed_text.value().view());
        auto const into_secret_bytes =
            codecs::decode<codecs::secret_bytes<33>>(formats::base64, fixed_text.value().view());
        auto const secret_back =
            codecs::decode(formats::base64, fixed_text.value(), codecs::tokens::secret);
        std::array<char, 44> secret_text{};
        auto const secret_buffer = codecs::encode(formats::base64, key, std::span{secret_text});
        verdict = from_key.has_value() && through_token.has_value() && into_secret.has_value() &&
                  into_secret_bytes.has_value() && secret_back.has_value() &&
                  secret_buffer.has_value() && codecs::encoded_size(formats::base64, key) == 44;
    });
    BOOST_TEST(verdict);
    static_cast<void>(sink);
}

/**
 base64's streams of 1 MiB allocate nothing (the spec's "Streams allocate nothing", on base64):
 random bytes in random chunks through encoder(base64) piped into decoder(base64) and through
 base64url's, drained into a fixed span and compared as it goes; the text of the bytes decoded by
 a secret decoder likewise.
*/
void check_base64_mebibyte() {
    namespace formats = codecs::formats;
    std::vector<std::uint8_t> input(std::size_t{1024} * 1024);
    // A fixed seed, so that every lane and every run sees the same bytes.
    // NOLINTNEXTLINE(bugprone-random-generator-seed,cert-msc32-c,cert-msc51-cpp)
    std::mt19937_64 generator{20261126};
    std::ranges::generate(input, [&] { return static_cast<std::uint8_t>(generator()); });
    std::string const text = codecs::encode(formats::base64, input).value();
    bool volatile verdict = false;
    test::expect_no_allocation("1 MiB through pipe(encoder(base64), decoder(base64))", [&] {
        auto piped =
            codecs::pipe(codecs::encoder(formats::base64), codecs::decoder(formats::base64));
        verdict =
            test::stream_in_random_chunks<777>(piped, std::span<std::uint8_t const>{input},
                                               std::span<std::uint8_t const>{input}, generator);
    });
    BOOST_TEST(verdict);
    test::expect_no_allocation("1 MiB through pipe(encoder(base64url), decoder(base64url))", [&] {
        auto piped =
            codecs::pipe(codecs::encoder(formats::base64url), codecs::decoder(formats::base64url));
        verdict =
            test::stream_in_random_chunks<777>(piped, std::span<std::uint8_t const>{input},
                                               std::span<std::uint8_t const>{input}, generator);
    });
    BOOST_TEST(verdict);
    test::expect_no_allocation("1 MiB of base64 text through decoder(base64)", [&] {
        auto decoder = codecs::decoder(formats::base64, codecs::secret_operation);
        verdict = test::stream_in_random_chunks<555>(
            decoder, test::characters_of(text), std::span<std::uint8_t const>{input}, generator);
    });
    BOOST_TEST(verdict);
}

/**
 base64's small streams allocate nothing once made: encoder(base64url), a secret
 decoder(base64url) and a secret encoder(base64), streamed, moved and reset; and each and buffered
 in place over encoder(base64).
*/
void check_base64_streams() {
    namespace formats = codecs::formats;
    bool volatile verdict = false;
    std::array<std::uint8_t, 7> const bytes{0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd};
    std::array<char, 12> characters{};
    std::array<std::uint8_t, 9> decoded{};
    test::expect_no_allocation(
        "encoder(base64url), a secret decoder(base64url) and a secret encoder(base64)", [&] {
            auto encoder = codecs::encoder(formats::base64url);
            bool streamed = encoder.send(bytes).has_value() &&
                            encoder.receive(std::span{characters}.first(3)).has_value() &&
                            encoder.receive(std::span{characters}.subspan(3)).has_value() &&
                            encoder.flush().has_value() &&
                            encoder.receive(std::span{characters}.subspan(8)).has_value();
            auto moved{std::move(encoder)};
            moved.reset();
            auto secret_decoder = codecs::decoder(formats::base64url, codecs::secret_operation);
            streamed =
                streamed &&
                secret_decoder.send(std::span<char const>{characters}.first(5)).has_value() &&
                secret_decoder.receive(decoded).has_value() &&
                secret_decoder.send(std::span<char const>{characters}.subspan(5, 5)).has_value() &&
                secret_decoder.receive(std::span{decoded}.subspan(3)).has_value() &&
                secret_decoder.flush().has_value();
            auto moved_decoder{std::move(secret_decoder)};
            moved_decoder.reset();
            auto secret_encoder = codecs::encoder(formats::base64, codecs::secret_operation);
            streamed = streamed && secret_encoder.send(bytes).has_value() &&
                       secret_encoder.receive(std::span{characters}.first(1)).has_value();
            auto moved_secret{std::move(secret_encoder)};
            moved_secret.reset();
            verdict = streamed && characters[0] == 'A' && characters[1] == 'S';
        });
    BOOST_TEST(verdict);
    test::expect_no_allocation("each and buffered in place over encoder(base64)", [&] {
        auto each = codecs::each(codecs::encoder(formats::base64), codecs::capacity<4>);
        bool streamed = each.send(bytes).has_value() &&
                        each.receive(std::span{characters}.first(1)).has_value() &&
                        each.receive(std::span{characters}.subspan(1, 1)).has_value();
        auto buffered = codecs::buffered(codecs::encoder(formats::base64, codecs::secret_operation),
                                         codecs::capacity<7>);
        std::array<char, 12> text_buffer{};
        streamed = streamed && buffered.send(bytes).has_value() && buffered.flush().has_value() &&
                   buffered.receive(text_buffer).has_value();
        auto moved_buffered{std::move(buffered)};
        moved_buffered.reset();
        verdict = streamed && text_buffer[0] == 'A' && text_buffer[1] == 'S';
    });
    BOOST_TEST(verdict);
}

/**
 base32's and base32hex's buffer forms, fixed results, typed decodes into fixed types and secret
 fixed results allocate nothing, in the window of each.
*/
void check_base32_one_shot_forms() {
    namespace formats = codecs::formats;
    std::array<std::uint8_t, 32> const digest = test::digest_bytes();
    webcpp::secure::secret<32> const key;
    std::array<char, 56> text{};
    std::array<std::uint8_t, 35> decoded{};
    auto const fixed_text = codecs::encode(formats::base32, digest);  // built before the windows
    auto const hex_text = codecs::encode(formats::base32hex, digest);
    std::size_t volatile sink = 0;
    bool volatile verdict = false;
    test::expect_no_allocation("base32's buffer forms and sizes", [&] {
        sink = codecs::encoded_size(formats::base32, digest);
        sink = codecs::max_decoded_size(formats::base32, fixed_text.value().view());
        auto const written = codecs::encode(formats::base32, digest, text);
        auto const back = codecs::decode(formats::base32,
                                         std::string_view{text.data(), written.value()}, decoded);
        auto const hex_written = codecs::encode(formats::base32hex, digest, text);
        auto const hex_back = codecs::decode(
            formats::base32hex, std::string_view{text.data(), hex_written.value()}, decoded);
        verdict = written.has_value() && written.value() == 56 && back.has_value() &&
                  back.value() == 32 && hex_written.has_value() && hex_back.has_value() &&
                  std::ranges::equal(std::span{decoded}.first(32), digest);
    });
    BOOST_TEST(verdict);
    test::expect_no_allocation("base32's refused buffer forms", [&] {
        verdict =
            codecs::encode(formats::base32, digest, std::span{text}.first(55)).has_value() ||
            codecs::decode(formats::base32, std::string_view{"MZXW6YQ"}, decoded).has_value() ||
            codecs::decode(formats::base32, std::string_view{"MZ======"}, decoded).has_value() ||
            codecs::decode(formats::base32, std::string_view{"MZXW6YT\n"}, decoded).has_value() ||
            codecs::decode(formats::base32, std::string_view{"MZXW6YTB"},
                           std::span{decoded}.first(1))
                .has_value();
    });
    BOOST_TEST(!verdict);
    test::expect_no_allocation("base32's fixed results and tokens", [&] {
        auto const encoded = codecs::encode(formats::base32, digest);
        auto const back = codecs::decode(formats::base32, encoded.value());
        auto const into_array = codecs::decode<std::array<std::uint8_t, 32>>(
            formats::base32, fixed_text.value().view());
        auto const into_bytes =
            codecs::decode<codecs::bytes<35>>(formats::base32hex, hex_text.value().view());
        auto const into_key = codecs::decode<key_pair>(formats::base32, "AEBA====");
        auto const through_fixed =
            codecs::encode(formats::base32, digest, codecs::tokens::fixed<56>{});
        auto const fixed_back =
            codecs::decode(formats::base32, fixed_text.value(), codecs::tokens::fixed<35>{});
        verdict = encoded.has_value() && back.has_value() && into_array.has_value() &&
                  into_bytes.has_value() && into_key.has_value() && through_fixed.has_value() &&
                  fixed_back.has_value() && back.value().size() == 32;
    });
    BOOST_TEST(verdict);
    test::expect_no_allocation("base32's secret fixed results", [&] {
        auto const from_key = codecs::encode(formats::base32, key);
        auto const through_token = codecs::encode(formats::base32, digest, codecs::tokens::secret);
        auto const into_secret =
            codecs::decode<webcpp::secure::secret<32>>(formats::base32, fixed_text.value().view());
        auto const into_secret_bytes =
            codecs::decode<codecs::secret_bytes<35>>(formats::base32, fixed_text.value().view());
        auto const secret_back =
            codecs::decode(formats::base32, fixed_text.value(), codecs::tokens::secret);
        std::array<char, 56> secret_text{};
        auto const secret_buffer = codecs::encode(formats::base32, key, std::span{secret_text});
        verdict = from_key.has_value() && through_token.has_value() && into_secret.has_value() &&
                  into_secret_bytes.has_value() && secret_back.has_value() &&
                  secret_buffer.has_value() && codecs::encoded_size(formats::base32, key) == 56;
    });
    BOOST_TEST(verdict);
    static_cast<void>(sink);
}

/**
 base32's streams of 1 MiB allocate nothing (the spec's "Streams allocate nothing", on base32):
 random bytes in random chunks through encoder(base32) piped into decoder(base32) and through
 base32hex's, drained into a fixed span and compared as it goes; the text of the bytes decoded by
 a secret decoder likewise.
*/
void check_base32_mebibyte() {
    namespace formats = codecs::formats;
    std::vector<std::uint8_t> input(std::size_t{1024} * 1024);
    // A fixed seed, so that every lane and every run sees the same bytes.
    // NOLINTNEXTLINE(bugprone-random-generator-seed,cert-msc32-c,cert-msc51-cpp)
    std::mt19937_64 generator{20261126};
    std::ranges::generate(input, [&] { return static_cast<std::uint8_t>(generator()); });
    std::string const text = codecs::encode(formats::base32, input).value();
    bool volatile verdict = false;
    test::expect_no_allocation("1 MiB through pipe(encoder(base32), decoder(base32))", [&] {
        auto piped =
            codecs::pipe(codecs::encoder(formats::base32), codecs::decoder(formats::base32));
        verdict =
            test::stream_in_random_chunks<777>(piped, std::span<std::uint8_t const>{input},
                                               std::span<std::uint8_t const>{input}, generator);
    });
    BOOST_TEST(verdict);
    test::expect_no_allocation("1 MiB through pipe(encoder(base32hex), decoder(base32hex))", [&] {
        auto piped =
            codecs::pipe(codecs::encoder(formats::base32hex), codecs::decoder(formats::base32hex));
        verdict =
            test::stream_in_random_chunks<777>(piped, std::span<std::uint8_t const>{input},
                                               std::span<std::uint8_t const>{input}, generator);
    });
    BOOST_TEST(verdict);
    test::expect_no_allocation("1 MiB of base32 text through a secret decoder(base32)", [&] {
        auto decoder = codecs::decoder(formats::base32, codecs::secret_operation);
        verdict = test::stream_in_random_chunks<555>(
            decoder, test::characters_of(text), std::span<std::uint8_t const>{input}, generator);
    });
    BOOST_TEST(verdict);
}

/**
 base32's small streams allocate nothing once made: encoder(base32hex), a secret
 decoder(base32hex) and a secret encoder(base32), streamed, moved and reset; and each and buffered
 in place over encoder(base32).
*/
void check_base32_streams() {
    namespace formats = codecs::formats;
    bool volatile verdict = false;
    std::array<std::uint8_t, 7> const bytes{0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd};
    std::array<char, 16> characters{};
    std::array<std::uint8_t, 9> decoded{};
    test::expect_no_allocation(
        "encoder(base32hex), a secret decoder(base32hex) and a secret encoder(base32)", [&] {
            auto encoder = codecs::encoder(formats::base32hex);
            bool streamed = encoder.send(bytes).has_value() &&
                            encoder.receive(std::span{characters}.first(3)).has_value() &&
                            encoder.receive(std::span{characters}.subspan(3, 5)).has_value() &&
                            encoder.flush().has_value() &&
                            encoder.receive(std::span{characters}.subspan(8)).has_value();
            auto moved{std::move(encoder)};
            moved.reset();
            auto secret_decoder = codecs::decoder(formats::base32hex, codecs::secret_operation);
            streamed =
                streamed &&
                secret_decoder.send(std::span<char const>{characters}.first(5)).has_value() &&
                secret_decoder.receive(decoded).has_value() &&
                secret_decoder.send(std::span<char const>{characters}.subspan(5, 11)).has_value() &&
                secret_decoder.receive(std::span{decoded}.subspan(3)).has_value() &&
                secret_decoder.flush().has_value();
            auto moved_decoder{std::move(secret_decoder)};
            moved_decoder.reset();
            auto secret_encoder = codecs::encoder(formats::base32, codecs::secret_operation);
            streamed = streamed && secret_encoder.send(bytes).has_value() &&
                       secret_encoder.receive(std::span{characters}.first(1)).has_value();
            auto moved_secret{std::move(secret_encoder)};
            moved_secret.reset();
            verdict = streamed && characters[0] == 'A' && characters[1] == '4';
        });
    BOOST_TEST(verdict);
    test::expect_no_allocation("each and buffered in place over encoder(base32)", [&] {
        auto each = codecs::each(codecs::encoder(formats::base32), codecs::capacity<8>);
        bool streamed = each.send(bytes).has_value() &&
                        each.receive(std::span{characters}.first(1)).has_value() &&
                        each.receive(std::span{characters}.subspan(1, 1)).has_value();
        auto buffered = codecs::buffered(codecs::encoder(formats::base32, codecs::secret_operation),
                                         codecs::capacity<7>);
        std::array<char, 16> text_buffer{};
        streamed = streamed && buffered.send(bytes).has_value() && buffered.flush().has_value() &&
                   buffered.receive(text_buffer).has_value();
        auto moved_buffered{std::move(buffered)};
        moved_buffered.reset();
        verdict = streamed && text_buffer[0] == 'A' && text_buffer[1] == 'E';
    });
    BOOST_TEST(verdict);
}

/**
 z-base-32's buffer forms, fixed results, typed decodes into fixed types, secret fixed results and
 streams allocate nothing, in the window of each: a pkarr key's 32 bytes in text<52> and back.
*/
void check_zbase32() {
    namespace formats = codecs::formats;
    std::array<std::uint8_t, 32> const digest = test::digest_bytes();
    webcpp::secure::secret<32> const key;
    std::array<char, 52> text{};
    std::array<std::uint8_t, 32> decoded{};
    auto const fixed_text = codecs::encode(formats::zbase32, digest);  // built before the windows
    bool volatile verdict = false;
    test::expect_no_allocation("z-base-32's buffer forms and refusals", [&] {
        auto const written = codecs::encode(formats::zbase32, digest, text);
        auto const back = codecs::decode(formats::zbase32,
                                         std::string_view{text.data(), written.value()}, decoded);
        verdict = written.has_value() && written.value() == 52 && back.has_value() &&
                  back.value() == 32 && decoded == digest &&
                  !codecs::decode(formats::zbase32, std::string_view{"yb"}, decoded).has_value() &&
                  !codecs::decode(formats::zbase32, std::string_view{"Yy"}, decoded).has_value() &&
                  !codecs::encode(formats::zbase32, digest, std::span{text}.first(51)).has_value();
    });
    BOOST_TEST(verdict);
    test::expect_no_allocation("z-base-32's fixed and secret fixed results", [&] {
        auto const encoded = codecs::encode(formats::zbase32, digest);
        auto const back = codecs::decode(formats::zbase32, encoded.value());
        auto const into_array = codecs::decode<std::array<std::uint8_t, 32>>(
            formats::zbase32, fixed_text.value().view());
        auto const from_key = codecs::encode(formats::zbase32, key);
        auto const into_secret =
            codecs::decode<webcpp::secure::secret<32>>(formats::zbase32, fixed_text.value().view());
        auto const secret_back =
            codecs::decode(formats::zbase32, fixed_text.value(), codecs::tokens::secret);
        verdict = encoded.has_value() && back.has_value() && back.value().size() == 32 &&
                  into_array.has_value() && from_key.has_value() && into_secret.has_value() &&
                  secret_back.has_value();
    });
    BOOST_TEST(verdict);
    test::expect_no_allocation("encoder(zbase32) and a secret decoder(zbase32)", [&] {
        auto encoder = codecs::encoder(formats::zbase32);
        bool streamed = encoder.send(digest).has_value() &&
                        encoder.receive(std::span{text}.first(7)).has_value() &&
                        encoder.flush().has_value() &&
                        encoder.receive(std::span{text}.subspan(7)).has_value();
        auto decoder = codecs::decoder(formats::zbase32, codecs::secret_operation);
        streamed = streamed && decoder.send(std::span<char const>{text}).has_value() &&
                   decoder.receive(decoded).has_value() && decoder.flush().has_value();
        auto moved{std::move(decoder)};
        moved.reset();
        verdict = streamed && decoded == digest;
    });
    BOOST_TEST(verdict);
}

/**
 bech32's buffer forms, fixed results, typed decodes into fixed types and into its parts, and
 secret fixed results allocate nothing, in the window of each: every form of bech32 is in place
 (owner decision 27).
*/
void check_bech32_one_shot_forms() {
    namespace formats = codecs::formats;
    std::array<std::uint8_t, 32> const digest = test::digest_bytes();
    webcpp::secure::secret<32> const key;
    std::array<char, 90> text{};
    std::array<std::uint8_t, 51> decoded{};
    std::array<std::uint8_t, 20> words{};
    std::ranges::transform(std::span{digest}.first(20), words.begin(),
                           [](std::uint8_t byte) { return static_cast<std::uint8_t>(byte & 31U); });
    auto const npub = formats::bech32("npub");
    auto const fixed_text = codecs::encode(npub, digest);  // built before the windows
    std::size_t volatile sink = 0;
    bool volatile verdict = false;
    test::expect_no_allocation("bech32's buffer forms and sizes", [&] {
        sink = codecs::encoded_size(npub, digest);
        sink = codecs::max_decoded_size(formats::bech32, fixed_text.value().view());
        auto const written = codecs::encode(npub, digest, text);
        auto const back = codecs::decode(formats::bech32,
                                         std::string_view{text.data(), written.value()}, decoded);
        auto const words_written = codecs::encode(npub.words(), words, text);
        auto const words_back = codecs::decode(
            formats::bech32.words(), std::string_view{text.data(), words_written.value()}, decoded);
        verdict = written.has_value() && written.value() == 63 && back.has_value() &&
                  back.value() == 32 && words_written.has_value() && words_back.has_value() &&
                  std::ranges::equal(std::span{decoded}.first(words.size()), words);
    });
    BOOST_TEST(verdict);
    test::expect_no_allocation("bech32's refused buffer forms", [&] {
        verdict =
            codecs::encode(npub, digest, std::span{text}.first(62)).has_value() ||
            codecs::encode(formats::bech32, digest, text).has_value() ||
            codecs::decode(formats::bech32, std::string_view{"a12uel5m"}, decoded).has_value() ||
            codecs::decode(formats::bech32, std::string_view{"x1b4n0q5v"}, decoded).has_value() ||
            codecs::decode(formats::bech32, fixed_text.value().view(), std::span{decoded}.first(1))
                .has_value();
    });
    BOOST_TEST(!verdict);
    test::expect_no_allocation("bech32's fixed results, tokens and parts", [&] {
        auto const encoded = codecs::encode(npub, digest);
        auto const back = codecs::decode(npub, encoded.value());
        auto const into_array =
            codecs::decode<std::array<std::uint8_t, 32>>(npub, fixed_text.value().view());
        auto const into_bytes =
            codecs::decode<codecs::bytes<51>>(formats::bech32, fixed_text.value().view());
        auto const parts = codecs::decode<formats::bech32_t::parts_type>(formats::bech32,
                                                                         fixed_text.value().view());
        auto const through_fixed = codecs::encode(npub, digest, codecs::tokens::fixed<90>{});
        auto const fixed_back =
            codecs::decode(npub, fixed_text.value(), codecs::tokens::fixed<51>{});
        verdict = encoded.has_value() && back.has_value() && into_array.has_value() &&
                  into_bytes.has_value() && parts.has_value() &&
                  parts->human_readable_part.view() == "npub" && through_fixed.has_value() &&
                  fixed_back.has_value() && back.value().size() == 32;
    });
    BOOST_TEST(verdict);
    test::expect_no_allocation("bech32's secret fixed results", [&] {
        auto const from_key = codecs::encode(npub, key);
        auto const through_token = codecs::encode(npub, digest, codecs::tokens::secret);
        auto const into_secret =
            codecs::decode<webcpp::secure::secret<32>>(npub, fixed_text.value().view());
        auto const into_secret_bytes =
            codecs::decode<codecs::secret_bytes<51>>(npub, fixed_text.value().view());
        auto const secret_back = codecs::decode(npub, fixed_text.value(), codecs::tokens::secret);
        std::array<char, 63> secret_text{};
        auto const secret_buffer = codecs::encode(npub, key, std::span{secret_text});
        verdict = from_key.has_value() && through_token.has_value() && into_secret.has_value() &&
                  into_secret_bytes.has_value() && secret_back.has_value() &&
                  secret_buffer.has_value() && codecs::encoded_size(npub, key) == 63;
    });
    BOOST_TEST(verdict);
    static_cast<void>(sink);
}

/**
 bech32's streams over 1 MiB of random bytes allocate nothing (the spec's "Streams allocate
 nothing", on bech32): a text holds at most 50 bytes under "bc", so that the bytes are cut into
 texts of 50, each encoded by encoder(bech32("bc")) in random chunks, its text decoded by
 decoder(bech32("bc")) and by a secret decoder in random chunks, the streams reset between texts,
 drained into fixed spans and compared as they go.
*/
void check_bech32_mebibyte() {
    namespace formats = codecs::formats;
    constexpr std::size_t text_bytes = 50;
    std::vector<std::uint8_t> input(std::size_t{1024} * 1024);
    // A fixed seed, so that every lane and every run sees the same bytes.
    // NOLINTNEXTLINE(bugprone-random-generator-seed,cert-msc32-c,cert-msc51-cpp)
    std::mt19937_64 generator{20261127};
    std::ranges::generate(input, [&] { return static_cast<std::uint8_t>(generator()); });
    auto const format = formats::bech32("bc");
    std::vector<std::string> texts;  // made before the window
    for (std::size_t offset = 0; offset < input.size(); offset += text_bytes) {
        std::size_t const size = std::min(text_bytes, input.size() - offset);
        texts.push_back(codecs::encode(format, std::span{input}.subspan(offset, size)).value());
    }
    bool volatile verdict = false;
    test::expect_no_allocation("1 MiB of bech32 texts through its encoder and decoders", [&] {
        auto encoder = codecs::encoder(format);
        auto decoder = codecs::decoder(format);
        auto secret_decoder = codecs::decoder(format, codecs::secret_operation);
        bool streamed = true;
        for (std::size_t index = 0; index < texts.size() && streamed; ++index) {
            std::span<std::uint8_t const> const bytes = std::span{input}.subspan(
                index * text_bytes, std::min(text_bytes, input.size() - (index * text_bytes)));
            std::span<char const> const characters{texts[index].data(), texts[index].size()};
            encoder.reset();
            decoder.reset();
            secret_decoder.reset();
            streamed =
                test::stream_in_random_chunks<17>(encoder, bytes, characters, generator) &&
                test::stream_in_random_chunks<13>(decoder, characters, bytes, generator) &&
                test::stream_in_random_chunks<7>(secret_decoder, characters, bytes, generator);
        }
        verdict = streamed;
    });
    BOOST_TEST(verdict);
}

/**
 base58's buffer forms, fixed results, typed decodes into fixed types and secret fixed results
 allocate nothing, public and secret, its scratch in place (owner decision 25), in the window of
 each, as do its refusals past the bound.
*/
void check_base58_one_shot_forms() {
    namespace formats = codecs::formats;
    std::array<std::uint8_t, 32> const digest = test::digest_bytes();
    webcpp::secure::secret<32> key;
    std::ranges::copy(digest, key.writable().begin());
    std::array<std::uint8_t, 101> const past_bound{};
    std::array<char, 137> text{};
    std::array<std::uint8_t, 100> decoded{};
    auto const fixed_text = codecs::encode(formats::base58, digest);  // built before the windows
    std::string_view const fixed_view = fixed_text.value().view();
    std::size_t volatile sink = 0;
    bool volatile verdict = false;
    test::expect_no_allocation("base58's buffer forms and sizes", [&] {
        sink = codecs::encoded_size(formats::base58, digest);
        sink = codecs::max_decoded_size(formats::base58, fixed_view);
        auto const written = codecs::encode(formats::base58, digest, text);
        auto const back = codecs::decode(formats::base58,
                                         std::string_view{text.data(), written.value()}, decoded);
        verdict = written.has_value() && written.value() == fixed_view.size() && back.has_value() &&
                  back.value() == 32 && std::ranges::equal(std::span{decoded}.first(32), digest);
    });
    BOOST_TEST(verdict);
    test::expect_no_allocation("base58's refused buffer forms", [&] {
        verdict =
            codecs::encode(formats::base58, digest, std::span{text}.first(10)).has_value() ||
            codecs::encode(formats::base58, past_bound, text).has_value() ||
            codecs::decode(formats::base58, std::string_view{"2g0"}, decoded).has_value() ||
            codecs::decode(formats::base58, fixed_view, std::span{decoded}.first(1)).has_value();
    });
    BOOST_TEST(!verdict);
    test::expect_no_allocation("base58's fixed results and tokens", [&] {
        auto const encoded = codecs::encode(formats::base58, digest);
        auto const back = codecs::decode(formats::base58, encoded.value());
        auto const into_array =
            codecs::decode<std::array<std::uint8_t, 32>>(formats::base58, fixed_view);
        auto const into_bytes = codecs::decode<codecs::bytes<44>>(formats::base58, fixed_view);
        auto const into_key = codecs::decode<key_pair>(formats::base58, "2gb");
        auto const through_fixed =
            codecs::encode(formats::base58, digest, codecs::tokens::fixed<44>{});
        auto const fixed_back =
            codecs::decode(formats::base58, fixed_text.value(), codecs::tokens::fixed<44>{});
        verdict = encoded.has_value() && back.has_value() && into_array.has_value() &&
                  into_bytes.has_value() && into_key.has_value() && through_fixed.has_value() &&
                  fixed_back.has_value() && back.value().size() == 32;
    });
    BOOST_TEST(verdict);
    test::expect_no_allocation("base58's secret fixed results", [&] {
        auto const from_key = codecs::encode(formats::base58, key);
        auto const through_token = codecs::encode(formats::base58, digest, codecs::tokens::secret);
        auto const into_secret =
            codecs::decode<webcpp::secure::secret<32>>(formats::base58, fixed_view);
        auto const into_secret_bytes =
            codecs::decode<codecs::secret_bytes<44>>(formats::base58, fixed_view);
        auto const secret_back =
            codecs::decode(formats::base58, fixed_text.value(), codecs::tokens::secret);
        std::array<char, 44> secret_text{};
        auto const secret_buffer = codecs::encode(formats::base58, key, std::span{secret_text});
        verdict = from_key.has_value() && through_token.has_value() && into_secret.has_value() &&
                  into_secret_bytes.has_value() && secret_back.has_value() &&
                  secret_buffer.has_value() &&
                  codecs::encoded_size(formats::base58, key) == fixed_view.size();
    });
    BOOST_TEST(verdict);
    static_cast<void>(sink);
}

/**
 base58 through buffered in place allocates nothing: 64 KiB of random bytes, cut into inputs of
 100 bytes, each sent in random chunks to buffered(encoder(base58), capacity<100>) and its text to
 buffered(decoder(base58), capacity<137>), public and secret, the streams reset between inputs,
 drained into fixed spans and compared as they go.
*/
void check_base58_buffered() {
    namespace formats = codecs::formats;
    constexpr std::size_t piece_bytes = 100;
    std::vector<std::uint8_t> input(std::size_t{64} * 1024);
    // A fixed seed, so that every lane and every run sees the same bytes.
    // NOLINTNEXTLINE(bugprone-random-generator-seed,cert-msc32-c,cert-msc51-cpp)
    std::mt19937_64 generator{20261127};
    std::ranges::generate(input, [&] { return static_cast<std::uint8_t>(generator()); });
    std::vector<std::string> texts;  // made before the window
    for (std::size_t offset = 0; offset < input.size(); offset += piece_bytes) {
        std::size_t const size = std::min(piece_bytes, input.size() - offset);
        texts.push_back(
            codecs::encode(formats::base58, std::span{input}.subspan(offset, size)).value());
    }
    bool volatile verdict = false;
    test::expect_no_allocation("64 KiB of base58 texts through buffered in place", [&] {
        auto encoder = codecs::buffered(codecs::encoder(formats::base58), codecs::capacity<100>);
        auto decoder = codecs::buffered(codecs::decoder(formats::base58), codecs::capacity<137>);
        auto secret_encoder = codecs::buffered(
            codecs::encoder(formats::base58, codecs::secret_operation), codecs::capacity<100>);
        auto secret_decoder = codecs::buffered(
            codecs::decoder(formats::base58, codecs::secret_operation), codecs::capacity<137>);
        bool streamed = true;
        for (std::size_t index = 0; index < texts.size() && streamed; ++index) {
            std::span<std::uint8_t const> const bytes = std::span{input}.subspan(
                index * piece_bytes, std::min(piece_bytes, input.size() - (index * piece_bytes)));
            std::span<char const> const characters{texts[index].data(), texts[index].size()};
            encoder.reset();
            decoder.reset();
            secret_encoder.reset();
            secret_decoder.reset();
            streamed =
                test::stream_in_random_chunks<17>(encoder, bytes, characters, generator) &&
                test::stream_in_random_chunks<13>(decoder, characters, bytes, generator) &&
                test::stream_in_random_chunks<11>(secret_encoder, bytes, characters, generator) &&
                test::stream_in_random_chunks<7>(secret_decoder, characters, bytes, generator);
        }
        verdict = streamed;
    });
    BOOST_TEST(verdict);
}

/**
 The armor's buffer forms, fixed results, typed decodes into fixed types and secret fixed results
 allocate nothing, in the window of each, its refusals included.
*/
void check_armor_one_shot_forms() {
    namespace formats = codecs::formats;
    std::array<std::uint8_t, 32> const digest = test::digest_bytes();
    webcpp::secure::secret<32> const key;
    auto const label = formats::armor("PUBLIC KEY");
    auto const fixed_text = codecs::encode(label, digest);  // built before the windows
    std::array<char, 160> text{};
    std::array<std::uint8_t, 40> decoded{};
    std::size_t volatile sink = 0;
    bool volatile verdict = false;
    test::expect_no_allocation("the armor's buffer forms and sizes", [&] {
        sink = codecs::encoded_size(label, digest);
        sink = codecs::max_decoded_size(formats::armor, fixed_text.value().view());
        auto const written = codecs::encode(label, digest, text);
        auto const back =
            codecs::decode(formats::armor, std::string_view{text.data(), written.value()}, decoded);
        verdict = written.has_value() && written.value() == 97 && back.has_value() &&
                  back.value() == 32 && std::ranges::equal(std::span{decoded}.first(32), digest);
    });
    BOOST_TEST(verdict);
    test::expect_no_allocation("the armor's refused buffer forms", [&] {
        verdict =
            codecs::encode(label, digest, std::span{text}.first(96)).has_value() ||
            codecs::encode(formats::armor, digest, text).has_value() ||
            codecs::decode(label, std::string_view{"-----BEGIN A-----\n"}, decoded).has_value() ||
            codecs::decode(formats::armor("A"), fixed_text.value().view(), decoded).has_value() ||
            codecs::decode(label, fixed_text.value().view(), std::span{decoded}.first(31))
                .has_value();
    });
    BOOST_TEST(!verdict);
    test::expect_no_allocation("the armor's fixed results and tokens", [&] {
        auto const encoded = codecs::encode(label, digest);
        auto const back = codecs::decode(formats::armor, encoded.value());
        auto const into_array =
            codecs::decode<std::array<std::uint8_t, 32>>(label, fixed_text.value().view());
        auto const through_fixed = codecs::encode(label, digest, codecs::tokens::fixed<97>{});
        verdict = encoded.has_value() && back.has_value() && into_array.has_value() &&
                  through_fixed.has_value() && back.value().size() == 32;
    });
    BOOST_TEST(verdict);
    test::expect_no_allocation("the armor's secret fixed results", [&] {
        auto const from_key = codecs::encode(label, key);
        auto const into_secret =
            codecs::decode<webcpp::secure::secret<32>>(formats::armor, fixed_text.value().view());
        auto const secret_back = codecs::decode(label, fixed_text.value(), codecs::tokens::secret);
        verdict = from_key.has_value() && into_secret.has_value() && secret_back.has_value();
    });
    BOOST_TEST(verdict);
    static_cast<void>(sink);
}

/**
 The armor's streams of 1 MiB allocate nothing (the spec's "Streams allocate nothing", on the
 armor): random bytes in random chunks through encoder(armor("PUBLIC KEY")) piped into
 decoder(armor), drained into a fixed span and compared as it goes; the armor of the bytes decoded
 by a secret decoder likewise, and encoded by a secret encoder.
*/
void check_armor_mebibyte() {
    namespace formats = codecs::formats;
    std::vector<std::uint8_t> input(std::size_t{1024} * 1024);
    // A fixed seed, so that every lane and every run sees the same bytes.
    // NOLINTNEXTLINE(bugprone-random-generator-seed,cert-msc32-c,cert-msc51-cpp)
    std::mt19937_64 generator{20261129};
    std::ranges::generate(input, [&] { return static_cast<std::uint8_t>(generator()); });
    auto const label = formats::armor("PUBLIC KEY");
    std::string const text = codecs::encode(label, input).value();
    bool volatile verdict = false;
    test::expect_no_allocation("1 MiB through pipe(encoder(armor), decoder(armor))", [&] {
        auto piped = codecs::pipe(codecs::encoder(label), codecs::decoder(formats::armor));
        verdict =
            test::stream_in_random_chunks<777>(piped, std::span<std::uint8_t const>{input},
                                               std::span<std::uint8_t const>{input}, generator);
    });
    BOOST_TEST(verdict);
    test::expect_no_allocation("1 MiB of armor through a secret decoder(armor)", [&] {
        auto decoder = codecs::decoder(formats::armor, codecs::secret_operation);
        verdict = test::stream_in_random_chunks<555>(
            decoder, test::characters_of(text), std::span<std::uint8_t const>{input}, generator);
    });
    BOOST_TEST(verdict);
    test::expect_no_allocation("1 MiB through a secret encoder(armor)", [&] {
        auto encoder = codecs::encoder(label, codecs::secret_operation);
        verdict = test::stream_in_random_chunks<333>(encoder, std::span<std::uint8_t const>{input},
                                                     test::characters_of(text), generator);
    });
    BOOST_TEST(verdict);
}

}  // namespace

int main() {
    std::printf("c_allocations_counted=%d\n", test::c_allocations_counted ? 1 : 0);
    test::control_counts_every_form();
    check_buffer_forms();
    check_fixed_results();
    check_fixed_tokens();
    check_secret_results();
    check_secret_operations();
    check_assign_to_scratch();
    check_over();
    check_over_value_decode_bound();
    check_transformers();
    check_pipe_and_drain();
    check_format_transformers();
    check_each_and_buffered();
    check_secret_streams();
    check_pipe_of_packets_into_each();
    check_saturating_refusals();
    check_hex_one_shot_forms();
    check_hex_streams();
    check_base64_one_shot_forms();
    check_base64_mebibyte();
    check_base64_streams();
    check_base32_one_shot_forms();
    check_base32_mebibyte();
    check_base32_streams();
    check_zbase32();
    check_bech32_one_shot_forms();
    check_bech32_mebibyte();
    check_base58_one_shot_forms();
    check_base58_buffered();
    check_armor_one_shot_forms();
    check_armor_mebibyte();
    return boost::report_errors();
}
