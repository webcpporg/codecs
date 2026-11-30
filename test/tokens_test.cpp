// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The token forms of encode and decode (D8): each tag of codecs::tokens in both directions, the
// contract of a token of the test's own (every check before prepare, one prepare with the exact
// size, one result), a token's capacity, and a value codec through a token.

#include "support/be16.hpp"
#include "support/letters.hpp"
#include "support/saturating.hpp"
#include "support/shrinking.hpp"

#include <webcpp/codecs.hpp>
#include <webcpp/codecs/base64.hpp>

#include <boost/core/lightweight_test.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <memory_resource>
#include <span>
#include <string>
#include <string_view>
#include <type_traits>
#include <vector>

namespace {

namespace codecs = webcpp::codecs;
namespace test = webcpp::codecs::test;
namespace tokens = webcpp::codecs::tokens;

/** A text token of the test's own that counts how it is used. */
struct counting_token {
    /** What the token gives. */
    using result_type = std::string;

    /** Makes room for `size` characters, and counts. */
    char* prepare(std::size_t size) {
        ++prepare_calls;
        prepared_size = size;
        storage.assign(size, '\0');
        return storage.data();
    }

    /** What was written, and counts. */
    result_type result() {
        ++result_calls;
        return storage;
    }

    /** The calls of `prepare`. */
    int prepare_calls = 0;
    /** The calls of `result`. */
    int result_calls = 0;
    /** The size `prepare` was asked for. */
    std::size_t prepared_size = 0;
    /** The characters. */
    std::string storage;
};

/** A token that states its capacity: 54 elements. */
struct capped_token : counting_token {
    /** The most elements. */
    static constexpr std::size_t capacity = 54;
};

/** A byte token whose `prepare` gives a pointer to `std::uint8_t`. */
struct byte_vector_token {
    /** What the token gives. */
    using result_type = std::vector<std::uint8_t>;

    /** Makes room for `size` bytes. */
    std::uint8_t* prepare(std::size_t size) {
        ++prepare_calls;
        storage.assign(size, 0);
        return storage.data();
    }

    /** The bytes. */
    [[nodiscard]] result_type result() const { return storage; }

    /** The calls of `prepare`. */
    int prepare_calls = 0;
    /** The bytes. */
    std::vector<std::uint8_t> storage;
};

/** A byte token whose `prepare` gives a pointer to `std::byte`. */
struct std_byte_token {
    /** What the token gives. */
    using result_type = std::vector<std::byte>;

    /** Makes room for `size` bytes. */
    std::byte* prepare(std::size_t size) {
        storage.assign(size, std::byte{0});
        return storage.data();
    }

    /** The bytes. */
    [[nodiscard]] result_type result() const { return storage; }

    /** The bytes. */
    std::vector<std::byte> storage;
};

static_assert(codecs::detail::text_token<counting_token>);
static_assert(codecs::detail::byte_token<counting_token>);
static_assert(codecs::detail::byte_token<byte_vector_token>);
static_assert(!codecs::detail::text_token<byte_vector_token>);
static_assert(codecs::detail::byte_token<std_byte_token>);
static_assert(!codecs::detail::byte_token<std::string>);
static_assert(!codecs::detail::byte_token<std::span<char>>);

// A capacity is a constant; a data member of that name is none.
struct member_capacity_token : counting_token {
    /** Not a constant: a member of each object. */
    std::size_t capacity = 3;
};

static_assert(codecs::detail::has_token_capacity<capped_token>);
static_assert(codecs::detail::has_token_capacity<codecs::tokens::fixed<4>>);
static_assert(!codecs::detail::has_token_capacity<member_capacity_token>);
static_assert(!codecs::detail::has_token_capacity<counting_token>);

constexpr std::array<std::uint8_t, 2> two_bytes{0x01, 0xff};

/** The characters of a string as bytes. */
std::vector<std::uint8_t> bytes_of(std::string_view characters) {
    return {characters.begin(), characters.end()};
}

void return_string_both_ways() {
    auto const encoded = codecs::encode(test::letters, two_bytes, tokens::return_string);
    static_assert(std::is_same_v<decltype(encoded), codecs::result<std::string> const>);
    BOOST_TEST(encoded.has_value());
    BOOST_TEST(encoded.value() == "abpp");
    // The heap input too, and a string literal.
    BOOST_TEST(
        codecs::encode(test::letters, std::vector<std::uint8_t>{0x01, 0xff}, tokens::return_string)
            .value() == "abpp");
    BOOST_TEST(codecs::encode(test::letters, "ab", tokens::return_string).value() == "gbgc");
    auto const decoded = codecs::decode(test::letters, "abpp", tokens::return_string);
    static_assert(std::is_same_v<decltype(decoded), codecs::result<std::string> const>);
    BOOST_TEST(decoded.has_value());
    BOOST_TEST_EQ(decoded.value().size(), 2U);
    BOOST_TEST_EQ(static_cast<unsigned char>(decoded.value()[0]), 0x01U);
    BOOST_TEST_EQ(static_cast<unsigned char>(decoded.value()[1]), 0xffU);
}

void append_to_a_string() {
    std::string kept = "kept";
    auto const encoded = codecs::encode(test::letters, two_bytes, tokens::append_to(kept));
    static_assert(std::is_same_v<decltype(encoded), codecs::result<std::string&> const>);
    BOOST_TEST(encoded.has_value());
    BOOST_TEST_EQ(&encoded.value(), &kept);
    BOOST_TEST(kept == "keptabpp");
    // A second append goes after the first.
    BOOST_TEST(codecs::encode(test::letters, two_bytes, tokens::append_to(kept)).has_value());
    BOOST_TEST(kept == "keptabppabpp");
    std::string decoded_kept = "kept";
    auto const decoded =
        codecs::decode(test::letters, std::string{"abpp"}, tokens::append_to(decoded_kept));
    BOOST_TEST(decoded.has_value());
    BOOST_TEST_EQ(&decoded.value(), &decoded_kept);
    BOOST_TEST_EQ(decoded_kept.size(), 6U);
    BOOST_TEST(decoded_kept.starts_with("kept"));
    BOOST_TEST_EQ(static_cast<unsigned char>(decoded_kept[5]), 0xffU);
}

void append_to_a_vector_on_decode() {
    std::vector<std::uint8_t> kept{9};
    auto const decoded = codecs::decode(test::letters, "abpp", tokens::append_to(kept));
    static_assert(
        std::is_same_v<decltype(decoded), codecs::result<std::vector<std::uint8_t>&> const>);
    BOOST_TEST(decoded.has_value());
    BOOST_TEST_EQ(&decoded.value(), &kept);
    BOOST_TEST((kept == std::vector<std::uint8_t>{9, 0x01, 0xff}));
}

void assign_to_replaces() {
    std::string text_target = "kept, and longer than what replaces it";
    auto const encoded = codecs::encode(test::letters, two_bytes, tokens::assign_to(text_target));
    BOOST_TEST(encoded.has_value());
    BOOST_TEST_EQ(&encoded.value(), &text_target);
    BOOST_TEST(text_target == "abpp");
    std::string decoded_target = "kept";
    BOOST_TEST(
        codecs::decode(test::letters, "abpp", tokens::assign_to(decoded_target)).has_value());
    BOOST_TEST(bytes_of(decoded_target) == (std::vector<std::uint8_t>{0x01, 0xff}));
    std::vector<std::uint8_t> vector_target{7, 7, 7, 7};
    auto const decoded = codecs::decode(test::letters, "abpp", tokens::assign_to(vector_target));
    BOOST_TEST(decoded.has_value());
    BOOST_TEST_EQ(&decoded.value(), &vector_target);
    BOOST_TEST((vector_target == std::vector<std::uint8_t>{0x01, 0xff}));
    // An empty result empties the target.
    BOOST_TEST(codecs::decode(test::letters, "", tokens::assign_to(vector_target)).has_value());
    BOOST_TEST(vector_target.empty());
}

void fixed_gives_fixed_results() {
    auto const encoded = codecs::encode(test::letters, two_bytes, tokens::fixed<8>{});
    static_assert(std::is_same_v<decltype(encoded), codecs::result<codecs::text<8>> const>);
    BOOST_TEST(encoded.has_value());
    BOOST_TEST_EQ(encoded.value().size(), 4U);
    BOOST_TEST(encoded.value().view() == "abpp");
    auto const exact = codecs::encode(test::letters, two_bytes, tokens::fixed<4>{});
    BOOST_TEST(exact.has_value());
    auto const decoded = codecs::decode(test::letters, "abpp", tokens::fixed<8>{});
    static_assert(std::is_same_v<decltype(decoded), codecs::result<codecs::bytes<8>> const>);
    BOOST_TEST(decoded.has_value());
    BOOST_TEST_EQ(decoded.value().size(), 2U);
    BOOST_TEST_EQ(decoded.value().data()[0], 0x01);
    BOOST_TEST_EQ(decoded.value().data()[1], 0xff);
    BOOST_TEST_EQ(decoded.value().data()[2], 0x00);
    // Too small: refused, whatever the input's size is known to be.
    auto const too_small = codecs::encode(test::letters, two_bytes, tokens::fixed<3>{});
    BOOST_TEST(!too_small.has_value());
    BOOST_TEST(too_small.error() == codecs::error::output_too_small);
    auto const decoded_too_small = codecs::decode(test::letters, "abpp", tokens::fixed<1>{});
    BOOST_TEST(decoded_too_small.error() == codecs::error::output_too_small);
    // The data error comes before the capacity.
    BOOST_TEST(codecs::decode(test::letters, "abpq", tokens::fixed<1>{}).error() ==
               codecs::error::invalid_character);
    // The empty input.
    constexpr std::array<std::uint8_t, 0> no_bytes{};
    auto const empty = codecs::encode(test::letters, no_bytes, tokens::fixed<0>{});
    BOOST_TEST(empty.has_value());
    std::string_view const empty_view = empty.value().view();
    BOOST_TEST(empty_view.empty());
}

void automatic_is_the_default() {
    auto const defaulted = codecs::encode(test::letters, two_bytes);
    auto const tagged = codecs::encode(test::letters, two_bytes, tokens::automatic{});
    static_assert(std::is_same_v<decltype(defaulted), decltype(tagged)>);
    BOOST_TEST(defaulted.value() == tagged.value());
    auto const defaulted_decode = codecs::decode(test::letters, std::string{"abpp"});
    auto const tagged_decode =
        codecs::decode(test::letters, std::string{"abpp"}, tokens::automatic{});
    static_assert(std::is_same_v<decltype(defaulted_decode), decltype(tagged_decode)>);
    BOOST_TEST(defaulted_decode.value() == tagged_decode.value());
}

void a_failed_decode_leaves_the_token_untouched() {
    std::string kept = "kept";
    auto const foreign = codecs::decode(test::letters, "abq", tokens::append_to(kept));
    BOOST_TEST(!foreign.has_value());
    BOOST_TEST(foreign.error() == codecs::error::invalid_character);
    BOOST_TEST(kept == "kept");
    auto const odd = codecs::decode(test::letters, "abp", tokens::assign_to(kept));
    BOOST_TEST(odd.error() == codecs::error::invalid_length);
    BOOST_TEST(kept == "kept");
    counting_token counting;
    auto const refused = codecs::decode(test::letters, "abq", counting);
    BOOST_TEST(!refused.has_value());
    BOOST_TEST(refused.error() == codecs::error::invalid_character);
    BOOST_TEST_EQ(counting.prepare_calls, 0);
    BOOST_TEST_EQ(counting.result_calls, 0);
    // A text whose bound saturates is refused before it is read.
    std::string const long_text(test::saturating_t::most_characters + 1, 'a');
    auto const too_long = codecs::decode(test::saturating, long_text, counting);
    BOOST_TEST(too_long.error() == codecs::error::input_too_long);
    BOOST_TEST_EQ(counting.prepare_calls, 0);
    // The same for an encode.
    auto const long_input = std::vector<std::uint8_t>(test::saturating_t::most_bytes + 1);
    auto const encode_too_long = codecs::encode(test::saturating, long_input, counting);
    BOOST_TEST(encode_too_long.error() == codecs::error::input_too_long);
    BOOST_TEST_EQ(counting.prepare_calls, 0);
    BOOST_TEST_EQ(counting.result_calls, 0);
}

void a_token_is_used_once_with_the_exact_size() {
    counting_token decoding;
    auto const decoded = codecs::decode(test::letters, "abpp", decoding);
    static_assert(std::is_same_v<decltype(decoded), codecs::result<std::string> const>);
    BOOST_TEST(decoded.has_value());
    BOOST_TEST_EQ(decoding.prepare_calls, 1);
    BOOST_TEST_EQ(decoding.result_calls, 1);
    BOOST_TEST_EQ(decoding.prepared_size, 2U);
    counting_token encoding;
    auto const encoded = codecs::encode(test::letters, two_bytes, encoding);
    BOOST_TEST(encoded.has_value());
    BOOST_TEST_EQ(encoding.prepare_calls, 1);
    BOOST_TEST_EQ(encoding.result_calls, 1);
    BOOST_TEST_EQ(encoding.prepared_size, 4U);
    BOOST_TEST(encoded.value() == "abpp");
    // An empty input still calls prepare once, with 0.
    counting_token empty;
    BOOST_TEST(codecs::decode(test::letters, "", empty).has_value());
    BOOST_TEST_EQ(empty.prepare_calls, 1);
    BOOST_TEST_EQ(empty.prepared_size, 0U);
    BOOST_TEST_EQ(empty.result_calls, 1);
    // A token passed as an rvalue is used as given.
    BOOST_TEST(codecs::encode(test::letters, two_bytes, counting_token{}).value() == "abpp");
}

void a_capacity_is_compared_before_prepare() {
    // The spec's scenario on letters: 40 bytes are 80 characters, past a capacity of 54.
    capped_token capped;
    std::vector<std::uint8_t> const forty(40);
    auto const too_small = codecs::encode(test::letters, forty, capped);
    BOOST_TEST(!too_small.has_value());
    BOOST_TEST(too_small.error() == codecs::error::output_too_small);
    BOOST_TEST_EQ(capped.prepare_calls, 0);
    BOOST_TEST_EQ(capped.result_calls, 0);
    // The same over a static size, which the spec's scenario names: 54 is short of 80.
    capped_token capped_static;
    auto const static_too_small =
        codecs::encode(test::letters, std::array<std::uint8_t, 40>{}, capped_static);
    BOOST_TEST(static_too_small.error() == codecs::error::output_too_small);
    BOOST_TEST_EQ(capped_static.prepare_calls, 0);
    auto const fixed_too_small =
        codecs::encode(test::letters, std::array<std::uint8_t, 40>{}, tokens::fixed<54>{});
    BOOST_TEST(!fixed_too_small.has_value());
    BOOST_TEST(fixed_too_small.error() == codecs::error::output_too_small);
    auto const fixed_heap_too_small = codecs::encode(test::letters, forty, tokens::fixed<54>{});
    BOOST_TEST(fixed_heap_too_small.error() == codecs::error::output_too_small);
    // The spec's scenario on base64: 40 bytes are 56 characters with the padding, past a capacity
    // of 54, and no prepare is called; 39 bytes are 52, which fit.
    namespace formats = webcpp::codecs::formats;
    capped_token base64_capped;
    auto const base64_too_small =
        codecs::encode(formats::base64, std::array<std::uint8_t, 40>{}, base64_capped);
    BOOST_TEST(!base64_too_small.has_value());
    BOOST_TEST(base64_too_small.error() == codecs::error::output_too_small);
    BOOST_TEST_EQ(base64_capped.prepare_calls, 0);
    BOOST_TEST_EQ(base64_capped.result_calls, 0);
    auto const base64_fixed_too_small =
        codecs::encode(formats::base64, std::array<std::uint8_t, 40>{}, tokens::fixed<54>{});
    BOOST_TEST(!base64_fixed_too_small.has_value());
    BOOST_TEST(base64_fixed_too_small.error() == codecs::error::output_too_small);
    auto const base64_heap_too_small = codecs::encode(formats::base64, forty, tokens::fixed<54>{});
    BOOST_TEST(base64_heap_too_small.error() == codecs::error::output_too_small);
    auto const base64_fits =
        codecs::encode(formats::base64, std::vector<std::uint8_t>(39), base64_capped);
    BOOST_TEST(base64_fits.has_value());
    BOOST_TEST_EQ(base64_capped.prepare_calls, 1);
    BOOST_TEST_EQ(base64_capped.prepared_size, 52U);
    // A data member called capacity is no capacity: the token is used and not compared.
    member_capacity_token member_token;
    BOOST_TEST(codecs::encode(test::letters, forty, member_token).has_value());
    // 27 bytes are 54 characters: they fit exactly.
    std::vector<std::uint8_t> const twenty_seven(27);
    auto const exact = codecs::encode(test::letters, twenty_seven, capped);
    BOOST_TEST(exact.has_value());
    BOOST_TEST_EQ(capped.prepare_calls, 1);
    BOOST_TEST_EQ(capped.prepared_size, 54U);
    // A decode of 120 characters is 60 bytes: past 54.
    capped_token decoding;
    std::string const hundred_twenty(120, 'a');
    auto const decoded_too_small = codecs::decode(test::letters, hundred_twenty, decoding);
    BOOST_TEST(decoded_too_small.error() == codecs::error::output_too_small);
    BOOST_TEST_EQ(decoding.prepare_calls, 0);
    // The data error comes before the capacity.
    std::string const foreign = hundred_twenty + "q";
    BOOST_TEST(codecs::decode(test::letters, foreign, decoding).error() ==
               codecs::error::invalid_character);
    BOOST_TEST_EQ(decoding.prepare_calls, 0);
}

void a_byte_token_receives_the_bytes() {
    byte_vector_token vector_token;
    auto const decoded = codecs::decode(test::letters, "abpp", vector_token);
    static_assert(
        std::is_same_v<decltype(decoded), codecs::result<std::vector<std::uint8_t>> const>);
    BOOST_TEST(decoded.has_value());
    BOOST_TEST((decoded.value() == std::vector<std::uint8_t>{0x01, 0xff}));
    BOOST_TEST_EQ(vector_token.prepare_calls, 1);
    std_byte_token byte_token;
    auto const as_bytes = codecs::decode(test::letters, "abpp", byte_token);
    BOOST_TEST(as_bytes.has_value());
    BOOST_TEST_EQ(static_cast<unsigned>(as_bytes.value()[0]), 0x01U);
    BOOST_TEST_EQ(static_cast<unsigned>(as_bytes.value()[1]), 0xffU);
}

void a_value_codec_goes_through_a_token() {
    auto const text_value = codecs::encode(test::be16, test::number{0x1234}, tokens::return_string);
    BOOST_TEST(text_value.has_value());
    BOOST_TEST(bytes_of(text_value.value()) == (std::vector<std::uint8_t>{0x12, 0x34}));
    auto const fixed_value = codecs::encode(test::be16, test::number{0x1234}, tokens::fixed<4>{});
    static_assert(std::is_same_v<decltype(fixed_value), codecs::result<codecs::bytes<4>> const>);
    BOOST_TEST(fixed_value.has_value());
    BOOST_TEST_EQ(fixed_value.value().size(), 2U);
    BOOST_TEST_EQ(fixed_value.value().data()[1], 0x34);
    auto const too_small = codecs::encode(test::be16, test::number{0x1234}, tokens::fixed<1>{});
    BOOST_TEST(too_small.error() == codecs::error::output_too_small);
    std::string appended = "kept";
    BOOST_TEST(codecs::encode(test::be16, test::hex_number{0xbeef}, tokens::append_to(appended))
                   .has_value());
    BOOST_TEST(appended == "keptbeef");
    auto const hex_fixed = codecs::encode(test::be16, test::hex_number{0xbeef}, tokens::fixed<4>{});
    static_assert(std::is_same_v<decltype(hex_fixed), codecs::result<codecs::text<4>> const>);
    BOOST_TEST(hex_fixed.value().view() == "beef");
    // A byte token takes a value codec of text, written through a char.
    byte_vector_token vector_token;
    BOOST_TEST(codecs::encode(test::be16, test::hex_number{0xbeef}, vector_token).has_value());
    BOOST_TEST_EQ(vector_token.storage.size(), 4U);
}

void a_typed_decode_uses_the_default_resource() {
    auto const decoded = codecs::decode<std::pmr::vector<std::uint8_t>>(test::letters, "abpp");
    static_assert(
        std::is_same_v<decltype(decoded), codecs::result<std::pmr::vector<std::uint8_t>> const>);
    BOOST_TEST(decoded.has_value());
    BOOST_TEST((decoded.value() == std::pmr::vector<std::uint8_t>{0x01, 0xff}));
    auto const& decoded_vector = decoded.value();
    BOOST_TEST(decoded_vector.get_allocator().resource() == std::pmr::get_default_resource());
    auto const text_decoded = codecs::decode<std::pmr::string>(test::letters, "abpp");
    BOOST_TEST(text_decoded.has_value());
    BOOST_TEST_EQ(text_decoded.value().size(), 2U);
}

void a_failure_after_prepare_puts_an_appending_token_back() {
    // The value codec writes its bytes and then fails: nothing of it stays in an appended string.
    std::string kept = "kept";
    auto const failed =
        codecs::encode(test::be16, test::failing_number{0x1234}, tokens::append_to(kept));
    BOOST_TEST(!failed.has_value());
    BOOST_TEST(failed.error() == codecs::error::checksum_mismatch);
    BOOST_TEST(kept == "kept");
    std::vector<std::uint8_t> bytes_kept{9};
    BOOST_TEST(!codecs::encode(test::be16, test::failing_number{1}, tokens::append_to(bytes_kept))
                    .has_value());
    BOOST_TEST_EQ(bytes_kept.size(), 1U);
    // A token of the program's own is left as prepare made it, which the page says.
    byte_vector_token foreign;
    BOOST_TEST(!codecs::encode(test::be16, test::failing_number{1}, foreign).has_value());
    BOOST_TEST_EQ(foreign.prepare_calls, 1);
    // No error: the result is the bytes.
    BOOST_TEST(codecs::encode(test::be16, test::number{0x1234}, tokens::append_to(bytes_kept))
                   .has_value());
    BOOST_TEST_EQ(bytes_kept.size(), 3U);
}

void a_failure_after_prepare_leaves_an_assigning_token_untouched() {
    // The value codec writes its bytes and then fails: assign_to converts into a scratch and
    // assigns only on success (the owner's ruling), so its target keeps what it held, whether the
    // bound is known at run time (a scratch of the target's allocator) or at compile time (a
    // scratch in place).
    std::vector<std::uint8_t> kept{9, 8, 7};
    auto const failed =
        codecs::encode(test::be16, test::failing_number{0x1234}, tokens::assign_to(kept));
    BOOST_TEST(failed.error() == codecs::error::checksum_mismatch);
    BOOST_TEST((kept == std::vector<std::uint8_t>{9, 8, 7}));
    auto const bounded_failed =
        codecs::encode(test::be16, test::bounded_failing_number{0x1234}, tokens::assign_to(kept));
    BOOST_TEST(bounded_failed.error() == codecs::error::checksum_mismatch);
    BOOST_TEST((kept == std::vector<std::uint8_t>{9, 8, 7}));
    std::string text_kept = "kept";
    BOOST_TEST(!codecs::encode(test::be16, test::failing_number{1}, tokens::assign_to(text_kept))
                    .has_value());
    BOOST_TEST(text_kept == "kept");
    // On success the target holds the result, by each path.
    BOOST_TEST(
        codecs::encode(test::be16, test::number{0x1234}, tokens::assign_to(kept)).has_value());
    BOOST_TEST((kept == std::vector<std::uint8_t>{0x12, 0x34}));
    BOOST_TEST(codecs::encode(test::be16, test::hex_number{0xbeef}, tokens::assign_to(text_kept))
                   .has_value());
    BOOST_TEST(text_kept == "beef");
    // A static bound larger than what the target holds, and smaller.
    std::string short_target = "k";
    BOOST_TEST(
        codecs::encode(test::letters, two_bytes, tokens::assign_to(short_target)).has_value());
    BOOST_TEST(short_target == "abpp");
    std::string long_target(100, 'k');
    BOOST_TEST(
        codecs::encode(test::letters, two_bytes, tokens::assign_to(long_target)).has_value());
    BOOST_TEST(long_target == "abpp");
    BOOST_TEST(
        codecs::decode(test::letters, codecs::text<4>{}, tokens::assign_to(kept)).has_value());
    BOOST_TEST(kept.empty());
}

void a_result_holds_what_the_format_wrote() {
    // shrinking asks for one element more than it writes: the tokens of codecs' hold the written
    // count, as the heap results do.
    std::vector<std::uint8_t> const held_bytes{0x01, 0xff};
    auto const returned = codecs::encode(test::shrinking, held_bytes, tokens::return_string);
    BOOST_TEST(returned.has_value());
    BOOST_TEST(returned.value() == "abpp");
    std::string kept = "kept";
    BOOST_TEST(codecs::encode(test::shrinking, held_bytes, tokens::append_to(kept)).has_value());
    BOOST_TEST(kept == "keptabpp");
    std::string assigned = "kept, replaced";
    BOOST_TEST(
        codecs::encode(test::shrinking, held_bytes, tokens::assign_to(assigned)).has_value());
    BOOST_TEST(assigned == "abpp");
    auto const fixed_text = codecs::encode(test::shrinking, held_bytes, tokens::fixed<8>{});
    BOOST_TEST_EQ(fixed_text.value().size(), 4U);
    auto const decoded = codecs::decode(test::shrinking, "abpp", tokens::return_string);
    BOOST_TEST_EQ(decoded.value().size(), 2U);
    std::vector<std::uint8_t> appended{9};
    BOOST_TEST(codecs::decode(test::shrinking, "abpp", tokens::append_to(appended)).has_value());
    BOOST_TEST_EQ(appended.size(), 3U);
    auto const fixed_bytes = codecs::decode(test::shrinking, "abpp", tokens::fixed<8>{});
    BOOST_TEST_EQ(fixed_bytes.value().size(), 2U);
}

}  // namespace

int main() {
    return_string_both_ways();
    append_to_a_string();
    append_to_a_vector_on_decode();
    assign_to_replaces();
    fixed_gives_fixed_results();
    automatic_is_the_default();
    a_failed_decode_leaves_the_token_untouched();
    a_token_is_used_once_with_the_exact_size();
    a_capacity_is_compared_before_prepare();
    a_byte_token_receives_the_bytes();
    a_value_codec_goes_through_a_token();
    a_typed_decode_uses_the_default_resource();
    a_failure_after_prepare_puts_an_appending_token_back();
    a_failure_after_prepare_leaves_an_assigning_token_untouched();
    a_result_holds_what_the_format_wrote();
    return boost::report_errors();
}
