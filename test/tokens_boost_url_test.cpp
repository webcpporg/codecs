// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// Boost.URL's three string tokens, as given, in both directions (D8): `return_string`,
// `append_to` and `assign_to` of a `std::string`. The bytes of a decode arrive as a `std::string`,
// Boost.URL's model for every result. A text that does not decode leaves the string unchanged.
// The spec's scenario "Boost.URL's token", on hex. This program links Boost.URL's compiled
// library, as percent's does.

#include "support/letters.hpp"

#include <webcpp/codecs.hpp>
#include <webcpp/codecs/hex.hpp>

#include <boost/core/lightweight_test.hpp>
#include <boost/url/grammar/string_token.hpp>

#include <array>
#include <cstdint>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <vector>

namespace {

namespace codecs = webcpp::codecs;
namespace test = webcpp::codecs::test;
namespace url_token = boost::urls::string_token;

using append_token_type = decltype(url_token::append_to(std::declval<std::string&>()));
using assign_token_type = decltype(url_token::assign_to(std::declval<std::string&>()));

static_assert(codecs::detail::text_token<url_token::return_string>);
static_assert(codecs::detail::text_token<append_token_type>);
static_assert(codecs::detail::byte_token<assign_token_type>);

constexpr std::array<std::uint8_t, 2> two_bytes{0x01, 0xff};

void encode_with_boost_url_tokens() {
    auto const returned = codecs::encode(test::letters, two_bytes, url_token::return_string{});
    static_assert(std::is_same_v<decltype(returned), codecs::result<std::string> const>);
    BOOST_TEST(returned.has_value());
    BOOST_TEST(returned.value() == "abpp");
    std::string appended = "kept";
    auto const appended_result =
        codecs::encode(test::letters, two_bytes, url_token::append_to(appended));
    static_assert(std::is_same_v<decltype(appended_result), codecs::result<std::string&> const>);
    BOOST_TEST(appended_result.has_value());
    BOOST_TEST_EQ(&appended_result.value(), &appended);
    BOOST_TEST(appended == "keptabpp");
    std::string assigned = "kept";
    BOOST_TEST(codecs::encode(test::letters, std::vector<std::uint8_t>{0x01, 0xff},
                              url_token::assign_to(assigned))
                   .has_value());
    BOOST_TEST(assigned == "abpp");
}

void decode_with_boost_url_tokens() {
    // The bytes are a std::string, as Boost.URL gives every result.
    auto const returned = codecs::decode(test::letters, "abpp", url_token::return_string{});
    static_assert(std::is_same_v<decltype(returned), codecs::result<std::string> const>);
    BOOST_TEST(returned.has_value());
    BOOST_TEST_EQ(returned.value().size(), 2U);
    BOOST_TEST_EQ(static_cast<unsigned char>(returned.value()[0]), 0x01U);
    BOOST_TEST_EQ(static_cast<unsigned char>(returned.value()[1]), 0xffU);
    std::string appended = "kept";
    BOOST_TEST(codecs::decode(test::letters, std::string{"abpp"}, url_token::append_to(appended))
                   .has_value());
    BOOST_TEST_EQ(appended.size(), 6U);
    BOOST_TEST(appended.starts_with("kept"));
    BOOST_TEST_EQ(static_cast<unsigned char>(appended[5]), 0xffU);
    std::string assigned = "kept, replaced";
    BOOST_TEST(codecs::decode(test::letters, "abpp", url_token::assign_to(assigned)).has_value());
    BOOST_TEST_EQ(assigned.size(), 2U);
    BOOST_TEST_EQ(static_cast<unsigned char>(assigned[0]), 0x01U);
}

void an_invalid_decode_leaves_the_string() {
    std::string appended = "kept";
    auto const foreign = codecs::decode(test::letters, "abq", url_token::append_to(appended));
    BOOST_TEST(!foreign.has_value());
    BOOST_TEST(foreign.error() == codecs::error::invalid_character);
    BOOST_TEST(appended == "kept");
    std::string assigned = "kept";
    auto const odd = codecs::decode(test::letters, "abp", url_token::assign_to(assigned));
    BOOST_TEST(odd.error() == codecs::error::invalid_length);
    BOOST_TEST(assigned == "kept");
}

/**
 The spec's scenario "Boost.URL's token": hex appended to a string through
 boost::urls::string_token::append_to, and the same call with an invalid decode leaves the string
 unchanged.
*/
void hex_through_boost_url_tokens() {
    namespace formats = webcpp::codecs::formats;
    std::array<std::uint8_t, 4> const bytes{0xde, 0xad, 0xbe, 0xef};
    std::string text = "kept:";
    auto const appended = codecs::encode(formats::hex, bytes, url_token::append_to(text));
    BOOST_TEST(appended.has_value());
    BOOST_TEST(text == "kept:deadbeef");
    auto const upper = codecs::encode(formats::hex(formats::letter_case::upper), bytes,
                                      url_token::return_string{});
    BOOST_TEST(upper.has_value() && upper.value() == "DEADBEEF");
    std::string decoded = "kept";
    auto const refused = codecs::decode(formats::hex, "deadbeeg", url_token::append_to(decoded));
    BOOST_TEST(!refused.has_value() && refused.error() == codecs::error::invalid_character);
    BOOST_TEST(decoded == "kept");
    auto const odd = codecs::decode(formats::hex, "deadbee", url_token::assign_to(decoded));
    BOOST_TEST(!odd.has_value() && odd.error() == codecs::error::invalid_length);
    BOOST_TEST(decoded == "kept");
    BOOST_TEST(codecs::decode(formats::hex, "DeadBeef", url_token::append_to(decoded)).has_value());
    BOOST_TEST_EQ(decoded.size(), 8U);
    BOOST_TEST_EQ(static_cast<unsigned char>(decoded[4]), 0xdeU);
    BOOST_TEST_EQ(static_cast<unsigned char>(decoded[7]), 0xefU);
}

}  // namespace

int main() {
    hex_through_boost_url_tokens();
    encode_with_boost_url_tokens();
    decode_with_boost_url_tokens();
    an_invalid_decode_leaves_the_string();
    return boost::report_errors();
}
