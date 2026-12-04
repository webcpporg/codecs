// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// Every public header of codecs, then a bare <windows.h> (no NOMINMAX, no WIN32_LEAN_AND_MEAN),
// and the formats used after them, their templates instantiated there: codecs' headers define
// no macro <windows.h> reads and leave none set. codecs includes no <windows.h> itself, so the
// program's include defines min and max for the rest of it, and the program calls max in
// parentheses. Only the MSVC lanes give the test its teeth; elsewhere than Windows the program is
// the headers and the uses alone.

#include <webcpp/codecs.hpp>
#include <webcpp/codecs/armor.hpp>
#include <webcpp/codecs/base32.hpp>
#include <webcpp/codecs/base58.hpp>
#include <webcpp/codecs/base64.hpp>
#include <webcpp/codecs/bech32.hpp>
#include <webcpp/codecs/config.hpp>
#include <webcpp/codecs/hex.hpp>
#include <webcpp/codecs/percent.hpp>
#include <webcpp/codecs/zbase32.hpp>

// codecs defines neither macro: it includes no <windows.h>.
#if defined(_WIN32) && (defined(NOMINMAX) || defined(WIN32_LEAN_AND_MEAN))
#error "webcpp's headers defined NOMINMAX or WIN32_LEAN_AND_MEAN"
#endif

#ifdef _WIN32
#include <windows.h>
#endif

#include <boost/core/lightweight_test.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <span>
#include <string_view>

int main() {
    namespace codecs = webcpp::codecs;
    namespace formats = webcpp::codecs::formats;
    std::array<std::uint8_t, 3> const bytes{0x01, 0xab, 0xff};
    auto const hex = codecs::encode(formats::hex, bytes);
    BOOST_TEST(hex.value().view() == "01abff");
    auto const base64 = codecs::encode(formats::base64, bytes);
    BOOST_TEST(base64.value().view() == "Aav/");
    auto const base32 = codecs::encode(formats::base32, bytes);
    BOOST_TEST(base32.value().view() == "AGV76===");
    auto const zbase32 = codecs::encode(formats::zbase32, bytes);
    BOOST_TEST(zbase32.value().view() == "ygi96");
    auto const base58 = codecs::encode(formats::base58, bytes);
    auto const back = codecs::decode(formats::base58, base58.value());
    BOOST_TEST(back.has_value() && back->size() == 3);
    BOOST_TEST(codecs::encode(formats::bech32("a"), bytes).has_value());
    BOOST_TEST(codecs::encode(formats::armor("X"), bytes).has_value());
    BOOST_TEST(codecs::encode(formats::percent, std::string_view{"a b"}).value() == "a%20b");
    std::array<std::uint8_t, 2> const items{1, 2};
    auto stream = codecs::buffered(codecs::encoder(formats::base58));
    BOOST_TEST(stream.send(items).has_value());
    BOOST_TEST(stream.flush().has_value());
    BOOST_TEST_EQ(codecs::encoded_size(formats::bech32, bytes), 0U);
    BOOST_TEST_EQ((std::max)(1, 2), 2);
    // NOLINTNEXTLINE(readability-redundant-parentheses): they keep the max macro from expanding
    constexpr std::size_t size_maximum = (std::numeric_limits<std::size_t>::max)();
    BOOST_TEST_EQ(codecs::codec<formats::hex_t>::max_encoded_size(size_maximum), size_maximum);
    return boost::report_errors();
}
