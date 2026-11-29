// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// What the tests of percent compare it with, once for both of them: Boost.URL's own functions
// (the oracle of the spec's "Boost.URL as the oracle"), with the error mapped as percent maps it
// and the rule of pre-flight F26 applied, and a plain decode of the test's own, by a reading of RFC
// 3986's escapes that shares no code with either.

#ifndef WEBCPP_CODECS_TEST_SUPPORT_PERCENT_ORACLE_HPP
#define WEBCPP_CODECS_TEST_SUPPORT_PERCENT_ORACLE_HPP

#include <webcpp/codecs.hpp>

#include <boost/system/error_code.hpp>
#include <boost/url/decode.hpp>
#include <boost/url/encode.hpp>
#include <boost/url/encoding_opts.hpp>
#include <boost/url/error.hpp>
#include <boost/url/grammar/lut_chars.hpp>

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace webcpp::codecs::test {

/** Whether `character` is a hex digit, by a plain table of the test's own. */
inline bool plain_hex_digit(unsigned char character) {
    return (character >= '0' && character <= '9') || (character >= 'a' && character <= 'f') ||
           (character >= 'A' && character <= 'F');
}

/** The value of a hex digit, by a plain table of the test's own. */
inline unsigned plain_hex_value(unsigned char character) {
    if (character >= '0' && character <= '9') {
        return character - '0';
    }
    if (character >= 'a' && character <= 'f') {
        return character - 'a' + 10U;
    }
    return character - 'A' + 10U;
}

/** What a plain decode of a text gives: the bytes, or the error. */
struct plain_reading {
    /** The bytes, when the text is valid. */
    std::vector<std::uint8_t> bytes;
    /** The error, when it is not. */
    std::optional<codecs::error> fault;
};

/**
 The test's own decode: a `%` takes the two characters after it, a character of them that is no hex
 digit is invalid_character wherever it is, a text that ends inside an escape is invalid_length, and
 both is invalid_character, the lowest value (B23, F26); a plus is a space when `space_as_plus`.

 @param text The text.
 @param space_as_plus Whether a plus is a space.
 @return The bytes or the error.
*/
inline plain_reading plain_decode(std::string_view text, bool space_as_plus) {
    plain_reading reading;
    bool bad_digit = false;
    bool truncated = false;
    for (std::size_t index = 0; index < text.size(); ++index) {
        auto const character = static_cast<unsigned char>(text[index]);
        if (character == '%') {
            bool const has_first = index + 1 < text.size();
            bool const has_second = index + 2 < text.size();
            truncated = truncated || !has_first || !has_second;
            bool const first_fine =
                !has_first || plain_hex_digit(static_cast<unsigned char>(text[index + 1]));
            bool const second_fine =
                !has_second || plain_hex_digit(static_cast<unsigned char>(text[index + 2]));
            bad_digit = bad_digit || !first_fine || !second_fine;
            if (has_second && first_fine && second_fine) {
                reading.bytes.push_back(static_cast<std::uint8_t>(
                    (plain_hex_value(static_cast<unsigned char>(text[index + 1])) << 4U) |
                    plain_hex_value(static_cast<unsigned char>(text[index + 2]))));
            }
            index += 2;
        } else if (space_as_plus && character == '+') {
            reading.bytes.push_back(' ');
        } else {
            reading.bytes.push_back(character);
        }
    }
    if (bad_digit) {
        reading.fault = codecs::error::invalid_character;
    } else if (truncated) {
        reading.fault = codecs::error::invalid_length;
    }
    return reading;
}

/**
 The set Boost.URL is given for `allowed`: the set as a lut_chars, without the percent sign, which
 `boost::urls::encode` asks of its sets and percent adds (reserved_chars, all_chars and vchars name
 it).

 @param allowed Any Boost.URL CharSet.
 @return The set.
*/
template <class CharSet>
boost::urls::grammar::lut_chars oracle_set(CharSet const& allowed) {
    return boost::urls::grammar::lut_chars(allowed) - boost::urls::grammar::lut_chars('%');
}

/**
 The characters of `bytes` as the text Boost.URL's functions read.

 @param bytes The bytes.
 @return The same bytes as a string.
*/
inline std::string text_of_bytes(std::span<std::uint8_t const> bytes) {
    // A byte is read through a char, which may alias any object.
    return {reinterpret_cast<char const*>(bytes.data()), bytes.size()};
}

/**
 Boost.URL's text of `bytes`.

 @param bytes The bytes.
 @param allowed The characters left as they are, the percent sign not among them.
 @param options The options.
 @return What `boost::urls::encode` writes.
*/
inline std::string oracle_encode(std::span<std::uint8_t const> bytes,
                                 boost::urls::grammar::lut_chars const& allowed,
                                 boost::urls::encoding_opts options) {
    return boost::urls::encode(text_of_bytes(bytes), allowed, options);
}

/**
 Boost.URL's error as percent gives it: a bad digit, and a truncated escape that holds one, are
 invalid_character (F26), a truncated escape invalid_length, any other error invalid_character.

 @param failure Boost.URL's error.
 @param text The text Boost.URL refused.
 @return The error.
*/
inline codecs::error oracle_error(boost::system::error_code const& failure, std::string_view text) {
    if (failure == boost::urls::error::incomplete_encoding) {
        return plain_decode(text, false).fault.value_or(codecs::error::invalid_length);
    }
    return codecs::error::invalid_character;
}

/**
 Boost.URL's decode of `text`, its error mapped.

 @param text The text.
 @param options The options.
 @return The bytes, or the error.
*/
inline codecs::result<std::vector<std::uint8_t>> oracle_decode(std::string_view text,
                                                               boost::urls::encoding_opts options) {
    auto const decoded = boost::urls::decode(text, options);
    if (!decoded) {
        return oracle_error(decoded.error(), text);
    }
    return std::vector<std::uint8_t>(decoded.value().begin(), decoded.value().end());
}

}  // namespace webcpp::codecs::test

#endif  // WEBCPP_CODECS_TEST_SUPPORT_PERCENT_ORACLE_HPP
