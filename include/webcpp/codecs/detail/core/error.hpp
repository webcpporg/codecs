// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

/**
 The errors of webcpp::codecs, in the category `webcpp.codecs`.
*/
#ifndef WEBCPP_CODECS_DETAIL_CORE_ERROR_HPP
#define WEBCPP_CODECS_DETAIL_CORE_ERROR_HPP

#include <webcpp/codecs/config.hpp>

#include <boost/system/error_category.hpp>
#include <boost/system/error_code.hpp>
#include <boost/system/result.hpp>

#include <cstddef>
#include <cstring>
#include <string>
#include <string_view>
#include <type_traits>

namespace webcpp::codecs {

/**
 The result of an operation of webcpp::codecs: a value or an error code.

 @tparam T The type of the value.
*/
template <class T>
using result = boost::system::result<T>;

/**
 Why a conversion of webcpp::codecs failed.

 The values are fixed and never reused.
*/
enum class error : int {
    /** A character is outside the format's alphabet. */
    invalid_character = 1,
    /** The length is one no encoding of the format has. */
    invalid_length = 2,
    /** The padding is missing, misplaced or not zero. */
    invalid_padding = 3,
    /** The checksum does not match. */
    checksum_mismatch = 4,
    /** The prefix or label is not the format's. */
    invalid_prefix = 5,
    /** The text mixes upper and lower case. */
    mixed_case = 6,
    /** The output is shorter than the result. */
    output_too_small = 7,
    /** The input is longer than the format or the buffer allows. */
    input_too_long = 8,
};

namespace detail {

/** The message of a value of @ref error, or the unknown message for a value it does not define. */
inline const char* message_of(int error_value) noexcept {
    switch (static_cast<error>(error_value)) {
        case error::invalid_character: return "a character is outside the format's alphabet";
        case error::invalid_length: return "the length is one no encoding of the format has";
        case error::invalid_padding: return "the padding is missing, misplaced or not zero";
        case error::checksum_mismatch: return "the checksum does not match";
        case error::invalid_prefix: return "the prefix or label is not the format's";
        case error::mixed_case: return "the text mixes upper and lower case";
        case error::output_too_small: return "the output is shorter than the result";
        case error::input_too_long:
            return "the input is longer than the format or the buffer allows";
    }
    return "unknown webcpp.codecs error";
}

/**
 A constant category with a fixed identity, so it holds no mutable state.

 @note The identity is the ASCII of "codecs" followed by two zero bytes.
*/
class category final : public boost::system::error_category {
public:
    /** Constructs the category with its fixed identity. */
    constexpr category() noexcept : boost::system::error_category(0x636f646563730000ULL) {}

    /** The category's name, "webcpp.codecs". */
    const char* name() const noexcept override { return "webcpp.codecs"; }

    /** The message of the error `error_value`, as @ref message_of spells it. */
    std::string message(int error_value) const override { return message_of(error_value); }

    /**
     Copies the message of the error `error_value` into `text_buffer`, cut to fit `byte_count` bytes
     with its terminating zero, and returns the whole message, a static text.
    */
    const char* message(int error_value, char* text_buffer,
                        std::size_t byte_count) const noexcept override {
        const char* message_text = message_of(error_value);
        if (text_buffer != nullptr && byte_count != 0) {
            const std::string_view message_spelling(message_text);
            const std::size_t size_limit = byte_count - 1;
            const std::size_t copied_count =
                message_spelling.size() < size_limit ? message_spelling.size() : size_limit;
            std::memcpy(text_buffer, message_spelling.data(), copied_count);
            text_buffer[copied_count] = '\0';
        }
        return message_text;
    }
};

/** The one category of codecs' errors, which @ref webcpp::codecs::category returns. */
inline constexpr category the_category{};

}  // namespace detail

/**
 The category of every @ref error.

 Its `name()` is "webcpp.codecs", and its `message(value)` the message of the error, or
 "unknown webcpp.codecs error" for a value @ref error does not define.

 @return The category, a constant with a fixed identity.
*/
[[nodiscard]] inline const boost::system::error_category& category() noexcept {
    return detail::the_category;
}

/**
 Makes the `error_code` of an @ref error, as its implicit conversion does.

 @param error_value The error.
 @return `error_value` as an `error_code` of the category @ref category.
*/
[[nodiscard]] inline boost::system::error_code make_error_code(error error_value) noexcept {
    return {static_cast<int>(error_value), category()};
}

}  // namespace webcpp::codecs

namespace boost::system {
template <>
struct is_error_code_enum<webcpp::codecs::error> : std::true_type {};
}  // namespace boost::system

#endif  // WEBCPP_CODECS_DETAIL_CORE_ERROR_HPP
