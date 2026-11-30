// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// Tokens of a program's own whose static constexpr bool secret is true: the spec's tokens
// requirement says that such a token makes the operation secret (D10), and its result stays the
// token's own. secret_text_token takes the text of an encode as a std::string, secret_byte_token
// the bytes of a decode as a std::vector<std::uint8_t>.

#ifndef WEBCPP_CODECS_TEST_SUPPORT_SECRET_TOKENS_HPP
#define WEBCPP_CODECS_TEST_SUPPORT_SECRET_TOKENS_HPP

#include <cstddef>
#include <cstdint>
#include <string>
#include <utility>
#include <vector>

namespace webcpp::codecs::test {

/** A text token of a program's own that makes the operation secret. */
class secret_text_token {
public:
    /** The text, as a string. */
    using result_type = std::string;

    /** The operation is secret. */
    static constexpr bool secret = true;

    /** Makes room for `size` characters. */
    [[nodiscard]] char* prepare(std::size_t size) {
        held_.resize(size);
        return held_.data();
    }

    /** The text. */
    [[nodiscard]] result_type result() { return std::move(held_); }

private:
    std::string held_;
};

/** A byte token of a program's own that makes the operation secret. */
class secret_byte_token {
public:
    /** The bytes, as a vector. */
    using result_type = std::vector<std::uint8_t>;

    /** The operation is secret. */
    static constexpr bool secret = true;

    /** Makes room for `size` bytes. */
    [[nodiscard]] std::uint8_t* prepare(std::size_t size) {
        held_.resize(size);
        return held_.data();
    }

    /** The bytes. */
    [[nodiscard]] result_type result() { return std::move(held_); }

private:
    std::vector<std::uint8_t> held_;
};

}  // namespace webcpp::codecs::test

#endif  // WEBCPP_CODECS_TEST_SUPPORT_SECRET_TOKENS_HPP
