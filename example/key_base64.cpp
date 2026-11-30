// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// A secret key as base64: a secure::secret is secret to codecs, so its encoding is a secret text
// that wipes itself, and the typed decode gives a secret back. No heap, and the operation holds
// secure's timing guard.

// tag::example[]
#include <webcpp/codecs.hpp>
#include <webcpp/codecs/base64.hpp>
#include <webcpp/secure/constant_time_equal.hpp>
#include <webcpp/secure/secret.hpp>

#include <algorithm>
#include <cstdint>
#include <iostream>
#include <numeric>
#include <string>
#include <string_view>
#include <type_traits>

namespace codecs = webcpp::codecs;
namespace formats = webcpp::codecs::formats;
namespace secure = webcpp::secure;

int main() {
    secure::secret<32> key;
    std::iota(key.writable().begin(), key.writable().end(), std::uint8_t{0});

    // A secret input gives a secret_text<44>: the characters in place, wiped when it is destroyed.
    auto const text = codecs::encode(formats::base64, key);
    if (!text) {
        return 1;
    }
    static_assert(std::is_same_v<std::remove_cvref_t<decltype(*text)>, codecs::secret_text<44>>);
    std::cout << "base64: " << text->view() << '\n';

    // base64url writes no padding by default.
    auto const url_text = codecs::encode(formats::base64url, key);
    if (!url_text) {
        return 1;
    }
    std::cout << "base64url: " << url_text->view() << '\n';

    // The typed decode into a secure::secret<32> is secret too; the two keys compare in constant
    // time.
    auto const back = codecs::decode<secure::secret<32>>(formats::base64, text->view());
    if (!back) {
        return 1;
    }
    std::cout << "round trip equal: " << (secure::constant_time_equal(*back, key) ? "yes" : "no")
              << '\n';

    // A token asks for the result it wants; a secret input into return_string is a std::string,
    // as the caller asked, and it is the caller's to erase.
    auto const as_string = codecs::encode(formats::base64, key, codecs::tokens::return_string);
    if (!as_string) {
        return 1;
    }
    std::cout << "as a std::string: " << as_string->size() << " characters\n";

    // A secret result is not copied by accident: clone() asks for it by name.
    codecs::secret_text<44> const copy = text->clone();
    std::cout << "clone: " << (copy.view() == text->view() ? "same" : "different") << '\n';

    // The padding is checked: "Zh==" has non-zero bits after its one byte.
    auto const bad = codecs::decode(formats::base64, std::string_view{"Zh=="});
    std::cout << "Zh==: " << bad.error().message() << '\n';
}

// end::example[]
