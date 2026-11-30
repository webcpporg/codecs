// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// over<Outer, Inner>: one format made of two. Encoding encodes with the inner format and then
// encodes that output with the outer; decoding does the reverse. The intermediate is held in place
// when its size is known at compile time, so that the chain allocates nothing.

// tag::example[]
#include <webcpp/codecs.hpp>
#include <webcpp/codecs/base64.hpp>
#include <webcpp/codecs/hex.hpp>
#include <webcpp/secure/secret.hpp>

#include <algorithm>
#include <array>
#include <cstdint>
#include <iostream>
#include <numeric>
#include <span>
#include <string>
#include <string_view>
#include <type_traits>
#include <vector>

namespace codecs = webcpp::codecs;
namespace formats = webcpp::codecs::formats;
namespace secure = webcpp::secure;

int main() {
    std::array<std::uint8_t, 16> bytes{};
    std::iota(bytes.begin(), bytes.end(), std::uint8_t{0});

    // The hex of the base64 of the bytes. The chain's name says which: the outer link first.
    auto const chain = codecs::over{formats::hex, formats::base64};
    std::cout << "name: " << decltype(chain)::name << '\n';
    auto const text = codecs::encode(chain, bytes);
    if (!text) {
        return 1;
    }
    std::cout << "text: " << text->view() << '\n';

    // Decode runs the other way: hex, then base64. The size is static, so the bytes are in place.
    auto const back = codecs::decode(chain, *text);
    if (!back) {
        return 1;
    }
    std::cout << "back: " << back->size() << " bytes, equal: "
              << (std::equal(bytes.begin(), bytes.end(), back->view().begin()) ? "yes" : "no")
              << '\n';

    // An error of either link is the chain's: here the outer link's, hex, finds an odd length.
    auto const odd = codecs::decode(chain, std::string_view{"414"});
    std::cout << "odd length: " << odd.error().message() << '\n';

    // Any bytes format is an inner link; the outer reads the inner's text as bytes.
    auto const url_safe = codecs::over{formats::base64url, formats::hex};
    std::array<std::uint8_t, 4> const four{0, 1, 2, 3};
    auto const url_text = codecs::encode(url_safe, four).value();
    std::cout << "base64url over hex: " << url_text.view() << '\n';

    // A chain is secret when the input is: the intermediate is wiped, and so is the result.
    secure::secret<16> key;
    std::ranges::copy(bytes, key.writable().begin());
    auto const secret_text = codecs::encode(chain, key);
    if (!secret_text) {
        return 1;
    }
    static_assert(codecs::is_secret_v<decltype(*secret_text)>);
    std::cout << "a secret chain: " << secret_text->size() << " characters, no heap\n";
}

// end::example[]
