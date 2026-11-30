// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// RFC 4648's formats side by side: base64 and base64url, base32 and base32hex, and the padding each
// takes as an option. Decode is canonical: the alphabet and the padding of the format, and nothing
// else.

// tag::example[]
#include <webcpp/codecs.hpp>
#include <webcpp/codecs/base32.hpp>
#include <webcpp/codecs/base64.hpp>

#include <array>
#include <cstdint>
#include <iostream>
#include <string>
#include <string_view>
#include <vector>

namespace codecs = webcpp::codecs;
namespace formats = webcpp::codecs::formats;

namespace {

// A string literal's bytes, as the RFC's examples are written.
std::vector<std::uint8_t> bytes_of(std::string_view characters) {
    return {characters.begin(), characters.end()};
}

}  // namespace

int main() {
    std::vector<std::uint8_t> const foobar = bytes_of("foobar");
    std::vector<std::uint8_t> const fooba = bytes_of("fooba");
    std::vector<std::uint8_t> const foob = bytes_of("foob");

    std::cout << "base64 foobar: " << codecs::encode(formats::base64, foobar).value() << '\n';
    std::cout << "base64 fooba: " << codecs::encode(formats::base64, fooba).value() << '\n';
    std::cout << "base32 fooba: " << codecs::encode(formats::base32, fooba).value() << '\n';
    std::cout << "base32 foob: " << codecs::encode(formats::base32, foob).value() << '\n';
    std::cout << "base32hex foob: " << codecs::encode(formats::base32hex, foob).value() << '\n';

    // The padding is an option of the format: base32 writes it by default, base64url does not.
    std::cout << "base32 foob, no padding: "
              << codecs::encode(formats::base32(formats::padding::omitted), foob).value() << '\n';

    // The two alphabets of base64 differ in two symbols.
    std::array<std::uint8_t, 2> const two{0xfb, 0xff};
    auto const standard = codecs::encode(formats::base64, two).value();
    auto const url_safe = codecs::encode(formats::base64url, two).value();
    auto const url_padded =
        codecs::encode(formats::base64url(formats::padding::written), two).value();
    std::cout << "base64 of fb ff: " << standard.view() << '\n';
    std::cout << "base64url of fb ff: " << url_safe.view() << '\n';
    std::cout << "base64url of fb ff, padded: " << url_padded.view() << '\n';

    // base32 decode takes either case; the bytes are the default result's, a vector.
    auto const lower = codecs::decode(formats::base32, std::string_view{"mzxw6yq="});
    std::cout << "base32 lower case decodes: "
              << std::string{lower.value().begin(), lower.value().end()} << '\n';

    // Canonical means the last group's unused bits are zero, and the padding is as the option says.
    std::cout << "MZ======: "
              << codecs::decode(formats::base32, std::string_view{"MZ======"}).error().message()
              << '\n';
    std::cout << "Zm9v with padding omitted: "
              << codecs::decode(formats::base64(formats::padding::omitted),
                                std::string_view{"Zm9v"})
                     .has_value()
              << '\n';
    std::cout << "Zm9vYg with padding written: "
              << codecs::decode(formats::base64, std::string_view{"Zm9vYg"}).error().message()
              << '\n';
    std::cout << "a line break: "
              << codecs::decode(formats::base64, std::string_view{"Zm9v\nYg=="}).error().message()
              << '\n';
}

// end::example[]
