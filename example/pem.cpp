// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// A PEM file's armor, RFC 7468's strict form: the label held in the format, a decoder that takes
// exactly one armor, and the armor composed over another format.

// tag::example[]
#include <webcpp/codecs.hpp>
#include <webcpp/codecs/armor.hpp>
#include <webcpp/codecs/hex.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace codecs = webcpp::codecs;
namespace formats = webcpp::codecs::formats;

namespace {

// tag::fixed_label[]
// The label of a public key follows from what the bytes are: it is in a type of the program's own.
struct public_key_label {
    static constexpr std::string_view value = "PUBLIC KEY";
};

// end::fixed_label[]

// The 91 bytes of a P-256 public key's SubjectPublicKeyInfo: its fixed header, then the
// uncompressed point's tag and 64 bytes (here 1 to 64, so that the example needs no key).
std::array<std::uint8_t, 91> subject_public_key_info() {
    constexpr std::array<std::uint8_t, 27> header{
        0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06,
        0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04,
    };
    std::array<std::uint8_t, 91> der{};
    std::ranges::copy(header, der.begin());
    for (std::size_t index = 0; index < 64; ++index) {
        der[header.size() + index] = static_cast<std::uint8_t>(index + 1);
    }
    return der;
}

}  // namespace

int main() {
    std::array<std::uint8_t, 91> const der = subject_public_key_info();

    // The label is held in the format; the lines are 64 characters, each ended by a line feed.
    auto const pem_format = formats::armor("PUBLIC KEY");
    auto const pem = codecs::encode(pem_format, der);
    if (!pem) {
        return 1;
    }
    std::cout << pem->view();

    // The default decode is a vector of bytes, as the text's size is not static.
    std::string const text{pem->view()};
    auto const bytes = codecs::decode(pem_format, text);
    if (!bytes) {
        return 1;
    }
    std::cout << "decoded: " << bytes->size()
              << " DER bytes, equal: " << (std::ranges::equal(*bytes, der) ? "yes" : "no") << '\n';

    // tag::fixed_label[]
    // When the label follows from what the bytes are, it is in the type: no value of the format
    // holds another, and the text is the same.
    auto const fixed_text = codecs::encode(formats::basic_armor<public_key_label>{}, der);
    if (!fixed_text) {
        return 1;
    }
    std::cout << fixed_text->view();
    // end::fixed_label[]

    // A label other than the format's is refused; a format with no label takes any.
    auto const certificate = codecs::decode(formats::armor("CERTIFICATE"), text);
    std::cout << "CERTIFICATE: " << certificate.error().message() << '\n';
    auto const parts = codecs::decode<formats::armor_parts>(formats::armor, text);
    if (!parts) {
        return 1;
    }
    std::cout << "any label: " << parts->label.view() << ", " << parts->data.size() << " bytes\n";

    // Lines end by a line feed or by a carriage return and a line feed.
    std::string crlf;
    for (char const character : text) {
        if (character == '\n') {
            crlf += '\r';
        }
        crlf += character;
    }
    auto const from_windows = codecs::decode(pem_format, crlf);
    std::cout << "CRLF line ends: " << from_windows.value().size() << " bytes\n";

    // The strict form refuses explanatory text, a second armor, and whitespace inside a line.
    auto const explained = codecs::decode(pem_format, "Subject: a key\n" + text);
    std::cout << "text before BEGIN: " << explained.error().message() << '\n';
    auto const twice = codecs::decode(pem_format, text + text);
    std::cout << "two armors in a row: " << twice.error().message() << '\n';
    std::string spaced = text;
    spaced.insert(spaced.find('\n', 1) + 5, " ");
    auto const with_space = codecs::decode(pem_format, spaced);
    std::cout << "a space in a line: " << with_space.error().message() << '\n';

    // The armor composes: it armors the output of any bytes format. Here hex's text, as bytes.
    std::array<std::uint8_t, 5> const small{1, 2, 3, 4, 5};
    auto const armored_hex =
        codecs::encode(codecs::over{formats::armor("BLOB"), formats::hex}, small);
    if (!armored_hex) {
        return 1;
    }
    std::cout << "armor over hex: " << armored_hex->view();
}

// end::example[]
