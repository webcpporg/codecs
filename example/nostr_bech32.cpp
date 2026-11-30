// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// bech32 in a program: a Nostr public key (NIP-19), a Taproot address whose version is a word and
// not a byte, and a Lightning invoice read through a larger instance. codecs applies none of
// segwit's or Lightning's rules: a program, or webcpp::bitcoin one day, applies them.

// tag::example[]
#include <webcpp/codecs.hpp>
#include <webcpp/codecs/bech32.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <span>
#include <string_view>
#include <vector>

namespace codecs = webcpp::codecs;
namespace formats = webcpp::codecs::formats;

namespace {

// A Nostr public key: 32 bytes, held in place, so the text is a text<63> with no heap.
constexpr std::array<std::uint8_t, 32> public_key{
    0x3b, 0xf0, 0xc6, 0x3f, 0xcb, 0x93, 0x46, 0x34, 0x07, 0xaf, 0x97, 0xa5, 0xe5, 0xee, 0x64, 0xfa,
    0x88, 0x3d, 0x10, 0x7e, 0xf9, 0xe5, 0x58, 0x47, 0x2c, 0x4e, 0xb9, 0xaa, 0xae, 0xfa, 0x45, 0x9d,
};

// BIP-350's Taproot program: 32 bytes, x-only public key of the generator.
constexpr std::array<std::uint8_t, 32> program{
    0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0, 0x62, 0x95, 0xce, 0x87, 0x0b, 0x07,
    0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9, 0x59, 0xf2, 0x81, 0x5b, 0x16, 0xf8, 0x17, 0x98,
};

// BOLT 11's first example invoice, 304 characters, longer than formats::bech32's 90.
constexpr std::string_view invoice =
    "lnbc1pvjluezsp5zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zygspp5qqqsyqcyq5rqwzqfqqqsyqcy"
    "q5rqwzqfqqqsyqcyq5rqwzqfqypqdpl2pkx2ctnv5sxxmmwwd5kgetjypeh2ursdae8g6twvus8g6rfwvs8qun0dfjkxa"
    "q9qrsgq357wnc5r2ueh7ck6q93dj32dlqnls087fxdwk8qakdyafkq3yap9us6v52vjjsrvywa6rt52cm9r9zqt8r2t7"
    "mlcwspyetp5h2tztugp9lfyql";

}  // namespace

int main() {
    // The human-readable part is configured by a call and held in the format value.
    auto const npub = formats::bech32("npub");
    auto const text = codecs::encode(npub, public_key);
    if (!text) {
        return 1;
    }
    std::cout << "npub: " << text->view() << " (" << text->size() << " characters)\n";

    auto const key = codecs::decode<codecs::bytes<32>>(npub, text->view());
    if (!key) {
        return 1;
    }
    std::cout << "decoded: " << key->size() << " bytes, the first is 0x" << std::hex
              << static_cast<unsigned>(key->view().front()) << std::dec << '\n';

    // Another part is refused, whatever the checksum says; the format with none accepts any.
    auto const wrong_part = codecs::decode(formats::bech32("nsec"), text->view());
    std::cout << "nsec: " << wrong_part.error().message() << '\n';
    auto const any = codecs::decode<formats::bech32_t::parts_type>(formats::bech32, text->view());
    if (!any) {
        return 1;
    }
    std::cout << "any part: " << any->human_readable_part.view() << ", " << any->data.size()
              << " bytes\n";

    // A segwit version is a word, a 5-bit value, never a byte: words mode writes it as it is.
    std::vector<std::uint8_t> words{1};
    formats::append_words_from_bytes(words, program);
    auto const taproot = codecs::encode(formats::bech32m("bc").words(), words);
    if (!taproot) {
        return 1;
    }
    std::cout << "taproot in words: " << *taproot << '\n';
    auto const taproot_words = codecs::decode(formats::bech32m("bc").words(), *taproot);
    if (!taproot_words) {
        return 1;
    }
    std::array<std::uint8_t, 40> decoded_program{};
    auto const program_size =
        formats::bytes_from_words(std::span{*taproot_words}.subspan(1), std::span{decoded_program});
    if (!program_size) {
        return 1;
    }
    std::cout << "its version word is " << static_cast<unsigned>(taproot_words->front())
              << " and its program is " << *program_size << " bytes\n";

    // The version as a byte is another text, and no address.
    std::vector<std::uint8_t> version_and_program{1};
    version_and_program.insert(version_and_program.end(), program.begin(), program.end());
    auto const as_byte = codecs::encode(formats::bech32m("bc"), version_and_program);
    if (!as_byte) {
        return 1;
    }
    std::cout << "the version as a byte: " << *as_byte << '\n';

    // A larger instance reads an invoice: its data are words, and the timestamp is the first seven.
    auto const lightning = formats::basic_bech32<formats::bech32_variant::bech32, 2048>{}("lnbc");
    auto const invoice_words = codecs::decode(lightning.words(), invoice);
    if (!invoice_words) {
        return 1;
    }
    unsigned long long timestamp = 0;
    for (std::size_t index = 0; index < 7; ++index) {
        timestamp = (timestamp * 32) + (*invoice_words)[index];
    }
    std::cout << "a Lightning invoice: " << invoice_words->size() << " words, the timestamp is "
              << timestamp << '\n';
    auto const default_instance = codecs::decode(formats::bech32("lnbc").words(), invoice);
    std::cout << "the default instance: " << default_instance.error().message() << '\n';
}

// end::example[]
