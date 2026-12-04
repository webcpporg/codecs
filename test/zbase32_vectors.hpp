// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The test vectors of z-base-32, each copied as its source writes it (design R10 of the change
// zbase32: pkarr is read, never vendored, and its vectors are a few lines).
//
// pkarr, https://github.com/pubky/pkarr at 3dca3397409109f7da55d1c65ba7c3018dbfb5c7 (2026-12-01),
// which writes and reads its keys with the Rust crate base32 0.5.1, Alphabet::Z:
// - pkarr/src/types/keys.rs, lines 367 to 371 (test from_string_ref, and from_string, to_uri and
//   from_uri after it): the key yg4gxe7z1r7mr6orids9fh95y7gxhdsxjqi6nngsxxtakqaxr5no and its 32
//   bytes, written there in decimal (1, 180, 103, ...), here in hex;
// - the keys pkarr writes without their bytes, each a valid z-base-32 text of 32 bytes:
//   o4dksfbqk85ogzdb5osziw6befigbuxmuxkuxq8434q89uj56uyy (keys.rs, line 206, the doc comment of
//   PublicKey::from_str), ed4mn3aoazuf1ahpy9rz1nyswhukbj5483ryefwkue7fbp3egkzo
//   (pkarr/src/types/signed_packet.rs, line 776, test normalize_names),
//   pxnu33x7jtpx9ar1ytsi4yxbp6a5o36gwhffs8zoxmbuptici1jy (design/endpoints.md, line 11) and
//   yqrx81zchh6aotjj85s96gdqbmsoprxr3ks6ks6y8eccpj8b7oiy (docs/quickstart.md, line 104);
// - keys.rs, line 613 (test invalid_key): c1bkg8tfsyy8wcedtmw4fwhdmm7bbzhgg3z58tf43m5ow8w9mbus,
//   which pkarr decodes, ignoring its bits past the 32nd byte (0110), and refuses as an Ed25519
//   point; codecs refuses the text itself, invalid_padding (design R5);
// - bindings/js/pkg/test/edge-cases.js, lines 64 to 69 (test "Invalid public key formats"): the
//   keys pkarr's JavaScript binding refuses, with what codecs reports for each as a text of
//   z-base-32 (a key of the wrong length is a valid text: its length is pkarr's to refuse).
//
// Zooko O'Whielacronx, "human-oriented base-32 encoding", version 0.9.4.6 (November 2009),
// https://philzimmermann.com/docs/human-oriented-base-32-encoding.txt, its table of examples: the
// two rows of 24 bits, the only ones of a whole number of bytes (design R1).

#ifndef WEBCPP_CODECS_TEST_ZBASE32_VECTORS_HPP
#define WEBCPP_CODECS_TEST_ZBASE32_VECTORS_HPP

#include <webcpp/codecs.hpp>

#include <array>
#include <optional>
#include <string_view>

namespace webcpp::codecs::test {

/** A text and its bytes, in hex. */
struct zbase32_vector {
    /** The bytes, two hex digits each. */
    std::string_view bytes_hex;
    /** Their z-base-32 text. */
    std::string_view text;
};

/** pkarr's key whose bytes its tests give (keys.rs, lines 367 to 371). */
inline constexpr zbase32_vector pkarr_key{
    .bytes_hex = "01b467a3b7913ab27a04a8edf2f3fb074cfe0ecf4babe108d67be3853b0f26c5",
    .text = "yg4gxe7z1r7mr6orids9fh95y7gxhdsxjqi6nngsxxtakqaxr5no",
};

/** The keys pkarr writes without their bytes: each a valid text of 32 bytes. */
inline constexpr std::array<std::string_view, 4> pkarr_keys{
    "o4dksfbqk85ogzdb5osziw6befigbuxmuxkuxq8434q89uj56uyy",
    "ed4mn3aoazuf1ahpy9rz1nyswhukbj5483ryefwkue7fbp3egkzo",
    "pxnu33x7jtpx9ar1ytsi4yxbp6a5o36gwhffs8zoxmbuptici1jy",
    "yqrx81zchh6aotjj85s96gdqbmsoprxr3ks6ks6y8eccpj8b7oiy",
};

/** The document's examples of a whole number of bytes: its two rows of 24 bits. */
inline constexpr std::array<zbase32_vector, 2> zbase32_document_vectors{
    zbase32_vector{.bytes_hex = "f0bfc7", .text = "6n9hq"},
    zbase32_vector{.bytes_hex = "d47a04", .text = "4t7ye"},
};

/** A text pkarr refuses as a key, and what codecs reports for it as a text of z-base-32. */
struct pkarr_refused_key {
    /** The text. */
    std::string_view text;
    /** codecs' error, or std::nullopt for a valid text (of a length pkarr refuses). */
    std::optional<codecs::error> error;
    /** The bytes of a valid text. */
    std::size_t byte_count;
};

/**
 pkarr's refused keys: its test invalid_key (keys.rs, line 613) and its JavaScript binding's list
 (edge-cases.js, lines 64 to 69), in the order the binding writes them; `"1".repeat(51)` and
 `"a".repeat(53)` written out.
*/
inline constexpr std::array<pkarr_refused_key, 7> pkarr_refused_keys{
    pkarr_refused_key{.text = "c1bkg8tfsyy8wcedtmw4fwhdmm7bbzhgg3z58tf43m5ow8w9mbus",
                      .error = codecs::error::invalid_padding,
                      .byte_count = 0},
    pkarr_refused_key{.text = "", .error = std::nullopt, .byte_count = 0},
    // `v` and `l` are no symbols of z-base-32.
    pkarr_refused_key{
        .text = "invalid", .error = codecs::error::invalid_character, .byte_count = 0},
    // 51 characters: a remainder of 3, which no byte count has.
    pkarr_refused_key{.text = "111111111111111111111111111111111111111111111111111",
                      .error = codecs::error::invalid_length,
                      .byte_count = 0},
    // 53 characters, 33 bytes, its one bit past the last byte zero (`a` is 24, 11000).
    pkarr_refused_key{.text = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                      .error = std::nullopt,
                      .byte_count = 33},
    // Upper case: z-base-32 is lower case alone (design R2).
    pkarr_refused_key{.text = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                      .error = codecs::error::invalid_character,
                      .byte_count = 0},
    pkarr_refused_key{.text = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa!",
                      .error = codecs::error::invalid_character,
                      .byte_count = 0},
};

}  // namespace webcpp::codecs::test

#endif  // WEBCPP_CODECS_TEST_ZBASE32_VECTORS_HPP
