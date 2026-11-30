// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The test vectors of bech32 and bech32m, each copied as its source writes it (ruling R8: no file
// of third_party/libs holds a BOLT 11 invoice, and the BIPs' lists are read here as the tests'
// table): BIP-173's and BIP-350's lists of valid and invalid strings, with each invalid string's
// reason as the BIP gives it and the error codecs reports for it, in bytes mode and in words mode,
// and their valid segwit addresses with the scriptPubKey each translates to, from
// third_party/libs/bips at 927b6de (bip-0173.mediawiki, "Test vectors"; bip-0350.mediawiki, "Test
// vectors for Bech32m" and "Test vectors for v0-v16 native segregated witness addresses"); and
// BOLT 11's first example invoice, from lightning/bolts' 11-payment-encoding.md at 1914628,
// "Examples". An invalid string's error is the lowest value of its faults (B23): an empty
// human-readable part is invalid_prefix, but with bytes the data of "1pzry9x0s0muk" also leave
// more than 4 padding bits, invalid_padding, which is lower; in words mode there is no padding to
// check. A string with no separator has no human-readable part: invalid_prefix.

#ifndef WEBCPP_CODECS_TEST_BECH32_VECTORS_HPP
#define WEBCPP_CODECS_TEST_BECH32_VECTORS_HPP

#include <webcpp/codecs.hpp>

#include <array>
#include <optional>
#include <string_view>

namespace webcpp::codecs::test {

/** A valid string of a BIP's list, and what its data give over bytes. */
struct valid_string {
    /** The string. */
    std::string_view text;
    /** std::nullopt when its data regroup into bytes, else the error: BIP-350's 82 `l`. */
    std::optional<codecs::error> bytes_fault;
};

/** An invalid string of a BIP's list, its reason, and the error codecs reports for it. */
struct invalid_string {
    /** The string. */
    std::string_view text;
    /** Why it is invalid, as the BIP says. */
    std::string_view reason;
    /** The error in bytes mode. */
    codecs::error bytes_error;
    /** The error in words mode. */
    codecs::error words_error;
};

/** A valid segwit address and the scriptPubKey it translates to, in hex. */
struct segwit_address {
    /** The address. */
    std::string_view address;
    /** The scriptPubKey: the version's opcode, the program's size, the program. */
    std::string_view script;
};

/** BIP-173's valid strings, of bech32. */
inline constexpr std::array bip173_valid_strings{
    valid_string{
        .text = "A12UEL5L",
        .bytes_fault = std::nullopt,
    },
    valid_string{
        .text = "a12uel5l",
        .bytes_fault = std::nullopt,
    },
    valid_string{
        .text = "an83characterlonghumanreadablepartthatcontainsthenumber1andtheexcludedcha"
                "ractersbio1tt5tgs",
        .bytes_fault = std::nullopt,
    },
    valid_string{
        .text = "abcdef1qpzry9x8gf2tvdw0s3jn54khce6mua7lmqqqxw",
        .bytes_fault = std::nullopt,
    },
    valid_string{
        .text = "11qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq"
                "qqqqqqqqqqqc8247j",
        .bytes_fault = std::nullopt,
    },
    valid_string{
        .text = "split1checkupstagehandshakeupstreamerranterredcaperred2y9e3w",
        .bytes_fault = std::nullopt,
    },
    valid_string{
        .text = "?1ezyfcl",
        .bytes_fault = std::nullopt,
    },
};

/** BIP-350's valid strings, of bech32m. */
inline constexpr std::array bip350_valid_strings{
    valid_string{
        .text = "A1LQFN3A",
        .bytes_fault = std::nullopt,
    },
    valid_string{
        .text = "a1lqfn3a",
        .bytes_fault = std::nullopt,
    },
    valid_string{
        .text = "an83characterlonghumanreadablepartthatcontainsthetheexcludedcharactersbio"
                "andnumber11sg7hg6",
        .bytes_fault = std::nullopt,
    },
    valid_string{
        .text = "abcdef1l7aum6echk45nj3s0wdvt2fg8x9yrzpqzd3ryx",
        .bytes_fault = std::nullopt,
    },
    valid_string{
        .text = "11lllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllll"
                "lllllllllllludsr8",
        .bytes_fault = codecs::error::invalid_padding,
    },
    valid_string{
        .text = "split1checkupstagehandshakeupstreamerranterredcaperredlc445v",
        .bytes_fault = std::nullopt,
    },
    valid_string{
        .text = "?1v759aa",
        .bytes_fault = std::nullopt,
    },
};

/** BIP-173's invalid strings, of bech32. */
inline constexpr std::array bip173_invalid_strings{
    invalid_string{
        .text = "\x20"
                "1nwldj5",
        .reason = "HRP character out of range",
        .bytes_error = codecs::error::invalid_prefix,
        .words_error = codecs::error::invalid_prefix,
    },
    invalid_string{
        .text = "\x7f"
                "1axkwrx",
        .reason = "HRP character out of range",
        .bytes_error = codecs::error::invalid_prefix,
        .words_error = codecs::error::invalid_prefix,
    },
    invalid_string{
        .text = "\x80"
                "1eym55h",
        .reason = "HRP character out of range",
        .bytes_error = codecs::error::invalid_prefix,
        .words_error = codecs::error::invalid_prefix,
    },
    invalid_string{
        .text = "an84characterslonghumanreadablepartthatcontainsthenumber1andtheexcluded"
                "charactersbio1569pvx",
        .reason = "overall max length exceeded",
        .bytes_error = codecs::error::input_too_long,
        .words_error = codecs::error::input_too_long,
    },
    invalid_string{
        .text = "pzry9x0s0muk",
        .reason = "No separator character",
        .bytes_error = codecs::error::invalid_prefix,
        .words_error = codecs::error::invalid_prefix,
    },
    invalid_string{
        .text = "1pzry9x0s0muk",
        .reason = "Empty HRP",
        .bytes_error = codecs::error::invalid_padding,
        .words_error = codecs::error::invalid_prefix,
    },
    invalid_string{
        .text = "x1b4n0q5v",
        .reason = "Invalid data character",
        .bytes_error = codecs::error::invalid_character,
        .words_error = codecs::error::invalid_character,
    },
    invalid_string{
        .text = "li1dgmt3",
        .reason = "Too short checksum",
        .bytes_error = codecs::error::invalid_length,
        .words_error = codecs::error::invalid_length,
    },
    invalid_string{
        .text = "de1lg7wt"
                "\xff",
        .reason = "Invalid character in checksum",
        .bytes_error = codecs::error::invalid_character,
        .words_error = codecs::error::invalid_character,
    },
    invalid_string{
        .text = "A1G7SGD8",
        .reason = "checksum calculated with uppercase form of HRP",
        .bytes_error = codecs::error::checksum_mismatch,
        .words_error = codecs::error::checksum_mismatch,
    },
    invalid_string{
        .text = "10a06t8",
        .reason = "empty HRP",
        .bytes_error = codecs::error::invalid_prefix,
        .words_error = codecs::error::invalid_prefix,
    },
    invalid_string{
        .text = "1qzzfhee",
        .reason = "empty HRP",
        .bytes_error = codecs::error::invalid_padding,
        .words_error = codecs::error::invalid_prefix,
    },
    // BIP-173's invalid segwit addresses that are faults of the bech32 text itself; the others
    // (an unknown witness version, a program of another length, more than 4 padding bits in the
    // program, empty data) are valid bech32 texts, whose fault is segwit's. Over bytes the data of
    // the first also leave more than 4 padding bits: invalid_padding, the lowest value (B23).
    invalid_string{
        .text = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5",
        .reason = "Invalid checksum",
        .bytes_error = codecs::error::invalid_padding,
        .words_error = codecs::error::checksum_mismatch,
    },
    invalid_string{
        .text = "tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sL5k7",
        .reason = "Mixed case",
        .bytes_error = codecs::error::mixed_case,
        .words_error = codecs::error::mixed_case,
    },
};

/** BIP-350's invalid strings, of bech32m. */
inline constexpr std::array bip350_invalid_strings{
    invalid_string{
        .text = "\x20"
                "1xj0phk",
        .reason = "HRP character out of range",
        .bytes_error = codecs::error::invalid_prefix,
        .words_error = codecs::error::invalid_prefix,
    },
    invalid_string{
        .text = "\x7f"
                "1g6xzxy",
        .reason = "HRP character out of range",
        .bytes_error = codecs::error::invalid_prefix,
        .words_error = codecs::error::invalid_prefix,
    },
    invalid_string{
        .text = "\x80"
                "1vctc34",
        .reason = "HRP character out of range",
        .bytes_error = codecs::error::invalid_prefix,
        .words_error = codecs::error::invalid_prefix,
    },
    invalid_string{
        .text = "an84characterslonghumanreadablepartthatcontainsthetheexcludedcharacters"
                "bioandnumber11d6pts4",
        .reason = "overall max length exceeded",
        .bytes_error = codecs::error::input_too_long,
        .words_error = codecs::error::input_too_long,
    },
    invalid_string{
        .text = "qyrz8wqd2c9m",
        .reason = "No separator character",
        .bytes_error = codecs::error::invalid_prefix,
        .words_error = codecs::error::invalid_prefix,
    },
    invalid_string{
        .text = "1qyrz8wqd2c9m",
        .reason = "Empty HRP",
        .bytes_error = codecs::error::invalid_padding,
        .words_error = codecs::error::invalid_prefix,
    },
    invalid_string{
        .text = "y1b0jsk6g",
        .reason = "Invalid data character",
        .bytes_error = codecs::error::invalid_character,
        .words_error = codecs::error::invalid_character,
    },
    invalid_string{
        .text = "lt1igcx5c0",
        .reason = "Invalid data character",
        .bytes_error = codecs::error::invalid_character,
        .words_error = codecs::error::invalid_character,
    },
    invalid_string{
        .text = "in1muywd",
        .reason = "Too short checksum",
        .bytes_error = codecs::error::invalid_length,
        .words_error = codecs::error::invalid_length,
    },
    invalid_string{
        .text = "mm1crxm3i",
        .reason = "Invalid character in checksum",
        .bytes_error = codecs::error::invalid_character,
        .words_error = codecs::error::invalid_character,
    },
    invalid_string{
        .text = "au1s5cgom",
        .reason = "Invalid character in checksum",
        .bytes_error = codecs::error::invalid_character,
        .words_error = codecs::error::invalid_character,
    },
    invalid_string{
        .text = "M1VUXWEZ",
        .reason = "checksum calculated with uppercase form of HRP",
        .bytes_error = codecs::error::checksum_mismatch,
        .words_error = codecs::error::checksum_mismatch,
    },
    invalid_string{
        .text = "16plkw9",
        .reason = "empty HRP",
        .bytes_error = codecs::error::invalid_prefix,
        .words_error = codecs::error::invalid_prefix,
    },
    invalid_string{
        .text = "1p2gdwpf",
        .reason = "empty HRP",
        .bytes_error = codecs::error::invalid_padding,
        .words_error = codecs::error::invalid_prefix,
    },
};

/**
 BIP-173's valid segwit addresses: those of version 0 are segwit's in bech32; those of version 1
 and above were written in bech32 before BIP-350, and are still valid bech32 texts.
*/
inline constexpr std::array bip173_segwit_addresses{
    segwit_address{
        .address = "BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4",
        .script = "0014751e76e8199196d454941c45d1b3a323f1433bd6",
    },
    segwit_address{
        .address = "tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sl5k7",
        .script = "00201863143c14c5166804bd19203356da136c985678cd4d27a1b8c6329604903262",
    },
    segwit_address{
        .address = "bc1pw508d6qejxtdg4y5r3zarvary0c5xw7kw508d6qejxtdg4y5r3zarvary0c5xw7k7grplx",
        .script =
            "5128751e76e8199196d454941c45d1b3a323f1433bd6751e76e8199196d454941c45d1b3a323f1433bd6",
    },
    segwit_address{
        .address = "BC1SW50QA3JX3S",
        .script = "6002751e",
    },
    segwit_address{
        .address = "bc1zw508d6qejxtdg4y5r3zarvaryvg6kdaj",
        .script = "5210751e76e8199196d454941c45d1b3a323",
    },
    segwit_address{
        .address = "tb1qqqqqp399et2xygdj5xreqhjjvcmzhxw4aywxecjdzew6hylgvsesrxh6hy",
        .script = "0020000000c4a5cad46221b2a187905e5266362b99d5e91c6ce24d165dab93e86433",
    },
};

/** BIP-350's valid segwit addresses: version 0 in bech32, version 1 and above in bech32m. */
inline constexpr std::array bip350_segwit_addresses{
    segwit_address{
        .address = "BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4",
        .script = "0014751e76e8199196d454941c45d1b3a323f1433bd6",
    },
    segwit_address{
        .address = "tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sl5k7",
        .script = "00201863143c14c5166804bd19203356da136c985678cd4d27a1b8c6329604903262",
    },
    segwit_address{
        .address = "bc1pw508d6qejxtdg4y5r3zarvary0c5xw7kw508d6qejxtdg4y5r3zarvary0c5xw7kt5nd6y",
        .script =
            "5128751e76e8199196d454941c45d1b3a323f1433bd6751e76e8199196d454941c45d1b3a323f1433bd6",
    },
    segwit_address{
        .address = "BC1SW50QGDZ25J",
        .script = "6002751e",
    },
    segwit_address{
        .address = "bc1zw508d6qejxtdg4y5r3zarvaryvaxxpcs",
        .script = "5210751e76e8199196d454941c45d1b3a323",
    },
    segwit_address{
        .address = "tb1qqqqqp399et2xygdj5xreqhjjvcmzhxw4aywxecjdzew6hylgvsesrxh6hy",
        .script = "0020000000c4a5cad46221b2a187905e5266362b99d5e91c6ce24d165dab93e86433",
    },
    segwit_address{
        .address = "tb1pqqqqp399et2xygdj5xreqhjjvcmzhxw4aywxecjdzew6hylgvsesf3hn0c",
        .script = "5120000000c4a5cad46221b2a187905e5266362b99d5e91c6ce24d165dab93e86433",
    },
    segwit_address{
        .address = "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0",
        .script = "512079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
    },
};

/**
 BOLT 11's first example invoice, "Please make a donation of any amount using payment_hash
 0001...0102 to me \@03e7...d9ad" (the example's title, its hashes cut here): 304 characters, read
 by an instance of more than 90.
*/
inline constexpr std::string_view bolt11_donation_invoice =
    "lnbc1pvjluezsp5zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zygspp5qqqsyqcyq5rqwzqfqqqsyqcy"
    "q5rqwzqfqqqsyqcyq5rqwzqfqypqdpl2pkx2ctnv5sxxmmwwd5kgetjypeh2ursdae8g6twvus8g6rfwvs8qun0dfjkxa"
    "q9qrsgq357wnc5r2ueh7ck6q93dj32dlqnls087fxdwk8qakdyafkq3yap9us6v52vjjsrvywa6rt52cm9r9zqt8r2t7"
    "mlcwspyetp5h2tztugp9lfyql";

/** The invoice's timestamp, its first seven words read as one number, as BOLT 11's breakdown says.
 */
inline constexpr unsigned long long bolt11_donation_timestamp = 1496314658ULL;

}  // namespace webcpp::codecs::test

#endif
