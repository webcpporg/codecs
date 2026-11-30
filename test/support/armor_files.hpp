// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The armor's vectors of test/data/armor/ (its README.txt says where each comes from), read at run
// time from the directory WEBCPP_TEST_CODECS_ARMOR_DATA names (test/Jamfile, which gives WASI the
// directory through webcpp.data, as the fuzz corpus is): RFC 7468's examples with their DER, and
// the PEM files OpenSSL wrote, each with its label; and with_carriage_returns, a text's lines
// ended by a carriage return and a line feed.

#ifndef WEBCPP_CODECS_TEST_SUPPORT_ARMOR_FILES_HPP
#define WEBCPP_CODECS_TEST_SUPPORT_ARMOR_FILES_HPP

#ifndef WEBCPP_TEST_CODECS_ARMOR_DATA
#error "WEBCPP_TEST_CODECS_ARMOR_DATA names test/data/armor (test/Jamfile)"
#endif

#include <array>
#include <cstdint>
#include <cstdio>
#include <fstream>
#include <iterator>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace webcpp::codecs::test {

/** An armor of the directory, and the DER of its payload. */
struct armor_file {
    /** The file's name, without its extension: `<name>.pem` and `<name>.der`. */
    std::string_view name;
    /** The label of its boundaries. */
    std::string_view label;
};

/** RFC 7468's examples in the strict form, Figures 6 and 8 to 15, and OpenSSL's PEM files. */
inline constexpr std::array<armor_file, 11> armor_files{
    armor_file{.name = "rfc7468-figure-06-certificate", .label = "CERTIFICATE"},
    armor_file{.name = "rfc7468-figure-08-crl", .label = "X509 CRL"},
    armor_file{.name = "rfc7468-figure-09-pkcs10", .label = "CERTIFICATE REQUEST"},
    armor_file{.name = "rfc7468-figure-10-pkcs7", .label = "PKCS7"},
    armor_file{.name = "rfc7468-figure-11-cms", .label = "CMS"},
    armor_file{.name = "rfc7468-figure-12-pkcs8", .label = "PRIVATE KEY"},
    armor_file{.name = "rfc7468-figure-13-pkcs8-encrypted", .label = "ENCRYPTED PRIVATE KEY"},
    armor_file{.name = "rfc7468-figure-14-attribute-certificate", .label = "ATTRIBUTE CERTIFICATE"},
    armor_file{.name = "rfc7468-figure-15-spki", .label = "PUBLIC KEY"},
    armor_file{.name = "openssl-p256-spki", .label = "PUBLIC KEY"},
    armor_file{.name = "openssl-x509-certificate", .label = "CERTIFICATE"},
};

/** RFC 7468's Figure 7: a certificate with explanatory text before its BEGIN line. */
inline constexpr std::string_view armor_explanatory_file =
    "rfc7468-figure-07-certificate-explanatory-text";

/**
 The bytes of the directory's file `name`, as they are.

 @param name The file's name, its extension included.
 @return Its bytes, or nothing when it cannot be read, which is printed.
*/
inline std::optional<std::string> read_armor_data(std::string const& name) {
    std::string const path = std::string{WEBCPP_TEST_CODECS_ARMOR_DATA} + "/" + name;
    std::ifstream file{path, std::ios::binary};
    if (!file) {
        std::printf("cannot read %s\n", path.c_str());
        return std::nullopt;
    }
    return std::string{std::istreambuf_iterator<char>{file}, std::istreambuf_iterator<char>{}};
}

/** An armor file's text and its DER. */
struct armor_vector {
    /** The file. */
    armor_file file;
    /** The text of `<name>.pem`. */
    std::string text;
    /** The bytes of `<name>.der`; the DER of openssl-x509-certificate is Figure 6's. */
    std::vector<std::uint8_t> der;
};

/**
 Every file of @ref armor_files, read.

 @return The vectors; a file that cannot be read is left out, which the caller sees in the count.
*/
inline std::vector<armor_vector> read_armor_vectors() {
    std::vector<armor_vector> vectors;
    for (armor_file const& file : armor_files) {
        std::string const der_name = file.name == "openssl-x509-certificate"
                                         ? std::string{armor_files[0].name}
                                         : std::string{file.name};
        auto const text = read_armor_data(std::string{file.name} + ".pem");
        auto const der = read_armor_data(der_name + ".der");
        if (text && der) {
            vectors.push_back({.file = file, .text = *text, .der = {der->begin(), der->end()}});
        }
    }
    return vectors;
}

/** `text` with every line feed after a carriage return. */
inline std::string with_carriage_returns(std::string_view text) {
    std::string lines;
    for (char const character : text) {
        if (character == '\n') {
            lines += '\r';
        }
        lines += character;
    }
    return lines;
}

}  // namespace webcpp::codecs::test

#endif  // WEBCPP_CODECS_TEST_SUPPORT_ARMOR_FILES_HPP
