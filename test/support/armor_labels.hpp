// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The labels the armor's tests name in a type, for formats::basic_armor<Label> (D11): one type per
// label of test/data/armor/ and of the labels the tests configure formats::armor with, and
// with_basic_armor, which runs a check with the basic_armor of a label given at run time, so that
// every vector armor_t's tests run with armor(label) runs through basic_armor<L> of the same label.

#ifndef WEBCPP_CODECS_TEST_SUPPORT_ARMOR_LABELS_HPP
#define WEBCPP_CODECS_TEST_SUPPORT_ARMOR_LABELS_HPP

#include <webcpp/codecs/armor.hpp>

#include <string_view>

namespace webcpp::codecs::test {

/** A label in a type: `Text`, a constant of static storage. */
template <std::string_view const& Text>
struct label_of {
    /** The label. */
    static constexpr std::string_view value = Text;
};

/** The text of public_key_label. */
inline constexpr std::string_view public_key_text = "PUBLIC KEY";
/** The text of private_key_label. */
inline constexpr std::string_view private_key_text = "PRIVATE KEY";
/** The text of certificate_label. */
inline constexpr std::string_view certificate_text = "CERTIFICATE";
/** The text of crl_label. */
inline constexpr std::string_view crl_text = "X509 CRL";
/** The text of certificate_request_label. */
inline constexpr std::string_view certificate_request_text = "CERTIFICATE REQUEST";
/** The text of pkcs7_label. */
inline constexpr std::string_view pkcs7_text = "PKCS7";
/** The text of cms_label. */
inline constexpr std::string_view cms_text = "CMS";
/** The text of encrypted_private_key_label. */
inline constexpr std::string_view encrypted_private_key_text = "ENCRYPTED PRIVATE KEY";
/** The text of attribute_certificate_label. */
inline constexpr std::string_view attribute_certificate_text = "ATTRIBUTE CERTIFICATE";
/** The text of letter_label. */
inline constexpr std::string_view letter_text = "A";
/** The text of spaced_label. */
inline constexpr std::string_view spaced_text = "A B";
/** The text of separated_label. */
inline constexpr std::string_view separated_text = "a-b c";
/** The text of punctuation_label. */
inline constexpr std::string_view punctuation_text = "!~";
/** The text of mixed_label. */
inline constexpr std::string_view mixed_text = "x-y z";

/** "PUBLIC KEY". */
using public_key_label = label_of<public_key_text>;
/** "PRIVATE KEY". */
using private_key_label = label_of<private_key_text>;
/** "CERTIFICATE". */
using certificate_label = label_of<certificate_text>;
/** "X509 CRL". */
using crl_label = label_of<crl_text>;
/** "CERTIFICATE REQUEST". */
using certificate_request_label = label_of<certificate_request_text>;
/** "PKCS7". */
using pkcs7_label = label_of<pkcs7_text>;
/** "CMS". */
using cms_label = label_of<cms_text>;
/** "ENCRYPTED PRIVATE KEY". */
using encrypted_private_key_label = label_of<encrypted_private_key_text>;
/** "ATTRIBUTE CERTIFICATE". */
using attribute_certificate_label = label_of<attribute_certificate_text>;
/** "A". */
using letter_label = label_of<letter_text>;
/** "A B". */
using spaced_label = label_of<spaced_text>;
/** "a-b c". */
using separated_label = label_of<separated_text>;
/** "!~". */
using punctuation_label = label_of<punctuation_text>;
/** "x-y z". */
using mixed_label = label_of<mixed_text>;

/** Labels, by type. */
template <class... Labels>
struct label_list {};

/** Every label of the tests in a type. */
using known_labels =
    label_list<public_key_label, private_key_label, certificate_label, crl_label,
               certificate_request_label, pkcs7_label, cms_label, encrypted_private_key_label,
               attribute_certificate_label, letter_label, spaced_label, separated_label,
               punctuation_label, mixed_label>;

/**
 Calls `use` with `formats::basic_armor<L>{}` for the known label `L` whose value is `label`.

 @return Whether there was one, so that a label the list lacks is a failure, not a silent pass.
*/
template <class Use, class... Labels>
bool with_basic_armor_of(std::string_view label, Use const& use, label_list<Labels...> /*labels*/) {
    return ((Labels::value == label ? (use(formats::basic_armor<Labels>{}), true) : false) || ...);
}

/** with_basic_armor_of over every known label. */
template <class Use>
bool with_basic_armor(std::string_view label, Use const& use) {
    return with_basic_armor_of(label, use, known_labels{});
}

/** The label of an armor format: the one it holds, or its type's. */
inline std::string_view label_of_format(formats::armor_t const& format) noexcept {
    return format.label();
}

/** The label of an armor format: the one it holds, or its type's. */
template <class Label>
constexpr std::string_view label_of_format(formats::basic_armor<Label> const& /*format*/) noexcept {
    return Label::value;
}

}  // namespace webcpp::codecs::test

#endif  // WEBCPP_CODECS_TEST_SUPPORT_ARMOR_LABELS_HPP
