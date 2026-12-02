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

/** The label "PUBLIC KEY". */
struct public_key_label {
    /** The label. */
    static constexpr std::string_view value = "PUBLIC KEY";
};

/** The label "PRIVATE KEY". */
struct private_key_label {
    /** The label. */
    static constexpr std::string_view value = "PRIVATE KEY";
};

/** The label "CERTIFICATE". */
struct certificate_label {
    /** The label. */
    static constexpr std::string_view value = "CERTIFICATE";
};

/** The label "X509 CRL". */
struct crl_label {
    /** The label. */
    static constexpr std::string_view value = "X509 CRL";
};

/** The label "CERTIFICATE REQUEST". */
struct certificate_request_label {
    /** The label. */
    static constexpr std::string_view value = "CERTIFICATE REQUEST";
};

/** The label "PKCS7". */
struct pkcs7_label {
    /** The label. */
    static constexpr std::string_view value = "PKCS7";
};

/** The label "CMS". */
struct cms_label {
    /** The label. */
    static constexpr std::string_view value = "CMS";
};

/** The label "ENCRYPTED PRIVATE KEY". */
struct encrypted_private_key_label {
    /** The label. */
    static constexpr std::string_view value = "ENCRYPTED PRIVATE KEY";
};

/** The label "ATTRIBUTE CERTIFICATE". */
struct attribute_certificate_label {
    /** The label. */
    static constexpr std::string_view value = "ATTRIBUTE CERTIFICATE";
};

/** The label "A". */
struct letter_label {
    /** The label. */
    static constexpr std::string_view value = "A";
};

/** The label "A B". */
struct spaced_label {
    /** The label. */
    static constexpr std::string_view value = "A B";
};

/** The label "a-b c". */
struct separated_label {
    /** The label. */
    static constexpr std::string_view value = "a-b c";
};

/** The label "!~". */
struct punctuation_label {
    /** The label. */
    static constexpr std::string_view value = "!~";
};

/** The label "x-y z". */
struct mixed_label {
    /** The label. */
    static constexpr std::string_view value = "x-y z";
};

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
