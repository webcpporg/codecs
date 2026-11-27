// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

/**
 The options that more than one format takes, which each format's header brings with it: today
 `formats::padding`, of base64 and base64url (`<webcpp/codecs/base64.hpp>`) and of base32 and
 base32hex.
*/
#ifndef WEBCPP_CODECS_DETAIL_FORMATS_OPTIONS_HPP
#define WEBCPP_CODECS_DETAIL_FORMATS_OPTIONS_HPP

#include <webcpp/codecs/config.hpp>

namespace webcpp::codecs::formats {

/**
 Whether a format writes its padding, `=`, which RFC 4648 section 3.2 completes the last group with.

 Decode takes the choice as the rule: a text with the padding the option does not give is refused
 with @ref error::invalid_padding. A value of neither enumerator, cast from another integer
 (`formats::padding{0}`), is read as `written`, RFC 4648's own form: a format omits its padding for
 `padding::omitted` alone, as each format that takes the option (base64's, base32's) does.
*/
enum class padding : unsigned char {
    /** The last group is completed with `=` to a whole group: RFC 4648's own form. */
    written = 1,
    /** No `=`: the last group is as short as its bytes make it (JOSE's and URLs' form). */
    omitted = 2,
};

}  // namespace webcpp::codecs::formats

namespace webcpp::codecs::detail {

/**
 What the formats that take the padding option have in common as values: the option and the call
 that chooses it, in the type of the format that derives from it.

 @tparam Format The format's type, which derives from this one (the curiously recurring template).
 @tparam OmittedByDefault Whether the format omits its padding by default (base64url does).
*/
template <class Format, bool OmittedByDefault>
// A format is an aggregate a program value-initialises, `formats::base64_t{}`, so that the base's
// constructor must be public.
// NOLINTNEXTLINE(bugprone-crtp-constructor-accessibility): the formats are public aggregates
struct padding_options {
    /** Whether the padding `=` is written; decode requires it exactly then. */
    formats::padding padding_option =
        OmittedByDefault ? formats::padding::omitted : formats::padding::written;

    /**
     The format with the padding `chosen`.

     @param chosen The padding.
     @return The configured format.
    */
    [[nodiscard]] constexpr Format operator()(formats::padding chosen) const noexcept {
        Format configured{};
        configured.padding_option = chosen;
        return configured;
    }
};

/**
 Whether a format that takes the padding option writes its padding: any option but
 `padding::omitted`, so that a value cast into the enum is read as the RFC's own form.

 @tparam Format The format's type.
 @param format_value The format.
 @return Whether the padding is written.
*/
template <class Format>
[[nodiscard]] constexpr bool padding_is_written(Format const& format_value) noexcept {
    return format_value.padding_option != formats::padding::omitted;
}

}  // namespace webcpp::codecs::detail

#endif  // WEBCPP_CODECS_DETAIL_FORMATS_OPTIONS_HPP
