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

#endif  // WEBCPP_CODECS_DETAIL_FORMATS_OPTIONS_HPP
