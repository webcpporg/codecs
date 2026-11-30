// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// Percent-encoding over Boost.URL: a path segment and a query value, each with the CharSet of the
// URL's grammar that holds it, written into a URL as it is built with Boost.URL's own string token.

// tag::example[]
#include <webcpp/codecs.hpp>
#include <webcpp/codecs/percent.hpp>

#include <boost/url/encoding_opts.hpp>
#include <boost/url/grammar/string_token.hpp>
#include <boost/url/rfc/pchars.hpp>

#include <iostream>
#include <string>
#include <string_view>

namespace codecs = webcpp::codecs;
namespace formats = webcpp::codecs::formats;
namespace urls = boost::urls;

int main() {
    // The last two bytes are the UTF-8 of an e with an acute accent.
    std::string_view const segment = "tea & coffee/ caf\xC3\xA9";

    // A path segment leaves the characters of RFC 3986's pchar as they are. Boost.URL's string
    // token appends to the URL, which is how Boost.URL's own functions are given their results.
    std::string url = "https://example.com/files/";
    auto const path = formats::percent(urls::pchars);
    if (!codecs::encode(path, segment, urls::string_token::append_to(url))) {
        return 1;
    }
    std::cout << "url: " << url << '\n';

    // The default format leaves the unreserved characters alone, and escapes the rest.
    auto const unreserved = codecs::encode(formats::percent, segment);
    if (!unreserved) {
        return 1;
    }
    std::cout << "unreserved only: " << *unreserved << '\n';

    // A query value writes a space as a plus sign, and a plus sign as %2B.
    auto const query = formats::percent(urls::pchars, urls::encoding_opts{true});
    auto const value = codecs::encode(query, std::string_view{"a b+c"});
    if (!value) {
        return 1;
    }
    std::cout << "query: q=" << *value << '\n';

    // Decode is Boost.URL's, byte for byte; the default result is a vector of bytes.
    auto const decoded = codecs::decode(path, std::string_view{"tea%20&%20coffee%2F%20caf%C3%A9"});
    if (!decoded) {
        return 1;
    }
    std::cout << "decoded: " << std::string{decoded->begin(), decoded->end()} << '\n';
    auto const plus = codecs::decode(query, std::string_view{"a+b%2Bc"});
    if (!plus) {
        return 1;
    }
    std::cout << "a plus is a space: " << std::string{plus->begin(), plus->end()} << '\n';

    // A truncated escape and a bad digit are errors of codecs, values.
    std::cout << "%4: " << codecs::decode(path, std::string_view{"%4"}).error().message() << '\n';
    std::cout << "%zz: " << codecs::decode(path, std::string_view{"%zz"}).error().message() << '\n';
}

// end::example[]
