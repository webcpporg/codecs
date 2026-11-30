// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The fuzz target of percent (D15): every input is a text decoded in formats::percent, through the
// buffer form with no heap and through its public and secret streams, each split where the input's
// seed chooses, which give the same bytes or the same error; the bytes are Boost.URL's own decode
// of the text, its error mapped as percent maps it, and a plain reading's
// (support/percent_oracle.hpp); what decodes encodes to a text that decodes to the same bytes, and
// no more, since decode is not canonical (`%41` and `A` both give `A`, `%2f` is written again as
// `%2F`; pre-flight F8); the input's bytes are also encoded, and their text checked alike
// (target.hpp). The same input is checked in percent with pchars and a plus for a space, and with
// a set of everything but the unreserved characters and lower-case digits, so that each option and
// set the format takes is run by the one target.

#include "target.hpp"

#include "../support/percent_oracle.hpp"

#include <webcpp/codecs/percent.hpp>

#include <boost/url/encoding_opts.hpp>
#include <boost/url/rfc/pchars.hpp>
#include <boost/url/rfc/reserved_chars.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>

namespace {

namespace formats = webcpp::codecs::formats;
namespace test = webcpp::codecs::test;

/**
 Checks `format` on `input`: the stream, the round trip and the second pass of `check_decoder`, and
 that the one-shot decode of the input's text is Boost.URL's and the plain reading's.

 @param format The format.
 @param options Its options, which Boost.URL's decode takes.
 @param input The fuzzer's input, a split seed and a text.
*/
void check(formats::percent_t const& format, boost::urls::encoding_opts options,
           std::span<std::uint8_t const> input) {
    test::check_decoder(format, input, test::round_trip::same_bytes);
    std::size_t const seed_size = std::min(input.size(), test::split_seed_size);
    std::span<std::uint8_t const> const text_bytes = input.subspan(seed_size);
    std::string_view const text{reinterpret_cast<char const*>(text_bytes.data()),
                                text_bytes.size()};
    auto const oracle = test::oracle_decode(text, options);
    auto const decoded = webcpp::codecs::decode(format, text);
    test::fuzz_detail::expect(oracle.has_value() == decoded.has_value(),
                              "the decode's verdict differs from Boost.URL's");
    if (decoded.has_value()) {
        test::fuzz_detail::expect(decoded.value() == oracle.value(),
                                  "the decode's bytes differ from Boost.URL's");
    } else {
        test::fuzz_detail::expect(decoded.error() == oracle.error(),
                                  "the decode's error differs from Boost.URL's");
    }
    test::plain_reading const plain = test::plain_decode(text, options.space_as_plus);
    test::fuzz_detail::expect(plain.fault.has_value() == !decoded.has_value() &&
                                  (decoded.has_value() ? plain.bytes == decoded.value()
                                                       : *plain.fault == decoded.error()),
                              "the decode differs from the plain reading");
}

}  // namespace

// NOLINTNEXTLINE(readability-identifier-naming): libFuzzer's name for the target
extern "C" int LLVMFuzzerTestOneInput(std::uint8_t const* data, std::size_t size) {
    std::span<std::uint8_t const> const input{data, size};
    check(formats::percent, boost::urls::encoding_opts{}, input);
    boost::urls::encoding_opts const plus(true);
    check(formats::percent(boost::urls::pchars, plus), plus, input);
    boost::urls::encoding_opts const lower_case(false, true);
    check(formats::percent(boost::urls::reserved_chars, lower_case), lower_case, input);
    return 0;
}
