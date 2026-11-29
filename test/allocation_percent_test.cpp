// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// percent's forms that allocate nothing leave the count where it was (the spec's "Streams allocate
// nothing" and the allocation requirement, on percent): the buffer forms, the fixed results, the
// typed decodes into fixed types, the tokens of a static bound and the secret fixed results; its
// stream encoder and decoder over 1 MiB of random bytes or of their text in random chunks, public
// and secret, and each and buffered in place over its encoder; every call made under
// support/counting.hpp's replacement of every form of operator new, after its control. Boost.URL's
// compiled decode and encode are called inside the windows: they allocate nothing. This is a
// program of its own, with the percent target, so that allocation_test.cpp links no Boost.URL.

#include "support/counting.hpp"

#include "support/allocation_checks.hpp"
#include "support/samples.hpp"

#include <webcpp/codecs.hpp>
#include <webcpp/codecs/percent.hpp>
#include <webcpp/secure/secret.hpp>

#include <boost/core/lightweight_test.hpp>
#include <boost/url/encoding_opts.hpp>
#include <boost/url/rfc/pchars.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <random>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {

namespace codecs = webcpp::codecs;
namespace formats = webcpp::codecs::formats;
namespace test = webcpp::codecs::test;
namespace urls = boost::urls;

/**
 percent's buffer forms, fixed results, typed decodes into fixed types, tokens of a static bound and
 secret fixed results allocate nothing, on every path: with the default set and with pchars and a
 plus for a space, accepted and refused.
*/
void check_one_shot_forms() {
    std::array<std::uint8_t, 32> digest = test::digest_bytes();
    digest[0] = ' ';
    digest[1] = '~';
    digest[2] = 0xff;
    webcpp::secure::secret<32> const key;
    auto const query = formats::percent(urls::pchars, urls::encoding_opts(true));
    std::array<char, 96> text{};
    std::array<std::uint8_t, 96> decoded{};
    auto const fixed_text = codecs::encode(formats::percent, digest);  // built before the windows
    std::size_t volatile sink = 0;
    bool volatile verdict = false;
    test::expect_no_allocation("percent's buffer forms and sizes", [&] {
        sink = codecs::encoded_size(formats::percent, digest);
        sink = codecs::max_decoded_size(formats::percent, fixed_text.value().view());
        std::size_t const size = codecs::encoded_size(formats::percent, digest);
        std::size_t const query_size = codecs::encoded_size(query, digest);
        verdict = codecs::encode(formats::percent, digest, text).has_value() &&
                  codecs::decode(formats::percent, std::string_view{text.data(), size}, decoded)
                      .has_value() &&
                  std::ranges::equal(std::span{decoded}.first(32), digest) &&
                  codecs::encode(query, digest, text).has_value() &&
                  codecs::decode(query, std::string_view{text.data(), query_size}, decoded)
                      .has_value() &&
                  std::ranges::equal(std::span{decoded}.first(32), digest);
    });
    BOOST_TEST(verdict);
    test::expect_no_allocation("percent's refused buffer forms", [&] {
        verdict =
            codecs::encode(formats::percent, digest, std::span{text}.first(10)).has_value() ||
            codecs::decode(formats::percent, std::string_view{"abc%4"}, decoded).has_value() ||
            codecs::decode(formats::percent, std::string_view{"a%g"}, decoded).has_value() ||
            codecs::decode(formats::percent, std::string_view{"%41%42"},
                           std::span{decoded}.first(1))
                .has_value();
    });
    BOOST_TEST(!verdict);
    test::expect_no_allocation("percent's fixed results and tokens", [&] {
        auto const encoded = codecs::encode(formats::percent, digest);
        auto const back = codecs::decode(formats::percent, encoded.value());
        auto const into_array = codecs::decode<std::array<std::uint8_t, 4>>(
            formats::percent, std::string_view{"a%20%7e%FF"});
        auto const into_bytes =
            codecs::decode<codecs::bytes<96>>(formats::percent, fixed_text.value().view());
        auto const through_fixed =
            codecs::encode(formats::percent, digest, codecs::tokens::fixed<96>{});
        auto const fixed_back =
            codecs::decode(formats::percent, fixed_text.value(), codecs::tokens::fixed<96>{});
        verdict = encoded.has_value() && back.has_value() && into_array.has_value() &&
                  into_bytes.has_value() && through_fixed.has_value() && fixed_back.has_value() &&
                  back.value().size() == 32;
    });
    BOOST_TEST(verdict);
    test::expect_no_allocation("percent's secret fixed results", [&] {
        auto const from_key = codecs::encode(formats::percent, key);
        auto const through_token = codecs::encode(formats::percent, digest, codecs::tokens::secret);
        auto const into_secret = codecs::decode<webcpp::secure::secret<4>>(
            formats::percent, std::string_view{"%01%02%03%04"});
        auto const into_secret_bytes =
            codecs::decode<codecs::secret_bytes<96>>(formats::percent, fixed_text.value().view());
        auto const secret_back =
            codecs::decode(formats::percent, fixed_text.value(), codecs::tokens::secret);
        std::array<char, 96> secret_text{};
        auto const secret_buffer = codecs::encode(formats::percent, key, std::span{secret_text});
        verdict = from_key.has_value() && through_token.has_value() && into_secret.has_value() &&
                  into_secret_bytes.has_value() && secret_back.has_value() &&
                  secret_buffer.has_value() && codecs::encoded_size(formats::percent, key) > 0;
    });
    BOOST_TEST(verdict);
    static_cast<void>(sink);
}

/**
 percent's streams of 1 MiB allocate nothing (the spec's "Streams allocate nothing", on percent):
 random bytes in random chunks through encoder(percent) piped into decoder(percent), drained into a
 fixed span and compared as it goes; the text of the bytes decoded by a secret decoder likewise, and
 the bytes through a secret encoder into the same text.
*/
void check_mebibyte() {
    std::vector<std::uint8_t> input(std::size_t{1024} * 1024);
    // A fixed seed, so that every lane and every run sees the same bytes.
    // NOLINTNEXTLINE(bugprone-random-generator-seed,cert-msc32-c,cert-msc51-cpp)
    std::mt19937_64 generator{20261126};
    std::ranges::generate(input, [&] { return static_cast<std::uint8_t>(generator()); });
    std::string const text = codecs::encode(formats::percent, input).value();
    bool volatile verdict = false;
    test::expect_no_allocation("1 MiB through pipe(encoder(percent), decoder(percent))", [&] {
        auto piped =
            codecs::pipe(codecs::encoder(formats::percent), codecs::decoder(formats::percent));
        verdict =
            test::stream_in_random_chunks<777>(piped, std::span<std::uint8_t const>{input},
                                               std::span<std::uint8_t const>{input}, generator);
    });
    BOOST_TEST(verdict);
    test::expect_no_allocation("1 MiB of percent text through a secret decoder(percent)", [&] {
        auto decoder = codecs::decoder(formats::percent, codecs::secret_operation);
        verdict = test::stream_in_random_chunks<555>(
            decoder, test::characters_of(text), std::span<std::uint8_t const>{input}, generator);
    });
    BOOST_TEST(verdict);
    test::expect_no_allocation("1 MiB through a secret encoder(percent)", [&] {
        auto encoder = codecs::encoder(formats::percent, codecs::secret_operation);
        verdict = test::stream_in_random_chunks<333>(encoder, std::span<std::uint8_t const>{input},
                                                     test::characters_of(text), generator);
    });
    BOOST_TEST(verdict);
}

/**
 percent's small streams allocate nothing once made: encoder(percent) in a configuration, a secret
 decoder and a secret encoder, streamed, moved and reset; and each and buffered in place over
 encoder(percent).
*/
void check_small_streams() {
    bool volatile verdict = false;
    std::array<std::uint8_t, 6> const bytes{0x01, ' ', 0x45, '~', 0x89, 0xab};
    std::array<char, 32> text{};
    std::array<std::uint8_t, 6> decoded{};
    auto const query = formats::percent(urls::pchars, urls::encoding_opts(true));
    test::expect_no_allocation("encoder(percent), a secret decoder and a secret encoder", [&] {
        auto encoder = codecs::encoder(query);
        bool streamed = encoder.send(bytes).has_value() &&
                        encoder.receive(std::span{text}.first(3)).has_value() &&
                        encoder.receive(std::span{text}.subspan(3, 4)).has_value() &&
                        encoder.flush().has_value() &&
                        encoder.receive(std::span{text}.subspan(7)).has_value();
        auto moved{std::move(encoder)};
        moved.reset();
        auto secret_decoder = codecs::decoder(query, codecs::secret_operation);
        streamed = streamed &&
                   secret_decoder.send(std::span<char const>{text}.first(6)).has_value() &&
                   secret_decoder.receive(decoded).has_value() &&
                   secret_decoder.send(std::span<char const>{text}.subspan(6, 11)).has_value() &&
                   secret_decoder.flush().has_value() &&
                   secret_decoder.receive(std::span{decoded}.subspan(2)).has_value();
        auto moved_decoder{std::move(secret_decoder)};
        moved_decoder.reset();
        auto secret_encoder = codecs::encoder(formats::percent, codecs::secret_operation);
        streamed = streamed && secret_encoder.send(bytes).has_value() &&
                   secret_encoder.receive(std::span{text}.first(1)).has_value();
        auto moved_secret{std::move(secret_encoder)};
        moved_secret.reset();
        verdict = streamed && text[0] == '%';
    });
    BOOST_TEST(verdict);
    test::expect_no_allocation("each and buffered in place over encoder(percent)", [&] {
        auto each = codecs::each(codecs::encoder(formats::percent), codecs::capacity<3>);
        bool streamed = each.send(bytes).has_value() &&
                        each.receive(std::span{text}.first(1)).has_value() &&
                        each.receive(std::span{text}.subspan(1, 1)).has_value();
        auto buffered = codecs::buffered(
            codecs::encoder(formats::percent, codecs::secret_operation), codecs::capacity<6>);
        std::array<char, 32> text_buffer{};
        streamed = streamed && buffered.send(bytes).has_value() && buffered.flush().has_value() &&
                   buffered.receive(text_buffer).has_value();
        auto moved_buffered{std::move(buffered)};
        moved_buffered.reset();
        verdict = streamed && text_buffer[0] == '%' && text_buffer[1] == '0';
    });
    BOOST_TEST(verdict);
}

}  // namespace

int main() {
    std::printf("c_allocations_counted=%d\n", test::c_allocations_counted ? 1 : 0);
    test::control_counts_every_form();
    check_one_shot_forms();
    check_mebibyte();
    check_small_streams();
    return boost::report_errors();
}
