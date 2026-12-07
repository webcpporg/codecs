// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

#include <webcpp/codecs/config.hpp>

#include <array>
#include <boost/core/lightweight_test.hpp>
#include <webcpp/codecs/base64.hpp>
#include <webcpp/codecs/hex.hpp>

namespace codecs = webcpp::codecs;

namespace {
struct observed_format : codecs::formats::hex_t {
    std::size_t* entries;
    bool invalid{};

    explicit observed_format(std::size_t& calls)
        : codecs::formats::hex_t(codecs::formats::hex), entries(&calls) {}
};

struct observed_value {
    std::size_t* published{};
    bool invalid{};
};

struct bounded_observed_value : observed_value {};

struct secret_observed_value : observed_value {};

}  // namespace

namespace webcpp::codecs {
template <>
struct codec<observed_format> : codec<formats::hex_t> {
    static std::optional<error> configuration_fault(observed_format const& format) noexcept {
        return format.invalid ? std::optional<error>{error::invalid_prefix} : std::nullopt;
    }
};

template <>
struct operation_entry<observed_format> {
    static void begin(observed_format const& format) noexcept { ++*format.entries; }
};

template <>
struct value_codec<observed_format, observed_value> {
    static constexpr output_kind output = output_kind::bytes;

    static std::size_t encoded_size(observed_format const& /*unused*/,
                                    observed_value const& value) noexcept {
        return value.invalid ? 0 : 1;
    }

    static result<std::size_t> encode(observed_format const& /*unused*/,
                                      observed_value const& value,
                                      std::span<std::uint8_t> output_bytes) noexcept {
        ++*value.published;
        if (value.invalid) {
            return error::invalid_length;
        }
        if (output_bytes.empty()) {
            return error::output_too_small;
        }
        output_bytes[0] = 0xab;
        return 1;
    }

    static result<std::size_t> encode_for_size(observed_format const& /*unused*/,
                                               observed_value const& value,
                                               std::span<std::uint8_t> output_bytes) noexcept {
        if (value.invalid) {
            return error::invalid_length;
        }
        if (output_bytes.empty()) {
            return error::output_too_small;
        }
        output_bytes[0] = 0xab;
        return 1;
    }
};

template <>
struct value_codec<observed_format, bounded_observed_value>
    : value_codec<observed_format, observed_value> {
    static constexpr std::size_t max_encoded_size = 1;
};

template <>
struct value_codec<observed_format, secret_observed_value>
    : value_codec<observed_format, observed_value> {
    using base = value_codec<observed_format, observed_value>;
    using base::encode;
    using base::encode_for_size;
    static constexpr bool secret = true;
    static constexpr std::size_t max_encoded_size = 1;

    static result<std::size_t> encode(detail::secret_tag /* secret */,
                                      observed_format const& format,
                                      secret_observed_value const& value,
                                      std::span<std::uint8_t> output_bytes) noexcept {
        return base::encode(format, value, output_bytes);
    }

    static result<std::size_t> encode_for_size(detail::secret_tag /* secret */,
                                               observed_format const& format,
                                               secret_observed_value const& value,
                                               std::span<std::uint8_t> output_bytes) noexcept {
        return base::encode_for_size(format, value, output_bytes);
    }
};
}  // namespace webcpp::codecs

namespace {
// Given an observer, every public byte conversion enters once before any rejection.
void public_forms() {
    std::size_t entries = 0;
    observed_format format(entries);
    const std::array<std::uint8_t, 1> bytes{0xab};
    std::array<char, 2> text{};
    std::array<std::uint8_t, 1> output{};
    BOOST_TEST_EQ(codecs::encoded_size(format, bytes), 2U);
    BOOST_TEST_EQ(entries, 0U);
    BOOST_TEST(codecs::encode(format, bytes, std::span<char>(text)).has_value());
    BOOST_TEST_EQ(entries, 1U);
    BOOST_TEST(codecs::encode(format, bytes, codecs::tokens::automatic{}).has_value());
    BOOST_TEST_EQ(entries, 2U);
    BOOST_TEST(codecs::encode(format, bytes, codecs::tokens::fixed<2>{}).has_value());
    BOOST_TEST_EQ(entries, 3U);
    BOOST_TEST(codecs::decode(format, "ab").has_value());
    BOOST_TEST_EQ(entries, 4U);
    BOOST_TEST((codecs::decode<std::array<std::uint8_t, 1>>(format, "ab").has_value()));
    BOOST_TEST_EQ(entries, 5U);
    BOOST_TEST(codecs::decode(format, "ab", std::span<std::uint8_t>(output)).has_value());
    BOOST_TEST_EQ(entries, 6U);
    BOOST_TEST(codecs::decode(format, "ab", codecs::tokens::automatic{}).has_value());
    BOOST_TEST_EQ(entries, 7U);
    format.invalid = true;
    BOOST_TEST(!codecs::encode(format, bytes));
    BOOST_TEST_EQ(entries, 8U);
    BOOST_TEST(!codecs::decode(format, "ab"));
    BOOST_TEST_EQ(entries, 9U);
}

// Given exact sizing through nested compositions, intermediate writes cannot publish diagnostics.
template <class Value>
void quiet_composition() {
    std::size_t entries = 0;
    std::size_t published = 0;
    auto const chain = codecs::over{codecs::formats::base64, observed_format(entries)};
    auto const nested = codecs::over{codecs::formats::base64, chain};
    Value value{};
    value.published = &published;
    value.invalid = true;
    BOOST_TEST_EQ(codecs::encoded_size(chain, value), 0U);
    BOOST_TEST_EQ(codecs::encoded_size(nested, value), 0U);
    BOOST_TEST_EQ(entries, 0U);
    BOOST_TEST_EQ(published, 0U);
    value.invalid = false;
    BOOST_TEST_EQ(codecs::encoded_size(nested, value), 8U);
    BOOST_TEST_EQ(entries, 0U);
    BOOST_TEST_EQ(published, 0U);
    std::array<char, 1> short_output{};
    auto const rejected = codecs::encode(nested, value, std::span<char>(short_output));
    BOOST_TEST(rejected.has_error());
    if (rejected.has_error()) {
        BOOST_TEST(rejected.error() == codecs::error::output_too_small);
    }
    BOOST_TEST_EQ(entries, 1U);
    BOOST_TEST_EQ(published, 0U);
    BOOST_TEST(codecs::encode(nested, value).has_value());
    BOOST_TEST_EQ(entries, 2U);
    BOOST_TEST_EQ(published, 1U);
}

}  // namespace

int main() {
    public_forms();
    quiet_composition<observed_value>();
    quiet_composition<bounded_observed_value>();
    quiet_composition<secret_observed_value>();
    return boost::report_errors();
}
