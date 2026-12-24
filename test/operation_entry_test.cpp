// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

#include <webcpp/codecs/config.hpp>

#include "support/allocators.hpp"

#include <array>
#include <boost/core/lightweight_test.hpp>
#include <limits>
#include <memory>
#include <new>
#include <vector>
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
    mutable std::size_t counts{};
    mutable std::size_t appends{};

    std::size_t* published{};
    bool invalid{};
};

// Policy dispatch must never call unrelated functions in the application's namespace.
void enter_operation(observed_format const&) = delete;
void encode(observed_format const&, observed_value const&) = delete;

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
        ++value.counts;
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

    template <class A>
    static result<std::size_t> encode_append(observed_format const& /*unused*/,
                                             observed_value const& value,
                                             std::vector<std::uint8_t, A>& out) {
        ++value.appends;
        out.push_back(0xab);
        if (value.invalid) {
            // Fail after writing part of the output. A failing allocator can also
            // interrupt the write while growing the vector.
            out.reserve(out.capacity() + 1);
            return error::invalid_length;
        }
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
template <class Value, class Policy>
concept accepts_policy = requires(observed_format format, Value value, Policy policy) {
    codecs::encode(format, value, policy);
};

using reuse_policy = decltype(codecs::tokens::reuse(std::declval<std::vector<std::uint8_t>&>()));
static_assert(!accepts_policy<secret_observed_value, reuse_policy>);
static_assert(!accepts_policy<std::uint8_t, reuse_policy>);

static_assert(!accepts_policy<secret_observed_value, decltype(codecs::tokens::dynamic)>);
static_assert(!accepts_policy<secret_observed_value, decltype(codecs::tokens::reserve(16))>);

void fresh_output_policies() {
    std::size_t entries{};
    std::size_t published{};
    observed_format const format(entries);
    observed_value value{};
    value.published = &published;
    auto const exact = codecs::encode(format, value, codecs::tokens::exact);
    BOOST_TEST(exact && exact->size() == 1 && exact->front() == 0xab);
    BOOST_TEST_EQ(entries, 1U);
    BOOST_TEST_EQ(published, 1U);
    BOOST_TEST_EQ(value.counts, 1U);

    auto const grown = codecs::encode(format, value, codecs::tokens::dynamic);
    BOOST_TEST(grown && exact && *grown == *exact);
    auto const reserved = codecs::encode(format, value, codecs::tokens::reserve(1024));
    BOOST_TEST(reserved && exact && *reserved == *exact && reserved->capacity() >= 1024);
    BOOST_TEST_EQ(entries, 3U);
    BOOST_TEST_EQ(value.counts, 1U);
    BOOST_TEST_EQ(value.appends, 2U);

    value.invalid = true;
    auto const failed = codecs::encode(format, value, codecs::tokens::dynamic);
    BOOST_TEST(!failed && failed.error() == codecs::error::invalid_length);
    BOOST_TEST_EQ(value.appends, 3U);
    BOOST_TEST_EQ(entries, 4U);
    BOOST_TEST_EQ(value.counts, 1U);
}

void an_excessive_reservation_checks_faults_first() {
    std::size_t entries{};
    observed_format format(entries);
    observed_value const value{};
    codecs::test::wipe_checking_allocator<char> const allocator;
    auto const policy = codecs::tokens::reserve(std::numeric_limits<std::size_t>::max(), allocator);
    format.invalid = true;
    auto const refused = codecs::encode(format, value, policy);
    BOOST_TEST(!refused && refused.error() == codecs::error::invalid_prefix);
    format.invalid = false;
    auto const excessive = codecs::encode(format, value, policy);
    BOOST_TEST(!excessive && excessive.error() == codecs::error::input_too_long);
    BOOST_TEST_EQ(allocator.state()->allocations, 0U);
    BOOST_TEST_EQ(entries, 2U);
    BOOST_TEST_EQ(value.counts, 0U);
    BOOST_TEST_EQ(value.appends, 0U);
}

void one_pass_allocators() {
    std::size_t entries{};
    observed_format format(entries);
    observed_value const value{};
    codecs::test::wipe_checking_allocator<char> const allocator;
    auto const policy = codecs::tokens::reserve(1024, allocator);
    format.invalid = true;
    auto const refused = codecs::encode(format, value, policy);
    BOOST_TEST(!refused && refused.error() == codecs::error::invalid_prefix);
    BOOST_TEST_EQ(allocator.state()->allocations, 0U);
    BOOST_TEST_EQ(value.appends, 0U);
    format.invalid = false;
    auto const reserved = codecs::encode(format, value, policy);
    BOOST_TEST(reserved && reserved->capacity() >= 1024);
    BOOST_TEST_EQ(allocator.state()->allocations, 1U);
    auto const grown = codecs::encode(format, value, codecs::tokens::dynamic(allocator));
    BOOST_TEST(grown && reserved && *grown == *reserved);
    BOOST_TEST_EQ(allocator.state()->allocations, 2U);
    BOOST_TEST_EQ(entries, 3U);
    BOOST_TEST_EQ(value.counts, 0U);
}

void reuse_preserves_the_prefix() {
    std::size_t entries{};
    observed_format format(entries);
    observed_value value{};
    std::vector<std::uint8_t> bytes{0x11};
    bytes.reserve(16);
    auto const* const storage = bytes.data();
    auto const policy = codecs::tokens::reuse(bytes);
    auto const appended = codecs::encode(format, value, policy);
    BOOST_TEST(appended && std::addressof(*appended) == std::addressof(bytes));
    BOOST_TEST(storage == bytes.data());
    BOOST_TEST((bytes == std::vector<std::uint8_t>{0x11, 0xab}));
    BOOST_TEST_EQ(entries, 1U);
    BOOST_TEST_EQ(value.counts, 0U);
    BOOST_TEST_EQ(value.appends, 1U);

    value.invalid = true;
    auto const failed = codecs::encode(format, value, policy);
    BOOST_TEST(!failed && failed.error() == codecs::error::invalid_length);
    BOOST_TEST((bytes == std::vector<std::uint8_t>{0x11, 0xab}));
    BOOST_TEST_EQ(entries, 2U);
    BOOST_TEST_EQ(value.appends, 2U);

    format.invalid = true;
    auto const refused = codecs::encode(format, value, policy);
    BOOST_TEST(!refused && refused.error() == codecs::error::invalid_prefix);
    BOOST_TEST_EQ(entries, 3U);
    BOOST_TEST_EQ(value.appends, 2U);

    format.invalid = false;
    value.invalid = false;
    bytes.clear();
    BOOST_TEST(codecs::encode(format, value, policy).has_value());
    BOOST_TEST((bytes == std::vector<std::uint8_t>{0xab}));
    BOOST_TEST_EQ(value.counts, 0U);
}

#ifndef WEBCPP_CODECS_NO_EXCEPTIONS
void reuse_propagates_allocation_failure() {
    std::size_t entries{};
    observed_value value{};
    value.invalid = true;
    using allocator = codecs::test::throwing_allocator<std::uint8_t>;
    std::vector<std::uint8_t, allocator> bytes(allocator{2});
    bytes.reserve(16);
    bytes.push_back(42);
    try {
        static_cast<void>(
            codecs::encode(observed_format(entries), value, codecs::tokens::reuse(bytes)));
        BOOST_ERROR("expected a failed allocation");
    } catch (std::bad_alloc const&) {
        BOOST_TEST_EQ(entries, 1U);
        BOOST_TEST_EQ(value.appends, 1U);
        BOOST_TEST(bytes.size() == 1 && bytes.front() == 42);
    }
}
#endif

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
    reuse_preserves_the_prefix();
    fresh_output_policies();
    an_excessive_reservation_checks_faults_first();
    one_pass_allocators();
#ifndef WEBCPP_CODECS_NO_EXCEPTIONS
    reuse_propagates_allocation_failure();
#endif
    quiet_composition<observed_value>();
    quiet_composition<bounded_observed_value>();
    quiet_composition<secret_observed_value>();
    return boost::report_errors();
}
