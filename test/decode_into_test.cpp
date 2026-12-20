// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

#include "support/declared_byte_values.hpp"

#include <webcpp/codecs.hpp>

#include <boost/core/lightweight_test.hpp>

#include <array>
#include <concepts>
#include <cstddef>
#include <cstdint>
#include <memory_resource>
#include <optional>
#include <span>
#include <string_view>
#include <type_traits>
#include <vector>

namespace {
namespace codecs = webcpp::codecs;

struct packet {
    static constexpr std::string_view name = "packet";
    std::size_t* entries;
    bool invalid{};
};

struct target {
    std::pmr::vector<std::uint8_t> bytes;

    explicit target(std::pmr::memory_resource* resource) : bytes(resource) {}

    target(target const&) = delete;
    target& operator=(target const&) = delete;
};

struct line {
    char initial{};
};

struct owning_only {};

struct restricted_line : line {};

struct private_line : line {};

struct tagged_line : line {};

template <codecs::direction Refusal>
struct limited_line : line {};
}  // namespace

namespace webcpp::codecs {
template <>
struct operation_entry<packet> {
    static void begin(packet const& format) noexcept { ++*format.entries; }
};

template <>
struct codec<packet> {
    static std::optional<error> configuration_fault(packet const& format) noexcept {
        return format.invalid ? std::optional{error::invalid_prefix} : std::nullopt;
    }
};

template <>
struct value_formats<target> {
    using formats = format_list<packet>;
};

template <>
struct value_codec<packet, target> {
    static constexpr output_kind output = output_kind::bytes;
    static constexpr bool requires_counted_input = true;
    static constexpr std::size_t max_decode_input_size = 3;

    static result<void> decode_into(packet const& /*format*/, std::span<std::uint8_t const> input,
                                    target& dest) {
        dest.bytes.clear();
        for (auto const octet : input) {
            if (octet == 0) {
                return error::invalid_length;
            }
            dest.bytes.push_back(octet);
        }
        return {};
    }
};

template <>
struct value_codec<packet, line> {
    static constexpr output_kind output = output_kind::text;

    static result<void> decode_into(packet const& /*format*/, std::string_view input,
                                    line& dest) noexcept {
        if (input.empty()) {
            return error::invalid_length;
        }
        dest.initial = input.front();
        return {};
    }
};

template <>
struct value_codec<packet, private_line> : value_codec<packet, line> {
    static constexpr bool secret = true;
};

template <>
struct value_codec<packet, restricted_line> : value_codec<packet, line> {};

template <>
struct value_formats<restricted_line> {
    using formats = format_list<>;
};

template <>
struct value_codec<packet, tagged_line> : value_codec<packet, line> {};

template <>
struct is_secret<tagged_line> : std::true_type {};

template <direction Refusal>
struct value_codec<packet, limited_line<Refusal>> : value_codec<packet, line> {};

template <direction Refusal>
struct value_formats<limited_line<Refusal>> {
    using formats = format_list<>;

    template <class Format>
    static constexpr bool has_format = std::same_as<Format, packet>;

    template <class Format, direction Direction>
    static constexpr bool has_reason = has_format<Format> && Direction == Refusal;

    template <class Format, direction Direction>
    static constexpr void refuse() noexcept {
        static_assert(!has_reason<Format, Direction>, "packet: unsupported direction");
    }
};

// This type also accepts bytes through fixed_byte_storage but declares no value formats.
template <>
struct value_codec<packet, test::declared_byte_result> {
    static constexpr output_kind output = output_kind::bytes;

    static result<void> decode_into(packet const& /*format*/,
                                    std::span<std::uint8_t const> /*input*/,
                                    test::declared_byte_result& /*dest*/) noexcept {
        return error::invalid_length;
    }
};

template <>
struct value_codec<packet, owning_only> {
    static constexpr output_kind output = output_kind::bytes;

    static result<owning_only> decode(packet const& /*format*/,
                                      std::span<std::uint8_t const> /*input*/) {
        return owning_only{};
    }
};
}  // namespace webcpp::codecs

namespace {
template <class Input, class Value>
concept accepts = requires(packet const& fmt, Input const& input, Value& dest) {
    codecs::decode_into(fmt, input, dest);
};

using octets = std::array<std::uint8_t, 2>;
static_assert(codecs::format<packet>);
static_assert(!codecs::decodable<target, packet>);
static_assert(accepts<octets, target>);
static_assert(accepts<std::string_view, target>);
static_assert(!accepts<decltype("a"), target>);
static_assert(accepts<decltype("a"), line>);
static_assert(!accepts<octets, target const>);
static_assert(!accepts<octets, owning_only>);
static_assert(!accepts<octets, line>);
static_assert(accepts<std::string_view, line>);
static_assert(!accepts<std::string_view, private_line>);
static_assert(!accepts<std::string_view, restricted_line>);
static_assert(!accepts<std::string_view, tagged_line>);
static_assert(accepts<std::string_view, limited_line<codecs::direction::encode>>);
static_assert(!accepts<std::string_view, limited_line<codecs::direction::decode>>);
static_assert(!accepts<octets, codecs::test::declared_byte_result>);

void reuse() {
    std::size_t entries = 0;
    packet fmt{.entries = &entries};
    std::array<std::byte, 512> arena{};
    std::pmr::monotonic_buffer_resource pool(arena.data(), arena.size(),
                                             std::pmr::null_memory_resource());
    target dest(&pool);
    dest.bytes.reserve(8);
    dest.bytes.push_back(42);
    auto const* storage = dest.bytes.data();
    std::array<std::uint8_t, 4> const excess{1, 2, 3, 4};
    fmt.invalid = true;
    BOOST_TEST(codecs::decode_into(fmt, excess, dest).error() == codecs::error::invalid_prefix);
    BOOST_TEST_EQ(entries, 1U);
    fmt.invalid = false;
    BOOST_TEST(codecs::decode_into(fmt, excess, dest).error() == codecs::error::input_too_long);
    BOOST_TEST_EQ(entries, 2U);
    BOOST_TEST(dest.bytes.size() == 1 && dest.bytes[0] == 42);
    BOOST_TEST(codecs::decode_into(fmt, octets{3, 0}, dest).error() ==
               codecs::error::invalid_length);
    BOOST_TEST(dest.bytes.size() == 1 && dest.bytes[0] == 3);
    BOOST_TEST(codecs::decode_into(fmt, octets{4, 5}, dest).has_value());
    BOOST_TEST_EQ(entries, 4U);
    BOOST_TEST(dest.bytes.size() == 2 && dest.bytes[0] == 4 && dest.bytes[1] == 5);
    BOOST_TEST(dest.bytes.data() == storage);
    BOOST_TEST(dest.bytes.get_allocator().resource() == &pool);
    line text;
    static_assert(noexcept(codecs::decode_into(fmt, "abc", text)));
    static_assert(!noexcept(codecs::decode_into(fmt, excess, dest)));
    BOOST_TEST(codecs::decode_into(fmt, "abc", text).has_value());
    BOOST_TEST_EQ(text.initial, 'a');
    BOOST_TEST_EQ(entries, 5U);
}
}  // namespace

int main() {
    reuse();
    return boost::report_errors();
}
