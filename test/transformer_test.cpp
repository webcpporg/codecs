// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The conversion contract (D17, D18): which types the two transformer concepts admit and refuse;
// the stream protocol's states over test::doubler, a stream transformer of the tests' own; a
// moved-from doubler in reset's state; flow, step, the capacity and secret tags, and the traits
// the compositions read (is_constant_time_v, default_capacity_v, compatible_elements and the
// bounds of a transformer's output).

#include "support/doubler.hpp"

#include <webcpp/codecs.hpp>

#include <boost/core/lightweight_test.hpp>
#include <boost/system/error_code.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>

namespace transformer_types {
namespace {

/** A one-shot transformer of ints to doubles and nothing else. */
struct one_shot_only {
    /** The ints read. */
    using input_type = int;
    /** The doubles written. */
    using output_type = double;

    /** Writes each int as a double. */
    static webcpp::codecs::result<std::size_t> transform(std::span<int const> input,
                                                         std::span<double> output) noexcept {
        if (output.size() < input.size()) {
            return webcpp::codecs::error::output_too_small;
        }
        for (std::size_t index = 0; index < input.size(); ++index) {
            output[index] = input[index];
        }
        return input.size();
    }
};

/** One-shot and stream both, constant time. */
struct both_kinds {
    /** The bytes read. */
    using input_type = std::uint8_t;
    /** The bytes written. */
    using output_type = std::uint8_t;

    /** The transformer runs in a time that does not depend on its data. */
    static constexpr bool constant_time = true;

    /** Copies nothing. */
    static webcpp::codecs::result<std::size_t> transform(
        std::span<std::uint8_t const> /*input*/, std::span<std::uint8_t> /*output*/) noexcept {
        return std::size_t{0};
    }

    /** Accepts nothing. */
    static webcpp::codecs::result<webcpp::codecs::step> send(
        std::span<std::uint8_t const> /*input*/) noexcept {
        return webcpp::codecs::step{.count = 0, .flow = webcpp::codecs::flow::needs_input};
    }

    /** Writes nothing. */
    static webcpp::codecs::result<webcpp::codecs::step> receive(
        std::span<std::uint8_t> /*output*/) noexcept {
        return webcpp::codecs::step{.count = 0, .flow = webcpp::codecs::flow::needs_input};
    }

    /** Ends at once. */
    static webcpp::codecs::result<webcpp::codecs::flow> flush() noexcept {
        return webcpp::codecs::flow::finished;
    }

    /** Nothing to reset. */
    static void reset() noexcept {}
};

/** both_kinds whose reset may throw: no stream transformer. */
struct throwing_reset : both_kinds {
    /** Not noexcept. */
    static void reset() {}
};

/** both_kinds whose flush returns a step: no stream transformer. */
struct wrong_flush : both_kinds {
    /** The wrong type. */
    static webcpp::codecs::result<webcpp::codecs::step> flush() noexcept {
        return webcpp::codecs::step{.count = 0, .flow = webcpp::codecs::flow::finished};
    }
};

/** both_kinds whose transform returns a bare count: no one-shot transformer. */
struct bare_count : both_kinds {
    /** The wrong type. */
    static std::size_t transform(std::span<std::uint8_t const> /*input*/,
                                 std::span<std::uint8_t> /*output*/) noexcept {
        return 0;
    }
};

/** both_kinds with a const input type: neither. */
struct const_input : both_kinds {
    /** cv-qualified. */
    using input_type = std::uint8_t const;
};

/** both_kinds with a reference output type: neither. */
struct reference_output : both_kinds {
    /** Not an object type. */
    using output_type = std::uint8_t&;
};

/** both_kinds with no output type: neither. */
struct no_types {
    /** The bytes read. */
    using input_type = std::uint8_t;
};

/** both_kinds that cannot be moved: neither. */
struct unmovable : both_kinds {
    unmovable() = default;
    unmovable(unmovable const&) = delete;
    unmovable(unmovable&&) = delete;
    unmovable& operator=(unmovable const&) = delete;
    unmovable& operator=(unmovable&&) = delete;
    ~unmovable() = default;
};

/** both_kinds whose constant_time is false. */
struct not_constant : both_kinds {
    /** Its time depends on its data. */
    static constexpr bool constant_time = false;
};

/** A bound that is no constant expression. */
struct runtime_bound : one_shot_only {
    /** Not constexpr. */
    static std::size_t max_output_size(std::size_t input_size) noexcept { return input_size; }
};

/** A bound that is a constant expression. */
struct constant_bound : one_shot_only {
    /** One double an int. */
    static constexpr std::size_t max_output_size(std::size_t input_size) noexcept {
        return input_size;
    }
};

/** A bound that needs an object: not the static bound the core reads. */
struct member_bound : one_shot_only {
    /** A member function. */
    [[nodiscard]] std::size_t max_output_size(std::size_t input_size) const noexcept {
        return input_size + offset;
    }

    /** What the bound adds. */
    std::size_t offset = 0;
};

}  // namespace
}  // namespace transformer_types

namespace {

namespace codecs = webcpp::codecs;
namespace test = webcpp::codecs::test;
namespace types = transformer_types;

/** Whether an argument `{}` makes a `Tag`, copy-list-initialized. */
template <class Tag>
concept made_from_empty_braces = requires(void (*taker)(Tag)) { taker({}); };

// The concepts admit any element type, and the two are independent.
static_assert(codecs::stream_transformer<test::doubler>);
static_assert(!codecs::one_shot_transformer<test::doubler>);
static_assert(codecs::one_shot_transformer<types::one_shot_only>);
static_assert(!codecs::stream_transformer<types::one_shot_only>);
static_assert(codecs::one_shot_transformer<types::both_kinds>);
static_assert(codecs::stream_transformer<types::both_kinds>);
static_assert(codecs::detail::transformer_types<test::doubler>);

// What they refuse: a reset that may throw, a wrong return type, cv-qualified or reference
// element types, a missing type, an unmovable type.
static_assert(!codecs::stream_transformer<types::throwing_reset>);
static_assert(codecs::one_shot_transformer<types::throwing_reset>);
static_assert(!codecs::stream_transformer<types::wrong_flush>);
static_assert(!codecs::one_shot_transformer<types::bare_count>);
static_assert(codecs::stream_transformer<types::bare_count>);
static_assert(!codecs::one_shot_transformer<types::const_input>);
static_assert(!codecs::stream_transformer<types::const_input>);
static_assert(!codecs::one_shot_transformer<types::reference_output>);
static_assert(!codecs::stream_transformer<types::reference_output>);
static_assert(!codecs::detail::transformer_types<types::no_types>);
static_assert(!codecs::one_shot_transformer<types::unmovable>);
static_assert(!codecs::stream_transformer<types::unmovable>);
static_assert(!codecs::one_shot_transformer<int>);
static_assert(!codecs::stream_transformer<int>);

// flow and step: three states of fixed values, never an error code.
static_assert(std::is_same_v<std::underlying_type_t<codecs::flow>, unsigned char>);
static_assert(static_cast<int>(codecs::flow::needs_input) == 1);
static_assert(static_cast<int>(codecs::flow::output_pending) == 2);
static_assert(static_cast<int>(codecs::flow::finished) == 3);
static_assert(!boost::system::is_error_code_enum<codecs::flow>::value);
static_assert(!boost::system::is_error_condition_enum<codecs::flow>::value);
static_assert(!std::is_convertible_v<codecs::flow, boost::system::error_code>);
static_assert(std::is_aggregate_v<codecs::step>);
static_assert(std::is_same_v<decltype(codecs::step::count), std::size_t>);
static_assert(std::is_same_v<decltype(codecs::step::flow), codecs::flow>);

// The tags.
static_assert(codecs::capacity_t<64>::value == 64);
static_assert(std::is_same_v<decltype(codecs::capacity<64>), codecs::capacity_t<64> const>);
static_assert(std::is_same_v<decltype(codecs::secret_operation), codecs::secret_operation_t const>);
static_assert(std::is_empty_v<codecs::secret_operation_t>);
// The secret tag is named, never made by `{}`: an argument `{}` does not stand for it.
static_assert(!made_from_empty_braces<codecs::secret_operation_t>);
static_assert(made_from_empty_braces<codecs::step>);

// is_constant_time_v: the stated constant, false when absent.
static_assert(!codecs::is_constant_time_v<test::doubler>);
static_assert(codecs::is_constant_time_v<types::both_kinds>);
static_assert(codecs::is_constant_time_v<types::both_kinds const&>);
static_assert(!codecs::is_constant_time_v<types::not_constant>);
static_assert(!codecs::is_constant_time_v<types::one_shot_only>);

// default_capacity_v: 512 bytes of elements, at least one element (B32).
static_assert(codecs::default_capacity_v<char> == 512);
static_assert(codecs::default_capacity_v<std::uint8_t> == 512);
static_assert(codecs::default_capacity_v<std::uint32_t> == 128);
static_assert(codecs::default_capacity_v<std::array<char, 1024>> == 1);
static_assert(codecs::default_capacity_v<std::array<char, 512>> == 1);
static_assert(codecs::default_capacity_v<std::array<char, 300>> == 1);

// compatible_elements: the same type, or two one-byte character or byte types (D19).
static_assert(codecs::detail::compatible_elements<char, char>);
static_assert(codecs::detail::compatible_elements<char, std::uint8_t>);
static_assert(codecs::detail::compatible_elements<std::uint8_t, char>);
static_assert(codecs::detail::compatible_elements<std::byte, char>);
static_assert(codecs::detail::compatible_elements<unsigned char, std::byte>);
static_assert(codecs::detail::compatible_elements<double, double>);
static_assert(!codecs::detail::compatible_elements<char, signed char>);
static_assert(!codecs::detail::compatible_elements<char, char16_t>);
static_assert(!codecs::detail::compatible_elements<std::uint16_t, std::uint8_t>);
static_assert(!codecs::detail::compatible_elements<int, unsigned int>);

// The bounds of a transformer's output: a static bound, a constant one, neither.
static_assert(!codecs::detail::has_max_output_size<types::one_shot_only>);
static_assert(!codecs::detail::has_constant_max_output_size<types::one_shot_only>);
static_assert(codecs::detail::has_max_output_size<types::runtime_bound>);
static_assert(!codecs::detail::has_constant_max_output_size<types::runtime_bound>);
static_assert(codecs::detail::has_max_output_size<types::constant_bound>);
static_assert(codecs::detail::has_constant_max_output_size<types::constant_bound>);
static_assert(!codecs::detail::has_max_output_size<types::member_bound>);

/** Whether `actual` is a value of `expected_count` elements and `expected_flow`. */
bool is_step(codecs::result<codecs::step> const& actual, std::size_t expected_count,
             codecs::flow expected_flow) {
    return actual.has_value() && actual->count == expected_count && actual->flow == expected_flow;
}

/** Whether `actual` is the value `expected_flow`. */
bool is_flow(codecs::result<codecs::flow> const& actual, codecs::flow expected_flow) {
    return actual.has_value() && *actual == expected_flow;
}

/** The protocol's states, D18's order, over the doubler. */
void check_protocol() {
    test::doubler transformer;
    std::string_view const input = "ab";
    std::array<char, 8> output{};

    // A transformer starts in needs_input: a receive gives nothing and says so.
    BOOST_TEST(is_step(transformer.receive(output), 0, codecs::flow::needs_input));

    // send accepts all of "ab" and has output; a second send accepts nothing.
    BOOST_TEST(is_step(transformer.send(input), 2, codecs::flow::output_pending));
    BOOST_TEST(is_step(transformer.send(input), 0, codecs::flow::output_pending));

    // An empty span gives nothing and the state.
    BOOST_TEST(is_step(transformer.receive(std::span<char>{}), 0, codecs::flow::output_pending));

    // A span of 3: "aab", the second 'b' held.
    BOOST_TEST(
        is_step(transformer.receive(std::span{output}.first(3)), 3, codecs::flow::output_pending));
    BOOST_TEST_EQ((std::string_view{output.data(), 3}), "aab");

    // A span of 8: the held "b", and everything accepted is processed.
    BOOST_TEST(is_step(transformer.receive(output), 1, codecs::flow::needs_input));
    BOOST_TEST_EQ(output[0], 'b');
    BOOST_TEST(is_step(transformer.receive(std::span<char>{}), 0, codecs::flow::needs_input));

    // The input is free again: a second send is accepted.
    BOOST_TEST(is_step(transformer.send(std::string_view{"c"}), 1, codecs::flow::output_pending));
    BOOST_TEST(is_step(transformer.receive(output), 2, codecs::flow::needs_input));
    BOOST_TEST_EQ((std::string_view{output.data(), 2}), "cc");

    // flush with nothing pending: finished; then send and receive give nothing, and a second flush
    // returns the state.
    BOOST_TEST(is_flow(transformer.flush(), codecs::flow::finished));
    BOOST_TEST(is_step(transformer.send(input), 0, codecs::flow::finished));
    BOOST_TEST(is_step(transformer.receive(output), 0, codecs::flow::finished));
    BOOST_TEST(is_flow(transformer.flush(), codecs::flow::finished));

    // reset: needs_input, and send is accepted.
    transformer.reset();
    BOOST_TEST(is_step(transformer.receive(output), 0, codecs::flow::needs_input));
    BOOST_TEST(is_step(transformer.send(input), 2, codecs::flow::output_pending));
    BOOST_TEST(is_step(transformer.receive(output), 4, codecs::flow::needs_input));
    BOOST_TEST_EQ((std::string_view{output.data(), 4}), "aabb");
}

/** flush while output remains: output_pending, then the receives end in finished. */
void check_flush_with_output_pending() {
    test::doubler transformer;
    std::array<char, 8> output{};
    BOOST_TEST(is_step(transformer.send(std::string_view{"xyz"}), 3, codecs::flow::output_pending));
    BOOST_TEST(
        is_step(transformer.receive(std::span{output}.first(1)), 1, codecs::flow::output_pending));
    BOOST_TEST(is_flow(transformer.flush(), codecs::flow::output_pending));
    // Nothing more is accepted after flush, even once the output is received.
    BOOST_TEST(is_step(transformer.send(std::string_view{"w"}), 0, codecs::flow::output_pending));
    BOOST_TEST(is_flow(transformer.flush(), codecs::flow::output_pending));
    BOOST_TEST(is_step(transformer.receive(output), 5, codecs::flow::finished));
    BOOST_TEST_EQ((std::string_view{output.data(), 5}), "xyyzz");
    BOOST_TEST(is_step(transformer.send(std::string_view{"w"}), 0, codecs::flow::finished));
    BOOST_TEST(is_flow(transformer.flush(), codecs::flow::finished));
}

/** flush with nothing sent: finished at once, no output. */
void check_empty_stream() {
    test::doubler transformer;
    std::array<char, 4> output{};
    BOOST_TEST(is_step(transformer.send(std::string_view{}), 0, codecs::flow::needs_input));
    BOOST_TEST(is_flow(transformer.flush(), codecs::flow::finished));
    BOOST_TEST(is_step(transformer.receive(output), 0, codecs::flow::finished));
}

/** A moved-from doubler is in reset's state and converts a new input from the start. */
void check_moved_from() {
    std::array<char, 8> output{};
    test::doubler source;
    BOOST_TEST(is_step(source.send(std::string_view{"pq"}), 2, codecs::flow::output_pending));
    BOOST_TEST(
        is_step(source.receive(std::span{output}.first(1)), 1, codecs::flow::output_pending));

    // The target goes on where the source stopped.
    test::doubler target{std::move(source)};
    BOOST_TEST(is_step(target.receive(output), 3, codecs::flow::needs_input));
    BOOST_TEST_EQ((std::string_view{output.data(), 3}), "pqq");

    // NOLINTBEGIN(bugprone-use-after-move): a moved-from transformer is reused (Review Focus 5)
    BOOST_TEST(is_step(source.receive(output), 0, codecs::flow::needs_input));
    BOOST_TEST(is_step(source.send(std::string_view{"r"}), 1, codecs::flow::output_pending));
    BOOST_TEST(is_step(source.receive(output), 2, codecs::flow::needs_input));
    BOOST_TEST_EQ((std::string_view{output.data(), 2}), "rr");

    // Move assignment alike, from a flushed source.
    BOOST_TEST(is_flow(source.flush(), codecs::flow::finished));
    target = std::move(source);
    BOOST_TEST(is_step(target.send(std::string_view{"s"}), 0, codecs::flow::finished));
    BOOST_TEST(is_step(source.send(std::string_view{"s"}), 1, codecs::flow::output_pending));
    BOOST_TEST(is_step(source.receive(output), 2, codecs::flow::needs_input));
    BOOST_TEST_EQ((std::string_view{output.data(), 2}), "ss");
    // NOLINTEND(bugprone-use-after-move)
}

}  // namespace

int main() {
    check_protocol();
    check_flush_with_output_pending();
    check_empty_stream();
    check_moved_from();
    return boost::report_errors();
}
