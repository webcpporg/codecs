// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The timing guard of a secret operation (D10, D12, B11): secure's seam, recorded by
// support/timing_seam.hpp, counts one engaged guard of codecs' for each secret operation, held by
// the core's function that runs it, named exactly, and none for a public operation (the spec's
// scenario "A secret operation sets DIT through secure", on the format letters and on hex, whose
// own functions hold no guard). A token of the program's own whose secret is true makes its
// operation secret.
// Where the guard acts (WEBCPP_SECURE_TIMING_COVERED) and the CPU has DIT, a value codec of the
// test's own reads DIT set while it encodes a secret, and clear after.

#include "support/timing_seam.hpp"

#include "support/timing_dit.hpp"

#include "support/letters.hpp"
#include "support/secret_tokens.hpp"

#include <webcpp/codecs.hpp>
#include <webcpp/codecs/base64.hpp>
#include <webcpp/codecs/hex.hpp>
#include <webcpp/secure/secret.hpp>
#include <webcpp/secure/timing_guard.hpp>

#include <boost/core/lightweight_test.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <memory_resource>
#include <span>
#include <string>
#include <string_view>
#include <type_traits>
#include <vector>

namespace codecs = webcpp::codecs;
namespace formats = webcpp::codecs::formats;
namespace secure = webcpp::secure;
namespace test = webcpp::codecs::test;
namespace tokens = webcpp::codecs::tokens;

namespace timing {
namespace {

/** A secret type of the test's own: 32 bytes of a constant size, a byte input. */
class key32 {
public:
    /** The size. */
    static constexpr std::size_t size() noexcept { return 32; }

    /** The bytes. */
    // NOLINTNEXTLINE(google-explicit-constructor,hicpp-explicit-conversions,misc-explicit-constructor)
    operator std::span<std::uint8_t const, 32>() const& noexcept { return held_bytes; }

    /** The bytes. */
    std::array<std::uint8_t, 32> held_bytes{};
};

/** A secret value whose value codec reads DIT while it encodes. */
struct dit_probe {
    /** The byte written. */
    std::uint8_t value = 0;
};

/** The format of dit_probe. */
struct probe_format_t {
    /** The format's name. */
    static constexpr std::string_view name = "probe";
};

/** The format of dit_probe. */
inline constexpr probe_format_t probe_format{};

/** Whether DIT read set in the last encode of a dit_probe. */
// NOLINTNEXTLINE(cppcoreguidelines-avoid-non-const-global-variables): the test's record
bool dit_while_encoding = false;

}  // namespace
}  // namespace timing

namespace webcpp::codecs {

/** key32 is secret. */
template <>
struct is_secret<timing::key32> : std::true_type {};

/** dit_probe's value codec: secret, one byte, which records DIT as it writes it. */
template <>
struct value_codec<timing::probe_format_t, timing::dit_probe> {
    /** Bytes. */
    static constexpr output_kind output = output_kind::bytes;
    /** The value is secret. */
    static constexpr bool secret = true;
    /** One byte. */
    static constexpr std::size_t max_encoded_size = 1;

    /** One byte. */
    static std::size_t encoded_size(timing::probe_format_t const& /*format*/,
                                    timing::dit_probe const& /*held_value*/) noexcept {
        return 1;
    }

    /** Records whether DIT is set, then writes the byte. */
    static result<std::size_t> encode(timing::probe_format_t const& /*format*/,
                                      timing::dit_probe const& held_value,
                                      std::span<std::uint8_t> output_bytes) noexcept {
        timing::dit_while_encoding = secure::dit_is_set();
        output_bytes[0] = held_value.value;
        return std::size_t{1};
    }
};

}  // namespace webcpp::codecs

namespace timing {
namespace {

/**
 Whether the first guard since the last reset is held by `function`, a qualified name, as the
 compiler spells it: the name whole, after a space or at the start, and before its parameters or
 template arguments (so that `webcpp::codecs::encode` is not `webcpp::codecs::encoded_size`).
*/
bool first_guard_in(std::string_view function) {
    if (test::timing_first_entry == nullptr) {
        return false;
    }
    std::string_view const spelled{test::timing_first_entry};
    for (std::size_t at = spelled.find(function); at != std::string_view::npos;
         at = spelled.find(function, at + 1)) {
        std::size_t const after = at + function.size();
        bool const starts = at == 0 || spelled[at - 1] == ' ';
        bool const ends =
            after < spelled.size() && (spelled[after] == '(' || spelled[after] == '<');
        if (starts && ends) {
            return true;
        }
    }
    return false;
}

/** Forgets the guards entered so far. */
void reset_guards() {
    test::timing_entries = 0;
    test::timing_all_entries = 0;
    test::timing_first_entry = nullptr;
}

/** Checks that `operation` entered exactly one guard, codecs', held by `function`. */
template <class Operation>
void expect_one_guard(char const* function, Operation operation) {
    reset_guards();
    operation();
    BOOST_TEST_EQ(test::timing_entries, 1U);
    BOOST_TEST_EQ(test::timing_all_entries, 1U);
    BOOST_TEST(first_guard_in(function));
}

/** Checks that `operation` entered no guard. */
template <class Operation>
void expect_no_guard(Operation operation) {
    reset_guards();
    operation();
    BOOST_TEST_EQ(test::timing_all_entries, 0U);
    BOOST_TEST(test::timing_first_entry == nullptr);
}

void a_secret_operation_enters_one_guard() {
    key32 const key{};
    std::array<std::uint8_t, 32> const public_bytes{};
    // The spec's scenario: a secret type, then public bytes.
    expect_one_guard("webcpp::codecs::encode",
                     [&] { BOOST_TEST(codecs::encode(test::letters, key).has_value()); });
    expect_no_guard([&] { BOOST_TEST(codecs::encode(test::letters, public_bytes).has_value()); });
    // Every form of a secret operation, each through one guard of the function that runs it.
    secure::secret<32> const secret_key;
    expect_one_guard("webcpp::codecs::encode",
                     [&] { BOOST_TEST(codecs::encode(test::letters, secret_key).has_value()); });
    expect_one_guard("webcpp::codecs::encode", [&] {
        BOOST_TEST(codecs::encode(test::letters, key, tokens::return_string).has_value());
    });
    expect_one_guard("webcpp::codecs::encode", [&] {
        BOOST_TEST(codecs::encode(test::letters, std::vector<std::uint8_t>(3), tokens::secret)
                       .has_value());
    });
    expect_one_guard("webcpp::codecs::encode", [&] {
        BOOST_TEST(codecs::encode(test::letters, public_bytes, tokens::secret).has_value());
    });
    expect_one_guard("webcpp::codecs::encode", [&] {
        BOOST_TEST(codecs::encode(test::letters, key, tokens::automatic{}).has_value());
    });
    expect_one_guard("webcpp::codecs::encode", [&] {
        std::array<char, 64> buffer{};
        BOOST_TEST(codecs::encode(test::letters, key, std::span{buffer}).has_value());
    });
    expect_one_guard("webcpp::codecs::encode", [&] {
        std::array<std::uint8_t, 1> buffer{};
        BOOST_TEST(codecs::encode(probe_format, dit_probe{}, std::span{buffer}).has_value());
    });
    // encoded_size is constexpr, which a guard cannot be: its guard is in the helper it calls.
    expect_one_guard("webcpp::codecs::detail::secret_encoded_size",
                     [&] { BOOST_TEST_EQ(codecs::encoded_size(test::letters, key), 64U); });
    // A text token of the program's own whose secret is true.
    expect_one_guard("webcpp::codecs::encode", [&] {
        BOOST_TEST(
            codecs::encode(test::letters, public_bytes, test::secret_text_token{}).has_value());
    });
}

void a_secret_decode_enters_one_guard() {
    std::string const text_value(64, 'a');
    std::array<std::uint8_t, 32> const public_bytes{};
    expect_one_guard("webcpp::codecs::decode", [&] {
        BOOST_TEST(codecs::decode<secure::secret<32>>(test::letters, text_value).has_value());
    });
    expect_one_guard("webcpp::codecs::decode", [&] {
        BOOST_TEST(codecs::decode(test::letters, text_value, tokens::secret).has_value());
    });
    // A byte token of the program's own whose secret is true.
    expect_one_guard("webcpp::codecs::decode", [&] {
        BOOST_TEST(
            codecs::decode(test::letters, text_value, test::secret_byte_token{}).has_value());
    });
    expect_one_guard("webcpp::codecs::decode", [&] {
        BOOST_TEST(codecs::decode<codecs::pmr::secret_byte_vector>(
                       test::letters, text_value, std::pmr::polymorphic_allocator<std::uint8_t>{})
                       .has_value());
    });
    // The public forms hold none.
    expect_no_guard([&] {
        BOOST_TEST(codecs::decode(test::letters, text_value).has_value());
        BOOST_TEST(
            (codecs::decode<std::array<std::uint8_t, 32>>(test::letters, text_value).has_value()));
        BOOST_TEST(codecs::encode(test::letters, public_bytes, tokens::return_string).has_value());
        BOOST_TEST_EQ(codecs::encoded_size(test::letters, public_bytes), 64U);
    });
}

/**
 The spec's scenario on hex: a secret type encoded in hex enters one guard, held by codecs'
 function, and public bytes none; so does a secret decode, and a public one none. hex's codec
 holds no guard of its own: the one counted is the core's.
*/
void the_scenario_on_hex() {
    key32 const key{};
    std::array<std::uint8_t, 32> const public_bytes{};
    expect_one_guard("webcpp::codecs::encode",
                     [&] { BOOST_TEST(codecs::encode(formats::hex, key).has_value()); });
    expect_no_guard([&] { BOOST_TEST(codecs::encode(formats::hex, public_bytes).has_value()); });
    std::string const text_value(64, 'a');
    expect_one_guard("webcpp::codecs::decode", [&] {
        BOOST_TEST(codecs::decode<secure::secret<32>>(formats::hex, text_value).has_value());
    });
    expect_one_guard("webcpp::codecs::decode", [&] {
        BOOST_TEST(codecs::decode<codecs::secret_bytes<32>>(formats::hex, text_value).has_value());
    });
    expect_no_guard([&] {
        BOOST_TEST(codecs::decode(formats::hex, text_value).has_value());
        BOOST_TEST(
            (codecs::decode<std::array<std::uint8_t, 32>>(formats::hex, text_value).has_value()));
    });
    // hex's codec called directly, as the core calls it, holds none.
    std::array<char, 64> buffer{};
    expect_no_guard([&] {
        BOOST_TEST(
            codecs::codec<formats::hex_t>::encode(formats::hex, public_bytes, buffer).has_value());
    });
}

/**
 The spec's scenario on base64 and base64url: a secret type encoded in either enters one guard,
 held by codecs' function, and public bytes none; so does a secret decode, and a public one none.
 base64's codecs hold no guard of their own: the one counted is the core's.
*/
void the_scenario_on_base64() {
    key32 const key{};
    std::array<std::uint8_t, 32> const public_bytes{};
    expect_one_guard("webcpp::codecs::encode",
                     [&] { BOOST_TEST(codecs::encode(formats::base64, key).has_value()); });
    expect_one_guard("webcpp::codecs::encode",
                     [&] { BOOST_TEST(codecs::encode(formats::base64url, key).has_value()); });
    expect_no_guard([&] {
        BOOST_TEST(codecs::encode(formats::base64, public_bytes).has_value());
        BOOST_TEST(codecs::encode(formats::base64url, public_bytes).has_value());
    });
    std::string const text_value(44, 'A');
    expect_one_guard("webcpp::codecs::decode", [&] {
        BOOST_TEST(codecs::decode<secure::secret<33>>(formats::base64, text_value).has_value());
    });
    expect_one_guard("webcpp::codecs::decode", [&] {
        BOOST_TEST(codecs::decode<codecs::secret_bytes<33>>(
                       formats::base64url(formats::padding::written), text_value)
                       .has_value());
    });
    expect_no_guard([&] {
        BOOST_TEST(codecs::decode(formats::base64, text_value).has_value());
        BOOST_TEST(codecs::decode<codecs::bytes<33>>(formats::base64, text_value).has_value());
    });
    // The codecs called directly, as the core calls them, hold none.
    std::array<char, 44> buffer{};
    expect_no_guard([&] {
        BOOST_TEST(codecs::codec<formats::base64_t>::encode(formats::base64, public_bytes, buffer)
                       .has_value());
        BOOST_TEST(codecs::codec<formats::base64url_t>::encode(
                       formats::base64url(formats::padding::written), public_bytes, buffer)
                       .has_value());
    });
}

/** Whether the guard acts here (WEBCPP_SECURE_TIMING_COVERED) and the CPU has DIT. */
bool dit_applies() {
#ifdef WEBCPP_SECURE_TIMING_COVERED
    return secure::cpu_has_dit();
#else
    return false;
#endif
}

void dit_is_set_while_a_secret_encodes() {
    // DIT reads set inside a secret encode where the guard acts and the CPU has DIT, and clear
    // after it; elsewhere it never reads set.
    bool const applies = dit_applies();
    test::force_dit(false);
    BOOST_TEST(!secure::dit_is_set());
    dit_while_encoding = !applies;
    auto const encoded = codecs::encode(probe_format, dit_probe{.value = 7});
    BOOST_TEST(encoded.has_value());
    BOOST_TEST_EQ(dit_while_encoding, applies);
    BOOST_TEST(!secure::dit_is_set());
}

}  // namespace
}  // namespace timing

int main() {
    timing::a_secret_operation_enters_one_guard();
    timing::a_secret_decode_enters_one_guard();
    timing::the_scenario_on_hex();
    timing::the_scenario_on_base64();
    timing::dit_is_set_while_a_secret_encodes();
    return boost::report_errors();
}
