// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// Which forms are noexcept: every function that allocates nothing is, and a function that
// allocates is not, so that an allocator's exception propagates (owner decision 24). Later tasks
// add their rows, both ways.

#include "support/armor_labels.hpp"
#include "support/be16.hpp"
#include "support/bounded_records.hpp"
#include "support/doubler.hpp"
#include "support/letters.hpp"
#include "support/toy_media.hpp"

#include <webcpp/codecs.hpp>
#include <webcpp/codecs/armor.hpp>
#include <webcpp/codecs/base32.hpp>
#include <webcpp/codecs/base58.hpp>
#include <webcpp/codecs/base64.hpp>
#include <webcpp/codecs/bech32.hpp>
#include <webcpp/codecs/hex.hpp>
#include <webcpp/codecs/zbase32.hpp>
#include <webcpp/secure/secret.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <memory_resource>
#include <span>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <vector>

namespace {

namespace codecs = webcpp::codecs;
namespace test = webcpp::codecs::test;

// The sizes and the buffer forms (Task 2).
static_assert(noexcept(codecs::encode(test::letters, std::span<std::uint8_t const>{},
                                      std::span<char>{})));
static_assert(noexcept(codecs::encode(test::letters, std::vector<std::uint8_t>{},
                                      std::span<char>{})));
static_assert(noexcept(codecs::decode(test::letters, std::string_view{},
                                      std::span<std::uint8_t>{})));
static_assert(noexcept(codecs::encoded_size(test::letters, std::array<std::uint8_t, 2>{})));
static_assert(noexcept(codecs::max_decoded_size(test::letters, std::string_view{})));

// The fixed results and the typed decodes (Task 3): a result that holds its elements in place is
// noexcept, a heap one is not.
static_assert(noexcept(codecs::encode(test::letters, std::array<std::uint8_t, 32>{})));
static_assert(noexcept(codecs::encode(test::letters,
                                      std::declval<std::span<std::uint8_t const, 32>>())));
static_assert(!noexcept(codecs::encode(test::letters, std::vector<std::uint8_t>{})));
static_assert(!noexcept(codecs::encode(test::letters, std::string_view{})));
static_assert(!noexcept(codecs::encode(test::letters, "ab")));
static_assert(noexcept(codecs::encode(test::be16, test::number{})));
static_assert(noexcept(codecs::decode(test::letters, codecs::text<64>{})));
static_assert(!noexcept(codecs::decode(test::letters, std::string{})));
static_assert(!noexcept(codecs::decode(test::letters, std::string_view{})));
static_assert(noexcept(codecs::decode<std::array<std::uint8_t, 2>>(test::letters, "ab")));
static_assert(noexcept(codecs::decode<codecs::bytes<2>>(test::letters, "ab")));
static_assert(noexcept(codecs::decode<test::number>(test::be16, std::array<std::uint8_t, 2>{})));
static_assert(!noexcept(codecs::decode<std::string>(test::letters, "ab")));
static_assert(!noexcept(codecs::decode<std::vector<std::uint8_t>>(test::letters, "ab")));
// The buffer forms of a value codec.
static_assert(noexcept(codecs::encode(test::be16, test::number{}, std::span<std::uint8_t>{})));
static_assert(noexcept(codecs::encode(test::be16, test::hex_number{}, std::span<char>{})));
// The default result of a value codec of text with no stated bound is the heap.
static_assert(!noexcept(codecs::encode(test::be16, test::hex_number{})));

// The tokens (Task 4): the forms that allocate are not noexcept, fixed<N> is; the default token
// follows the default result.
namespace tokens = webcpp::codecs::tokens;
static_assert(!noexcept(codecs::encode(test::letters, std::array<std::uint8_t, 2>{},
                                       tokens::return_string)));
static_assert(!noexcept(codecs::decode(test::letters, "ab", tokens::return_string)));
static_assert(!noexcept(codecs::encode(test::letters, std::array<std::uint8_t, 2>{},
                                       tokens::append_to(std::declval<std::string&>()))));
static_assert(!noexcept(codecs::encode(test::letters, std::array<std::uint8_t, 2>{},
                                       tokens::assign_to(std::declval<std::string&>()))));
static_assert(!noexcept(codecs::decode(
    test::letters, "ab", tokens::append_to(std::declval<std::vector<std::uint8_t>&>()))));
static_assert(!noexcept(codecs::decode(
    test::letters, "ab", tokens::assign_to(std::declval<std::vector<std::uint8_t>&>()))));
static_assert(noexcept(codecs::encode(test::letters, std::array<std::uint8_t, 2>{},
                                      tokens::fixed<8>{})));
static_assert(noexcept(codecs::encode(test::letters, std::vector<std::uint8_t>{},
                                      tokens::fixed<8>{})));
static_assert(noexcept(codecs::decode(test::letters, "ab", tokens::fixed<8>{})));
static_assert(noexcept(codecs::encode(test::be16, test::number{}, tokens::fixed<8>{})));
static_assert(noexcept(codecs::encode(test::letters, std::array<std::uint8_t, 2>{},
                                      tokens::automatic{})));
static_assert(!noexcept(codecs::encode(test::letters, std::vector<std::uint8_t>{},
                                       tokens::automatic{})));
// The forms with an allocator.
static_assert(
    !noexcept(codecs::encode(test::letters, std::array<std::uint8_t, 2>{},
                             tokens::return_string(std::pmr::polymorphic_allocator<char>{}))));
static_assert(!noexcept(codecs::decode<std::pmr::vector<std::uint8_t>>(
    test::letters, "ab", std::pmr::polymorphic_allocator<std::uint8_t>{})));
static_assert(!noexcept(codecs::decode<std::string>(test::letters, "ab", std::allocator<char>{})));
// The secret results (Task 5): every member of the fixed ones is noexcept, a move of a heap one
// is, and the members of a heap one that allocate are not.
static_assert(std::is_nothrow_default_constructible_v<codecs::secret_text<64>>);
static_assert(std::is_nothrow_move_constructible_v<codecs::secret_text<64>>);
static_assert(std::is_nothrow_move_assignable_v<codecs::secret_text<64>>);
static_assert(std::is_nothrow_destructible_v<codecs::secret_text<64>>);
static_assert(noexcept(std::declval<codecs::secret_text<64> const&>().size()));
static_assert(noexcept(std::declval<codecs::secret_text<64> const&>().data()));
static_assert(noexcept(codecs::secret_text<64>::capacity()));
static_assert(noexcept(std::declval<codecs::secret_text<64> const&>().view()));
static_assert(noexcept(std::declval<codecs::secret_text<64> const&>().clone()));
static_assert(std::is_nothrow_default_constructible_v<codecs::secret_bytes<32>>);
static_assert(std::is_nothrow_move_constructible_v<codecs::secret_bytes<32>>);
static_assert(std::is_nothrow_move_assignable_v<codecs::secret_bytes<32>>);
static_assert(std::is_nothrow_destructible_v<codecs::secret_bytes<32>>);
static_assert(noexcept(std::declval<codecs::secret_bytes<32> const&>().size()));
static_assert(noexcept(std::declval<codecs::secret_bytes<32> const&>().data()));
static_assert(noexcept(codecs::secret_bytes<32>::capacity()));
static_assert(noexcept(std::declval<codecs::secret_bytes<32> const&>().view()));
static_assert(noexcept(std::declval<codecs::secret_bytes<32> const&>().clone()));
static_assert(std::is_nothrow_move_constructible_v<codecs::secret_byte_vector>);
static_assert(std::is_nothrow_move_constructible_v<codecs::secret_string>);
static_assert(std::is_nothrow_move_constructible_v<codecs::pmr::secret_byte_vector>);
static_assert(std::is_nothrow_destructible_v<codecs::secret_byte_vector>);
static_assert(noexcept(codecs::secret_byte_vector{std::allocator<std::uint8_t>{}}));
static_assert(noexcept(codecs::pmr::secret_string{std::pmr::polymorphic_allocator<char>{}}));
static_assert(noexcept(std::declval<codecs::secret_byte_vector&>().clear()));
static_assert(noexcept(std::declval<codecs::secret_byte_vector const&>().view()));
static_assert(noexcept(std::declval<codecs::secret_byte_vector const&>().size()));
static_assert(noexcept(std::declval<codecs::secret_byte_vector const&>().get_allocator()));
static_assert(
    !noexcept(std::declval<codecs::secret_byte_vector&>().append(std::span<std::uint8_t const>{})));
static_assert(!noexcept(std::declval<codecs::secret_byte_vector&>().reserve(1)));
static_assert(!noexcept(std::declval<codecs::secret_byte_vector&>().resize_for_overwrite(1)));
static_assert(!noexcept(std::declval<codecs::secret_byte_vector&>().shrink_to_fit()));
static_assert(!noexcept(std::declval<codecs::secret_byte_vector const&>().clone()));
static_assert(!noexcept(std::declval<codecs::secret_string&>().append(std::string_view{})));
static_assert(!noexcept(std::declval<codecs::secret_string&>().reserve(1)));
static_assert(!noexcept(std::declval<codecs::secret_string const&>().clone()));

// The secret operations (Task 6): a secret result in place is noexcept, a heap one is not.
static_assert(noexcept(codecs::encode(test::letters, std::declval<webcpp::secure::secret<32>>())));
static_assert(noexcept(codecs::encode(test::letters, std::array<std::uint8_t, 32>{},
                                      tokens::secret)));
static_assert(noexcept(codecs::encode(test::letters, std::array<std::uint8_t, 32>{},
                                      tokens::secret(std::pmr::polymorphic_allocator<char>{}))));
static_assert(noexcept(codecs::decode<webcpp::secure::secret<32>>(test::letters, "ab")));
static_assert(noexcept(codecs::decode<codecs::secret_bytes<32>>(test::letters, "ab")));
static_assert(noexcept(codecs::decode(test::letters, codecs::text<64>{}, tokens::secret)));
static_assert(noexcept(codecs::encode(test::letters, std::declval<webcpp::secure::secret<32>>(),
                                      std::span<char>{})));
static_assert(noexcept(codecs::encoded_size(test::letters,
                                            std::declval<webcpp::secure::secret<32>>())));
static_assert(!noexcept(codecs::encode(test::letters, std::vector<std::uint8_t>{},
                                       tokens::secret)));
static_assert(!noexcept(codecs::decode(test::letters, std::string_view{}, tokens::secret)));
static_assert(!noexcept(codecs::decode<codecs::secret_byte_vector>(test::letters, "ab")));
static_assert(!noexcept(codecs::decode<codecs::pmr::secret_string>(
    test::letters, "ab", std::pmr::polymorphic_allocator<char>{})));
// The heap secret types' swap, as the standard containers': noexcept when the allocator
// propagates on swap or is always equal.
static_assert(
    noexcept(std::declval<codecs::secret_string&>().swap(std::declval<codecs::secret_string&>())));
static_assert(!noexcept(std::declval<codecs::pmr::secret_byte_vector&>().swap(
    std::declval<codecs::pmr::secret_byte_vector&>())));

// over (Task 7, ruling R3): with a bound known at compile time its intermediate is in place and
// every form is noexcept; with a heap intermediate the exact sizes, encode and decode allocate and
// are not, the buffer forms of the core among them (the one allocating buffer form).
constexpr codecs::over letters_over_letters{test::letters, test::letters};
constexpr codecs::over be16_over_letters{test::letters, test::be16};
using letters_over_letters_t = std::remove_cv_t<decltype(letters_over_letters)>;
namespace over_detail = codecs::detail;
// In place: the input's type states its size.
static_assert(noexcept(codecs::encode(letters_over_letters, std::array<std::uint8_t, 16>{})));
static_assert(noexcept(codecs::encoded_size(letters_over_letters, std::array<std::uint8_t, 16>{})));
static_assert(noexcept(codecs::encode(letters_over_letters, std::array<std::uint8_t, 16>{},
                                      std::span<char>{})));
static_assert(noexcept(codecs::decode(letters_over_letters, codecs::text<64>{})));
static_assert(noexcept(codecs::decode(letters_over_letters, codecs::text<64>{},
                                      std::span<std::uint8_t>{})));
static_assert(noexcept(codecs::decode<std::array<std::uint8_t, 16>>(letters_over_letters,
                                                                    codecs::text<64>{})));
static_assert(noexcept(codecs::encode(letters_over_letters, std::array<std::uint8_t, 16>{},
                                      tokens::fixed<64>{})));
static_assert(noexcept(codecs::encode(letters_over_letters,
                                      std::declval<std::span<std::uint8_t const, 16>>())));
static_assert(noexcept(codecs::encode(letters_over_letters,
                                      std::declval<webcpp::secure::secret<32>>())));
// On the heap: a size known at run time.
static_assert(!noexcept(codecs::encode(letters_over_letters, std::vector<std::uint8_t>{})));
static_assert(!noexcept(codecs::encoded_size(letters_over_letters, std::vector<std::uint8_t>{})));
static_assert(!noexcept(codecs::encode(letters_over_letters, std::vector<std::uint8_t>{},
                                       std::span<char>{})));
static_assert(!noexcept(codecs::decode(letters_over_letters, std::string_view{})));
static_assert(!noexcept(codecs::decode(letters_over_letters, std::string_view{},
                                       std::span<std::uint8_t>{})));
static_assert(!noexcept(codecs::encode(letters_over_letters, std::vector<std::uint8_t>{},
                                       tokens::fixed<64>{})));
static_assert(!noexcept(codecs::encode(letters_over_letters, std::vector<std::uint8_t>{},
                                       tokens::return_string)));
// A result in place does not make a heap intermediate noexcept: the text is of a size known at
// run time.
static_assert(!noexcept(codecs::decode<std::array<std::uint8_t, 16>>(letters_over_letters,
                                                                     std::string_view{})));
static_assert(!noexcept(codecs::decode(letters_over_letters, std::string_view{},
                                       tokens::fixed<16>{})));
// The codec's own functions follow the view they are given.
static_assert(noexcept(codecs::codec<letters_over_letters_t>::encoded_size(
    letters_over_letters, std::declval<over_detail::bounded_bytes<16>>())));
static_assert(noexcept(codecs::codec<letters_over_letters_t>::decode(
    letters_over_letters, std::declval<over_detail::bounded_text<64>>(),
    std::declval<std::span<std::uint8_t>>())));
static_assert(!noexcept(codecs::codec<letters_over_letters_t>::encode(
    letters_over_letters, std::declval<std::span<std::uint8_t const>>(),
    std::declval<std::span<char>>())));
static_assert(!noexcept(codecs::codec<letters_over_letters_t>::decoded_size(
    letters_over_letters, std::declval<std::string_view>())));
static_assert(!noexcept(codecs::codec<letters_over_letters_t>::decoded_size(
    over_detail::secret_tag{}, letters_over_letters, std::declval<std::string_view>())));
// A value codec: in place when it states its bound (be16's number), else on the heap (hex_number).
static_assert(noexcept(codecs::encode(be16_over_letters, test::number{})));
static_assert(noexcept(codecs::encode(be16_over_letters, test::number{}, std::span<char>{})));
static_assert(noexcept(codecs::encoded_size(be16_over_letters, test::number{})));
static_assert(noexcept(codecs::decode<test::number>(be16_over_letters, codecs::text<4>{})));
static_assert(!noexcept(codecs::decode<test::number>(be16_over_letters, std::string_view{})));
static_assert(!noexcept(codecs::encode(be16_over_letters, test::hex_number{})));
static_assert(!noexcept(codecs::encode(be16_over_letters, test::hex_number{}, std::span<char>{})));
// Made secret by a token, a value chain runs the overloads that take secret_tag (R7), in place as
// the public one is when the value codec states its bound.
static_assert(noexcept(codecs::encode(be16_over_letters, test::number{}, tokens::secret)));
static_assert(!noexcept(codecs::encode(be16_over_letters, test::hex_number{}, tokens::secret)));
static_assert(noexcept(
    codecs::value_codec<std::remove_cv_t<decltype(be16_over_letters)>, test::number>::encode(
        over_detail::secret_tag{}, be16_over_letters, test::number{}, std::span<char>{})));
static_assert(!noexcept(
    codecs::value_codec<std::remove_cv_t<decltype(be16_over_letters)>,
                        test::hex_number>::encoded_size(over_detail::secret_tag{},
                                                        be16_over_letters, test::hex_number{})));
// A value under its inner value codec's decode bound (design D2, D4): from a text of a dynamic
// size the intermediate is in place when the bound is at most 4096 bytes, so the decode is
// noexcept, public and secret, through hex and through the armor, and through a chain of chains
// whose inner level holds it; above 4096 (wide_record, 4097) it is on the heap and is not. over's
// own value codec states no decode bound (R8).
using hex_over_bounded = codecs::over<codecs::formats::hex_t, test::bounded_t>;
using armor_over_bounded = codecs::over<codecs::formats::armor_t, test::bounded_t>;
using hex_over_armor_over_bounded = codecs::over<codecs::formats::hex_t, armor_over_bounded>;
static_assert(noexcept(codecs::decode<test::short_record>(std::declval<hex_over_bounded>(),
                                                          std::string_view{})));
static_assert(noexcept(codecs::decode<test::short_record>(std::declval<hex_over_bounded>(),
                                                          std::string{})));
static_assert(noexcept(codecs::decode<test::short_record>(std::declval<armor_over_bounded>(),
                                                          std::string_view{})));
static_assert(noexcept(codecs::decode<test::sealed_record>(std::declval<hex_over_bounded>(),
                                                           std::string_view{})));
static_assert(noexcept(codecs::decode<test::sealed_record>(std::declval<armor_over_bounded>(),
                                                           std::string_view{})));
using basic_armor_over_bounded =
    codecs::over<codecs::formats::basic_armor<test::public_key_label>, test::bounded_t>;
static_assert(noexcept(codecs::decode<test::sealed_record>(std::declval<basic_armor_over_bounded>(),
                                                           std::string_view{})));
static_assert(noexcept(codecs::decode<test::short_record>(std::declval<hex_over_bounded>(),
                                                          codecs::text<64>{})));
// A value codec of text: the intermediate is text, in place under its bound of 20.
static_assert(noexcept(codecs::decode<test::short_text>(std::declval<hex_over_bounded>(),
                                                        std::string_view{})));
static_assert(noexcept(codecs::decode<test::edge_record>(std::declval<hex_over_bounded>(),
                                                         std::string_view{})));
static_assert(!noexcept(codecs::decode<test::wide_record>(std::declval<hex_over_bounded>(),
                                                          std::string_view{})));
static_assert(!noexcept(codecs::decode<test::sealed_wide_record>(std::declval<hex_over_bounded>(),
                                                                 std::string_view{})));
static_assert(!noexcept(codecs::decode<test::short_record>(
    std::declval<hex_over_armor_over_bounded>(), std::string_view{})));
static_assert(!over_detail::has_decode_input_bound<
              codecs::value_codec<hex_over_bounded, test::short_record>>);
static_assert(!over_detail::has_decode_input_bound<
              codecs::value_codec<armor_over_bounded, test::short_record>>);
// A chain's construction, copy and assignments allocate nothing: noexcept exactly when the links'
// and the allocator's are (owner decision 24), the pmr allocator, which has no assignment, made
// again.
static_assert(std::is_nothrow_copy_constructible_v<letters_over_letters_t>);
static_assert(std::is_nothrow_move_constructible_v<letters_over_letters_t>);
static_assert(std::is_nothrow_copy_assignable_v<letters_over_letters_t>);
static_assert(std::is_nothrow_move_assignable_v<letters_over_letters_t>);
static_assert(
    std::is_nothrow_constructible_v<letters_over_letters_t, test::letters_t, test::letters_t>);
using pmr_over =
    codecs::over<test::letters_t, test::letters_t, std::pmr::polymorphic_allocator<std::uint8_t>>;
static_assert(std::is_nothrow_copy_constructible_v<pmr_over>);
static_assert(std::is_nothrow_copy_assignable_v<pmr_over>);
static_assert(std::is_nothrow_move_assignable_v<pmr_over>);
static_assert(std::is_nothrow_constructible_v<pmr_over, test::letters_t, test::letters_t,
                                              std::pmr::polymorphic_allocator<std::uint8_t>>);

/** A format whose copy allocates: a chain of it copies with a possible throw, and moves without. */
struct copied_name_format {
    /** The format's name. */
    static constexpr std::string_view name = "copied_name";
    /** A configuration on the heap. */
    std::string configuration;
};

using heavy_over = codecs::over<copied_name_format, test::letters_t>;
static_assert(!std::is_nothrow_copy_constructible_v<heavy_over>);
static_assert(std::is_nothrow_move_constructible_v<heavy_over>);
static_assert(!std::is_nothrow_copy_assignable_v<heavy_over>);
static_assert(std::is_nothrow_move_assignable_v<heavy_over>);
static_assert(std::is_nothrow_constructible_v<heavy_over, copied_name_format, test::letters_t>);
static_assert(
    !std::is_nothrow_constructible_v<heavy_over, copied_name_format const&, test::letters_t>);
// The tokens of append_to and assign_to only shrink after prepare, which cannot throw: shrink_to
// and abandon are noexcept, wiping or not; prepare and result allocate and are not.
using string_appending = codecs::detail::appending_token<std::string>;
using bytes_appending = codecs::detail::appending_token<std::vector<std::uint8_t>, true>;
using string_assigning = codecs::detail::assigning_token<std::string>;
using bytes_assigning = codecs::detail::assigning_token<std::vector<std::uint8_t>, true>;
static_assert(noexcept(std::declval<string_appending&>().shrink_to(0)));
static_assert(noexcept(std::declval<string_appending&>().abandon()));
static_assert(noexcept(std::declval<bytes_appending&>().shrink_to(0)));
static_assert(noexcept(std::declval<bytes_appending&>().abandon()));
static_assert(noexcept(std::declval<string_assigning&>().shrink_to(0)));
static_assert(noexcept(std::declval<string_assigning&>().abandon()));
static_assert(noexcept(std::declval<bytes_assigning&>().shrink_to(0)));
static_assert(noexcept(std::declval<bytes_assigning&>().abandon()));
static_assert(!noexcept(std::declval<string_appending&>().prepare(1)));
static_assert(!noexcept(std::declval<string_assigning&>().prepare(1)));
static_assert(!noexcept(std::declval<string_assigning&>().result()));
// A chain of a chain is in place when every link is.
constexpr codecs::over three_links{test::letters, letters_over_letters};
static_assert(noexcept(codecs::encode(three_links, std::array<std::uint8_t, 8>{})));
static_assert(!noexcept(codecs::encode(three_links, std::vector<std::uint8_t>{})));

// append_to of a vector is for decode, and a vector token is no text token.
static_assert(!codecs::detail::text_token<
              decltype(tokens::append_to(std::declval<std::vector<std::uint8_t>&>()))>);
static_assert(codecs::detail::byte_token<
              decltype(tokens::append_to(std::declval<std::vector<std::uint8_t>&>()))>);

// pipe and drain (Task 9): a pipe of parts whose calls are noexcept is noexcept in every member,
// and is made without throwing.
using doubled = codecs::piped<test::doubler, test::doubler, 512>;
static_assert(noexcept(codecs::pipe(test::doubler{}, test::doubler{})));
static_assert(noexcept(codecs::pipe(test::doubler{}, test::doubler{}, codecs::capacity<1>)));
static_assert(noexcept(codecs::pipe(test::doubler{}, test::doubler{}, test::doubler{})));
static_assert(noexcept(codecs::pipe(test::doubler{}, test::doubler{}, test::doubler{},
                                    codecs::capacity<3>)));
static_assert(std::is_nothrow_constructible_v<doubled, test::doubler, test::doubler>);
static_assert(std::is_nothrow_move_constructible_v<doubled>);
static_assert(std::is_nothrow_move_assignable_v<doubled>);
static_assert(std::is_nothrow_destructible_v<doubled>);
static_assert(noexcept(std::declval<doubled&>().send(std::span<char const>{})));
static_assert(noexcept(std::declval<doubled&>().receive(std::span<char>{})));
static_assert(noexcept(std::declval<doubled&>().flush()));
static_assert(noexcept(std::declval<doubled&>().reset()));

/** A doubler whose send and receive may throw, as an allocating transformer's may. */
class throwing_doubler {
public:
    /** The characters read. */
    using input_type = char;
    /** The characters written. */
    using output_type = char;

    /** Sends as a doubler does, not noexcept. */
    codecs::result<codecs::step> send(std::span<char const> input) { return doubler_.send(input); }

    /** Receives as a doubler does, not noexcept. */
    codecs::result<codecs::step> receive(std::span<char> output) {
        return doubler_.receive(output);
    }

    /** Flushes as a doubler does. */
    codecs::result<codecs::flow> flush() noexcept { return doubler_.flush(); }

    /** Resets as a doubler does. */
    void reset() noexcept { doubler_.reset(); }

private:
    /** The doubler that does the work. */
    test::doubler doubler_;
};

static_assert(codecs::stream_transformer<throwing_doubler>);

// A part's call that may throw makes the pipe's calls that make it not noexcept, so that its
// exception propagates (owner decision 24); reset stays noexcept, as the concept requires.
using partly_throwing = codecs::piped<test::doubler, throwing_doubler, 512>;
static_assert(!noexcept(std::declval<partly_throwing&>().send(std::span<char const>{})));
static_assert(!noexcept(std::declval<partly_throwing&>().receive(std::span<char>{})));
static_assert(!noexcept(std::declval<partly_throwing&>().flush()));
static_assert(noexcept(std::declval<partly_throwing&>().reset()));

/** A sink that cannot throw. */
struct nothrow_sink {
    /** Takes a piece. */
    void operator()(std::span<char const> /*piece*/) const noexcept {}
};

/** A sink that may throw. */
struct throwing_sink {
    /** Takes a piece. */
    void operator()(std::span<char const> /*piece*/) const {}
};

// drain is noexcept when the transformer's receive and the sink are, in each form.
static_assert(noexcept(codecs::drain(std::declval<test::doubler&>(), nothrow_sink{})));
static_assert(noexcept(codecs::drain(std::declval<doubled&>(), nothrow_sink{})));
static_assert(noexcept(codecs::drain(std::declval<test::doubler&>(), nothrow_sink{},
                                     codecs::capacity<3>)));
static_assert(noexcept(codecs::drain(std::declval<test::doubler&>(), nothrow_sink{},
                                     std::span<char>{})));
static_assert(!noexcept(codecs::drain(std::declval<test::doubler&>(), throwing_sink{})));
static_assert(!noexcept(codecs::drain(std::declval<test::doubler&>(), throwing_sink{},
                                      codecs::capacity<3>)));
static_assert(!noexcept(codecs::drain(std::declval<test::doubler&>(), throwing_sink{},
                                      std::span<char>{})));
static_assert(!noexcept(codecs::drain(std::declval<throwing_doubler&>(), nothrow_sink{})));

// each and buffered (Task 10): in place, every member is noexcept when the transformer's transform
// is; with an allocator, construction and the calls that allocate are not, and the others are.
using bytes_in_place = codecs::each<test::frame_to_bytes_bounded, codecs::capacity_t<4>>;
static_assert(noexcept(codecs::each(test::frame_to_bytes_bounded(), codecs::capacity<4>)));
static_assert(std::is_nothrow_constructible_v<bytes_in_place, test::frame_to_bytes_bounded>);
static_assert(std::is_nothrow_move_constructible_v<bytes_in_place>);
static_assert(std::is_nothrow_move_assignable_v<bytes_in_place>);
static_assert(noexcept(std::declval<bytes_in_place&>().send(std::span<test::frame const>{})));
static_assert(noexcept(std::declval<bytes_in_place&>().receive(std::span<std::uint8_t>{})));
static_assert(noexcept(std::declval<bytes_in_place&>().flush()));
static_assert(noexcept(std::declval<bytes_in_place&>().reset()));
static_assert(noexcept(std::declval<bytes_in_place&>().completed_items()));

using bytes_on_heap = codecs::each<test::frame_to_bytes>;
// Construction only copies the allocator: it allocates nothing, so it is noexcept; a copy
// allocates.
static_assert(noexcept(codecs::each(test::frame_to_bytes{})));
static_assert(std::is_nothrow_constructible_v<bytes_on_heap, test::frame_to_bytes>);
static_assert(std::is_nothrow_move_constructible_v<bytes_on_heap>);
static_assert(std::is_nothrow_move_assignable_v<bytes_on_heap>);
static_assert(!std::is_nothrow_copy_constructible_v<bytes_on_heap>);
// A move assignment that may allocate (an allocator that does not propagate) is not noexcept.
using bytes_on_pmr =
    codecs::each<test::frame_to_bytes, std::pmr::polymorphic_allocator<std::uint8_t>>;
static_assert(std::is_nothrow_constructible_v<bytes_on_pmr, test::frame_to_bytes,
                                              std::pmr::polymorphic_allocator<std::uint8_t>>);
static_assert(!std::is_nothrow_move_assignable_v<bytes_on_pmr>);
static_assert(noexcept(std::declval<bytes_on_heap&>().send(std::span<test::frame const>{})));
static_assert(!noexcept(std::declval<bytes_on_heap&>().receive(std::span<std::uint8_t>{})));
static_assert(noexcept(std::declval<bytes_on_heap&>().flush()));
static_assert(noexcept(std::declval<bytes_on_heap&>().reset()));
static_assert(noexcept(std::declval<bytes_on_heap&>().get_allocator()));

using images_in_place = codecs::buffered<test::frame_to_image, codecs::capacity_t<8>>;
static_assert(noexcept(codecs::buffered(test::frame_to_image{}, codecs::capacity<8>)));
static_assert(std::is_nothrow_constructible_v<images_in_place, test::frame_to_image>);
static_assert(std::is_nothrow_move_constructible_v<images_in_place>);
static_assert(std::is_nothrow_move_assignable_v<images_in_place>);
static_assert(noexcept(std::declval<images_in_place&>().send(std::span<test::frame const>{})));
static_assert(noexcept(std::declval<images_in_place&>().receive(std::span<test::image>{})));
static_assert(noexcept(std::declval<images_in_place&>().flush()));
static_assert(noexcept(std::declval<images_in_place&>().reset()));

using images_on_heap =
    codecs::buffered<test::frame_to_image, std::pmr::polymorphic_allocator<test::frame>>;
static_assert(noexcept(codecs::buffered(test::frame_to_image{})));
static_assert(std::is_nothrow_constructible_v<images_on_heap, test::frame_to_image,
                                              std::pmr::polymorphic_allocator<test::frame>>);
static_assert(std::is_nothrow_move_constructible_v<images_on_heap>);
static_assert(!std::is_nothrow_move_assignable_v<images_on_heap>);
static_assert(std::is_nothrow_move_assignable_v<codecs::buffered<test::frame_to_image>>);
static_assert(!std::is_nothrow_copy_constructible_v<images_on_heap>);
static_assert(!noexcept(std::declval<images_on_heap&>().send(std::span<test::frame const>{})));
static_assert(noexcept(std::declval<images_on_heap&>().receive(std::span<test::image>{})));
static_assert(!noexcept(std::declval<images_on_heap&>().flush()));
static_assert(noexcept(std::declval<images_on_heap&>().reset()));

/** frame_to_image whose transform may throw, as a transformer that allocates may. */
struct throwing_frame_to_image {
    /** The frames read. */
    using input_type = test::frame;
    /** The images written. */
    using output_type = test::image;

    /** One image a frame. */
    static constexpr std::size_t max_output_size(std::size_t input_size) noexcept {
        return input_size;
    }

    /** frame_to_image's transform, not noexcept. */
    static codecs::result<std::size_t> transform(std::span<test::frame const> input,
                                                 std::span<test::image> output) {
        return test::frame_to_image::transform(input, output);
    }
};

// A transform that may throw makes the calls that run it not noexcept, in place too, so that its
// exception propagates; the others stay noexcept.
using throwing_each = codecs::each<throwing_frame_to_image, codecs::capacity_t<1>>;
static_assert(noexcept(std::declval<throwing_each&>().send(std::span<test::frame const>{})));
static_assert(!noexcept(std::declval<throwing_each&>().receive(std::span<test::image>{})));
static_assert(noexcept(std::declval<throwing_each&>().flush()));
using throwing_buffered = codecs::buffered<throwing_frame_to_image, codecs::capacity_t<1>>;
static_assert(noexcept(std::declval<throwing_buffered&>().send(std::span<test::frame const>{})));
static_assert(noexcept(std::declval<throwing_buffered&>().receive(std::span<test::image>{})));
static_assert(!noexcept(std::declval<throwing_buffered&>().flush()));

/**
 An element whose default construction may throw. Its member's initializer makes the constructor
 non-trivial, so that value-initialization calls it: gcc reads the value-initialization of a
 trivial constructor declared `noexcept(false)` as calling none, and so as `noexcept`.
*/
struct careful_element {
    /** A value, whose initializer makes the default constructor non-trivial. */
    int value = 0;

    /** May throw, as far as the type says. */
    careful_element() noexcept(false) = default;
};

/** Copies elements one for one. */
struct careful_copy {
    /** The elements read. */
    using input_type = careful_element;
    /** The elements written. */
    using output_type = careful_element;

    /** One element for one. */
    static constexpr std::size_t max_output_size(std::size_t input_size) noexcept {
        return input_size;
    }

    /** Writes nothing: only the types count here. */
    static codecs::result<std::size_t> transform(std::span<careful_element const> /*input*/,
                                                 std::span<careful_element> /*output*/) noexcept {
        return std::size_t{0};
    }
};

// The storage in place value-initialises arrays of the elements, so that its construction is
// noexcept when their default construction is, and not otherwise; an allocator's is, whatever they
// are.
static_assert(!std::is_nothrow_constructible_v<codecs::each<careful_copy, codecs::capacity_t<2>>,
                                               careful_copy>);
static_assert(!std::is_nothrow_constructible_v<
              codecs::buffered<careful_copy, codecs::capacity_t<2>>, careful_copy>);
static_assert(std::is_nothrow_constructible_v<codecs::each<careful_copy>, careful_copy>);
static_assert(std::is_nothrow_constructible_v<codecs::buffered<careful_copy>, careful_copy>);

// The formats as transformers (Task 11): making them and every call allocates nothing and is
// noexcept, but over's transform and sizes over a heap intermediate, which allocate.
using letters_encoder = decltype(codecs::encoder(test::letters));
using letters_decoder = decltype(codecs::decoder(test::letters));
static_assert(noexcept(codecs::encoder(test::letters)));
static_assert(noexcept(codecs::encoder(test::letters, codecs::secret_operation)));
static_assert(noexcept(codecs::decoder(test::letters)));
static_assert(noexcept(codecs::decoder(test::letters, codecs::secret_operation)));
static_assert(std::is_nothrow_move_constructible_v<letters_encoder>);
static_assert(std::is_nothrow_move_assignable_v<letters_encoder>);
static_assert(std::is_nothrow_move_constructible_v<letters_decoder>);
static_assert(std::is_nothrow_move_assignable_v<letters_decoder>);
static_assert(noexcept(std::declval<letters_encoder const&>().transform(
    std::span<std::uint8_t const>{}, std::span<char>{})));
static_assert(
    noexcept(std::declval<letters_encoder const&>().output_size(std::span<std::uint8_t const>{})));
static_assert(noexcept(std::declval<letters_encoder&>().send(std::span<std::uint8_t const>{})));
static_assert(noexcept(std::declval<letters_encoder&>().receive(std::span<char>{})));
static_assert(noexcept(std::declval<letters_encoder&>().flush()));
static_assert(noexcept(std::declval<letters_encoder&>().reset()));
static_assert(noexcept(std::declval<letters_decoder const&>().transform(
    std::span<char const>{}, std::span<std::uint8_t>{})));
static_assert(
    noexcept(std::declval<letters_decoder const&>().output_size(std::span<char const>{})));
static_assert(noexcept(std::declval<letters_decoder&>().send(std::span<char const>{})));
static_assert(noexcept(std::declval<letters_decoder&>().receive(std::span<std::uint8_t>{})));
static_assert(noexcept(std::declval<letters_decoder&>().flush()));
static_assert(noexcept(std::declval<letters_decoder&>().reset()));
using chain_encoder = decltype(codecs::encoder(codecs::over{test::letters, test::letters}));
using chain_decoder = decltype(codecs::decoder(codecs::over{test::letters, test::letters}));
using letters_chain = codecs::over<test::letters_t, test::letters_t>;
static_assert(noexcept(codecs::encoder(std::declval<letters_chain const&>())));
static_assert(noexcept(codecs::decoder(std::declval<letters_chain const&>())));
static_assert(std::is_nothrow_move_constructible_v<chain_encoder>);
static_assert(noexcept(std::declval<chain_encoder&>().send(std::span<std::uint8_t const>{})));
static_assert(noexcept(std::declval<chain_encoder&>().receive(std::span<char>{})));
static_assert(noexcept(std::declval<chain_encoder&>().flush()));
static_assert(noexcept(std::declval<chain_decoder&>().receive(std::span<std::uint8_t>{})));
static_assert(!noexcept(std::declval<chain_encoder const&>().transform(
    std::span<std::uint8_t const>{}, std::span<char>{})));
static_assert(
    !noexcept(std::declval<chain_encoder const&>().output_size(std::span<std::uint8_t const>{})));
static_assert(!noexcept(std::declval<chain_decoder const&>().transform(std::span<char const>{},
                                                                       std::span<std::uint8_t>{})));
static_assert(!noexcept(std::declval<chain_decoder const&>().output_size(std::span<char const>{})));

// The fault of a format's configuration is asked by the core in every form, and cannot throw:
// letters' codec's, a chain's (its links'), and the probe of a format with none.
static_assert(noexcept(codecs::codec<test::letters_t>::configuration_fault(test::letters)));
static_assert(noexcept(
    codecs::codec<letters_chain>::configuration_fault(std::declval<letters_chain const&>())));
static_assert(noexcept(codecs::detail::configuration_fault_of(test::be16)));
static_assert(noexcept(codecs::encoder(test::letters(true))));
static_assert(noexcept(codecs::decoder(test::letters(true))));

// hex (Task 13): its codec's six functions and its configuring call are noexcept, as are its
// buffer forms, its fixed and secret fixed results and every call of its streams, public and
// secret; a heap result is not.
namespace formats = webcpp::codecs::formats;
using hex_codec = codecs::codec<formats::hex_t>;
static_assert(noexcept(hex_codec::max_encoded_size(0)));
static_assert(noexcept(hex_codec::max_decoded_size(0)));
static_assert(noexcept(hex_codec::encoded_size(formats::hex, std::span<std::uint8_t const>{})));
static_assert(noexcept(hex_codec::decoded_size(formats::hex, std::string_view{})));
static_assert(noexcept(hex_codec::encode(formats::hex, std::span<std::uint8_t const>{},
                                         std::span<char>{})));
static_assert(noexcept(hex_codec::decode(formats::hex, std::string_view{},
                                         std::span<std::uint8_t>{})));
static_assert(noexcept(formats::hex(formats::letter_case::upper)));
static_assert(noexcept(codecs::encode(formats::hex, std::span<std::uint8_t const>{},
                                      std::span<char>{})));
static_assert(noexcept(codecs::decode(formats::hex, std::string_view{},
                                      std::span<std::uint8_t>{})));
static_assert(noexcept(codecs::encoded_size(formats::hex, std::array<std::uint8_t, 2>{})));
static_assert(noexcept(codecs::encode(formats::hex, std::array<std::uint8_t, 32>{})));
static_assert(noexcept(codecs::decode(formats::hex, codecs::text<64>{})));
static_assert(noexcept(codecs::decode<std::array<std::uint8_t, 32>>(formats::hex, "ab")));
static_assert(noexcept(codecs::decode<codecs::bytes<32>>(formats::hex, "ab")));
static_assert(noexcept(codecs::encode(formats::hex, std::array<std::uint8_t, 2>{},
                                      tokens::fixed<8>{})));
static_assert(noexcept(codecs::encode(formats::hex, std::declval<webcpp::secure::secret<32>>())));
static_assert(noexcept(codecs::decode<webcpp::secure::secret<32>>(formats::hex, "ab")));
static_assert(noexcept(codecs::decode<codecs::secret_bytes<32>>(formats::hex, "ab")));
static_assert(!noexcept(codecs::encode(formats::hex, std::vector<std::uint8_t>{})));
static_assert(!noexcept(codecs::decode(formats::hex, std::string_view{})));
static_assert(!noexcept(codecs::decode(formats::hex, "ab", tokens::return_string)));
using hex_encoder = decltype(codecs::encoder(formats::hex));
using hex_decoder = decltype(codecs::decoder(formats::hex));
using secret_hex_encoder = decltype(codecs::encoder(formats::hex, codecs::secret_operation));
using secret_hex_decoder = decltype(codecs::decoder(formats::hex, codecs::secret_operation));
static_assert(noexcept(codecs::encoder(formats::hex)));
static_assert(noexcept(codecs::decoder(formats::hex, codecs::secret_operation)));
static_assert(std::is_nothrow_move_constructible_v<hex_encoder>);
static_assert(std::is_nothrow_move_assignable_v<hex_decoder>);
static_assert(std::is_nothrow_move_constructible_v<secret_hex_encoder>);
static_assert(std::is_nothrow_move_assignable_v<secret_hex_decoder>);
static_assert(noexcept(std::declval<hex_encoder const&>().transform(std::span<std::uint8_t const>{},
                                                                    std::span<char>{})));
static_assert(noexcept(std::declval<hex_decoder const&>().transform(std::span<char const>{},
                                                                    std::span<std::uint8_t>{})));
static_assert(noexcept(std::declval<hex_encoder&>().send(std::span<std::uint8_t const>{})));
static_assert(noexcept(std::declval<hex_encoder&>().receive(std::span<char>{})));
static_assert(noexcept(std::declval<hex_encoder&>().flush()));
static_assert(noexcept(std::declval<hex_encoder&>().reset()));
static_assert(noexcept(std::declval<hex_decoder&>().send(std::span<char const>{})));
static_assert(noexcept(std::declval<hex_decoder&>().receive(std::span<std::uint8_t>{})));
static_assert(noexcept(std::declval<hex_decoder&>().flush()));
static_assert(noexcept(std::declval<hex_decoder&>().reset()));
static_assert(noexcept(std::declval<secret_hex_encoder&>().receive(std::span<char>{})));
static_assert(noexcept(std::declval<secret_hex_decoder&>().receive(std::span<std::uint8_t>{})));
static_assert(noexcept(std::declval<secret_hex_decoder&>().flush()));

}  // namespace

// base64 and base64url (Task 16): the same, over one implementation: the codecs' six functions and
// the configuring call are noexcept, as are the buffer forms, the fixed and secret fixed results
// and every call of the streams, public and secret; a heap result is not.
using base64_codec = codecs::codec<formats::base64_t>;
using base64url_codec = codecs::codec<formats::base64url_t>;
static_assert(noexcept(base64_codec::max_encoded_size(0)));
static_assert(noexcept(base64_codec::max_decoded_size(0)));
static_assert(noexcept(base64_codec::encoded_size(formats::base64,
                                                  std::span<std::uint8_t const>{})));
static_assert(noexcept(base64_codec::decoded_size(formats::base64, std::string_view{})));
static_assert(noexcept(base64_codec::encode(formats::base64, std::span<std::uint8_t const>{},
                                            std::span<char>{})));
static_assert(noexcept(base64_codec::decode(formats::base64, std::string_view{},
                                            std::span<std::uint8_t>{})));
static_assert(noexcept(base64url_codec::decode(formats::base64url, std::string_view{},
                                               std::span<std::uint8_t>{})));
static_assert(noexcept(formats::base64(formats::padding::omitted)));
static_assert(noexcept(formats::base64url(formats::padding::written)));
static_assert(noexcept(codecs::encode(formats::base64, std::span<std::uint8_t const>{},
                                      std::span<char>{})));
static_assert(noexcept(codecs::decode(formats::base64url, std::string_view{},
                                      std::span<std::uint8_t>{})));
static_assert(noexcept(codecs::encoded_size(formats::base64, std::array<std::uint8_t, 2>{})));
static_assert(noexcept(codecs::encode(formats::base64, std::array<std::uint8_t, 32>{})));
static_assert(noexcept(codecs::decode(formats::base64url, codecs::text<43>{})));
static_assert(noexcept(codecs::decode<std::array<std::uint8_t, 32>>(formats::base64, "ab")));
static_assert(noexcept(codecs::decode<codecs::bytes<32>>(formats::base64, "ab")));
static_assert(noexcept(codecs::encode(formats::base64, std::array<std::uint8_t, 2>{},
                                      codecs::tokens::fixed<4>{})));
static_assert(noexcept(codecs::encode(formats::base64,
                                      std::declval<webcpp::secure::secret<32>>())));
static_assert(noexcept(codecs::decode<webcpp::secure::secret<32>>(formats::base64, "ab")));
static_assert(!noexcept(codecs::encode(formats::base64, std::vector<std::uint8_t>{})));
static_assert(!noexcept(codecs::decode(formats::base64url, std::string_view{})));
static_assert(!noexcept(codecs::decode(formats::base64, "ab", tokens::return_string)));
using base64_encoder = decltype(codecs::encoder(formats::base64));
using base64_decoder = decltype(codecs::decoder(formats::base64url));
using secret_base64_encoder = decltype(codecs::encoder(formats::base64, codecs::secret_operation));
using secret_base64_decoder = decltype(codecs::decoder(formats::base64, codecs::secret_operation));
static_assert(noexcept(codecs::encoder(formats::base64)));
static_assert(noexcept(codecs::decoder(formats::base64url, codecs::secret_operation)));
static_assert(std::is_nothrow_move_constructible_v<base64_encoder>);
static_assert(std::is_nothrow_move_assignable_v<base64_decoder>);
static_assert(std::is_nothrow_move_constructible_v<secret_base64_encoder>);
static_assert(std::is_nothrow_move_assignable_v<secret_base64_decoder>);
static_assert(noexcept(std::declval<base64_encoder const&>().transform(
    std::span<std::uint8_t const>{}, std::span<char>{})));
static_assert(noexcept(std::declval<base64_decoder const&>().transform(std::span<char const>{},
                                                                       std::span<std::uint8_t>{})));
static_assert(noexcept(std::declval<base64_encoder&>().send(std::span<std::uint8_t const>{})));
static_assert(noexcept(std::declval<base64_encoder&>().receive(std::span<char>{})));
static_assert(noexcept(std::declval<base64_encoder&>().flush()));
static_assert(noexcept(std::declval<base64_encoder&>().reset()));
static_assert(noexcept(std::declval<base64_decoder&>().send(std::span<char const>{})));
static_assert(noexcept(std::declval<base64_decoder&>().receive(std::span<std::uint8_t>{})));
static_assert(noexcept(std::declval<base64_decoder&>().flush()));
static_assert(noexcept(std::declval<base64_decoder&>().reset()));
static_assert(noexcept(std::declval<secret_base64_encoder&>().receive(std::span<char>{})));
static_assert(noexcept(std::declval<secret_base64_decoder&>().receive(std::span<std::uint8_t>{})));
static_assert(noexcept(std::declval<secret_base64_decoder&>().flush()));

// base32 and base32hex (Task 18): the same, over one implementation: the codecs' six functions and
// the configuring call are noexcept, as are the buffer forms, the fixed and secret fixed results
// and every call of the streams, public and secret; a heap result is not.
using base32_codec = codecs::codec<formats::base32_t>;
using base32hex_codec = codecs::codec<formats::base32hex_t>;
static_assert(noexcept(base32_codec::max_encoded_size(0)));
static_assert(noexcept(base32_codec::max_decoded_size(0)));
static_assert(noexcept(base32_codec::encoded_size(formats::base32,
                                                  std::span<std::uint8_t const>{})));
static_assert(noexcept(base32_codec::decoded_size(formats::base32, std::string_view{})));
static_assert(noexcept(base32_codec::encode(formats::base32, std::span<std::uint8_t const>{},
                                            std::span<char>{})));
static_assert(noexcept(base32_codec::decode(formats::base32, std::string_view{},
                                            std::span<std::uint8_t>{})));
static_assert(noexcept(base32hex_codec::decode(formats::base32hex, std::string_view{},
                                               std::span<std::uint8_t>{})));
static_assert(noexcept(formats::base32(formats::padding::omitted)));
static_assert(noexcept(formats::base32hex(formats::padding::written)));
static_assert(noexcept(codecs::encode(formats::base32, std::span<std::uint8_t const>{},
                                      std::span<char>{})));
static_assert(noexcept(codecs::decode(formats::base32hex, std::string_view{},
                                      std::span<std::uint8_t>{})));
static_assert(noexcept(codecs::encoded_size(formats::base32, std::array<std::uint8_t, 2>{})));
static_assert(noexcept(codecs::encode(formats::base32, std::array<std::uint8_t, 32>{})));
static_assert(noexcept(codecs::decode(formats::base32hex, codecs::text<56>{})));
static_assert(noexcept(codecs::decode<std::array<std::uint8_t, 32>>(formats::base32, "ab")));
static_assert(noexcept(codecs::decode<codecs::bytes<32>>(formats::base32, "ab")));
static_assert(noexcept(codecs::encode(formats::base32, std::array<std::uint8_t, 2>{},
                                      codecs::tokens::fixed<8>{})));
static_assert(noexcept(codecs::encode(formats::base32,
                                      std::declval<webcpp::secure::secret<32>>())));
static_assert(noexcept(codecs::decode<webcpp::secure::secret<32>>(formats::base32, "ab")));
static_assert(!noexcept(codecs::encode(formats::base32, std::vector<std::uint8_t>{})));
static_assert(!noexcept(codecs::decode(formats::base32hex, std::string_view{})));
static_assert(!noexcept(codecs::decode(formats::base32, "ab", tokens::return_string)));
using base32_encoder = decltype(codecs::encoder(formats::base32));
using base32_decoder = decltype(codecs::decoder(formats::base32hex));
using secret_base32_encoder = decltype(codecs::encoder(formats::base32, codecs::secret_operation));
using secret_base32_decoder = decltype(codecs::decoder(formats::base32, codecs::secret_operation));
static_assert(noexcept(codecs::encoder(formats::base32)));
static_assert(noexcept(codecs::decoder(formats::base32hex, codecs::secret_operation)));
static_assert(std::is_nothrow_move_constructible_v<base32_encoder>);
static_assert(std::is_nothrow_move_assignable_v<base32_decoder>);
static_assert(std::is_nothrow_move_constructible_v<secret_base32_encoder>);
static_assert(std::is_nothrow_move_assignable_v<secret_base32_decoder>);
static_assert(noexcept(std::declval<base32_encoder const&>().transform(
    std::span<std::uint8_t const>{}, std::span<char>{})));
static_assert(noexcept(std::declval<base32_decoder const&>().transform(std::span<char const>{},
                                                                       std::span<std::uint8_t>{})));
static_assert(noexcept(std::declval<base32_encoder&>().send(std::span<std::uint8_t const>{})));
static_assert(noexcept(std::declval<base32_encoder&>().receive(std::span<char>{})));
static_assert(noexcept(std::declval<base32_encoder&>().flush()));
static_assert(noexcept(std::declval<base32_encoder&>().reset()));
static_assert(noexcept(std::declval<base32_decoder&>().send(std::span<char const>{})));
static_assert(noexcept(std::declval<base32_decoder&>().receive(std::span<std::uint8_t>{})));
static_assert(noexcept(std::declval<base32_decoder&>().flush()));
static_assert(noexcept(std::declval<base32_decoder&>().reset()));
static_assert(noexcept(std::declval<secret_base32_encoder&>().receive(std::span<char>{})));
static_assert(noexcept(std::declval<secret_base32_decoder&>().receive(std::span<std::uint8_t>{})));
static_assert(noexcept(std::declval<secret_base32_decoder&>().flush()));

// z-base-32 (the change zbase32): base32's implementation over its alphabet, so the same: the
// codec's six functions, the buffer forms, the fixed and secret fixed results and every call of the
// streams, public and secret, are noexcept; a heap result is not.
using zbase32_codec = codecs::codec<formats::zbase32_t>;
static_assert(noexcept(zbase32_codec::max_encoded_size(0)));
static_assert(noexcept(zbase32_codec::max_decoded_size(0)));
static_assert(noexcept(zbase32_codec::encoded_size(formats::zbase32,
                                                   std::span<std::uint8_t const>{})));
static_assert(noexcept(zbase32_codec::decoded_size(formats::zbase32, std::string_view{})));
static_assert(noexcept(zbase32_codec::encode(formats::zbase32, std::span<std::uint8_t const>{},
                                             std::span<char>{})));
static_assert(noexcept(zbase32_codec::decode(formats::zbase32, std::string_view{},
                                             std::span<std::uint8_t>{})));
static_assert(noexcept(codecs::encode(formats::zbase32, std::array<std::uint8_t, 32>{})));
static_assert(noexcept(codecs::decode(formats::zbase32, codecs::text<52>{})));
static_assert(noexcept(codecs::decode<std::array<std::uint8_t, 32>>(formats::zbase32, "yy")));
static_assert(noexcept(codecs::decode<webcpp::secure::secret<32>>(formats::zbase32, "yy")));
static_assert(noexcept(codecs::encode(formats::zbase32,
                                      std::declval<webcpp::secure::secret<32>>())));
static_assert(!noexcept(codecs::encode(formats::zbase32, std::vector<std::uint8_t>{})));
static_assert(!noexcept(codecs::decode(formats::zbase32, std::string_view{})));
using zbase32_encoder = decltype(codecs::encoder(formats::zbase32));
using secret_zbase32_decoder =
    decltype(codecs::decoder(formats::zbase32, codecs::secret_operation));
static_assert(noexcept(codecs::encoder(formats::zbase32)));
static_assert(noexcept(codecs::decoder(formats::zbase32, codecs::secret_operation)));
static_assert(std::is_nothrow_move_constructible_v<zbase32_encoder>);
static_assert(std::is_nothrow_move_assignable_v<secret_zbase32_decoder>);
static_assert(noexcept(std::declval<zbase32_encoder&>().send(std::span<std::uint8_t const>{})));
static_assert(noexcept(std::declval<zbase32_encoder&>().receive(std::span<char>{})));
static_assert(noexcept(std::declval<zbase32_encoder&>().flush()));
static_assert(noexcept(std::declval<secret_zbase32_decoder&>().send(std::span<char const>{})));
static_assert(noexcept(std::declval<secret_zbase32_decoder&>().receive(std::span<std::uint8_t>{})));
static_assert(noexcept(std::declval<secret_zbase32_decoder&>().flush()));
static_assert(noexcept(std::declval<secret_zbase32_decoder&>().reset()));

// bech32 and bech32m (Task 17): every instance's codec, the configuring calls, the word helper
// that writes into a span, the buffer, fixed, secret fixed and parts forms, and every call of the
// streams, public and secret, are noexcept; a heap result is not, nor append_words_from_bytes,
// whose container may allocate.
using bech32_codec = codecs::codec<formats::bech32_t>;
// A string_view's constructor from a string literal is not noexcept: the part is one already.
constexpr std::string_view bc_part{"bc"};
using bech32_words_t = decltype(formats::bech32m.words());
static_assert(noexcept(bech32_codec::max_encoded_size(0)));
static_assert(noexcept(bech32_codec::max_decoded_size(0)));
static_assert(noexcept(bech32_codec::configuration_fault(formats::bech32)));
static_assert(noexcept(bech32_codec::encoded_size(formats::bech32,
                                                  std::span<std::uint8_t const>{})));
static_assert(noexcept(bech32_codec::decoded_size(formats::bech32, std::string_view{})));
static_assert(noexcept(bech32_codec::encode(formats::bech32, std::span<std::uint8_t const>{},
                                            std::span<char>{})));
static_assert(noexcept(codecs::codec<bech32_words_t>::decode(formats::bech32m.words(),
                                                             std::string_view{},
                                                             std::span<std::uint8_t>{})));
static_assert(noexcept(formats::bech32(bc_part)));
static_assert(noexcept(formats::bech32m(bc_part).words()));
static_assert(noexcept(formats::bytes_from_words(std::span<std::uint8_t const>{},
                                                 std::span<std::uint8_t>{})));
static_assert(!noexcept(formats::append_words_from_bytes(std::declval<std::vector<std::uint8_t>&>(),
                                                         std::span<std::uint8_t const>{})));
static_assert(noexcept(codecs::encode(formats::bech32(bc_part), std::span<std::uint8_t const>{},
                                      std::span<char>{})));
static_assert(noexcept(codecs::encode(formats::bech32(bc_part), std::array<std::uint8_t, 32>{})));
static_assert(noexcept(codecs::decode(formats::bech32, codecs::text<90>{})));
static_assert(noexcept(codecs::decode<formats::bech32_t::parts_type>(formats::bech32, "a12uel5l")));
static_assert(noexcept(codecs::decode<webcpp::secure::secret<32>>(formats::bech32, "a12uel5l")));
static_assert(!noexcept(codecs::encode(formats::bech32(bc_part), std::vector<std::uint8_t>{})));
static_assert(!noexcept(codecs::decode(formats::bech32, std::string_view{})));
using bech32_encoder = decltype(codecs::encoder(formats::bech32(bc_part)));
using bech32_decoder = decltype(codecs::decoder(formats::bech32));
using secret_bech32_decoder =
    decltype(codecs::decoder(formats::bech32, codecs::secret_operation, codecs::capacity<40>));
static_assert(noexcept(codecs::decoder(formats::bech32, codecs::capacity<40>)));
static_assert(std::is_nothrow_move_constructible_v<bech32_encoder>);
static_assert(std::is_nothrow_move_assignable_v<secret_bech32_decoder>);
static_assert(noexcept(std::declval<bech32_encoder&>().send(std::span<std::uint8_t const>{})));
static_assert(noexcept(std::declval<bech32_encoder&>().receive(std::span<char>{})));
static_assert(noexcept(std::declval<bech32_encoder&>().flush()));
static_assert(noexcept(std::declval<bech32_decoder&>().send(std::span<char const>{})));
static_assert(noexcept(std::declval<bech32_decoder&>().receive(std::span<std::uint8_t>{})));
static_assert(noexcept(std::declval<bech32_decoder&>().flush()));
static_assert(noexcept(std::declval<bech32_decoder&>().reset()));
static_assert(noexcept(std::declval<bech32_decoder const&>().human_readable_part()));
static_assert(noexcept(std::declval<secret_bech32_decoder&>().flush()));

// The armor (Task 21): its codec's six functions, the configuring call, the buffer, fixed and
// secret fixed forms, and every call of the streams, public and secret, are noexcept; a heap result
// is not, nor the typed decode into its parts, which allocates the bytes.
using armor_codec = codecs::codec<formats::armor_t>;
constexpr std::string_view key_label{"PUBLIC KEY"};
static_assert(noexcept(armor_codec::max_encoded_size(0)));
static_assert(noexcept(armor_codec::max_decoded_size(0)));
static_assert(noexcept(armor_codec::configuration_fault(formats::armor)));
static_assert(noexcept(armor_codec::encoded_size(formats::armor, std::span<std::uint8_t const>{})));
static_assert(noexcept(armor_codec::decoded_size(formats::armor, std::string_view{})));
static_assert(noexcept(armor_codec::encode(formats::armor, std::span<std::uint8_t const>{},
                                           std::span<char>{})));
static_assert(noexcept(armor_codec::decode(formats::armor, std::string_view{},
                                           std::span<std::uint8_t>{})));
static_assert(noexcept(formats::armor(key_label)));
static_assert(noexcept(codecs::encode(formats::armor(key_label), std::span<std::uint8_t const>{},
                                      std::span<char>{})));
static_assert(noexcept(codecs::decode(formats::armor, std::string_view{},
                                      std::span<std::uint8_t>{})));
static_assert(noexcept(codecs::encode(formats::armor(key_label), std::array<std::uint8_t, 32>{})));
static_assert(noexcept(codecs::decode(formats::armor, codecs::text<160>{})));
static_assert(noexcept(codecs::encode(formats::armor(key_label),
                                      std::declval<webcpp::secure::secret<32>>())));
static_assert(noexcept(codecs::decode<webcpp::secure::secret<32>>(formats::armor, "x")));
static_assert(!noexcept(codecs::encode(formats::armor(key_label), std::vector<std::uint8_t>{})));
static_assert(!noexcept(codecs::decode(formats::armor, std::string_view{})));
static_assert(!noexcept(codecs::decode<formats::armor_parts>(formats::armor, std::string_view{})));
using armor_encoder = decltype(codecs::encoder(formats::armor(key_label)));
using armor_decoder = decltype(codecs::decoder(formats::armor));
using secret_armor_decoder = decltype(codecs::decoder(formats::armor, codecs::secret_operation));
static_assert(noexcept(codecs::encoder(formats::armor(key_label))));
static_assert(noexcept(codecs::decoder(formats::armor, codecs::secret_operation)));
static_assert(std::is_nothrow_move_constructible_v<armor_encoder>);
static_assert(std::is_nothrow_move_assignable_v<secret_armor_decoder>);
static_assert(noexcept(std::declval<armor_encoder&>().send(std::span<std::uint8_t const>{})));
static_assert(noexcept(std::declval<armor_encoder&>().receive(std::span<char>{})));
static_assert(noexcept(std::declval<armor_encoder&>().flush()));
static_assert(noexcept(std::declval<armor_encoder&>().reset()));
static_assert(noexcept(std::declval<armor_decoder&>().send(std::span<char const>{})));
static_assert(noexcept(std::declval<armor_decoder&>().receive(std::span<std::uint8_t>{})));
static_assert(noexcept(std::declval<armor_decoder&>().flush()));
static_assert(noexcept(std::declval<armor_decoder&>().reset()));
static_assert(noexcept(std::declval<armor_decoder const&>().label()));
static_assert(noexcept(std::declval<secret_armor_decoder&>().receive(std::span<std::uint8_t>{})));
static_assert(noexcept(std::declval<secret_armor_decoder&>().flush()));
// The armor whose label is in its type (D11): as armor_t's, its codec's functions, the buffer,
// fixed and secret fixed forms and its streams are noexcept; a heap result is not, nor the typed
// decode into its parts.
using public_key_armor = formats::basic_armor<test::public_key_label>;
using basic_armor_codec = codecs::codec<public_key_armor>;
static_assert(noexcept(basic_armor_codec::max_encoded_size(0)));
static_assert(noexcept(basic_armor_codec::max_decoded_size(0)));
static_assert(noexcept(basic_armor_codec::encoded_size(public_key_armor{},
                                                       std::span<std::uint8_t const>{})));
static_assert(noexcept(basic_armor_codec::decoded_size(public_key_armor{}, std::string_view{})));
static_assert(noexcept(basic_armor_codec::encode(public_key_armor{},
                                                 std::span<std::uint8_t const>{},
                                                 std::span<char>{})));
static_assert(noexcept(basic_armor_codec::decode(public_key_armor{}, std::string_view{},
                                                 std::span<std::uint8_t>{})));
static_assert(noexcept(codecs::encode(public_key_armor{}, std::span<std::uint8_t const>{},
                                      std::span<char>{})));
static_assert(noexcept(codecs::decode(public_key_armor{}, std::string_view{},
                                      std::span<std::uint8_t>{})));
static_assert(noexcept(codecs::encode(public_key_armor{}, std::array<std::uint8_t, 32>{})));
static_assert(noexcept(codecs::decode(public_key_armor{}, codecs::text<97>{})));
static_assert(noexcept(codecs::encode(public_key_armor{},
                                      std::declval<webcpp::secure::secret<32>>())));
static_assert(noexcept(codecs::decode<webcpp::secure::secret<32>>(public_key_armor{}, "x")));
static_assert(!noexcept(codecs::encode(public_key_armor{}, std::vector<std::uint8_t>{})));
static_assert(!noexcept(codecs::decode(public_key_armor{}, std::string_view{})));
static_assert(!noexcept(codecs::decode<formats::armor_parts>(public_key_armor{},
                                                             std::string_view{})));
using basic_armor_encoder = decltype(codecs::encoder(public_key_armor{}));
using secret_basic_armor_decoder =
    decltype(codecs::decoder(public_key_armor{}, codecs::secret_operation));
static_assert(noexcept(codecs::encoder(public_key_armor{})));
static_assert(noexcept(codecs::decoder(public_key_armor{}, codecs::secret_operation)));
static_assert(std::is_nothrow_move_constructible_v<basic_armor_encoder>);
static_assert(std::is_nothrow_move_assignable_v<secret_basic_armor_decoder>);
static_assert(noexcept(std::declval<basic_armor_encoder&>().send(std::span<std::uint8_t const>{})));
static_assert(noexcept(std::declval<basic_armor_encoder&>().receive(std::span<char>{})));
static_assert(noexcept(std::declval<basic_armor_encoder&>().flush()));
static_assert(noexcept(std::declval<basic_armor_encoder&>().reset()));
static_assert(
    noexcept(std::declval<secret_basic_armor_decoder&>().receive(std::span<std::uint8_t>{})));
static_assert(noexcept(std::declval<secret_basic_armor_decoder&>().flush()));
static_assert(noexcept(std::declval<secret_basic_armor_decoder const&>().label()));

// base58 (Task 19, owner decisions 24 and 25): its codec's six functions and their secret overloads
// are noexcept, as are its buffer forms, its fixed and secret fixed results and buffered over its
// encoder in place, its scratch in place; a heap result, a heap token and buffered on the heap are
// not.
using base58_codec = codecs::codec<formats::base58_bitcoin_t>;
namespace base58_detail = codecs::detail;
static_assert(noexcept(base58_codec::max_encoded_size(0)));
static_assert(noexcept(base58_codec::max_decoded_size(0)));
static_assert(noexcept(base58_codec::encoded_size(formats::base58,
                                                  std::span<std::uint8_t const>{})));
static_assert(noexcept(base58_codec::decoded_size(formats::base58, std::string_view{})));
static_assert(noexcept(base58_codec::encode(formats::base58, std::span<std::uint8_t const>{},
                                            std::span<char>{})));
static_assert(noexcept(base58_codec::decode(formats::base58, std::string_view{},
                                            std::span<std::uint8_t>{})));
static_assert(noexcept(base58_codec::encoded_size(base58_detail::secret_tag{}, formats::base58,
                                                  std::span<std::uint8_t const>{})));
static_assert(noexcept(base58_codec::decoded_size(base58_detail::secret_tag{}, formats::base58,
                                                  std::string_view{})));
static_assert(noexcept(base58_codec::encode(base58_detail::secret_tag{}, formats::base58,
                                            std::span<std::uint8_t const>{}, std::span<char>{})));
static_assert(noexcept(base58_codec::decode(base58_detail::secret_tag{}, formats::base58,
                                            std::string_view{}, std::span<std::uint8_t>{})));
static_assert(noexcept(codecs::encode(formats::base58, std::span<std::uint8_t const>{},
                                      std::span<char>{})));
static_assert(noexcept(codecs::decode(formats::base58, std::string_view{},
                                      std::span<std::uint8_t>{})));
static_assert(noexcept(codecs::encoded_size(formats::base58, std::array<std::uint8_t, 2>{})));
static_assert(noexcept(codecs::encode(formats::base58, std::array<std::uint8_t, 32>{})));
static_assert(noexcept(codecs::decode(formats::base58, codecs::text<44>{})));
static_assert(noexcept(codecs::decode<std::array<std::uint8_t, 32>>(formats::base58, "2g")));
static_assert(noexcept(codecs::encode(formats::base58, std::array<std::uint8_t, 2>{},
                                      tokens::fixed<8>{})));
static_assert(noexcept(codecs::encode(formats::base58,
                                      std::declval<webcpp::secure::secret<32>>())));
static_assert(noexcept(codecs::encoded_size(formats::base58,
                                            std::declval<webcpp::secure::secret<32>>())));
static_assert(noexcept(codecs::decode<webcpp::secure::secret<32>>(formats::base58, "2g")));
static_assert(noexcept(codecs::decode<codecs::secret_bytes<32>>(formats::base58, "2g")));
static_assert(!noexcept(codecs::encode(formats::base58, std::vector<std::uint8_t>{})));
static_assert(!noexcept(codecs::decode(formats::base58, std::string_view{})));
static_assert(!noexcept(codecs::decode(formats::base58, "2g", tokens::return_string)));
static_assert(!noexcept(codecs::decode(formats::base58, "2g", tokens::secret)));
using base58_in_place =
    decltype(codecs::buffered(codecs::encoder(formats::base58), codecs::capacity<64>));
using base58_on_the_heap = decltype(codecs::buffered(codecs::encoder(formats::base58)));
static_assert(noexcept(codecs::encoder(formats::base58)));
static_assert(noexcept(codecs::decoder(formats::base58, codecs::secret_operation)));
static_assert(noexcept(std::declval<base58_in_place&>().send(std::span<std::uint8_t const>{})));
static_assert(noexcept(std::declval<base58_in_place&>().flush()));
static_assert(noexcept(std::declval<base58_in_place&>().receive(std::span<char>{})));
static_assert(!noexcept(std::declval<base58_on_the_heap&>().send(std::span<std::uint8_t const>{})));
static_assert(!noexcept(std::declval<base58_on_the_heap&>().flush()));
