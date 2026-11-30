// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The default results and the typed decode: where the size is known at compile time the result is
// held in place (text<N>, bytes<N>, no heap), and where it is not it is a std::string or a
// std::vector. decode<Value> gives the type the program names.

// tag::example[]
#include <webcpp/codecs.hpp>
#include <webcpp/codecs/base64.hpp>
#include <webcpp/codecs/hex.hpp>

#include <array>
#include <cstdint>
#include <iostream>
#include <span>
#include <string>
#include <string_view>
#include <type_traits>
#include <vector>

namespace codecs = webcpp::codecs;
namespace formats = webcpp::codecs::formats;

namespace {

template <class T, class Expected>
constexpr bool is_a = std::is_same_v<std::remove_cvref_t<T>, Expected>;

}  // namespace

int main() {
    std::array<std::uint8_t, 4> const four{0xde, 0xad, 0xbe, 0xef};
    std::vector<std::uint8_t> const many{0xde, 0xad, 0xbe, 0xef};

    // An input of a size the type states: the result is in place, as large as the format's bound.
    auto const fixed_text = codecs::encode(formats::base64, four);
    static_assert(is_a<decltype(*fixed_text), codecs::text<8>>);
    std::cout << "base64 of a std::array<4>: " << fixed_text.value().view() << ", capacity "
              << codecs::text<8>::capacity() << ", size " << fixed_text.value().size() << '\n';

    // An input of a run-time size: a std::string.
    auto const heap_text = codecs::encode(formats::base64, many);
    static_assert(is_a<decltype(*heap_text), std::string>);

    // Texts of a static size decode to bytes<N>, with an actual size; the others to a vector.
    auto const fixed_bytes =
        codecs::decode(formats::hex, codecs::encode(formats::hex, four).value());
    static_assert(is_a<decltype(*fixed_bytes), codecs::bytes<4>>);
    std::cout << "bytes<4>: size " << fixed_bytes.value().size() << '\n';
    auto const heap_bytes = codecs::decode(formats::hex, std::string_view{"deadbeef"});
    static_assert(is_a<decltype(*heap_bytes), std::vector<std::uint8_t>>);

    // Both convert, on an lvalue, to what a function takes; they compare by content.
    std::span<std::uint8_t const> const view = fixed_bytes.value();
    std::cout << "the view has " << view.size() << " bytes; equal to the vector: "
              << (std::equal(view.begin(), view.end(), heap_bytes.value().begin()) ? "yes" : "no")
              << '\n';

    // The typed decode: exactly 4 bytes in a std::array, or invalid_length.
    auto const exact =
        codecs::decode<std::array<std::uint8_t, 4>>(formats::hex, std::string_view{"deadbeef"});
    std::cout << "decode<std::array<std::uint8_t, 4>>: " << (exact ? "ok" : "failed") << '\n';
    auto const too_many =
        codecs::decode<std::array<std::uint8_t, 4>>(formats::hex, std::string_view{"deadbeef00"});
    std::cout << "five bytes into four: " << too_many.error().message() << '\n';

    // bytes<N> takes up to N, and the vector and the string take any.
    auto const up_to = codecs::decode<codecs::bytes<8>>(formats::hex, std::string_view{"deadbeef"});
    std::cout << "decode<bytes<8>>: " << up_to.value().size() << " of "
              << codecs::bytes<8>::capacity() << " bytes\n";
    auto const as_string = codecs::decode<std::string>(formats::hex, std::string_view{"6869"});
    std::cout << "decode<std::string>: " << as_string.value() << '\n';
}

// end::example[]
