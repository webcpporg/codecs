// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The tokens: where an operation's result goes and what it is. codecs' own tags, the container
// tokens that append to or replace a string or a vector, and a token of the program's own, which
// follows Boost.URL's string-token contract.

// tag::main[]
#include <webcpp/codecs.hpp>
#include <webcpp/codecs/hex.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <numeric>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <vector>

namespace codecs = webcpp::codecs;
namespace formats = webcpp::codecs::formats;
namespace tokens = webcpp::codecs::tokens;

namespace {

// ... own_token: shown in its own section of the page
// end::main[]
// tag::own_token[]
// A token of the program's own: result_type, prepare(size), which gives the room for exactly the
// result and is called once, after every check has passed, and result(), called once. This is
// Boost.URL's contract for a string token, so that Boost.URL's tokens work unchanged.
class vector_token {
public:
    using result_type = std::vector<char>;

    char* prepare(std::size_t size) {
        characters_.resize(size);
        return characters_.data();
    }

    result_type result() { return std::move(characters_); }

private:
    std::vector<char> characters_;
};

// end::own_token[]
// tag::main[]

}  // namespace

int main() {
    std::array<std::uint8_t, 16> identifier{};
    std::iota(identifier.begin(), identifier.end(), std::uint8_t{0});
    std::vector<std::uint8_t> const runtime(identifier.begin(), identifier.end());

    // The default token: a text<32> for an input of a static size, a std::string otherwise.
    auto const automatic = codecs::encode(formats::hex, identifier);
    static_assert(std::is_same_v<std::remove_cvref_t<decltype(*automatic)>, codecs::text<32>>);
    auto const dynamic = codecs::encode(formats::hex, runtime);
    static_assert(std::is_same_v<std::remove_cvref_t<decltype(*dynamic)>, std::string>);
    std::cout << "automatic: " << automatic.value().view() << '\n';

    // return_string asks for a std::string, whatever the input's size is known.
    auto const as_string = codecs::encode(formats::hex, identifier, tokens::return_string);
    static_assert(std::is_same_v<std::remove_cvref_t<decltype(*as_string)>, std::string>);
    std::cout << "return_string: " << as_string.value().size() << " characters\n";

    // append_to adds to a string and gives it back by reference; assign_to replaces its content.
    std::string line = "id=";
    auto const appended = codecs::encode(formats::hex, identifier, tokens::append_to(line));
    std::cout << "append_to: " << line << (&appended.value() == &line ? " (the same string)" : "")
              << '\n';
    std::string slot = "old";
    if (!codecs::encode(formats::hex, runtime, tokens::assign_to(slot))) {
        return 1;
    }
    std::cout << "assign_to: " << slot << '\n';

    // fixed<N> holds up to N characters in place; a result that does not fit is an error, and
    // nothing is written.
    auto const fixed = codecs::encode(formats::hex, runtime, tokens::fixed<40>{});
    std::cout << "fixed<40>: " << fixed.value().size() << " of " << codecs::text<40>::capacity()
              << " characters\n";
    auto const too_small = codecs::encode(formats::hex, runtime, tokens::fixed<16>{});
    std::cout << "fixed<16>: " << too_small.error().message() << '\n';

    // The bytes of a decode go to a vector the same way, and a text that does not decode leaves
    // the vector as it was.
    std::vector<std::uint8_t> received{0xaa};
    if (!codecs::decode(formats::hex, std::string_view{"0102"}, tokens::append_to(received))) {
        return 1;
    }
    std::cout << "decode append_to: " << received.size() << " bytes\n";
    auto const refused =
        codecs::decode(formats::hex, std::string_view{"01zz"}, tokens::append_to(received));
    std::cout << "a bad text: " << refused.error().message() << ", still " << received.size()
              << " bytes\n";

    // A token of the program's own.
    auto const characters = codecs::encode(formats::hex, identifier, vector_token{});
    std::cout << "own token: "
              << std::string_view{characters.value().data(), characters.value().size()} << '\n';
}

// end::main[]
