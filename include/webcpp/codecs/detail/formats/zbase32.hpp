// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

/**
 The alphabet of z-base-32 (`<webcpp/codecs/zbase32.hpp>`), as base32's templates read an alphabet
 (`detail/formats/base32.hpp`, `base32_codec.hpp`): `ybndrfg8ejkmcpqxot1uwisza345h769`, lower case
 alone, no padding. Its symbols lie in no ranges of ASCII, so a value's symbol is read from the
 whole alphabet by `secure::constant_time::lookup` and a symbol's value by masks against each of the
 32 symbols, as bech32's are, with no table indexed by a data byte and no branch on one (D12, the
 change zbase32's D2).
*/
#ifndef WEBCPP_CODECS_DETAIL_FORMATS_ZBASE32_HPP
#define WEBCPP_CODECS_DETAIL_FORMATS_ZBASE32_HPP

#include <webcpp/codecs/config.hpp>

#include <webcpp/secure/constant_time.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

namespace webcpp::codecs::detail {

/**
 z-base-32's alphabet: the symbol of each 5-bit value its entry, the value of each symbol its
 index; every other character, `=` and the upper-case letters among them, is no symbol.
*/
struct zbase32_alphabet {
    /** z-base-32 has no padding: `=` is a character that is no symbol. */
    static constexpr bool has_padding = false;

    /** The 32 symbols, the value of each its index. */
    static constexpr std::array<std::uint8_t, 32> symbols{
        'y', 'b', 'n', 'd', 'r', 'f', 'g', '8', 'e', 'j', 'k', 'm', 'c', 'p', 'q', 'x',
        'o', 't', '1', 'u', 'w', 'i', 's', 'z', 'a', '3', '4', '5', 'h', '7', '6', '9',
    };

    /**
     The symbol of a 5-bit value, read from the whole alphabet by `lookup`.

     @param five_bits A value of 0 to 31, which may be secret; a value above 31 gives `\0`.
     @return The symbol.
    */
    [[nodiscard]] static constexpr std::uint8_t symbol_of(std::uint8_t five_bits) noexcept {
        return secure::constant_time::lookup(std::span<std::uint8_t const, 32>{symbols},
                                             std::size_t{five_bits});
    }

    /**
     The 5-bit value of a symbol, and a mask of whether it is no symbol: the indexes of the
     alphabet, each masked by whether its entry is the character, ORed together, the fault the
     complement of the masks' OR. The byte is read as unsigned first, so that a `char` from 0x80
     up, negative where `char` is signed, equals no entry.

     @param symbol The byte of the character, which may be secret.
     @param error_mask Set to all ones when `symbol` is no symbol of the alphabet; left as it was
     otherwise.
     @return The value, 0 for a byte that is no symbol.
    */
    [[nodiscard]] static constexpr std::uint8_t five_bits_of(std::uint8_t symbol,
                                                             std::uint8_t& error_mask) noexcept {
        auto const code = static_cast<unsigned>(symbol);
        unsigned value = 0;
        unsigned symbol_mask = 0;
        for (std::size_t index = 0; index < symbols.size(); ++index) {
            unsigned const match =
                secure::constant_time::is_equal_mask(code, unsigned{symbols[index]});
            value |= match & static_cast<unsigned>(index);
            symbol_mask |= match;
        }
        error_mask =
            static_cast<std::uint8_t>(error_mask | static_cast<std::uint8_t>(~symbol_mask));
        return static_cast<std::uint8_t>(value);
    }
};

}  // namespace webcpp::codecs::detail

#endif  // WEBCPP_CODECS_DETAIL_FORMATS_ZBASE32_HPP
