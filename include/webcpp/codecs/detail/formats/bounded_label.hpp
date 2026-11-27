// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

/**
 A label held in place in a format value, so that a configured format never dangles: bech32's
 human-readable part and the armor's label. A label longer than its bound is kept as the fact that
 it overflowed, which the format's codec reports as a fault of its configuration.
*/
#ifndef WEBCPP_CODECS_DETAIL_FORMATS_BOUNDED_LABEL_HPP
#define WEBCPP_CODECS_DETAIL_FORMATS_BOUNDED_LABEL_HPP

#include <webcpp/codecs/config.hpp>

#include <array>
#include <cstddef>
#include <string_view>

namespace webcpp::codecs::detail {

/**
 Up to `N` characters held in place, copied from a `std::string_view`; a longer one holds nothing
 and says that it overflowed.

 It is a regular, trivially copyable type, usable in a constant expression, so that a format value
 that holds one stays a value a program writes as a constant.

 @tparam N The most characters it holds.
*/
template <std::size_t N>
class bounded_label {
public:
    /** No label: nothing held, and no overflow. */
    constexpr bounded_label() noexcept = default;

    /**
     Holds a copy of `label`, or nothing and the overflow when it is longer than `N`.

     @param label The characters, which the label does not borrow.
    */
    constexpr explicit bounded_label(std::string_view label) noexcept {
        if (label.size() > N) {
            overflowed_ = true;
            return;
        }
        for (std::size_t index = 0; index < label.size(); ++index) {
            characters_[index] = label[index];
        }
        size_ = label.size();
    }

    /**
     The characters held, valid while this label is.

     @return A view of them; empty when nothing is held, an overflowed label included.
    */
    [[nodiscard]] constexpr std::string_view view() const noexcept {
        return {characters_.data(), size_};
    }

    /**
     Whether no character is held: no label was given, an empty one was, or it overflowed.

     @return Whether the view is empty.
    */
    [[nodiscard]] constexpr bool empty() const noexcept { return size_ == 0; }

    /**
     Whether the label given was longer than `N` characters, so that nothing is held.

     @return Whether it overflowed.
    */
    [[nodiscard]] constexpr bool overflowed() const noexcept { return overflowed_; }

    /**
     Whether two labels hold the same characters and the same overflow.

     @param first_label A label.
     @param second_label Another label.
     @return Whether they are the same.
    */
    friend constexpr bool operator==(bounded_label const& first_label,
                                     bounded_label const& second_label) noexcept {
        return first_label.view() == second_label.view() &&
               first_label.overflowed_ == second_label.overflowed_;
    }

private:
    /** The characters, those past `size_` zero. */
    std::array<char, N> characters_{};
    /** How many characters are held. */
    std::size_t size_ = 0;
    /** Whether the label given was longer than `N`. */
    bool overflowed_ = false;
};

}  // namespace webcpp::codecs::detail

#endif  // WEBCPP_CODECS_DETAIL_FORMATS_BOUNDED_LABEL_HPP
