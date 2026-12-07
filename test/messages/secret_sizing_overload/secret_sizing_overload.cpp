// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// A diagnostic-aware secret codec must not fall back to its publishing encoder.
// clang-format off
// expected-error@webcpp/codecs/detail/core/over.hpp:* {{webcpp::codecs: encode_for_size requires a secret_tag overload when encode has distinct secret arithmetic}}
// clang-format on

#include <webcpp/codecs/base64.hpp>

#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>

struct diagnostic_format {
    static constexpr std::string_view name = "diagnostic";
};

struct diagnostic_value {};

namespace webcpp::codecs {
template <>
struct value_codec<diagnostic_format, diagnostic_value> {
    static constexpr output_kind output = output_kind::bytes;
    static constexpr bool secret = true;

    static std::size_t encoded_size(diagnostic_format const&, diagnostic_value const&) noexcept {
        return 1;
    }

    static result<std::size_t> encode(diagnostic_format const&, diagnostic_value const&,
                                      std::span<std::uint8_t> output_bytes) noexcept {
        output_bytes[0] = 0xab;
        return 1;
    }

    static result<std::size_t> encode(detail::secret_tag, diagnostic_format const& format_value,
                                      diagnostic_value const& value,
                                      std::span<std::uint8_t> output_bytes) noexcept {
        return encode(format_value, value, output_bytes);
    }

    static result<std::size_t> encode_for_size(diagnostic_format const& format_value,
                                               diagnostic_value const& value,
                                               std::span<std::uint8_t> output_bytes) noexcept {
        return encode(format_value, value, output_bytes);
    }
};
}  // namespace webcpp::codecs

int main() {
    namespace codecs = webcpp::codecs;
    auto const format_value = codecs::over{codecs::formats::base64, diagnostic_format{}};
    return codecs::encoded_size(format_value, diagnostic_value{}) == 4 ? 0 : 1;
}
