// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// bounded, a format of the tests' own whose value codecs state a decode bound
// (max_decode_input_size), the shape of crypto's PKCS#8 version 1 and the version 2 it defers. A
// short_record is 8 bytes, encoded as the 12-byte form `30 0a 02 00` and the 8 bytes; its decode
// also accepts the 16-byte form `30 0e 02 01`, the 8 bytes, `a1 02` and the first 2 of the 8 bytes
// again, so that its decode bound (16) is above its encoded bound (12); any other length is
// invalid_length, any other byte invalid_prefix. A sealed_record is the same, secret by its value
// codec. A tight_record is the same with a decode bound of 15, one below its largest valid input,
// so that its 16-byte form is refused on every path (the bound is the acceptance contract). A
// wide_record is the count of up to 4097 bytes, decode only, with a bound past
// detail::in_place_scratch_limit, whose first byte is not ff (invalid_prefix otherwise); a
// sealed_wide_record is the same, secret; an edge_record is the same with a bound of 4096, at
// in_place_scratch_limit. A short_text is up to 20 letters, by a value codec of text whose bounds
// are both 20. A secret_blob, for the constant-time lane, is up to 16 secret bytes, both bounds 16:
// its decode checks the length alone, which is public, and copies the bytes into its
// secure::secret<16>, with no branch and no index on a byte. Every function is noexcept, and every
// decode counts its calls in decode_calls<Value>, so that a test sees whether the core called the
// value codec. The example record's forms of version 1 and 2, and 17 bytes one past the bound, are
// spelled once here.

#ifndef WEBCPP_CODECS_TEST_SUPPORT_BOUNDED_RECORDS_HPP
#define WEBCPP_CODECS_TEST_SUPPORT_BOUNDED_RECORDS_HPP

#include <webcpp/codecs.hpp>
#include <webcpp/secure/secret.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string_view>

namespace webcpp::codecs::test {

/** The type of the format bounded. */
struct bounded_t {
    /** The format's name. */
    static constexpr std::string_view name = "bounded";
};

/** The format bounded. */
inline constexpr bounded_t bounded{};

/** A record of 8 bytes. */
struct short_record {
    /** The bytes. */
    std::array<std::uint8_t, 8> held_bytes{};

    /** Equal when the bytes are. */
    bool operator==(short_record const&) const = default;
};

/** A short_record whose value codec is secret: its bytes in a `secure::secret<8>`. */
struct sealed_record {
    /** The bytes. */
    secure::secret<8> held_bytes;
};

/** A short_record whose value codec's decode bound (15) is below its largest valid input (16). */
struct tight_record {
    /** The bytes. */
    std::array<std::uint8_t, 8> held_bytes{};

    /** Equal when the bytes are. */
    bool operator==(tight_record const&) const = default;
};

/** The count of up to 4097 bytes, decoded only. */
struct wide_record {
    /** The count. */
    std::size_t count = 0;
};

/** A wide_record whose value codec is secret. */
struct sealed_wide_record {
    /** The count. */
    std::size_t count = 0;
};

/** The count of up to 4096 bytes, decoded only: a wide_record at in_place_scratch_limit. */
struct edge_record {
    /** The count. */
    std::size_t count = 0;
};

/** Up to 20 letters. */
struct short_text {
    /** The letters, those past `size` zero. */
    std::array<char, 20> letters{};
    /** The number of letters. */
    std::size_t size = 0;

    /** The letters. */
    [[nodiscard]] std::string_view view() const noexcept { return {letters.data(), size}; }

    /** Equal when the letters are. */
    bool operator==(short_text const& other_text) const noexcept {
        return view() == other_text.view();
    }
};

/** The most bytes of a secret blob. */
inline constexpr std::size_t secret_blob_bound = 16;

/** Up to 16 secret bytes, for the constant-time lane: the bytes secret, their number public. */
struct secret_blob {
    /** The bytes, those past `size` zero. */
    secure::secret<secret_blob_bound> held_bytes;
    /** The number of bytes, public. */
    std::size_t size = 0;

    /** The bytes. */
    [[nodiscard]] std::span<std::uint8_t const> view() const noexcept {
        return held_bytes.bytes().first(size);
    }
};

/** The calls of the decode of `Value`'s value codec since the test last set it to 0. */
template <class Value>
// NOLINTNEXTLINE(cppcoreguidelines-avoid-non-const-global-variables): the tests' counter
inline std::size_t decode_calls = 0;

/** The 8 bytes of a record, to write. */
inline std::span<std::uint8_t, 8> record_bytes(short_record& record) noexcept {
    return record.held_bytes;
}

/** The 8 bytes of a record, to write. */
inline std::span<std::uint8_t, 8> record_bytes(sealed_record& record) noexcept {
    return record.held_bytes.writable();
}

/** The 8 bytes of a record, to write. */
inline std::span<std::uint8_t, 8> record_bytes(tight_record& record) noexcept {
    return record.held_bytes;
}

/** The 8 bytes of a record, to read. */
inline std::span<std::uint8_t const, 8> record_bytes(short_record const& record) noexcept {
    return record.held_bytes;
}

/** The 8 bytes of a record, to read. */
inline std::span<std::uint8_t const, 8> record_bytes(sealed_record const& record) noexcept {
    return record.held_bytes.bytes();
}

/** The 8 bytes of a record, to read. */
inline std::span<std::uint8_t const, 8> record_bytes(tight_record const& record) noexcept {
    return record.held_bytes;
}

/** The size of a record's form of version 1: the 4-byte prefix and the 8 bytes. */
inline constexpr std::size_t record_version_1_size = 12;

/** The prefix of a record's form of version 1. */
inline constexpr std::array<std::uint8_t, 4> record_version_1_prefix{0x30, 0x0a, 0x02, 0x00};

/** The size of a record's form of version 2: version 1's, `a1 02` and 2 bytes. */
inline constexpr std::size_t record_version_2_size = 16;

/** The prefix of a record's form of version 2. */
inline constexpr std::array<std::uint8_t, 4> record_version_2_prefix{0x30, 0x0e, 0x02, 0x01};

/** The bytes after the record in a form of version 2, before its first 2 bytes again. */
inline constexpr std::array<std::uint8_t, 2> record_version_2_marker{0xa1, 0x02};

/** The 8 bytes of the tests' example record. */
inline constexpr std::array<std::uint8_t, 8> record_example_content{
    0x10, 0x11, 0x12, 0x13,  // the first half
    0x14, 0x15, 0x16, 0x17,  // the second half
};

/** The bytes of `first` followed by those of `second`. */
template <std::size_t First, std::size_t Second>
constexpr std::array<std::uint8_t, First + Second> joined(
    std::array<std::uint8_t, First> const& first,
    std::array<std::uint8_t, Second> const& second) noexcept {
    std::array<std::uint8_t, First + Second> both{};
    std::ranges::copy(first, both.begin());
    std::ranges::copy(second, both.begin() + First);
    return both;
}

/** The example record's form of version 1: 12 bytes, its encoded form. */
inline constexpr std::array<std::uint8_t, record_version_1_size> record_version_1_example =
    joined(record_version_1_prefix, record_example_content);

/** The example record's form of version 2: 16 bytes, its largest valid input. */
inline constexpr std::array<std::uint8_t, record_version_2_size> record_version_2_example = joined(
    joined(record_version_2_prefix, record_example_content),
    joined(record_version_2_marker,
           std::array<std::uint8_t, 2>{record_example_content[0], record_example_content[1]}));

/** 17 bytes: the example record's form of version 2 and one more, one past the bound. */
inline constexpr std::array<std::uint8_t, record_version_2_size + 1> record_past_bound_example =
    joined(record_version_2_example, std::array<std::uint8_t, 1>{0x00});

/**
 Reads a record's form of version 1 or 2 into `held_bytes`.

 @param input_bytes The form.
 @param held_bytes The record's 8 bytes.
 @return invalid_length for another length, invalid_prefix for another byte, else nothing.
*/
inline std::optional<error> read_record(std::span<std::uint8_t const> input_bytes,
                                        std::span<std::uint8_t, 8> held_bytes) noexcept {
    auto const prefix = input_bytes.first(std::min<std::size_t>(input_bytes.size(), 4));
    if (input_bytes.size() == record_version_1_size) {
        if (!std::ranges::equal(prefix, record_version_1_prefix)) {
            return error::invalid_prefix;
        }
    } else if (input_bytes.size() == record_version_2_size) {
        if (!std::ranges::equal(prefix, record_version_2_prefix) ||
            !std::ranges::equal(input_bytes.subspan(12, 2), record_version_2_marker) ||
            input_bytes[14] != input_bytes[4] || input_bytes[15] != input_bytes[5]) {
            return error::invalid_prefix;
        }
    } else {
        return error::invalid_length;
    }
    std::ranges::copy(input_bytes.subspan(4, 8), held_bytes.begin());
    return std::nullopt;
}

/**
 The value codec of bounded for a record of 8 bytes, which each record's specialization states the
 decode bound and the secrecy of.

 @tparam Record short_record, sealed_record or tight_record.
*/
template <class Record>
struct record_codec {
    /** Bytes. */
    static constexpr output_kind output = output_kind::bytes;
    /** The form of version 1. */
    static constexpr std::size_t max_encoded_size = record_version_1_size;

    /** The form of version 1. */
    static std::size_t encoded_size(bounded_t const& /*format*/,
                                    Record const& /*held_value*/) noexcept {
        return record_version_1_size;
    }

    /** Writes the form of version 1 into `output_bytes`, which must hold it. */
    static result<std::size_t> encode(bounded_t const& /*format*/, Record const& held_value,
                                      std::span<std::uint8_t> output_bytes) noexcept {
        if (output_bytes.size() < record_version_1_size) {
            return error::output_too_small;
        }
        std::ranges::copy(record_version_1_prefix, output_bytes.begin());
        std::ranges::copy(record_bytes(held_value), output_bytes.subspan(4).begin());
        return record_version_1_size;
    }

    /** Reads the form of version 1 or 2, and counts the call. */
    static result<Record> decode(bounded_t const& /*format*/,
                                 std::span<std::uint8_t const> input_bytes) noexcept {
        ++decode_calls<Record>;
        Record decoded{};
        if (auto const refusal = read_record(input_bytes, record_bytes(decoded))) {
            return *refusal;
        }
        return decoded;
    }
};

/** The most bytes a wide record counts. */
inline constexpr std::size_t wide_record_bound = 4097;

/** The most bytes an edge record counts: detail::in_place_scratch_limit. */
inline constexpr std::size_t edge_record_bound = 4096;

/** The first byte a wide record refuses, so that a test sees the value codec's own refusal. */
inline constexpr std::uint8_t wide_record_refused_byte = 0xff;

/**
 The value codec of bounded for a count of bytes, decode only, which each record's
 specialization states the secrecy of.

 @tparam Record wide_record, sealed_wide_record or edge_record.
 @tparam Bound The most bytes it counts, its decode bound.
*/
template <class Record, std::size_t Bound = wide_record_bound>
struct wide_codec {
    /** Bytes. */
    static constexpr output_kind output = output_kind::bytes;
    /** The most bytes it counts. */
    static constexpr std::size_t max_decode_input_size = Bound;

    /**
     The count of the bytes: any up to `Bound`, longer invalid_length, a first byte ff
     invalid_prefix; counts the call.
    */
    static result<Record> decode(bounded_t const& /*format*/,
                                 std::span<std::uint8_t const> input_bytes) noexcept {
        ++decode_calls<Record>;
        if (input_bytes.size() > Bound) {
            return error::invalid_length;
        }
        if (!input_bytes.empty() && input_bytes.front() == wide_record_refused_byte) {
            return error::invalid_prefix;
        }
        return Record{input_bytes.size()};
    }
};

/** The most letters of a short text. */
inline constexpr std::size_t short_text_bound = 20;

/** Whether `character` is an ASCII letter. */
constexpr bool is_letter(char character) noexcept {
    return (character >= 'a' && character <= 'z') || (character >= 'A' && character <= 'Z');
}

}  // namespace webcpp::codecs::test

namespace webcpp::codecs {

/** A short record: the forms of version 1 and 2, a decode bound of 16. */
template <>
struct value_codec<test::bounded_t, test::short_record> : test::record_codec<test::short_record> {
    /** The form of version 2. */
    static constexpr std::size_t max_decode_input_size = test::record_version_2_size;
};

/** A sealed record: a short record's codec, secret. */
template <>
struct value_codec<test::bounded_t, test::sealed_record> : test::record_codec<test::sealed_record> {
    /** The value is secret. */
    static constexpr bool secret = true;
    /** The form of version 2. */
    static constexpr std::size_t max_decode_input_size = test::record_version_2_size;
};

/** A tight record: a short record's codec, whose decode bound is one below its largest form. */
template <>
struct value_codec<test::bounded_t, test::tight_record> : test::record_codec<test::tight_record> {
    /** One below the form of version 2, which is refused on every path. */
    static constexpr std::size_t max_decode_input_size = test::record_version_2_size - 1;
};

/** A wide record: decode only, a bound of 4097. */
template <>
struct value_codec<test::bounded_t, test::wide_record> : test::wide_codec<test::wide_record> {};

/** A sealed wide record: a wide record's codec, secret. */
template <>
struct value_codec<test::bounded_t, test::sealed_wide_record>
    : test::wide_codec<test::sealed_wide_record> {
    /** The value is secret. */
    static constexpr bool secret = true;
};

/** An edge record: decode only, a bound of 4096, held in place. */
template <>
struct value_codec<test::bounded_t, test::edge_record>
    : test::wide_codec<test::edge_record, test::edge_record_bound> {};

/** A short text: up to 20 letters, both bounds 20. */
template <>
struct value_codec<test::bounded_t, test::short_text> {
    /** Text. */
    static constexpr output_kind output = output_kind::text;
    /** The most letters. */
    static constexpr std::size_t max_encoded_size = test::short_text_bound;
    /** The most letters. */
    static constexpr std::size_t max_decode_input_size = test::short_text_bound;

    /** The number of letters. */
    static std::size_t encoded_size(test::bounded_t const& /*format*/,
                                    test::short_text const& held_value) noexcept {
        return held_value.size;
    }

    /** Writes the letters into `output_characters`, which must hold them. */
    static result<std::size_t> encode(test::bounded_t const& /*format*/,
                                      test::short_text const& held_value,
                                      std::span<char> output_characters) noexcept {
        if (output_characters.size() < held_value.size) {
            return error::output_too_small;
        }
        std::ranges::copy(held_value.view(), output_characters.begin());
        return held_value.size;
    }

    /** Reads up to 20 letters: longer is invalid_length, another character invalid_character. */
    static result<test::short_text> decode(test::bounded_t const& /*format*/,
                                           std::string_view text_value) noexcept {
        ++test::decode_calls<test::short_text>;
        if (text_value.size() > test::short_text_bound) {
            return error::invalid_length;
        }
        if (!std::ranges::all_of(text_value, test::is_letter)) {
            return error::invalid_character;
        }
        test::short_text decoded{};
        std::ranges::copy(text_value, decoded.letters.begin());
        decoded.size = text_value.size();
        return decoded;
    }
};

/**
 A secret blob: up to 16 bytes, both bounds 16, secret; no branch and no index on a byte, so that
 the constant-time lane traces its decode.
*/
template <>
struct value_codec<test::bounded_t, test::secret_blob> {
    /** Bytes. */
    static constexpr output_kind output = output_kind::bytes;
    /** The value is secret. */
    static constexpr bool secret = true;
    /** The most bytes. */
    static constexpr std::size_t max_encoded_size = test::secret_blob_bound;
    /** The most bytes. */
    static constexpr std::size_t max_decode_input_size = test::secret_blob_bound;

    /** The number of bytes. */
    static std::size_t encoded_size(test::bounded_t const& /*format*/,
                                    test::secret_blob const& held_value) noexcept {
        return held_value.size;
    }

    /** Writes the bytes into `output_bytes`, which must hold them. */
    static result<std::size_t> encode(test::bounded_t const& /*format*/,
                                      test::secret_blob const& held_value,
                                      std::span<std::uint8_t> output_bytes) noexcept {
        if (output_bytes.size() < held_value.size) {
            return error::output_too_small;
        }
        std::ranges::copy(held_value.view(), output_bytes.begin());
        return held_value.size;
    }

    /**
     Copies up to 16 bytes: longer is invalid_length, a check of the length alone, which is public;
     counts the call.
    */
    static result<test::secret_blob> decode(test::bounded_t const& /*format*/,
                                            std::span<std::uint8_t const> input_bytes) noexcept {
        ++test::decode_calls<test::secret_blob>;
        if (input_bytes.size() > test::secret_blob_bound) {
            return error::invalid_length;
        }
        test::secret_blob decoded{};
        std::ranges::copy(input_bytes, decoded.held_bytes.writable().begin());
        decoded.size = input_bytes.size();
        return decoded;
    }
};

}  // namespace webcpp::codecs

#endif  // WEBCPP_CODECS_TEST_SUPPORT_BOUNDED_RECORDS_HPP
