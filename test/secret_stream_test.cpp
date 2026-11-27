// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// Secret streams (D21), through both of secure's seams: support/timing_seam.hpp counts the timing
// guards codecs enters, and support/wipe_recorder.hpp records every wipe. A transformer is secret
// when it was made with secret_operation (format_encoder and format_decoder) or a part of it is
// (piped, each, buffered): it is move-only, each of its calls enters a guard of codecs', which
// nests with its parts' own, and its pending state (letters' carries, the pipe's intermediate, the
// storage of each and buffered) is wiped on reset, on destruction and in the moved-from object; a
// drain of a secret transformer wipes its own buffer. Where the guard acts
// (WEBCPP_SECURE_TIMING_COVERED) and the CPU has DIT, dit_probe, a secret transformer of the
// test's own, finds DIT set in each conversion call of a pipe, an each and a buffered of it, and
// DIT is clear after each call (D15, ruling R4); the program prints whether DIT applies. The spec's
// scenarios "A secret stream's state is wiped" and "Guards nest in a secret pipe", here on letters
// and on base64 and hex; every moved-from secret transformer converts a new input from the start
// (Review Focus 5).

#include "support/timing_seam.hpp"

#include "support/wipe_recorder.hpp"

#include "support/timing_dit.hpp"

#include "support/allocators.hpp"
#include "support/letters.hpp"
#include "support/samples.hpp"

#include <webcpp/codecs.hpp>
#include <webcpp/codecs/base64.hpp>
#include <webcpp/codecs/hex.hpp>
#include <webcpp/secure/timing_guard.hpp>

#include <boost/core/lightweight_test.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <functional>
#include <initializer_list>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <vector>

namespace codecs = webcpp::codecs;
namespace secure = webcpp::secure;
namespace test = webcpp::codecs::test;

namespace secret_stream {
namespace {

/** The calls of every dit_probe, and those that found DIT set. */
struct dit_record {
    /** The conversion calls. */
    std::size_t calls = 0;
    /** The conversion calls that found DIT set. */
    std::size_t calls_with_dit = 0;
};

/** The calls of every dit_probe since the test last cleared them. */
// NOLINTNEXTLINE(cppcoreguidelines-avoid-non-const-global-variables): the test's record
dit_record dit_seen;

/** Counts a conversion call of a dit_probe, and whether it found DIT set. */
void record_dit() noexcept {
    ++dit_seen.calls;
    if (secure::dit_is_set()) {
        ++dit_seen.calls_with_dit;
    }
}

/**
 A secret transformer of the test's own, std::uint8_t to std::uint8_t, one-shot and stream, that
 copies its input and records whether DIT is set in each conversion call (`transform`, `send`,
 `receive`, `flush`); it holds no guard of its own, so that DIT is set only by the composition
 that holds it. It borrows what `send` accepts and copies it during `receive`.
*/
class dit_probe {
public:
    /** The bytes read. */
    using input_type = std::uint8_t;
    /** The bytes written. */
    using output_type = std::uint8_t;

    /** As many bytes out as in. */
    [[nodiscard]] static constexpr std::size_t max_output_size(std::size_t input_size) noexcept {
        return input_size;
    }

    /** Copies `input` into `output`. */
    [[nodiscard]] static codecs::result<std::size_t> transform(
        std::span<std::uint8_t const> input, std::span<std::uint8_t> output) noexcept {
        record_dit();
        if (output.size() < input.size()) {
            return codecs::error::output_too_small;
        }
        std::ranges::copy(input, output.begin());
        return input.size();
    }

    /** Borrows all of `input` in `needs_input`. */
    [[nodiscard]] codecs::result<codecs::step> send(std::span<std::uint8_t const> input) noexcept {
        record_dit();
        if (state() != codecs::flow::needs_input) {
            return codecs::step{.count = 0, .flow = state()};
        }
        borrowed_ = input;
        return codecs::step{.count = input.size(), .flow = state()};
    }

    /** Copies what it borrows into `output`, as it has room. */
    [[nodiscard]] codecs::result<codecs::step> receive(std::span<std::uint8_t> output) noexcept {
        record_dit();
        std::size_t const count = std::min(borrowed_.size(), output.size());
        std::ranges::copy(borrowed_.first(count), output.begin());
        borrowed_ = borrowed_.subspan(count);
        return codecs::step{.count = count, .flow = state()};
    }

    /** Ends the input. */
    [[nodiscard]] codecs::result<codecs::flow> flush() noexcept {
        record_dit();
        flushed_ = true;
        return state();
    }

    /** Back to `needs_input`, nothing borrowed. */
    void reset() noexcept {
        borrowed_ = {};
        flushed_ = false;
    }

private:
    /** The state the next call sees. */
    [[nodiscard]] codecs::flow state() const noexcept {
        if (!borrowed_.empty()) {
            return codecs::flow::output_pending;
        }
        return flushed_ ? codecs::flow::finished : codecs::flow::needs_input;
    }

    /** The bytes `send` accepted and `receive` has not copied. */
    std::span<std::uint8_t const> borrowed_;
    /** Whether `flush` ended the input. */
    bool flushed_ = false;
};

/**
 A one-shot transformer of the test's own, `std::uint8_t` to `std::uint8_t`, that states no output
 size, so that a heap output starts at the input's size and doubles: it writes every byte of its
 input twice, as many as fit, and reports `output_too_small` after writing a part. Secret when
 `Secret`.
*/
template <bool Secret>
class doubling_probe {
public:
    /** The bytes read. */
    using input_type = std::uint8_t;
    /** The bytes written. */
    using output_type = std::uint8_t;

    /** Writes each byte of `input` twice into `output`, as many as fit. */
    [[nodiscard]] static codecs::result<std::size_t> transform(
        std::span<std::uint8_t const> input, std::span<std::uint8_t> output) noexcept {
        std::size_t written = 0;
        for (std::uint8_t const byte : input) {
            if (output.size() - written < 2) {
                return codecs::error::output_too_small;
            }
            output[written++] = byte;
            output[written++] = byte;
        }
        return written;
    }
};

}  // namespace
}  // namespace secret_stream

/** dit_probe is secret. */
template <>
struct webcpp::codecs::is_secret<secret_stream::dit_probe> : std::true_type {};

/** A secret doubling_probe is secret. */
template <>
struct webcpp::codecs::is_secret<secret_stream::doubling_probe<true>> : std::true_type {};

namespace secret_stream {
namespace {

using secret_encoder = decltype(codecs::encoder(test::letters, codecs::secret_operation));
using secret_decoder = decltype(codecs::decoder(test::letters, codecs::secret_operation));
using public_encoder = decltype(codecs::encoder(test::letters));
using public_decoder = decltype(codecs::decoder(test::letters));
using secret_pipe = codecs::piped<secret_encoder, secret_encoder, codecs::default_capacity_v<char>>;
using mixed_pipe = codecs::piped<public_encoder, secret_encoder, codecs::default_capacity_v<char>>;
using public_pipe = codecs::piped<public_encoder, public_encoder, codecs::default_capacity_v<char>>;
using secret_each = codecs::each<secret_encoder, codecs::capacity_t<2>>;
using public_each = codecs::each<public_encoder, codecs::capacity_t<2>>;
using secret_buffered = codecs::buffered<secret_encoder, codecs::capacity_t<31>>;
using public_buffered = codecs::buffered<public_encoder, codecs::capacity_t<31>>;

// A transformer is secret when it was made with secret_operation, or a part of it is (D21).
static_assert(codecs::is_secret_v<secret_encoder> && codecs::is_secret_v<secret_decoder>);
static_assert(!codecs::is_secret_v<public_encoder> && !codecs::is_secret_v<public_decoder>);
static_assert(codecs::is_secret_v<secret_pipe> && codecs::is_secret_v<mixed_pipe>);
static_assert(codecs::is_secret_v<
              codecs::piped<secret_encoder, public_encoder, codecs::default_capacity_v<char>>>);
static_assert(!codecs::is_secret_v<public_pipe>);
static_assert(codecs::is_secret_v<secret_each> && !codecs::is_secret_v<public_each>);
static_assert(codecs::is_secret_v<codecs::each<secret_encoder>>);
static_assert(codecs::is_secret_v<secret_buffered> && !codecs::is_secret_v<public_buffered>);
static_assert(codecs::is_secret_v<codecs::buffered<secret_encoder>>);
static_assert(codecs::is_secret_v<codecs::each<dit_probe, codecs::capacity_t<1>>>);
static_assert(std::same_as<decltype(codecs::pipe(dit_probe{}, dit_probe{})),
                           codecs::piped<dit_probe, dit_probe, 512>>);
static_assert(codecs::is_secret_v<codecs::piped<dit_probe, dit_probe, 512>>);

/**
 Whether `T` is move-only: movable without throwing, and neither copy constructible nor
 assignable.
*/
template <class T>
inline constexpr bool move_only_v =
    std::is_nothrow_move_constructible_v<T> && std::is_nothrow_move_assignable_v<T> &&
    !std::is_copy_constructible_v<T> && !std::is_copy_assignable_v<T>;

// A secret transformer is move-only (D21); its public twin keeps its copy.
static_assert(move_only_v<secret_encoder> && move_only_v<secret_decoder>);
static_assert(move_only_v<secret_pipe> && move_only_v<mixed_pipe>);
static_assert(move_only_v<secret_each> && move_only_v<secret_buffered>);
static_assert(move_only_v<codecs::each<dit_probe, codecs::capacity_t<1>>>);
static_assert(move_only_v<codecs::buffered<dit_probe, codecs::capacity_t<4>>>);
static_assert(!std::is_copy_constructible_v<codecs::each<secret_encoder>>);
static_assert(!std::is_copy_constructible_v<codecs::buffered<secret_encoder>>);
static_assert(!std::is_copy_constructible_v<decltype(codecs::encoder(
                  codecs::over{test::letters, test::letters}, codecs::secret_operation))>);
static_assert(std::is_copy_constructible_v<public_encoder> &&
              std::is_copy_assignable_v<public_encoder>);
static_assert(std::is_copy_constructible_v<public_decoder>);
static_assert(std::is_copy_constructible_v<public_each> &&
              std::is_copy_constructible_v<public_buffered>);
static_assert(std::is_copy_constructible_v<dit_probe>);

// A public stream over trivially destructible parts stays trivially destructible: only a secret
// one has a destructor that wipes.
static_assert(std::is_trivially_destructible_v<public_each> &&
              std::is_trivially_destructible_v<public_buffered> &&
              std::is_trivially_destructible_v<public_pipe>);
static_assert(!std::is_trivially_destructible_v<secret_each> &&
              !std::is_trivially_destructible_v<secret_buffered> &&
              !std::is_trivially_destructible_v<secret_pipe>);

// A secret transformer keeps its concepts and its noexcept calls.
static_assert(codecs::stream_transformer<secret_encoder> &&
              codecs::one_shot_transformer<secret_encoder>);
static_assert(codecs::stream_transformer<secret_pipe> && codecs::stream_transformer<secret_each> &&
              codecs::stream_transformer<secret_buffered>);
static_assert(noexcept(std::declval<secret_pipe&>().receive(std::declval<std::span<char>>())));
static_assert(noexcept(std::declval<secret_each&>().receive(std::declval<std::span<char>>())));
static_assert(noexcept(std::declval<secret_buffered&>().flush()));
static_assert(noexcept(std::declval<secret_encoder&>().reset()));

/** The 31 secret bytes every check converts: 0x00, 0x11, ... with 0xf7 and 0x08 among them. */
std::array<std::uint8_t, 31> thirty_one_bytes() {
    std::array<std::uint8_t, 31> bytes{};
    for (std::size_t index = 0; index < bytes.size(); ++index) {
        bytes[index] = static_cast<std::uint8_t>((index * 0x11U) + (index / 16U));
    }
    return bytes;
}

/** The letters of `bytes`, by the one-shot form. */
std::string letters_of(std::span<std::uint8_t const> bytes) {
    return codecs::encode(test::letters, bytes, codecs::tokens::return_string).value();
}

/** The letters of the letters of `bytes`: a pipe of two letters encoders, as over's one-shot. */
std::string letters_of_letters(std::span<std::uint8_t const> bytes) {
    return codecs::encode(codecs::over{test::letters, test::letters}, bytes,
                          codecs::tokens::return_string)
        .value();
}

/** Whether DIT reads set inside a guard here: the guard acts and the CPU has DIT. */
bool dit_applies() {
#ifdef WEBCPP_SECURE_TIMING_COVERED
    return secure::cpu_has_dit();
#else
    return false;
#endif
}

/**
 Checks the guards a call entered, from `before`: at least one of codecs' for a call of a secret
 transformer (`Secret`), none at all for a public one; and DIT clear after it, the guards having
 restored it.
*/
template <bool Secret>
void check_guards(std::size_t before, std::size_t all_before) {
    if constexpr (Secret) {
        BOOST_TEST_GT(test::timing_entries, before);
    } else {
        BOOST_TEST_EQ(test::timing_all_entries, all_before);
    }
    BOOST_TEST(!secure::dit_is_set());
}

/**
 Runs `call`, one call of a transformer, and checks its guards as @ref check_guards does: at least
 one of codecs' when `Secret`, the default, none otherwise.

 @return What the call returned.
*/
template <bool Secret = true, class Call>
auto guarded(Call call) {
    std::size_t const before = test::timing_entries;
    std::size_t const all_before = test::timing_all_entries;
    if constexpr (std::is_void_v<decltype(call())>) {
        call();
        check_guards<Secret>(before, all_before);
    } else {
        auto const outcome = call();
        check_guards<Secret>(before, all_before);
        return outcome;
    }
}

/**
 Streams `input` through `stream` from the state it is in: sends what it accepts, receives into
 spans of `span_size` elements, flushes once the input is sent, until it is finished; every call
 is checked by @ref guarded, a guard of codecs' entered when the stream is secret and none when it
 is public, and the output appended to `output`.

 @return Whether every call succeeded and the stream finished.
*/
template <class Stream, class Output>
bool stream_guarded(Stream& stream, std::span<typename Stream::input_type const> input,
                    std::size_t span_size, Output& output) {
    using output_type = Stream::output_type;
    constexpr bool secret = codecs::is_secret_v<Stream>;
    std::array<output_type, 64> buffer{};
    std::size_t sent = 0;
    bool flushed = false;
    codecs::flow state = codecs::flow::needs_input;
    for (std::size_t calls = 0; calls < 100000; ++calls) {
        if (state == codecs::flow::finished) {
            return true;
        }
        if (state == codecs::flow::needs_input && sent < input.size()) {
            auto const accepted = guarded<secret>([&] { return stream.send(input.subspan(sent)); });
            if (!accepted.has_value()) {
                return false;
            }
            sent += accepted->count;
            state = accepted->flow;
        } else if (state == codecs::flow::needs_input && !flushed) {
            auto const ended = guarded<secret>([&] { return stream.flush(); });
            if (!ended.has_value()) {
                return false;
            }
            flushed = true;
            state = *ended;
        } else {
            auto const received =
                guarded<secret>([&] { return stream.receive(std::span{buffer}.first(span_size)); });
            if (!received.has_value()) {
                return false;
            }
            output.insert(output.end(), buffer.begin(),
                          buffer.begin() + static_cast<std::ptrdiff_t>(received->count));
            state = received->flow;
            if (state == codecs::flow::needs_input && flushed) {
                return false;
            }
        }
    }
    return false;
}

/** The text a stream of characters gives for `input`, through @ref stream_guarded. */
template <class Stream>
std::string text_of(Stream& stream, std::span<std::uint8_t const> input, std::size_t span_size) {
    std::string output;
    BOOST_TEST(stream_guarded(stream, input, span_size, output));
    return output;
}

/** The bytes a stream of bytes gives for `input`, through @ref stream_guarded. */
template <class Stream>
std::vector<std::uint8_t> bytes_of(Stream& stream, std::span<std::uint8_t const> input,
                                   std::size_t span_size) {
    std::vector<std::uint8_t> output;
    BOOST_TEST(stream_guarded(stream, input, span_size, output));
    return output;
}

/**
 The wipes of `size` bytes, every byte zero when reported, whose first byte is inside the
 `object_size` bytes at `object`: an object's own storage, alive or destroyed.
*/
std::size_t wipes_inside(void const* object, std::size_t object_size, std::size_t size) {
    auto const* const first = static_cast<unsigned char const*>(object);
    auto const* const end = first + object_size;
    std::less<> const before;
    std::size_t found = 0;
    for (std::size_t index = 0; index < test::wipes.count && index < test::wipes.entries.size();
         ++index) {
        test::wipe_entry const& entry = test::wipes.entries[index];
        if (entry.size == size && entry.zero && !before(entry.address, first) &&
            before(entry.address, end)) {
            ++found;
        }
    }
    return found;
}

/** The wipes of `size` bytes, every byte zero when reported, wherever they were. */
std::size_t wipes_of_size(std::size_t size) {
    std::size_t found = 0;
    for (std::size_t index = 0; index < test::wipes.count && index < test::wipes.entries.size();
         ++index) {
        test::wipe_entry const& entry = test::wipes.entries[index];
        if (entry.size == size && entry.zero) {
            ++found;
        }
    }
    return found;
}

/** The wipes of `size` bytes inside `object`, as @ref wipes_inside counts them. */
template <class T>
std::size_t wipes_in(T const& object, std::size_t size) {
    return wipes_inside(&object, sizeof(T), size);
}

/**
 Destroys the object `holder` holds and returns the wipes of `size` bytes inside the storage it
 had, as @ref wipes_inside counts them.
*/
template <class T>
std::size_t wipes_at_destruction(std::optional<T>& holder, std::size_t size) {
    void const* const storage = &*holder;
    test::clear_wipes();
    holder.reset();
    return wipes_inside(storage, sizeof(T), size);
}

/**
 Every call of a secret pipe of two secret letters encoders over 31 bytes enters a guard of
 codecs' and leaves DIT clear, `reset` included, and the pipe is move-only; each and buffered over
 a secret encoder the same; the output is the one-shot form's.
*/
void every_call_of_a_secret_composition_is_guarded() {
    std::array<std::uint8_t, 31> const input = thirty_one_bytes();
    test::force_dit(false);
    for (std::size_t const span_size : {std::size_t{1}, std::size_t{3}, std::size_t{64}}) {
        auto piped = codecs::pipe(codecs::encoder(test::letters, codecs::secret_operation),
                                  codecs::encoder(test::letters, codecs::secret_operation));
        static_assert(std::same_as<decltype(piped), secret_pipe>);
        BOOST_TEST_EQ(text_of(piped, input, span_size), letters_of_letters(input));
        guarded([&] { piped.reset(); });
        BOOST_TEST_EQ(text_of(piped, input, span_size), letters_of_letters(input));

        // One secret part makes the pipe secret: its own guard covers the public part's calls.
        auto mixed = codecs::pipe(codecs::encoder(test::letters),
                                  codecs::encoder(test::letters, codecs::secret_operation));
        BOOST_TEST_EQ(text_of(mixed, input, span_size), letters_of_letters(input));

        auto each = codecs::each(codecs::encoder(test::letters, codecs::secret_operation),
                                 codecs::capacity<2>);
        BOOST_TEST_EQ(text_of(each, input, span_size), letters_of(input));
        guarded([&] { each.reset(); });
        auto heap_each = codecs::each(codecs::encoder(test::letters, codecs::secret_operation));
        BOOST_TEST_EQ(text_of(heap_each, input, span_size), letters_of(input));

        auto buffered = codecs::buffered(codecs::encoder(test::letters, codecs::secret_operation),
                                         codecs::capacity<31>);
        BOOST_TEST_EQ(text_of(buffered, input, span_size), letters_of(input));
        guarded([&] { buffered.reset(); });
        auto heap_buffered =
            codecs::buffered(codecs::encoder(test::letters, codecs::secret_operation));
        BOOST_TEST_EQ(text_of(heap_buffered, input, span_size), letters_of(input));
    }
}

/**
 Every call of a secret format transformer enters a guard of codecs': the four stream calls and
 `transform` and `output_size`, of the encoder and of the decoder; a public one enters none.
*/
void every_call_of_a_secret_format_transformer_is_guarded() {
    std::array<std::uint8_t, 31> const input = thirty_one_bytes();
    std::string const text = letters_of(input);
    test::force_dit(false);
    auto encoder = codecs::encoder(test::letters, codecs::secret_operation);
    BOOST_TEST_EQ(text_of(encoder, input, 5), text);
    guarded([&] { encoder.reset(); });
    std::array<char, 62> text_buffer{};
    BOOST_TEST(guarded([&] { return encoder.transform(input, text_buffer); }).has_value());
    BOOST_TEST_EQ(guarded([&] { return encoder.output_size(input); }), 62U);
    auto decoder = codecs::decoder(test::letters, codecs::secret_operation);
    std::vector<std::uint8_t> decoded;
    BOOST_TEST(stream_guarded(decoder, test::characters_of(text), 7, decoded));
    BOOST_TEST(std::ranges::equal(decoded, input));
    guarded([&] { decoder.reset(); });
    std::array<std::uint8_t, 31> byte_buffer{};
    BOOST_TEST(guarded([&] {
                   return decoder.transform(test::characters_of(text), byte_buffer);
               }).has_value());
    BOOST_TEST_EQ(guarded([&] { return decoder.output_size(test::characters_of(text)); }), 31U);

    // A public transformer enters no guard.
    std::size_t const before = test::timing_all_entries;
    auto public_letters = codecs::encoder(test::letters);
    BOOST_TEST(public_letters.send(input).has_value());
    BOOST_TEST(public_letters.receive(text_buffer).has_value());
    BOOST_TEST(public_letters.flush().has_value());
    public_letters.reset();
    BOOST_TEST(public_letters.transform(input, text_buffer).has_value());
    auto public_pipe_of_letters =
        codecs::pipe(codecs::encoder(test::letters), codecs::encoder(test::letters));
    BOOST_TEST(public_pipe_of_letters.send(input).has_value());
    public_pipe_of_letters.reset();
    BOOST_TEST_EQ(test::timing_all_entries, before);
}

/**
 Where the guard acts and the CPU has DIT, a dit_probe finds DIT set in each conversion call of a
 pipe of two, of an each and of a buffered of one, which hold the guard, and DIT is clear after
 each call; elsewhere it never finds DIT set (D15, ruling R4: the guards nest, and the count of
 engaged guards returns to zero after each call).
*/
void dit_is_set_in_every_call_of_a_secret_composition() {
    std::array<std::uint8_t, 31> const input = thirty_one_bytes();
    std::vector<std::uint8_t> const expected(input.begin(), input.end());
    bool const applies = dit_applies();
    test::force_dit(false);
    BOOST_TEST(!secure::dit_is_set());

    dit_seen = dit_record{};
    auto piped = codecs::pipe(dit_probe{}, dit_probe{}, codecs::capacity<4>);
    BOOST_TEST(bytes_of(piped, input, 3) == expected);
    auto each = codecs::each(dit_probe{}, codecs::capacity<1>);
    BOOST_TEST(bytes_of(each, input, 2) == expected);
    auto buffered = codecs::buffered(dit_probe{}, codecs::capacity<31>);
    BOOST_TEST(bytes_of(buffered, input, 5) == expected);
    auto heap_buffered = codecs::buffered(dit_probe{});
    BOOST_TEST(bytes_of(heap_buffered, input, 64) == expected);

    // Printed, so that a lane's log shows whether the DIT checks ran on its target.
    std::printf("secret_stream: DIT %s; dit_probe calls %zu, with DIT set %zu\n",
                applies ? "applies" : "does not apply", dit_seen.calls, dit_seen.calls_with_dit);
    BOOST_TEST_GT(dit_seen.calls, 40U);
    BOOST_TEST_EQ(dit_seen.calls_with_dit, applies ? dit_seen.calls : 0U);
    BOOST_TEST(!secure::dit_is_set());

    // A probe called outside any guard finds DIT clear: the check above is not vacuous.
    dit_seen = dit_record{};
    std::array<std::uint8_t, 31> copied{};
    BOOST_TEST(dit_probe::transform(input, copied).has_value());
    BOOST_TEST_EQ(dit_seen.calls, 1U);
    BOOST_TEST_EQ(dit_seen.calls_with_dit, 0U);
}

/**
 The spec's scenario "A secret stream's state is wiped", on letters: 31 secret bytes into a secret
 encoder, received into spans of one letter, so that one letter waits; the wipe seam records the
 waiting letter's wipe in the source after a move, at reset and at the destruction of each; the
 moved-to encoder delivers the rest, and the moved-from one converts a new input from the start
 (Review Focus 5).
*/
void a_secret_encoders_pending_state_is_wiped() {
    std::array<std::uint8_t, 31> const input = thirty_one_bytes();
    std::string const text = letters_of(input);
    std::optional<secret_encoder> source;
    source.emplace(test::letters);
    auto const sent = source->send(input);
    BOOST_TEST(sent.has_value() && sent->count == input.size());
    std::array<char, 1> letter{};
    auto const first = source->receive(letter);
    BOOST_TEST(first.has_value() && first->count == 1 &&
               first->flow == codecs::flow::output_pending);
    BOOST_TEST_EQ(letter[0], text[0]);

    // The move takes the waiting letter, and wipes it in the source.
    test::clear_wipes();
    std::optional<secret_encoder> target;
    target.emplace(std::move(*source));
    BOOST_TEST_EQ(wipes_in(*source, 1), 1U);
    std::string rest;
    BOOST_TEST(stream_guarded(*target, std::span<std::uint8_t const>{}, 1, rest));
    BOOST_TEST_EQ(text.substr(0, 1) + rest, text);

    // The moved-from encoder converts a new input from the start.
    BOOST_TEST_EQ(text_of(*source, input, 1), text);

    // reset wipes; the reset encoder converts again.
    BOOST_TEST(target->send(input).has_value());
    BOOST_TEST(target->receive(letter).has_value());
    test::clear_wipes();
    target->reset();
    BOOST_TEST_EQ(wipes_in(*target, 1), 1U);
    BOOST_TEST_EQ(text_of(*target, input, 2), text);

    // The destruction of each wipes.
    BOOST_TEST(target->send(input).has_value());
    BOOST_TEST(target->receive(letter).has_value());
    BOOST_TEST_EQ(wipes_at_destruction(target, 1), 1U);
    BOOST_TEST_EQ(wipes_at_destruction(source, 1), 1U);

    // A move assignment wipes the source as the move does.
    secret_encoder assigned{test::letters};
    secret_encoder moved{test::letters};
    BOOST_TEST(moved.send(input).has_value());
    BOOST_TEST(moved.receive(letter).has_value());
    test::clear_wipes();
    assigned = std::move(moved);
    // NOLINTNEXTLINE(bugprone-use-after-move,hicpp-invalid-access-moved): the case under test
    BOOST_TEST_EQ(wipes_in(moved, 1), 1U);
    BOOST_TEST_EQ(text_of(moved, input, 3), text);
}

/**
 A secret decoder's held letter and error mask are wiped likewise: a byte each, in the source after
 a move, at reset and at destruction; the moved-to decoder delivers the rest and the moved-from one
 decodes a new text from the start (Review Focus 5).
*/
void a_secret_decoders_pending_state_is_wiped() {
    std::array<std::uint8_t, 31> const input = thirty_one_bytes();
    std::vector<std::uint8_t> const expected(input.begin(), input.end());
    std::string const text = letters_of(input);
    std::optional<secret_decoder> source;
    source.emplace(test::letters);
    // Three letters: a byte of the first two, the third held.
    BOOST_TEST(source->send(test::characters_of(text).first(3)).has_value());
    std::array<std::uint8_t, 1> byte{};
    auto const first = source->receive(byte);
    BOOST_TEST(first.has_value() && first->count == 1 && first->flow == codecs::flow::needs_input);
    BOOST_TEST_EQ(byte[0], input[0]);

    test::clear_wipes();
    std::optional<secret_decoder> target;
    target.emplace(std::move(*source));
    BOOST_TEST_EQ(wipes_in(*source, 1), 2U);
    std::vector<std::uint8_t> rest{input[0]};
    BOOST_TEST(stream_guarded(*target, test::characters_of(text).subspan(3), 1, rest));
    BOOST_TEST(rest == expected);

    std::vector<std::uint8_t> again;
    BOOST_TEST(stream_guarded(*source, test::characters_of(text), 1, again));
    BOOST_TEST(again == expected);

    test::clear_wipes();
    target->reset();
    BOOST_TEST_EQ(wipes_in(*target, 1), 2U);
    BOOST_TEST_EQ(wipes_at_destruction(target, 1), 2U);
    BOOST_TEST_EQ(wipes_at_destruction(source, 1), 2U);
}

/**
 The spec's scenario "Guards nest in a secret pipe", on base64 and hex: 31 secret bytes through
 `pipe(encoder(base64, secret_operation), encoder(hex, secret_operation))`, and through each and
 buffered over a secret base64 encoder, enter a guard of codecs' in every call and leave DIT
 clear after it, and equal the one-shot over; a dit_probe after the base64 link in a pipe, which
 holds no guard of its own, finds DIT set in each of its calls where DIT applies, so that the
 nested guard of the base64 link left it set when it ended (the count of engaged guards returns
 to zero after each call).
*/
void base64_guards_nest_in_a_secret_pipe() {
    namespace formats = webcpp::codecs::formats;
    std::array<std::uint8_t, 31> const input = thirty_one_bytes();
    std::string const base64_text =
        codecs::encode(formats::base64, input, codecs::tokens::return_string).value();
    std::string const expected = codecs::encode(codecs::over{formats::hex, formats::base64}, input,
                                                codecs::tokens::return_string)
                                     .value();
    test::force_dit(false);
    for (std::size_t const span_size : {std::size_t{1}, std::size_t{3}, std::size_t{64}}) {
        auto piped = codecs::pipe(codecs::encoder(formats::base64, codecs::secret_operation),
                                  codecs::encoder(formats::hex, codecs::secret_operation));
        BOOST_TEST_EQ(text_of(piped, input, span_size), expected);
        guarded([&] { piped.reset(); });
        BOOST_TEST_EQ(text_of(piped, input, span_size), expected);

        // One secret link makes the pipe secret.
        auto mixed = codecs::pipe(codecs::encoder(formats::base64),
                                  codecs::encoder(formats::hex, codecs::secret_operation));
        BOOST_TEST_EQ(text_of(mixed, input, span_size), expected);

        auto buffered = codecs::buffered(codecs::encoder(formats::base64, codecs::secret_operation),
                                         codecs::capacity<31>);
        BOOST_TEST_EQ(text_of(buffered, input, span_size), base64_text);
        guarded([&] { buffered.reset(); });
        auto heap_buffered =
            codecs::buffered(codecs::encoder(formats::base64, codecs::secret_operation));
        BOOST_TEST_EQ(text_of(heap_buffered, input, span_size), base64_text);

        // each: a byte at a time, which base64 pads, as the one-shot form of each byte does.
        std::string per_byte;
        for (std::uint8_t const byte : input) {
            per_byte += codecs::encode(formats::base64, std::array<std::uint8_t, 1>{byte},
                                       codecs::tokens::return_string)
                            .value();
        }
        auto each = codecs::each(codecs::encoder(formats::base64, codecs::secret_operation),
                                 codecs::capacity<4>);
        BOOST_TEST_EQ(text_of(each, input, span_size), per_byte);
        guarded([&] { each.reset(); });
    }

    // The decoders, too: base64 text into bytes and hex text into base64, secret.
    auto decoder = codecs::decoder(formats::base64, codecs::secret_operation);
    std::vector<std::uint8_t> decoded;
    BOOST_TEST(stream_guarded(decoder, test::characters_of(base64_text), 7, decoded));
    BOOST_TEST(std::ranges::equal(decoded, input));
    auto unpiped = codecs::pipe(codecs::decoder(formats::hex, codecs::secret_operation),
                                codecs::decoder(formats::base64, codecs::secret_operation));
    std::vector<std::uint8_t> back;
    BOOST_TEST(stream_guarded(unpiped, test::characters_of(expected), 5, back));
    BOOST_TEST(std::ranges::equal(back, input));

    // Where DIT applies, a probe after a secret base64 link finds it set.
    bool const applies = dit_applies();
    dit_seen = dit_record{};
    auto probed = codecs::pipe(codecs::encoder(formats::base64, codecs::secret_operation),
                               dit_probe{}, codecs::capacity<8>);
    std::vector<std::uint8_t> probed_text;
    BOOST_TEST(stream_guarded(probed, std::span<std::uint8_t const>{input}, 3, probed_text));
    BOOST_TEST(std::ranges::equal(probed_text, test::bytes_of(base64_text)));
    BOOST_TEST_GT(dit_seen.calls, 10U);
    BOOST_TEST_EQ(dit_seen.calls_with_dit, applies ? dit_seen.calls : 0U);
    BOOST_TEST(!secure::dit_is_set());
}

/**
 The spec's scenario "A secret stream's state is wiped", on base64: 31 secret bytes into a secret
 base64 encoder leave one byte pending; the wipe seam records the wipe of the waiting bytes (3)
 and characters (4) in the source after a move, at reset and at the destruction of each; every
 call enters a guard and leaves DIT clear; the moved-to encoder delivers the last group with its
 padding, and the moved-from one converts a new input from the start (Review Focus 5). The
 decoder's six bytes of bits, masks and waiting byte likewise.
*/
void a_secret_base64_streams_state_is_wiped() {
    namespace formats = webcpp::codecs::formats;
    using base64_secret_encoder =
        decltype(codecs::encoder(formats::base64, codecs::secret_operation));
    using base64_secret_decoder =
        decltype(codecs::decoder(formats::base64, codecs::secret_operation));
    std::array<std::uint8_t, 31> const input = thirty_one_bytes();
    std::string const text =
        codecs::encode(formats::base64, input, codecs::tokens::return_string).value();
    std::optional<base64_secret_encoder> source;
    source.emplace(formats::base64);
    BOOST_TEST(guarded([&] { return source->send(input); }).has_value());
    std::array<char, 64> characters{};
    auto const received = guarded([&] { return source->receive(characters); });
    BOOST_TEST(received.has_value() && received->count == 40 &&
               received->flow == codecs::flow::needs_input);
    BOOST_TEST(std::string_view(characters.data(), 40) == std::string_view{text}.substr(0, 40));

    // The move takes the waiting byte, and wipes it in the source.
    test::clear_wipes();
    std::optional<base64_secret_encoder> target;
    target.emplace(std::move(*source));
    BOOST_TEST_EQ(wipes_in(*source, 3), 1U);
    BOOST_TEST_EQ(wipes_in(*source, 4), 1U);
    BOOST_TEST(guarded([&] { return target->flush(); }).has_value());
    std::string rest;
    BOOST_TEST(stream_guarded(*target, std::span<std::uint8_t const>{}, 1, rest));
    BOOST_TEST_EQ(text.substr(0, 40) + rest, text);

    // The moved-from encoder converts a new input from the start.
    BOOST_TEST_EQ(text_of(*source, input, 1), text);

    // reset wipes; the reset encoder converts again.
    target->reset();
    BOOST_TEST(guarded([&] { return target->send(input); }).has_value());
    BOOST_TEST(guarded([&] { return target->receive(characters); }).has_value());
    test::clear_wipes();
    guarded([&] { target->reset(); });
    BOOST_TEST_EQ(wipes_in(*target, 3), 1U);
    BOOST_TEST_EQ(wipes_in(*target, 4), 1U);
    BOOST_TEST_EQ(text_of(*target, input, 2), text);

    // The destruction of each wipes.
    target->reset();
    BOOST_TEST(target->send(input).has_value());
    BOOST_TEST(target->receive(characters).has_value());
    BOOST_TEST_EQ(wipes_at_destruction(target, 3), 1U);
    BOOST_TEST_EQ(wipes_at_destruction(source, 3), 1U);
    BOOST_TEST(!secure::dit_is_set());

    // The decoder: a group's bits, the masks and the padding seen, six bytes wiped as one, and
    // its two held and two waiting bytes.
    std::optional<base64_secret_decoder> decoder_source;
    decoder_source.emplace(formats::base64);
    BOOST_TEST(guarded([&] {
                   return decoder_source->send(test::characters_of(text).first(6));
               }).has_value());
    std::array<std::uint8_t, 8> bytes{};
    auto const delivered = guarded([&] { return decoder_source->receive(bytes); });
    BOOST_TEST(delivered.has_value() && delivered->count == 4);
    test::clear_wipes();
    std::optional<base64_secret_decoder> decoder_target;
    decoder_target.emplace(std::move(*decoder_source));
    BOOST_TEST_EQ(wipes_in(*decoder_source, 6), 1U);
    BOOST_TEST_EQ(wipes_in(*decoder_source, 2), 2U);
    std::vector<std::uint8_t> decoded(bytes.begin(), bytes.begin() + 4);
    BOOST_TEST(stream_guarded(*decoder_target, test::characters_of(text).subspan(6), 3, decoded));
    BOOST_TEST(std::ranges::equal(decoded, input));
    std::vector<std::uint8_t> again;
    BOOST_TEST(stream_guarded(*decoder_source, test::characters_of(text), 3, again));
    BOOST_TEST(std::ranges::equal(again, input));
    decoder_target->reset();
    test::clear_wipes();
    guarded([&] { decoder_target->reset(); });
    BOOST_TEST_EQ(wipes_in(*decoder_target, 6), 1U);
    BOOST_TEST_EQ(wipes_in(*decoder_target, 2), 2U);
    BOOST_TEST_EQ(wipes_at_destruction(decoder_target, 6), 1U);
    BOOST_TEST_EQ(wipes_at_destruction(decoder_source, 6), 1U);
}

/**
 A secret pipe's intermediate is wiped whole (512 characters) in the source after a move, at reset
 and at destruction; the move is made where the second part borrows nothing, after a receive that
 took everything, with the intermediate holding what the second part read; the moved-from pipe
 converts a new input from the start (Review Focus 5).
*/
void a_secret_pipes_intermediate_is_wiped() {
    std::array<std::uint8_t, 31> const input = thirty_one_bytes();
    std::string const text = letters_of_letters(input);
    constexpr std::size_t intermediate_size = codecs::default_capacity_v<char>;
    std::optional<secret_pipe> source;
    source.emplace(codecs::encoder(test::letters, codecs::secret_operation),
                   codecs::encoder(test::letters, codecs::secret_operation));
    BOOST_TEST(source->send(input).has_value());
    std::array<char, 124> output{};
    auto const received = source->receive(output);
    BOOST_TEST(received.has_value() && received->count == output.size() &&
               received->flow == codecs::flow::needs_input);
    BOOST_TEST_EQ(std::string_view(output.data(), output.size()), text);

    test::clear_wipes();
    std::optional<secret_pipe> target;
    target.emplace(std::move(*source));
    BOOST_TEST_EQ(wipes_in(*source, intermediate_size), 1U);
    std::string rest;
    BOOST_TEST(stream_guarded(*target, std::span<std::uint8_t const>{}, 8, rest));
    BOOST_TEST(rest.empty());

    BOOST_TEST_EQ(text_of(*source, input, 7), text);

    test::clear_wipes();
    target->reset();
    BOOST_TEST_EQ(wipes_in(*target, intermediate_size), 1U);
    BOOST_TEST_EQ(text_of(*target, input, 64), text);
    BOOST_TEST_EQ(wipes_at_destruction(target, intermediate_size), 1U);
    BOOST_TEST_EQ(wipes_at_destruction(source, intermediate_size), 1U);

    // A public pipe wipes nothing of its own.
    std::optional<public_pipe> public_holder;
    public_holder.emplace(codecs::encoder(test::letters), codecs::encoder(test::letters));
    BOOST_TEST_EQ(text_of(*public_holder, input, 64).size(), text.size());
    BOOST_TEST_EQ(wipes_at_destruction(public_holder, intermediate_size), 0U);
}

/**
 A secret buffered's storage in place, 31 bytes of input and 62 letters of output, is wiped in the
 source after a move, at reset and at destruction, with output pending at the move; the moved-to
 stream delivers the rest and the moved-from one converts a new input from the start (Review Focus
 5).
*/
void a_secret_buffereds_storage_is_wiped() {
    std::array<std::uint8_t, 31> const input = thirty_one_bytes();
    std::string const text = letters_of(input);
    std::optional<secret_buffered> source;
    source.emplace(codecs::encoder(test::letters, codecs::secret_operation), codecs::capacity<31>);
    BOOST_TEST(source->send(input).has_value());
    BOOST_TEST(source->flush().has_value());
    std::array<char, 1> letter{};
    auto const first = source->receive(letter);
    BOOST_TEST(first.has_value() && first->count == 1 &&
               first->flow == codecs::flow::output_pending);

    test::clear_wipes();
    std::optional<secret_buffered> target;
    target.emplace(std::move(*source));
    BOOST_TEST_EQ(wipes_in(*source, 31), 1U);
    BOOST_TEST_EQ(wipes_in(*source, 62), 1U);
    std::string rest{letter[0]};
    BOOST_TEST(stream_guarded(*target, std::span<std::uint8_t const>{}, 4, rest));
    BOOST_TEST_EQ(rest, text);

    BOOST_TEST_EQ(text_of(*source, input, 9), text);

    test::clear_wipes();
    target->reset();
    BOOST_TEST_EQ(wipes_in(*target, 31), 1U);
    BOOST_TEST_EQ(wipes_in(*target, 62), 1U);
    BOOST_TEST_EQ(text_of(*target, input, 64), text);
    BOOST_TEST_EQ(wipes_at_destruction(target, 62), 1U);
    BOOST_TEST_EQ(wipes_at_destruction(source, 31), 1U);
}

/**
 A secret each's item storage in place, the two letters of one byte, is wiped in the source after a
 move made while a letter of the item waits in it, at reset and at destruction; the moved-to stream
 delivers the rest and the moved-from one converts a new input from the start (Review Focus 5).
*/
void a_secret_eachs_storage_is_wiped() {
    std::array<std::uint8_t, 31> const input = thirty_one_bytes();
    std::string const text = letters_of(input);
    std::optional<secret_each> source;
    source.emplace(codecs::encoder(test::letters, codecs::secret_operation), codecs::capacity<2>);
    auto const sent = source->send(input);
    BOOST_TEST(sent.has_value() && sent->count == 1);
    std::array<char, 1> letter{};
    // A span shorter than the item's two letters: the item goes through the storage.
    auto const first = source->receive(letter);
    BOOST_TEST(first.has_value() && first->count == 1 &&
               first->flow == codecs::flow::output_pending);

    test::clear_wipes();
    std::optional<secret_each> target;
    target.emplace(std::move(*source));
    BOOST_TEST_EQ(wipes_in(*source, 2), 1U);
    std::string rest{letter[0]};
    BOOST_TEST(stream_guarded(*target, std::span{input}.subspan(1), 1, rest));
    BOOST_TEST_EQ(rest, text);

    BOOST_TEST_EQ(text_of(*source, input, 1), text);

    test::clear_wipes();
    target->reset();
    BOOST_TEST_EQ(wipes_in(*target, 2), 1U);
    BOOST_TEST_EQ(wipes_at_destruction(target, 2), 1U);
    BOOST_TEST_EQ(wipes_at_destruction(source, 2), 1U);
}

/**
 From an allocator, the storage of a secret buffered and of a secret each goes back to it wiped,
 every block: the blocks the input outgrows as many small sends grow it, and the last at
 destruction; a public buffered gives its blocks back as they are, so that the count is not
 vacuous.
*/
void a_secret_streams_heap_storage_goes_back_wiped() {
    std::array<std::uint8_t, 31> const input = thirty_one_bytes();
    std::string const text = letters_of(input);
    test::wipe_checking_allocator<std::uint8_t> const allocator;
    {
        auto buffered =
            codecs::buffered(codecs::encoder(test::letters, codecs::secret_operation), allocator);
        for (std::size_t index = 0; index < input.size(); ++index) {
            BOOST_TEST(buffered.send(std::span{input}.subspan(index, 1)).has_value());
        }
        std::string output;
        BOOST_TEST(stream_guarded(buffered, std::span<std::uint8_t const>{}, 4, output));
        BOOST_TEST_EQ(output, text);
        buffered.reset();
        BOOST_TEST_EQ(text_of(buffered, input, 64), text);
    }
    test::wipe_checking_allocator<char> const each_allocator;
    {
        auto each =
            codecs::each(codecs::encoder(test::letters, codecs::secret_operation), each_allocator);
        BOOST_TEST_EQ(text_of(each, input, 1), text);
    }
    BOOST_TEST_GT(allocator.state()->deallocations, 4U);
    BOOST_TEST_EQ(allocator.state()->deallocations, allocator.state()->allocations);
    BOOST_TEST_EQ(allocator.state()->wiped_deallocations, allocator.state()->deallocations);
    BOOST_TEST_GT(each_allocator.state()->deallocations, 0U);
    BOOST_TEST_EQ(each_allocator.state()->wiped_deallocations,
                  each_allocator.state()->deallocations);

    test::wipe_checking_allocator<std::uint8_t> const public_allocator;
    {
        auto buffered = codecs::buffered(codecs::encoder(test::letters), public_allocator);
        BOOST_TEST_EQ(text_of(buffered, input, 64), text);
    }
    BOOST_TEST_GT(public_allocator.state()->deallocations, 0U);
    BOOST_TEST_LT(public_allocator.state()->wiped_deallocations,
                  public_allocator.state()->deallocations);
}

/**
 A move assignment wipes what the target held before it takes the source's: the whole intermediate
 of a pipe (which takes only the elements the source's second part has not read, so that the
 rest would stay), the storage of a buffered and of an each, each of the target populated by a
 conversion that leaves its storage holding secret elements; the target then converts a new input
 as a new stream does.
*/
void a_move_assignment_wipes_what_the_target_held() {
    std::array<std::uint8_t, 31> const input = thirty_one_bytes();
    std::string const text = letters_of(input);
    {
        constexpr std::size_t intermediate_size = codecs::default_capacity_v<char>;
        secret_pipe source{codecs::encoder(test::letters, codecs::secret_operation),
                           codecs::encoder(test::letters, codecs::secret_operation)};
        secret_pipe target{codecs::encoder(test::letters, codecs::secret_operation),
                           codecs::encoder(test::letters, codecs::secret_operation)};
        BOOST_TEST(target.send(input).has_value());
        std::array<char, 124> output{};
        auto const received = target.receive(output);
        BOOST_TEST(received.has_value() && received->flow == codecs::flow::needs_input);
        test::clear_wipes();
        target = std::move(source);
        BOOST_TEST_EQ(wipes_in(target, intermediate_size), 1U);
        BOOST_TEST_EQ(text_of(target, input, 64), letters_of_letters(input));
    }
    {
        secret_buffered source{codecs::encoder(test::letters, codecs::secret_operation),
                               codecs::capacity<31>};
        secret_buffered target{codecs::encoder(test::letters, codecs::secret_operation),
                               codecs::capacity<31>};
        BOOST_TEST(target.send(input).has_value());
        BOOST_TEST(target.flush().has_value());
        test::clear_wipes();
        target = std::move(source);
        BOOST_TEST_EQ(wipes_in(target, 31), 1U);
        BOOST_TEST_EQ(wipes_in(target, 62), 1U);
        BOOST_TEST_EQ(text_of(target, input, 64), text);
    }
    {
        secret_each source{codecs::encoder(test::letters, codecs::secret_operation),
                           codecs::capacity<2>};
        secret_each target{codecs::encoder(test::letters, codecs::secret_operation),
                           codecs::capacity<2>};
        BOOST_TEST(target.send(input).has_value());
        std::array<char, 1> letter{};
        auto const first = target.receive(letter);
        BOOST_TEST(first.has_value() && first->flow == codecs::flow::output_pending);
        test::clear_wipes();
        target = std::move(source);
        BOOST_TEST_EQ(wipes_in(target, 2), 1U);
        BOOST_TEST_EQ(text_of(target, input, 1), text);
    }
}

/**
 A heap output that outgrows a block holding secret bytes gives that block back wiped: a
 transformer that states no output size starts the output at the input's size, writes part of the
 output into it and reports `output_too_small`, and the output doubles over the secret bytes it
 holds; a short input first and a longer one after a reset, as a reused stream does. A public
 twin's blocks go back as they are, so that the count is not vacuous.
*/
void a_secret_heap_output_wipes_the_block_it_outgrows() {
    std::array<std::uint8_t, 31> const input = thirty_one_bytes();
    auto const convert = [&input](auto& stream, std::size_t size) {
        BOOST_TEST(stream.send(std::span{input}.first(size)).has_value());
        BOOST_TEST(stream.flush().has_value());
        std::vector<std::uint8_t> output(size * 2);
        auto const received = stream.receive(output);
        BOOST_TEST(received.has_value() && received->count == output.size());
        for (std::size_t index = 0; index < size; ++index) {
            BOOST_TEST_EQ(output[2 * index], input[index]);
            BOOST_TEST_EQ(output[(2 * index) + 1], input[index]);
        }
    };
    test::wipe_checking_allocator<std::uint8_t> const allocator;
    {
        auto stream = codecs::buffered(doubling_probe<true>{}, allocator);
        convert(stream, 3);
        stream.reset();
        convert(stream, 31);
    }
    BOOST_TEST_GT(allocator.state()->deallocations, 2U);
    BOOST_TEST_EQ(allocator.state()->deallocations, allocator.state()->allocations);
    BOOST_TEST_EQ(allocator.state()->wiped_deallocations, allocator.state()->deallocations);

    test::wipe_checking_allocator<std::uint8_t> const public_allocator;
    {
        auto stream = codecs::buffered(doubling_probe<false>{}, public_allocator);
        convert(stream, 3);
        stream.reset();
        convert(stream, 31);
    }
    BOOST_TEST_GT(public_allocator.state()->deallocations, 2U);
    BOOST_TEST_LT(public_allocator.state()->wiped_deallocations,
                  public_allocator.state()->deallocations);
}

/**
 A drain of a secret transformer wipes its own buffer before it returns, of the default capacity
 and of a capacity named; a drain of a public one does not.
*/
void a_drain_of_a_secret_stream_wipes_its_buffer() {
    std::array<std::uint8_t, 31> const input = thirty_one_bytes();
    std::string const text = letters_of(input);
    std::string drained;
    auto sink = [&](std::span<char const> piece) { drained.append(piece.begin(), piece.end()); };

    auto encoder = codecs::encoder(test::letters, codecs::secret_operation);
    BOOST_TEST(encoder.send(input).has_value());
    test::clear_wipes();
    auto const named = codecs::drain(encoder, sink, codecs::capacity<37>);
    BOOST_TEST(named.has_value() && named.value() == codecs::flow::needs_input);
    BOOST_TEST_EQ(drained, text);
    BOOST_TEST_EQ(wipes_of_size(37), 1U);

    drained.clear();
    encoder.reset();
    BOOST_TEST(encoder.send(input).has_value());
    BOOST_TEST(encoder.flush().has_value());
    test::clear_wipes();
    auto const by_default = codecs::drain(encoder, sink);
    BOOST_TEST(by_default.has_value() && by_default.value() == codecs::flow::finished);
    BOOST_TEST_EQ(drained, text);
    BOOST_TEST_EQ(wipes_of_size(codecs::default_capacity_v<char>), 1U);

    drained.clear();
    auto public_letters = codecs::encoder(test::letters);
    BOOST_TEST(public_letters.send(input).has_value());
    test::clear_wipes();
    BOOST_TEST(codecs::drain(public_letters, sink, codecs::capacity<37>).has_value());
    BOOST_TEST_EQ(drained, text);
    BOOST_TEST_EQ(test::wipes.count, 0U);
}

}  // namespace
}  // namespace secret_stream

int main() {
    secret_stream::every_call_of_a_secret_composition_is_guarded();
    secret_stream::every_call_of_a_secret_format_transformer_is_guarded();
    secret_stream::dit_is_set_in_every_call_of_a_secret_composition();
    secret_stream::a_secret_encoders_pending_state_is_wiped();
    secret_stream::a_secret_decoders_pending_state_is_wiped();
    secret_stream::base64_guards_nest_in_a_secret_pipe();
    secret_stream::a_secret_base64_streams_state_is_wiped();
    secret_stream::a_secret_pipes_intermediate_is_wiped();
    secret_stream::a_secret_buffereds_storage_is_wiped();
    secret_stream::a_secret_eachs_storage_is_wiped();
    secret_stream::a_secret_streams_heap_storage_goes_back_wiped();
    secret_stream::a_move_assignment_wipes_what_the_target_held();
    secret_stream::a_secret_heap_output_wipes_the_block_it_outgrows();
    secret_stream::a_drain_of_a_secret_stream_wipes_its_buffer();
    return boost::report_errors();
}
