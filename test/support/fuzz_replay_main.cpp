// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The replay of a fuzz target (test/fuzz/Jamfile), its main, linked with the target's source on
// every lane, with exceptions on and off, where no fuzzing engine runs: it calls the target's
// LLVMFuzzerTestOneInput with every file of the target's corpus, in the order of their names, and
// then with 4096 inputs drawn from a xorshift64 stream of a fixed seed, so that every lane and
// every run sees the same. Each drawn input is a split seed of the stream's four bytes and a text
// (fuzz/target.hpp's split_seed_size): one in four the stream's own bytes, 0 to 63 of them; the
// others a corpus file's text with one to four edits, each the stream's choice: a byte replaced by
// one of the stream's or by another of the text's, a byte of the text's inserted, a byte removed.
// So the targets' assertions (fuzz/target.hpp) run everywhere, over texts near the valid ones and
// over many splits. The heap is counted by support/counting.hpp, which this translation unit alone
// includes, through fuzz_allocations (pre-flight F7). WEBCPP_TEST_CODECS_FUZZ_CORPUS names the
// corpus's directory, which webcpp.data gives a WASI program.

#include "counting.hpp"

#include "../fuzz/target.hpp"

#include <boost/core/lightweight_test.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <span>
#include <system_error>
#include <utility>
#include <vector>

#ifndef WEBCPP_TEST_CODECS_FUZZ_CORPUS
#error "WEBCPP_TEST_CODECS_FUZZ_CORPUS names the target's corpus (test/fuzz/Jamfile)"
#endif

std::size_t webcpp::codecs::test::fuzz_allocations() noexcept {
    return allocations();
}

namespace {

/** The inputs drawn from the stream after the corpus. */
constexpr int drawn_inputs = 4096;

using webcpp::codecs::test::fuzz_detail::xorshift;

/**
 Every file of the corpus, in the order of their names; the test fails when the directory is
 unread or holds no file, since a drawn input is an edit of a corpus file's text.
*/
std::vector<std::vector<std::uint8_t>> corpus_inputs() {
    std::vector<std::filesystem::path> paths;
    std::error_code error;
    for (std::filesystem::directory_entry const& entry :
         std::filesystem::directory_iterator(WEBCPP_TEST_CODECS_FUZZ_CORPUS, error)) {
        if (entry.is_regular_file()) {
            paths.push_back(entry.path());
        }
    }
    if (error) {
        BOOST_ERROR("the corpus directory is unread");
        std::printf("%s: %s\n", WEBCPP_TEST_CODECS_FUZZ_CORPUS, error.message().c_str());
        return {};
    }
    std::ranges::sort(paths);
    std::vector<std::vector<std::uint8_t>> inputs;
    for (std::filesystem::path const& path : paths) {
        std::ifstream file{path, std::ios::binary};
        if (!BOOST_TEST(file.is_open())) {
            std::printf("%s: not opened\n", path.string().c_str());
            continue;
        }
        std::vector<std::uint8_t> input{std::istreambuf_iterator<char>{file},
                                        std::istreambuf_iterator<char>{}};
        BOOST_TEST(!file.bad());
        inputs.push_back(std::move(input));
    }
    if (!BOOST_TEST(!inputs.empty())) {
        std::printf("no corpus file in %s\n", WEBCPP_TEST_CODECS_FUZZ_CORPUS);
    }
    return inputs;
}

/** One edit of `input`, the stream's choice: a byte replaced, inserted or removed. */
void edit(std::vector<std::uint8_t>& input, xorshift& stream) {
    if (input.empty()) {
        input.push_back(stream.byte());
        return;
    }
    std::size_t const at = stream.below(input.size());
    auto const place = input.begin() + static_cast<std::ptrdiff_t>(at);
    switch (stream.below(4)) {
        case 0: *place = stream.byte(); break;
        case 1: *place = input[stream.below(input.size())]; break;
        case 2: {
            std::uint8_t const copied = input[stream.below(input.size())];
            input.insert(place, copied);
            break;
        }
        default: input.erase(place); break;
    }
}

/**
 An input drawn from the stream: a split seed of the stream's, and a text of the stream's own
 bytes or a corpus file's text (the bytes after its seed) edited.
*/
std::vector<std::uint8_t> drawn_input(std::vector<std::vector<std::uint8_t>> const& corpus,
                                      xorshift& stream) {
    std::vector<std::uint8_t> input(webcpp::codecs::test::split_seed_size);
    std::ranges::generate(input, [&stream] { return stream.byte(); });
    if (stream.below(4) == 0) {
        input.resize(input.size() + stream.below(64));
        std::ranges::generate(std::span{input}.subspan(webcpp::codecs::test::split_seed_size),
                              [&stream] { return stream.byte(); });
        return input;
    }
    std::vector<std::uint8_t> const& file = corpus[stream.below(corpus.size())];
    std::size_t const seed_size = std::min(file.size(), webcpp::codecs::test::split_seed_size);
    std::vector<std::uint8_t> text{file.begin() + static_cast<std::ptrdiff_t>(seed_size),
                                   file.end()};
    for (std::size_t edits = stream.below(4) + 1; edits > 0; --edits) {
        edit(text, stream);
    }
    input.insert(input.end(), text.begin(), text.end());
    return input;
}

/**
 Calls the target with `input`, as libFuzzer would.

 @param input The input.
*/
void replay(std::vector<std::uint8_t> const& input) {
    BOOST_TEST_EQ(LLVMFuzzerTestOneInput(input.data(), input.size()), 0);
}

}  // namespace

int main() {
    std::vector<std::vector<std::uint8_t>> const corpus = corpus_inputs();
    if (corpus.empty()) {
        // corpus_inputs has failed the test; a drawn input needs a corpus file to edit.
        return boost::report_errors();
    }
    for (std::vector<std::uint8_t> const& input : corpus) {
        replay(input);
    }
    xorshift stream{20261126};
    for (int drawn = 0; drawn < drawn_inputs; ++drawn) {
        replay(drawn_input(corpus, stream));
    }
    std::printf("replayed %zu inputs of the corpus and %d drawn\n", corpus.size(), drawn_inputs);
    return boost::report_errors();
}
