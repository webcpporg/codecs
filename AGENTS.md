# Working on codecs

webcpp's rules apply here: read the superproject's
[CODING-GUIDELINES.md](../../CODING-GUIDELINES.md)
(<https://github.com/webcpporg/webcpp/blob/main/CODING-GUIDELINES.md>) and its
[AGENTS.md](../../AGENTS.md)
(<https://github.com/webcpporg/webcpp/blob/main/AGENTS.md>) first. This file holds only what is
specific to codecs.

## What codecs is

- **webcpp's own library** (`"port-of": null`): one contract for converting bytes and typed
  values to text and back, and any data through one-shot and stream transformers, with eight
  formats (hex, base32, z-base-32, base58, base64, bech32, percent-encoding and RFC 7468's armor).
- **Header-only**, built on secure (`<library>/webcpp/secure//secure`) and config. percent alone
  depends on Boost.URL, through the target `/webcpp/codecs//percent`.

## Cautions

- A test is declared through `codecs-run` (or `codecs-compile`) in `test/Jamfile`, which builds it
  with exceptions and without.
- A test that defines a seam includes the seam's header first, before any header of codecs.
- The core (`codecs.hpp` and `detail/core/`) includes no format and no Boost.URL:
  `meta/include-boundaries.json` checks it, and checks that no header names another webcpp
  library but config and secure.
- Constant-time code uses secure's building blocks alone: codecs keeps no guard, no secret value
  type and no wipe primitive of its own (`secure::timing_guard`, `secure::secret<N>`,
  `secure::erase_secret`), and no constant-time primitive; its secret results (`secret_text`,
  `secret_bytes` and the heap secret types) are built on them.
- `detail` is not API: another library's header never includes it.
- Every header survives a bare `<windows.h>` before it (CODING-GUIDELINES.md's rule): it writes
  `(std::min)(...)`, `(std::max)(...)` and `(std::numeric_limits<T>::max)()`, and names none of
  `<windows.h>`'s other macros; `test/windows_h_before_test.cpp` and
  `test/windows_h_after_test.cpp` check it on the MSVC lanes.

## The page and the examples

- The page is `doc/codecs.adoc`, which includes one file for each chapter (`overview`, `formats`,
  `tokens`, `results`, `secrecy`, `composition`, `streams`, `allocators`, `writing_a_format`,
  `writing_a_transformer`) and the changelog. A chapter that states a behaviour states what the
  headers' Doc Comments state: read them when a header changes, and change the chapter with it.
- Every C++ listing of the page is a tagged region of a program of `example/`, which
  `example/Jamfile` builds and runs on every target, its output compared with the `.expected`
  beside it. A new example is declared there and shown in a chapter (the doc build fails on one
  that is not); the percent example links `/webcpp/codecs//percent`, and the allocator example
  catches `std::bad_alloc`, so it is built with exceptions on.
- A change a user sees adds its line to `doc/changelog.adoc` under "Unreleased", at most ten lines
  for the library.
