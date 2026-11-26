# Working on codecs

webcpp's rules apply here: read the superproject's
[CODING-GUIDELINES.md](../../CODING-GUIDELINES.md)
(<https://github.com/webcpporg/webcpp/blob/main/CODING-GUIDELINES.md>) and its
[AGENTS.md](../../AGENTS.md)
(<https://github.com/webcpporg/webcpp/blob/main/AGENTS.md>) first. This file holds only what is
specific to codecs.

## What codecs is

- **webcpp's own library** (`"port-of": null`): one contract for converting bytes and typed
  values to text and back, and any data through one-shot and stream transformers, with seven
  formats (hex, base32, base58, base64, bech32, percent-encoding and RFC 7468's armor).
- **Header-only**, built on secure (`<library>/webcpp/secure//secure`) and config. percent alone
  depends on Boost.URL, through the target `/webcpp/codecs//percent`.

## Cautions

- A test is declared through `codecs-run` (or `codecs-compile`) in `test/Jamfile`, which builds it
  with exceptions and without.
- A test that defines a seam includes the seam's header first, before any header of codecs.
- The core (`codecs.hpp` and `detail/core/`) includes no format and no Boost.URL:
  `meta/include-boundaries.json` checks it, and checks that no header names another webcpp
  library but config and secure.
- Constant-time code uses secure's building blocks alone: codecs keeps no guard, wipe, secret
  type or constant-time primitive of its own.
- `detail` is not API: another library's header never includes it.
