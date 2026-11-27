# codecs

codecs holds webcpp's one contract for converting bytes and typed values to text and back, and any
data through one-shot and stream transformers, for C++20 on every target
[webcpp](https://github.com/webcpporg/webcpp) has: native (Linux, macOS, Windows with MSVC),
wasip2, wasip3 and Emscripten. Over that contract it ships seven formats: hex, base32, base58,
base64, bech32, percent-encoding and RFC 7468's armor, every name in `webcpp::codecs`. It is
header-only and builds on webcpp::secure for its secret and constant-time operations.

The library is being built; its design is the genesis of `libraries/codecs` in
[webcpporg/proposals](https://github.com/webcpporg/proposals).

## Build and test

codecs is built inside the [webcpp](https://github.com/webcpporg/webcpp) superproject, where it is
the submodule `libs/codecs`; a program names `/webcpp/codecs//codecs`, and
`/webcpp/codecs//percent` for percent-encoding:

```jam
exe app : app.cpp /webcpp/codecs//codecs ;
```

From the superproject's root:

```
./b2 toolset=clang libs/codecs/test libs/codecs/example
```

## Licence

Distributed under the Boost Software License, Version 1.0 (`LICENSE_1_0.txt`).

base58's public conversion, in `include/webcpp/codecs/detail/formats/base58.hpp`, follows Bitcoin
Core's `EncodeBase58` and `DecodeBase58` (`src/base58.cpp`), whose MIT notice is kept, unchanged, in
`LICENSE-BITCOIN.txt`; it adds no licence to codecs' code, which is BSL-1.0 only.
