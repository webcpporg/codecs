// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

/**
 The core of webcpp::codecs: one contract for converting bytes and typed
 values to text and back, and any data through streams. It includes no format:
 a format's header is included by the program that uses it, so that a format
 named without its header is an error at the name.
*/
#ifndef WEBCPP_CODECS_HPP
#define WEBCPP_CODECS_HPP

#include <webcpp/codecs/config.hpp>
#include <webcpp/codecs/detail/core/adapters.hpp>
#include <webcpp/codecs/detail/core/contract.hpp>
#include <webcpp/codecs/detail/core/error.hpp>
#include <webcpp/codecs/detail/core/format_transformer.hpp>
#include <webcpp/codecs/detail/core/operations.hpp>
#include <webcpp/codecs/detail/core/over.hpp>
#include <webcpp/codecs/detail/core/pipe.hpp>
#include <webcpp/codecs/detail/core/results.hpp>
#include <webcpp/codecs/detail/core/secrecy.hpp>
#include <webcpp/codecs/detail/core/secret_types.hpp>
#include <webcpp/codecs/detail/core/sizes.hpp>
#include <webcpp/codecs/detail/core/tokens.hpp>
#include <webcpp/codecs/detail/core/transformer.hpp>

#endif  // WEBCPP_CODECS_HPP
