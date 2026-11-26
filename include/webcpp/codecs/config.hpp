// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

/**
 The configuration of codecs, which each of its headers includes first: whether
 codecs is built without exceptions.
*/
#ifndef WEBCPP_CODECS_CONFIG_HPP
#define WEBCPP_CODECS_CONFIG_HPP

#include <webcpp/config.hpp>

// MrDocs parses codecs as a build with exceptions does, where the macro is not
// defined: this definition, undone at once, is the one the reference lists.
#ifdef __MRDOCS__
/**
 Defined when codecs is built without exceptions: when webcpp has none (the
 compiler has none, or the developer defined `WEBCPP_NO_EXCEPTIONS` for every
 webcpp library), or when the developer defines it alone, to disable codecs'
 in a build that has them.

 codecs reports every failure as an error code, so the macro changes nothing
 in what a function returns. It is provided so that a program can set it for
 every webcpp library alike.
*/
#define WEBCPP_CODECS_NO_EXCEPTIONS
#undef WEBCPP_CODECS_NO_EXCEPTIONS
#endif

#if !defined(WEBCPP_HAS_EXCEPTIONS) && !defined(WEBCPP_CODECS_NO_EXCEPTIONS)
#define WEBCPP_CODECS_NO_EXCEPTIONS
#endif

/**
 One contract for converting bytes and typed values to text and back, and any
 data through streams.
*/
namespace webcpp::codecs {}  // namespace webcpp::codecs

/**
 The formats: each one is declared by its own header, and none by the core, so
 that a format named without its header is a name the namespace lacks.
*/
namespace webcpp::codecs::formats {}  // namespace webcpp::codecs::formats

#endif  // WEBCPP_CODECS_CONFIG_HPP
