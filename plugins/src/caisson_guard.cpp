// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Matteo Pisani (@xonoxitron)
//
// First-Party FTLC_PLUGIN #4: `caisson-guard`
// Whole-program Safe-Dialect AST gate (`check()`), path-traversal/header guard, decoy-literal
// auditor, and portable C++23 + `SBM/v1` emitter (`emit()`).

#include <stddef.h>
#include <stdint.h>

namespace caisson::plugin::guard {

/// Safe-dialect rule identifiers matching `caisson-dsl` SARIF 2.1.0 diagnostics.
enum class DialectRule : uint16_t {
    NoRawPointerOrCast = 1,
    NoDynamicAllocation = 2,
    NoUnionTypePunning = 3,
    NoInlineAsmOrSyscall = 4,
    NoUncheckedFnPtr = 5,
    NoPathTraversalOrOsHeader = 6,
    NoRecursion = 7,
    NoDecoyMagicLiteral = 8,
};

/// Returns true iff an include/load path attempts traversal, absolute escape, or OS header use.
bool is_forbidden_include_path(const char* path, size_t len) noexcept {
    if (path == nullptr || len == 0) {
        return true;
    }
    if (path[0] == '/' || path[0] == '\\') {
        return true;
    }
    for (size_t i = 0; i + 1 < len; ++i) {
        if (path[i] == '.' && path[i + 1] == '.') {
            return true;
        }
        if (path[i] == '\\') {
            return true;
        }
    }
    // Reject silent-empty FTLC <linux/*> and <sys/*> system headers.
    if (len >= 6 && path[0] == 'l' && path[1] == 'i' && path[2] == 'n' && path[3] == 'u'
        && path[4] == 'x' && path[5] == '/') {
        return true;
    }
    if (len >= 4 && path[0] == 's' && path[1] == 'y' && path[2] == 's' && path[3] == '/') {
        return true;
    }
    return false;
}

} // namespace caisson::plugin::guard
