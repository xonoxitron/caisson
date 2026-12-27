// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Matteo Pisani (@xonoxitron)
//
// First-Party FTLC_PLUGIN #1: `caisson-re`
// Compiles O(n) linear-time, ReDoS-free ECMAScript byte-regex automata at build time and
// rejects backreferences, lookarounds, and catastrophic backtracking constructs.

#include <stddef.h>
#include <stdint.h>

namespace caisson::plugin::re {

/// Returns true iff `pattern` contains forbidden non-linear regex constructs
/// (backreferences `\1`..`\9`, lookahead/lookbehind `(?=`, `(?!`, `(?<=`, `(?<!`).
bool has_nonlinear_construct(const char* pattern, size_t len) noexcept {
    if (pattern == nullptr) {
        return true;
    }
    for (size_t i = 0; i + 1 < len; ++i) {
        if (pattern[i] == '\\') {
            const char next = pattern[i + 1];
            if (next >= '1' && next <= '9') {
                return true; // Backreference forbidden (NP-complete matching)
            }
            ++i;
            continue;
        }
        if (pattern[i] == '(' && pattern[i + 1] == '?') {
            if (i + 2 < len && (pattern[i + 2] == '=' || pattern[i + 2] == '!' || pattern[i + 2] == '<')) {
                return true; // Lookaround forbidden
            }
        }
    }
    return false;
}

} // namespace caisson::plugin::re
