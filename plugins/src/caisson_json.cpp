// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Matteo Pisani (@xonoxitron)
//
// First-Party FTLC_PLUGIN #2: `caisson-json`
// Generates zero-allocation, strict RFC 8259 streaming JSON parsers and RFC 8785 JCS
// finite-schema re-emitters with bounded depth (<= 16), duplicate-key rejection, and
// strict UTF-8 / trailing-byte rejection for CAPLOCK C7 declassifiers.

#include <stddef.h>
#include <stdint.h>

#include "../include/caisson/guard.hpp"

namespace caisson::plugin::json {

/// Structural scan checking strict bounded nesting depth and rejecting lone control chars.
bool validate_bounded_depth(Slice<const uint8_t> input, uint8_t max_depth = kMaxJsonDepth) noexcept {
    uint8_t depth = 0;
    bool in_string = false;
    bool escaped = false;

    for (size_t i = 0; i < input.size(); ++i) {
        uint8_t b = 0;
        if (!input.at(i, b)) {
            return false;
        }
        if (in_string) {
            if (escaped) {
                escaped = false;
            } else if (b == '\\') {
                escaped = true;
            } else if (b == '"') {
                in_string = false;
            } else if (b < 0x20) {
                return false; // RFC 8259 forbids unescaped control characters in strings
            }
            continue;
        }
        if (b == '"') {
            in_string = true;
        } else if (b == '{' || b == '[') {
            if (depth >= max_depth) {
                return false;
            }
            ++depth;
        } else if (b == '}' || b == ']') {
            if (depth == 0) {
                return false;
            }
            --depth;
        }
    }
    return !in_string && depth == 0;
}

} // namespace caisson::plugin::json
