/* SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 Matteo Pisani (@xonoxitron)
 *
 * Minimal audited zero-import Wasm MVP reactor shim for CAPLOCK C7 declassifiers.
 * Exports ONLY `caisson_abi_v1`, `caisson_transduce`, and linear `memory` -- ZERO imports!
 */

#include <stddef.h>
#include <stdint.h>

#define CAISSON_MAX_INPUT_BYTES 16384u
#define CAISSON_MAX_OUTPUT_BYTES 4096u

/* Pure LangSec parse-and-re-emit transducer emitted by caisson-guard / caisson-dsl.
 * Returns >= 0 (written canonical JCS byte count) on success, or negative deny code on DENY. */
extern int32_t caisson_declassify_impl(
    const uint8_t* in_ptr,
    uint32_t in_len,
    uint8_t* out_ptr,
    uint32_t out_cap);

/* CAISSON C7 zero-import ABI v1 marker export */
uint32_t caisson_abi_v1(void) {
    return 1u;
}

/* Pure memory-to-memory declassifier entrypoint (zero syscalls, zero WASI imports). */
int32_t caisson_transduce(uint32_t in_ptr, uint32_t in_len, uint32_t out_ptr, uint32_t out_cap) {
    if (in_len > CAISSON_MAX_INPUT_BYTES || out_cap > CAISSON_MAX_OUTPUT_BYTES || out_cap == 0u) {
        return -400;
    }
    return caisson_declassify_impl(
        (const uint8_t*)(uintptr_t)in_ptr,
        in_len,
        (uint8_t*)(uintptr_t)out_ptr,
        out_cap);
}
