// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Matteo Pisani (@xonoxitron)
//
// First-Party FTLC_PLUGIN #3: `caisson-wire`
// Zero-copy bounds-checked LangSec wire framing validators (TLS ClientHello, HTTP/1.1
// smuggling rejection, TLV / varint framing) emitting portable C++23 using `caisson::WireCursor`.

#include <stddef.h>
#include <stdint.h>

#include "../include/caisson/guard.hpp"

namespace caisson::plugin::wire {

/// Reference TLS ClientHello bounds validator (CVE-2026-41022) matching `caisson-dsl` IR.
Verdict validate_tls_clienthello(Slice<const uint8_t> frame, uint16_t max_ext_len) noexcept {
    WireCursor cur(frame);
    uint8_t content_type = 0;
    uint16_t legacy_ver = 0;
    uint16_t rec_len = 0;
    uint8_t hs_type = 0;
    uint32_t hs_len = 0;
    uint8_t sid_len = 0;
    uint16_t cs_len = 0;
    uint8_t cmp_len = 0;
    uint16_t ext_len = 0;

    if (!cur.read_u8(content_type) || content_type != 0x16) {
        return Verdict::Deny(400);
    }
    if (!cur.read_u16_be(legacy_ver) || legacy_ver < 0x0301 || legacy_ver > 0x0304) {
        return Verdict::Deny(400);
    }
    if (!cur.read_u16_be(rec_len) || rec_len > 16384 || rec_len != cur.remaining()) {
        return Verdict::Deny(400);
    }
    if (!cur.read_u8(hs_type) || hs_type != 0x01) {
        return Verdict::Deny(400);
    }
    if (!cur.read_u24_be(hs_len) || hs_len > rec_len) {
        return Verdict::Deny(400);
    }
    if (!cur.skip(34)) {
        return Verdict::Deny(400);
    }
    if (!cur.read_u8(sid_len) || sid_len > 32 || !cur.skip(sid_len)) {
        return Verdict::Deny(400);
    }
    if (!cur.read_u16_be(cs_len) || cs_len > 4096 || !cur.skip(cs_len)) {
        return Verdict::Deny(400);
    }
    if (!cur.read_u8(cmp_len) || !cur.skip(cmp_len)) {
        return Verdict::Deny(400);
    }
    if (!cur.read_u16_be(ext_len) || ext_len > max_ext_len) {
        return Verdict::Deny(403);
    }
    if (!cur.skip(ext_len) || cur.remaining() != 0) {
        return Verdict::Deny(400); // Reject trailing parser-differential bytes
    }
    return Verdict::Allow();
}

} // namespace caisson::plugin::wire
