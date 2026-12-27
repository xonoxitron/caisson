// SPDX-License-Identifier: Apache-2.0
// Canonical FTLC C++23 LangSec Boundary-Guard for CVE-2026-41022 (TLS ClientHello)

#include "caisson/guard.hpp"

namespace {

// [[caisson::shield(cve="CVE-2026-41022", target_purl="pkg:deb/debian/openssl@3.0.11", target_symbol="SSL_do_handshake", max_input_bytes=16384, max_fuel=50000)]]
// [[caisson::barrier]]
caisson::Verdict inspect_tls_clienthello(caisson::Slice<const uint8_t> frame) noexcept {
    if (frame.size() == 0 || frame.size() > 16384) {
        return caisson::Verdict::Deny(400);
    }

    caisson::WireCursor cur(frame);
    uint8_t content_type = 0;
    uint16_t legacy_ver = 0;
    uint16_t rec_len = 0;
    uint8_t hs_type = 0;
    uint32_t hs_len = 0;
    uint8_t sid_len = 0;
    uint16_t cs_len = 0;
    uint8_t cmp_len = 0;
    uint16_t ext_total_len = 0;

    if (!cur.read_u8(content_type) || content_type != 0x16) return caisson::Verdict::Deny(400);
    if (!cur.read_u16_be(legacy_ver) || legacy_ver < 0x0301 || legacy_ver > 0x0304) return caisson::Verdict::Deny(400);
    if (!cur.read_u16_be(rec_len) || rec_len > 16384 || rec_len != cur.remaining()) return caisson::Verdict::Deny(400);
    if (!cur.read_u8(hs_type) || hs_type != 0x01) return caisson::Verdict::Deny(400);
    if (!cur.read_u24_be(hs_len) || hs_len > rec_len) return caisson::Verdict::Deny(400);
    if (!cur.skip(34)) return caisson::Verdict::Deny(400);
    if (!cur.read_u8(sid_len) || sid_len > 32 || !cur.skip(sid_len)) return caisson::Verdict::Deny(400);
    if (!cur.read_u16_be(cs_len) || cs_len > 4096 || !cur.skip(cs_len)) return caisson::Verdict::Deny(400);
    if (!cur.read_u8(cmp_len) || !cur.skip(cmp_len)) return caisson::Verdict::Deny(400);
    if (!cur.read_u16_be(ext_total_len) || ext_total_len > 4096) return caisson::Verdict::Deny(403);
    if (!cur.skip(ext_total_len) || cur.remaining() != 0) return caisson::Verdict::Deny(400);

    return caisson::Verdict::Allow();
}

} // namespace

extern "C" uint32_t caisson_inspect_frame(const uint8_t* ptr, uint32_t len) {
    const auto verdict = inspect_tls_clienthello(caisson::Slice<const uint8_t>(ptr, len));
    return verdict.allowed ? 0u : static_cast<uint32_t>(verdict.status_code);
}
