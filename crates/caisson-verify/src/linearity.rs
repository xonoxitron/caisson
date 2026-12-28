//! Adversarial Algorithmic Linearity Gate (`1 KiB..=16 KiB`, `Fuel(2N)/Fuel(N) <= 2.2x`).
//!
//! Defeats Attack 4 (Force-Detach-Then-Exploit Algorithmic DoS vs. `BULKHEAD`'s 10 ms watchdog)
//! by measuring deterministic `wasmi` instruction fuel across doubling payload sizes
//! `1 KiB, 2 KiB, 4 KiB, 8 KiB, 16 KiB` and asserting:
//! - `max Fuel(2N) / Fuel(N) <= 2.2x` (`MAX_LINEARITY_RATIO`)
//! - `Fuel(L_max) <= min(spec.bounds.max_fuel, 50_000)` (`MAX_REQUEST_FUEL`)
//! - Zero `OutOfFuel` traps on worst-case inputs within `spec.bounds.max_input_bytes`.

use caisson_protocol::{
    CaissonGuardSpecV1, GuardKind, SarifResult, MAX_LINEARITY_RATIO, MAX_REQUEST_FUEL,
};
use serde::{Deserialize, Serialize};

use crate::pov::{
    build_valid_c7_json, build_valid_sample_for_spec, build_valid_tls_clienthello,
    detect_pov_domain, PovDomain,
};
use crate::runtime::{CompiledDeclassifier, CompiledGuard};
use crate::wasm_gate::make_sarif_result;
use crate::VerifyError;

/// SARIF rule ID: Super-linear fuel scaling (`> 2.2x`) or fuel ceiling breach (`> 50,000`).
pub const RULE_VERIFY_LINEARITY: &str = "CAISSON-VERIFY-005";

/// Canonical doubling payload sizes probed by the adversarial linearity gate (`1..=16 KiB`).
pub const LINEARITY_PROBE_SIZES: [usize; 5] = [1_024, 2_048, 4_096, 8_192, 16_384];

/// Single size-vs-fuel measurement point recorded by [`check_adversarial_linearity`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinearityPoint {
    /// Target probe payload size in bytes (`1024`, `2048`, `4096`, `8192`, `16384`).
    pub payload_bytes: usize,
    /// Worst-case deterministic Wasm instruction fuel observed at this size.
    pub fuel_consumed: u64,
    /// True iff the module hit `OutOfFuel` on this size probe.
    pub trapped_out_of_fuel: bool,
}

/// Result of the adversarial algorithmic linearity gate.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LinearityReport {
    /// Measured `(payload_bytes, fuel_consumed)` curve across `1 KiB..=16 KiB`.
    pub points: Vec<LinearityPoint>,
    /// Maximum doubling ratio `Fuel(2N) / Fuel(N)` across consecutive doubling pairs.
    pub max_ratio_2n_over_n: f64,
    /// Peak Wasm instruction fuel observed across all scaling points.
    pub max_fuel_observed: u64,
    /// True iff `max_ratio_2n_over_n <= 2.2`, `max_fuel_observed <= max_fuel`, and zero OOF traps.
    pub passed: bool,
    /// SARIF findings (`CAISSON-VERIFY-005`) emitted on linearity or fuel ceiling violations.
    pub sarif_results: Vec<SarifResult>,
}

/// Builds a worst-case full-scan probe of exact target length `size` (within `max_input_bytes`
/// where applicable) tailored to `spec`'s protocol domain.
#[must_use]
pub fn build_adversarial_scaling_probe(
    spec: &CaissonGuardSpecV1,
    size: usize,
    seed: u64,
) -> Vec<u8> {
    match detect_pov_domain(spec) {
        PovDomain::TlsClientHello => {
            // Keep ext_len within allowed limit while filling frame up to `size` bytes via cipher suites.
            let ext_len: u16 = u16::try_from(size.min(4096)).unwrap_or(4096).min(1024);
            let mut frame = build_valid_tls_clienthello(ext_len, seed);
            if frame.len() < size {
                let target_ext = u16::try_from(
                    size.saturating_sub(frame.len())
                        .saturating_add(usize::from(ext_len)),
                )
                .unwrap_or(4096)
                .min(4096);
                frame = build_valid_tls_clienthello(target_ext, seed);
            }
            if frame.len() > size {
                frame.truncate(size);
            }
            frame
        }
        PovDomain::Http11Smuggling => {
            // Long clean HTTP/1.1 header section forcing full byte-by-byte header & regex scan.
            let mut req = b"POST /v1/scale HTTP/1.1\r\nHost: api.caisson.internal\r\n".to_vec();
            let mut hdr_idx = 0u32;
            while req.len() + 48 < size {
                let line = format!("X-Scale-Header-{hdr_idx:04}: aaaaaaaaaaaaaaaaaaaa\r\n");
                req.extend_from_slice(line.as_bytes());
                hdr_idx += 1;
            }
            let tail = b"\r\n";
            if req.len() + tail.len() < size {
                let pad = size - req.len() - tail.len();
                let header_prefix = b"X-Pad: ";
                if pad > header_prefix.len() + 2 {
                    req.extend_from_slice(header_prefix);
                    req.resize(size - 4, b'b');
                    req.extend_from_slice(b"\r\n\r\n");
                } else {
                    req.extend_from_slice(tail);
                }
            } else {
                req.extend_from_slice(tail);
            }
            req.truncate(size);
            req
        }
        PovDomain::CaplockC7Json => {
            // Valid C7 JSON object padded with a long benign `notes` string so the JSON lexer and
            // regex engine must scan all `size` bytes end-to-end.
            let mut base = match &spec.output_schema {
                Some(schema) => build_valid_c7_json(schema, seed),
                None => b"{}".to_vec(),
            };
            if base.ends_with(b"}") && base.len() + 16 < size {
                base.pop();
                if base.len() > 1 {
                    base.push(b',');
                }
                base.extend_from_slice(b"\"notes\":\"");
                let target_body = size.saturating_sub(base.len()).saturating_sub(2);
                base.resize(base.len() + target_body, b'x');
                base.extend_from_slice(b"\"}");
            }
            base
        }
        PovDomain::JsonRpcMcp => {
            let mut s = String::from(r#"{"jsonrpc":"2.0","id":1,"method":"ping","pad":""#);
            let target_body = size.saturating_sub(s.len()).saturating_sub(2);
            s.extend(std::iter::repeat_n('x', target_body));
            s.push_str("\"}");
            s.into_bytes()
        }
        PovDomain::MqttPacket => {
            let pay = size.saturating_sub(32);
            crate::pov::build_valid_mqtt_packet(pay, seed)
        }
        PovDomain::DnsPacket => {
            let mut base = crate::pov::build_valid_dns_packet(seed);
            if base.len() < size {
                base.resize(size, 0x00);
            }
            base
        }
        PovDomain::ModbusTcp => {
            let mut base = crate::pov::build_valid_modbus_tcp_packet(seed);
            if base.len() < size {
                base.resize(size, 0x00);
            }
            base
        }
        PovDomain::LengthPrefixed | PovDomain::GenericWire => {
            let mut base = build_valid_sample_for_spec(spec, seed);
            if base.len() < size {
                base.resize(size, b'A');
            } else {
                base.truncate(size);
            }
            base
        }
    }
}

/// Runs the adversarial algorithmic linearity gate at `1 KiB, 2 KiB, 4 KiB, 8 KiB, 16 KiB`
/// (`LINEARITY_PROBE_SIZES`), asserting `max Fuel(2N)/Fuel(N) <= 2.2x` and `Fuel(L_max) <= 50,000`.
pub fn check_adversarial_linearity(
    wasm: &[u8],
    spec: &CaissonGuardSpecV1,
    seed: u64,
) -> Result<LinearityReport, VerifyError> {
    let fuel_ceiling = spec.bounds.max_fuel.min(MAX_REQUEST_FUEL);
    let max_input = spec.bounds.max_input_bytes as usize;
    let mut points = Vec::with_capacity(LINEARITY_PROBE_SIZES.len());
    let mut max_fuel_observed = 0u64;
    let mut any_oof_within_limit = false;

    match spec.kind {
        GuardKind::BeeShieldEnvoyWasm => {
            let compiled = CompiledGuard::new(wasm, &spec.bounds)?;
            for (idx, &size) in LINEARITY_PROBE_SIZES.iter().enumerate() {
                let probe =
                    build_adversarial_scaling_probe(spec, size, seed.wrapping_add(idx as u64));
                let res = compiled.eval(&probe, fuel_ceiling)?;
                max_fuel_observed = max_fuel_observed.max(res.fuel_consumed);
                if res.trapped_out_of_fuel && (max_input == 0 || size <= max_input) {
                    any_oof_within_limit = true;
                }
                points.push(LinearityPoint {
                    payload_bytes: size,
                    fuel_consumed: res.fuel_consumed,
                    trapped_out_of_fuel: res.trapped_out_of_fuel,
                });
            }
        }
        GuardKind::CaplockC7Declassifier => {
            let schema = spec.output_schema.as_ref().ok_or_else(|| {
                VerifyError::GateFailed("CaplockC7Declassifier missing output_schema".to_owned())
            })?;
            let compiled = CompiledDeclassifier::new(wasm, &spec.bounds)?;
            for (idx, &size) in LINEARITY_PROBE_SIZES.iter().enumerate() {
                let probe =
                    build_adversarial_scaling_probe(spec, size, seed.wrapping_add(idx as u64));
                let res = compiled.eval(&probe, schema, fuel_ceiling)?;
                max_fuel_observed = max_fuel_observed.max(res.fuel_consumed);
                if res.trapped_out_of_fuel && (max_input == 0 || size <= max_input) {
                    any_oof_within_limit = true;
                }
                points.push(LinearityPoint {
                    payload_bytes: size,
                    fuel_consumed: res.fuel_consumed,
                    trapped_out_of_fuel: res.trapped_out_of_fuel,
                });
            }
        }
    }

    let mut max_ratio = 1.0f64;
    for pair in points.windows(2) {
        let prev = &pair[0];
        let next = &pair[1];
        let ratio = if prev.fuel_consumed == 0 {
            if next.fuel_consumed == 0 {
                1.0
            } else {
                f64::INFINITY
            }
        } else {
            (next.fuel_consumed as f64) / (prev.fuel_consumed as f64)
        };
        if ratio > max_ratio {
            max_ratio = ratio;
        }
    }

    let ratio_ok = max_ratio.is_finite() && max_ratio <= MAX_LINEARITY_RATIO;
    let fuel_ok = max_fuel_observed <= fuel_ceiling && !any_oof_within_limit;
    let passed = ratio_ok && fuel_ok;

    let mut sarif_results = Vec::new();
    if !ratio_ok {
        sarif_results.push(make_sarif_result(
            RULE_VERIFY_LINEARITY,
            &spec.spec_id,
            format!(
                "super-linear fuel scaling detected: max Fuel(2N)/Fuel(N) = {max_ratio:.3}x exceeds ceiling {MAX_LINEARITY_RATIO:.2}x"
            ),
        ));
    }
    if !fuel_ok {
        sarif_results.push(make_sarif_result(
            RULE_VERIFY_LINEARITY,
            &spec.spec_id,
            format!(
                "worst-case fuel {max_fuel_observed} exceeded ceiling {fuel_ceiling} (trapped_out_of_fuel={any_oof_within_limit})"
            ),
        ));
    }

    Ok(LinearityReport {
        points,
        max_ratio_2n_over_n: max_ratio,
        max_fuel_observed,
        passed,
        sarif_results,
    })
}
