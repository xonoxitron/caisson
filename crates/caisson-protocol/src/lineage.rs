//! Protocol #3: 16-byte `X-Caplock-Lineage` (`LineageTaint/v1`) SipHash-2-4 codec
//! wire-compatible with `CAPLOCK` and `BULKHEAD` (`wire_contracts_v1.md` §3).

use core::hash::Hasher as _;

use serde::{Deserialize, Serialize};
use siphasher::sip::SipHasher24;
use thiserror::Error;

use crate::error::ProtocolError;

/// Canonical HTTP/1.1 header name carrying the 32-char lowercase hex lineage tag.
pub const LINEAGE_HEADER_NAME: &str = "X-Caplock-Lineage";

/// Canonical W3C `baggage` member key carrying the 32-char lowercase hex lineage tag.
pub const LINEAGE_BAGGAGE_KEY: &str = "caplock-lineage";

/// Canonical subprocess environment variable carrying the 32-char lowercase hex lineage tag.
pub const LINEAGE_ENV_VAR: &str = "CAPLOCK_LINEAGE";

/// Capability bit `b0`: out-of-band `IntentSeal/v1` verified.
pub const FLAG_OOB_SEAL: u8 = 0x01;
/// Capability bit `b1`: single-use execution-bound data permit (`EBDP/v1`) verified.
pub const FLAG_EBDP_OK: u8 = 0x02;
/// Capability bit `b2`: running inside a sandboxed / C7 zero-secret declassifier boundary.
pub const FLAG_SANDBOXED: u8 = 0x04;
/// Capability bit `b3`: passive `CHeaT` canary tripwires armed.
pub const FLAG_CANARY_ON: u8 = 0x08;

/// Confidentiality bitmask: clean (zero secret compartments).
pub const TAINT_C_CLEAN: u32 = 0x0000_0000;
/// Confidentiality compartment: personally identifiable information (`PII`).
pub const TAINT_C_PII: u32 = 0x0000_0001;
/// Confidentiality compartment: cloud/identity credentials (`IAM_CREDS`).
pub const TAINT_C_IAM_CREDS: u32 = 0x0000_0002;
/// Confidentiality compartment: KMS/HSM keys (`KMS_KEYS`).
pub const TAINT_C_KMS_KEYS: u32 = 0x0000_0004;
/// Confidentiality compartment: production database records (`PROD_DB`).
pub const TAINT_C_PROD_DB: u32 = 0x0000_0008;
/// Confidentiality compartment: SSH private keys (`SSH_KEYS`).
pub const TAINT_C_SSH_KEYS: u32 = 0x0000_0010;
/// Confidentiality compartment: financial ledger data (`FIN_LEDGER`).
pub const TAINT_C_FIN_LEDGER: u32 = 0x0000_0020;
/// Confidentiality compartment: proprietary source code (`PROPRIETARY_SRC`).
pub const TAINT_C_PROPRIETARY_SRC: u32 = 0x0000_0040;
/// Confidentiality compartment: protected health information (`HEALTH_PHI`).
pub const TAINT_C_HEALTH_PHI: u32 = 0x0000_0080;

/// Integrity lattice bit: root/operator-originated instruction (`I_ROOT`).
pub const TAINT_I_ROOT: u16 = 0x0001;
/// Integrity lattice bit: cryptographically signed internal artifact (`I_SIGNED`).
pub const TAINT_I_SIGNED: u16 = 0x0002;
/// Integrity lattice bit: authenticated internal datastore (`I_INTERNAL_DB`).
pub const TAINT_I_INTERNAL_DB: u16 = 0x0004;
/// Integrity lattice bit: untrusted external data (`I_UNTRUSTED`).
pub const TAINT_I_UNTRUSTED: u16 = 0x0008;
/// Integrity lattice bit: Hard Context Split violation tripped (`I_TAINT_VIOLATION`).
pub const TAINT_I_VIOLATION: u16 = 0x8000;

/// Error returned while decoding or authenticating a 16-byte `X-Caplock-Lineage` tag.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum LineageError {
    /// Input was not exactly 32 lowercase ASCII hexadecimal characters (`[0-9a-f]{32}`).
    #[error("invalid X-Caplock-Lineage hex format: expected 32 lowercase hex characters")]
    InvalidHexFormat,

    /// Truncated 12-bit SipHash-2-4 MAC did not match the session key.
    #[error("X-Caplock-Lineage SipHash-2-4 MAC verification failed")]
    InvalidMac,

    /// W3C `baggage` header did not contain a `caplock-lineage=<32-hex>` member.
    #[error("W3C baggage header missing `caplock-lineage` member")]
    MissingBaggageMember,
}

impl From<LineageError> for ProtocolError {
    fn from(err: LineageError) -> Self {
        Self::InvalidContract(err.to_string())
    }
}

/// 16-byte big-endian `X-Caplock-Lineage` (`LineageTaint/v1`) taint & capability carrier.
///
/// Binary layout:
/// - Bytes `0..8`: `epoch_prefix` (`u64` BE)
/// - Bytes `8..12`: `taint_c` (`u32` BE confidentiality bitmask)
/// - Bytes `12..14`: `taint_i` (`u16` BE integrity lattice bitmask)
/// - Bytes `14..16`: `flags` (`u16` BE = `(mac12 << 4) | (cap_bits & 0x0F)`)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct LineageTaintV1 {
    /// `[63..48]` tenant epoch low 16 bits, `[47..16]` mandate prefix, `[15..0]` branch prefix.
    pub epoch_prefix: u64,
    /// 32-bit confidentiality compartment bitmask.
    pub taint_c: u32,
    /// 16-bit integrity lattice bitmask.
    pub taint_i: u16,
    /// Low 4-bit capability flags (masked to `0x0F` during MAC calculation and encoding).
    pub cap_bits: u8,
}

/// Type alias matching `wire_contracts_v1.md` §3.2 naming.
pub type LineageTaint = LineageTaintV1;

impl LineageTaintV1 {
    /// Computes the full 64-bit Aumasson-Bernstein SipHash-2-4 digest over the exact 15-byte
    /// big-endian `mac_input` (`epoch_prefix || taint_c || taint_i || (cap_bits & 0x0F)`).
    ///
    /// Uses `Hasher::write` directly (never `Hash::hash`) so output matches C/eBPF and Python
    /// reference implementations bit-for-bit.
    #[must_use]
    pub fn compute_siphash64(&self, session_key: &[u8; 16]) -> u64 {
        let cap = self.cap_bits & 0x0F;
        let mut mac_input = [0u8; 15];
        mac_input[0..8].copy_from_slice(&self.epoch_prefix.to_be_bytes());
        mac_input[8..12].copy_from_slice(&self.taint_c.to_be_bytes());
        mac_input[12..14].copy_from_slice(&self.taint_i.to_be_bytes());
        mac_input[14] = cap;

        let mut hasher = SipHasher24::new_with_key(session_key);
        hasher.write(&mac_input);
        hasher.finish()
    }

    /// Computes the truncated 12-bit SipHash-2-4 MAC (`siphash64 & 0x0FFF`).
    #[must_use]
    pub fn compute_mac12(&self, session_key: &[u8; 16]) -> u16 {
        (self.compute_siphash64(session_key) & 0x0FFF) as u16
    }

    /// Encodes this lineage tag and its 12-bit SipHash-2-4 MAC into its exact 16-byte big-endian
    /// wire representation.
    #[must_use]
    pub fn encode_bytes(&self, session_key: &[u8; 16]) -> [u8; 16] {
        let cap = self.cap_bits & 0x0F;
        let mac12 = self.compute_mac12(session_key);
        let flags: u16 = (mac12 << 4) | u16::from(cap);

        let mut out = [0u8; 16];
        out[0..8].copy_from_slice(&self.epoch_prefix.to_be_bytes());
        out[8..12].copy_from_slice(&self.taint_c.to_be_bytes());
        out[12..14].copy_from_slice(&self.taint_i.to_be_bytes());
        out[14..16].copy_from_slice(&flags.to_be_bytes());
        out
    }

    /// Encodes this lineage tag as an exact 32-character lowercase ASCII hex wire string.
    #[must_use]
    pub fn encode_hex(&self, session_key: &[u8; 16]) -> String {
        hex::encode(self.encode_bytes(session_key))
    }

    /// Decodes a 16-byte big-endian lineage wire tag and strictly verifies its 12-bit SipHash-2-4
    /// MAC against `session_key`, returning `(parsed_lineage, raw_flags_u16)`.
    pub fn decode_and_verify_bytes(
        raw: &[u8; 16],
        session_key: &[u8; 16],
    ) -> Result<(Self, u16), LineageError> {
        let epoch_prefix = u64::from_be_bytes([
            raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
        ]);
        let taint_c = u32::from_be_bytes([raw[8], raw[9], raw[10], raw[11]]);
        let taint_i = u16::from_be_bytes([raw[12], raw[13]]);
        let flags = u16::from_be_bytes([raw[14], raw[15]]);
        let cap_bits = (flags & 0x000F) as u8;
        let received_mac12 = flags >> 4;

        let parsed = Self {
            epoch_prefix,
            taint_c,
            taint_i,
            cap_bits,
        };
        let expected_mac12 = parsed.compute_mac12(session_key);
        if (received_mac12 ^ expected_mac12) != 0 {
            return Err(LineageError::InvalidMac);
        }
        Ok((parsed, flags))
    }

    /// Strictly decodes a 32-character lowercase ASCII hex wire tag (`[0-9a-f]{32}`) and verifies
    /// its 12-bit SipHash-2-4 MAC against `session_key`.
    pub fn decode_and_verify_hex(
        s: &str,
        session_key: &[u8; 16],
    ) -> Result<(Self, u16), LineageError> {
        if s.len() != 32 || !s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            return Err(LineageError::InvalidHexFormat);
        }
        let mut raw = [0u8; 16];
        hex::decode_to_slice(s, &mut raw).map_err(|_| LineageError::InvalidHexFormat)?;
        Self::decode_and_verify_bytes(&raw, session_key)
    }

    /// Extracts and verifies `caplock-lineage=<32-hex>` from a W3C `baggage` header value.
    pub fn parse_w3c_baggage(
        baggage: &str,
        session_key: &[u8; 16],
    ) -> Result<(Self, u16), LineageError> {
        for member in baggage.split(',') {
            let trimmed = member.trim();
            if let Some((key, rest)) = trimmed.split_once('=') {
                if key.trim() == LINEAGE_BAGGAGE_KEY {
                    let value = rest.split(';').next().unwrap_or("").trim();
                    return Self::decode_and_verify_hex(value, session_key);
                }
            }
        }
        Err(LineageError::MissingBaggageMember)
    }

    /// Returns `true` iff this lineage tag violates `CAPLOCK`'s Hard Context Split invariant
    /// (`taint_c != 0 && (taint_i & TAINT_I_UNTRUSTED) != 0`).
    #[must_use]
    pub const fn violates_hard_context_split(&self) -> bool {
        self.taint_c != 0 && (self.taint_i & TAINT_I_UNTRUSTED) != 0
    }

    /// Returns `true` iff this lineage context is eligible to enter a zero-secret `CAISSON` C7
    /// declassifier (`taint_c == 0` and `FLAG_SANDBOXED` set).
    #[must_use]
    pub const fn is_c7_declassifier_eligible(&self) -> bool {
        self.taint_c == TAINT_C_CLEAN && (self.cap_bits & FLAG_SANDBOXED) != 0
    }

    /// Joins two lineage labels under the `FIDES` `(C, I)` bitwise-OR lattice, setting
    /// [`TAINT_I_VIOLATION`] if the joined state trips the Hard Context Split invariant.
    #[must_use]
    pub const fn join(&self, other: &Self) -> Self {
        let taint_c = self.taint_c | other.taint_c;
        let mut taint_i = self.taint_i | other.taint_i;
        if taint_c != 0 && (taint_i & TAINT_I_UNTRUSTED) != 0 {
            taint_i |= TAINT_I_VIOLATION;
        }
        Self {
            epoch_prefix: self.epoch_prefix,
            taint_c,
            taint_i,
            cap_bits: (self.cap_bits & other.cap_bits) & 0x0F,
        }
    }
}
