//! Post-disclosure `.bee` OCI shield manifest (`application/vnd.bulkhead.bee.v1+tar`)
//! and canonical tar archive builder/extractor, 100% wire-compatible with `BULKHEAD`.

use std::collections::BTreeMap;
use std::io::Read as _;

use ed25519_dalek::{SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use tar::{Archive, Builder, EntryType, Header};

use crate::digest::{blake3_digest, is_valid_blake3_digest, sign_domain_jcs, verify_domain_jcs};
use crate::error::ProtocolError;

/// OCI media type for post-disclosure `.bee` shield capsules.
pub const BEE_MEDIA_TYPE_V1: &str = "application/vnd.bulkhead.bee.v1+tar";

/// Canonical schema string for `.bee` shield manifests.
pub const BEE_MANIFEST_SCHEMA_V1: &str = "bulkhead.bee.manifest/v1";

/// NUL-terminated domain separator for `.bee` shield manifest signatures (25 bytes).
pub const BEE_MANIFEST_DOMAIN_SEP: &[u8] = b"bulkhead.bee.manifest/v1\0";

/// Strict hard upper bound on `.bee` shield lifetime in days (`14` days).
pub const BEE_MAX_TTL_DAYS: u8 = 14;

/// Strict hard upper bound on `.bee` shield lifetime in seconds (`14 * 86_400`).
pub const BEE_MAX_TTL_SECS: u64 = (BEE_MAX_TTL_DAYS as u64) * 86_400;

/// Maximum permitted CPU overhead for any `.bee` shield (`5.0%`).
pub const BEE_MAX_CPU_OVERHEAD_PCT: f64 = 5.0;

/// Maximum permitted autonomous local watchdog detachment latency (`10 ms`).
pub const BEE_MAX_WATCHDOG_DETACH_MS: u32 = 10;

/// Hard upper bound on `.bee` OCI tar capsule size (`1 MiB`) matching `BULKHEAD`.
pub const BEE_MAX_CAPSULE_BYTES: usize = 1024 * 1024;

/// Maximum Unix timestamp representable as a 4-digit ISO-8601 UTC date (`9999-12-31T23:59:59Z`).
const MAX_ISO8601_UNIX_SECS: u64 = 253_402_300_799;

/// Supported enforcement backends for post-disclosure `.bee` shields.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum BeeBackend {
    /// Static parameterized Linux eBPF LSM template.
    #[serde(rename = "EBPF_LSM")]
    EbpfLsm,
    /// Static parameterized Linux eBPF XDP filter template.
    #[serde(rename = "EBPF_XDP")]
    EbpfXdp,
    /// Envoy Proxy-Wasm filter produced by CAISSON for edge/mesh/non-Linux shielding.
    #[serde(rename = "ENVOY_WASM")]
    EnvoyWasm,
    /// JVM instrumentation agent adapter.
    #[serde(rename = "JVM_AGENT")]
    JvmAgent,
    /// Python PEP-669 low-impact monitoring hook.
    #[serde(rename = "PYTHON_PEP669")]
    PythonPep669,
}

/// Mandatory authenticated-cohort shadow replay and `<10 ms` local watchdog policy.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BeeShadowPolicy {
    /// Minimum baseline samples from authenticated internal SPIFFE cohorts before promotion.
    pub min_auth_cohort_samples: u32,
    /// Maximum allowed benign divergence percentage (MUST equal `0.0`).
    pub max_benign_divergence_pct: f64,
    /// Maximum allowed CPU overhead percentage (MUST be `> 0.0` and `<= 5.0`).
    pub max_cpu_overhead_pct: f64,
    /// Maximum local autonomous watchdog detachment latency in ms (MUST be `1..=10`).
    pub watchdog_detach_ms: u32,
}

/// Signed post-disclosure `.bee` OCI shield manifest (`bulkhead.bee.manifest/v1`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BeeShieldManifest {
    /// Must equal [`BEE_MANIFEST_SCHEMA_V1`].
    pub schema: String,
    /// Unique shield identifier (e.g., `bee-cve-2026-41022-openssl-v1`).
    pub shield_id: String,
    /// Mandatory public CVE identifier (`CVE-YYYY-NNNN+`).
    pub cve_id: String,
    /// True if listed in the CISA Known Exploited Vulnerabilities catalog.
    pub kev_catalog_entry: bool,
    /// Public advisory disclosure date in ISO-8601 `YYYY-MM-DD`.
    pub disclosure_date: String,
    /// Target package URL (e.g., `pkg:deb/debian/openssl@3.0.11`).
    pub target_purl: String,
    /// Vulnerable target symbols guarded by this shield.
    pub target_symbols: Vec<String>,
    /// Optional target ELF `NT_GNU_BUILD_ID` hex list.
    #[serde(default)]
    pub target_elf_build_ids: Vec<String>,
    /// Runtime enforcement backend.
    pub enforcement_backend: BeeBackend,
    /// Artifact path inside the `.bee` tar capsule (e.g., `shield.wasm`).
    pub artifact_path: String,
    /// Canonical `"blake3:<64-lowercase-hex>"` digest of the shield artifact.
    pub artifact_blake3: String,
    /// Human-readable deterministic predicate summary.
    pub predicate_summary: String,
    /// Expected security-denial status codes excluded from watchdog SLA counters.
    #[serde(default)]
    pub expected_deny_status_codes: Vec<u16>,
    /// Mandatory shadow replay & `<10 ms` watchdog policy.
    pub shadow_gate_policy: BeeShadowPolicy,
    /// Issuance Unix timestamp (seconds).
    pub issued_at: u64,
    /// Hard expiration Unix timestamp (seconds).
    pub expires_at: u64,
    /// Declared shield TTL in days (`1..=14`).
    pub ttl_days: u8,
    /// Publisher identity URI.
    pub publisher_id: String,
    /// `"ed25519:base64url:<86-char-unpadded>"` over `b"bulkhead.bee.manifest/v1\0" || JCS(without "sig")`.
    pub sig: String,
}

/// Extracted `.bee` tar archive contents (`manifest.json` + declared artifact payload).
#[derive(Debug, Clone, PartialEq)]
pub struct ExtractedBeeArchive {
    /// Parsed `.bee` manifest.
    pub manifest: BeeShieldManifest,
    /// Raw artifact payload bytes matching `manifest.artifact_path`.
    pub artifact_bytes: Vec<u8>,
}

#[must_use]
const fn is_leap_year(year: i32) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

#[must_use]
const fn days_in_month(year: i32, month: u8) -> u8 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Strictly parses an exact 10-byte ISO-8601 `YYYY-MM-DD` date with leap-year validation.
#[must_use]
pub fn parse_iso_date_strict(s: &str) -> Option<(i32, u8, u8)> {
    let b = s.as_bytes();
    if b.len() != 10
        || b[4] != b'-'
        || b[7] != b'-'
        || !b[0..4].iter().all(u8::is_ascii_digit)
        || !b[5..7].iter().all(u8::is_ascii_digit)
        || !b[8..10].iter().all(u8::is_ascii_digit)
    {
        return None;
    }
    let year: i32 = s[0..4].parse().ok()?;
    let month: u8 = s[5..7].parse().ok()?;
    let day: u8 = s[8..10].parse().ok()?;
    if !(1..=12).contains(&month) {
        return None;
    }
    let max_day = days_in_month(year, month);
    if day == 0 || day > max_day {
        return None;
    }
    Some((year, month, day))
}

/// Converts a UTC Unix timestamp in seconds (`0..=9999-12-31T23:59:59Z`) to `(year, month, day)`
/// using Howard Hinnant's exact civil-from-days Gregorian algorithm.
#[must_use]
pub fn unix_secs_to_utc_date(secs: u64) -> Option<(i32, u8, u8)> {
    if secs > MAX_ISO8601_UNIX_SECS {
        return None;
    }
    let z = i64::try_from(secs / 86_400).ok()?.checked_add(719_468)?;
    let era = z.div_euclid(146_097);
    let doe = u64::try_from(z - era * 146_097).ok()?;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = i64::try_from(yoe).ok()? + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = i32::try_from(y + i64::from(m <= 2)).ok()?;
    let month = u8::try_from(m).ok()?;
    let day = u8::try_from(d).ok()?;
    Some((year, month, day))
}

/// Validates a public CVE identifier (`CVE-YYYY-NNNN+`).
#[must_use]
pub fn is_valid_public_cve_id(s: &str) -> bool {
    let Some(rest) = s.strip_prefix("CVE-") else {
        return false;
    };
    let Some((year, seq)) = rest.split_once('-') else {
        return false;
    };
    year.len() == 4
        && year.bytes().all(|b| b.is_ascii_digit())
        && seq.len() >= 4
        && seq.bytes().all(|b| b.is_ascii_digit())
}

/// Sanitizes an archive entry path inside a `.bee` tar capsule, forbidding absolute paths,
/// backslashes, traversal (`..`), NUL bytes, or empty paths.
pub fn sanitize_bee_entry_path(raw: &str) -> Result<String, ProtocolError> {
    let trimmed = raw.strip_prefix("./").unwrap_or(raw);
    if trimmed.is_empty()
        || trimmed.starts_with('/')
        || trimmed.contains('\\')
        || trimmed.contains('\0')
    {
        return Err(ProtocolError::InvalidBeeArchive(format!(
            "unsafe .bee entry path `{raw}`"
        )));
    }
    let mut parts = Vec::new();
    for seg in trimmed.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(ProtocolError::InvalidBeeArchive(format!(
                "path traversal or empty segment in `{raw}`"
            )));
        }
        parts.push(seg);
    }
    Ok(parts.join("/"))
}

impl BeeShieldManifest {
    /// Strictly enforces all post-disclosure `.bee` guardrails (`wire_contracts_v1.md` §4.6).
    pub fn validate_policy(&self, now_unix_sec: Option<u64>) -> Result<(), ProtocolError> {
        if self.schema != BEE_MANIFEST_SCHEMA_V1 {
            return Err(ProtocolError::SchemaMismatch {
                expected: BEE_MANIFEST_SCHEMA_V1,
                actual: self.schema.clone(),
            });
        }
        if self.shield_id.trim().is_empty() {
            return Err(ProtocolError::BeePolicyViolation(
                "shield_id must be non-empty".to_owned(),
            ));
        }
        if !is_valid_public_cve_id(&self.cve_id) {
            return Err(ProtocolError::BeePolicyViolation(format!(
                "invalid CVE identifier `{}` (must match CVE-YYYY-NNNN+)",
                self.cve_id
            )));
        }
        let parsed_disclosure = parse_iso_date_strict(&self.disclosure_date).ok_or_else(|| {
            ProtocolError::BeePolicyViolation(format!(
                "disclosure_date `{}` is not valid ISO-8601 YYYY-MM-DD",
                self.disclosure_date
            ))
        })?;
        if let Some(now) = now_unix_sec {
            let today = unix_secs_to_utc_date(now).ok_or_else(|| {
                ProtocolError::BeePolicyViolation("invalid now_unix_sec timestamp".to_owned())
            })?;
            if parsed_disclosure > today {
                return Err(ProtocolError::BeePolicyViolation(format!(
                    "disclosure_date `{}` is in the future",
                    self.disclosure_date
                )));
            }
            if now > self.expires_at {
                return Err(ProtocolError::BeePolicyViolation(format!(
                    "shield expired at {}, current time is {now}",
                    self.expires_at
                )));
            }
        }
        if self.ttl_days == 0 || self.ttl_days > BEE_MAX_TTL_DAYS {
            return Err(ProtocolError::BeePolicyViolation(format!(
                "ttl_days={} violates strict bound 1..={BEE_MAX_TTL_DAYS}",
                self.ttl_days
            )));
        }
        if self.expires_at <= self.issued_at {
            return Err(ProtocolError::BeePolicyViolation(format!(
                "expires_at ({}) must exceed issued_at ({})",
                self.expires_at, self.issued_at
            )));
        }
        let lifetime = self.expires_at - self.issued_at;
        if lifetime > BEE_MAX_TTL_SECS {
            return Err(ProtocolError::BeePolicyViolation(format!(
                "lifetime {lifetime}s exceeds hard 14-day ceiling ({BEE_MAX_TTL_SECS}s)"
            )));
        }
        let declared = u64::from(self.ttl_days) * 86_400;
        if lifetime > declared {
            return Err(ProtocolError::BeePolicyViolation(format!(
                "lifetime {lifetime}s exceeds declared ttl_days ({declared}s)"
            )));
        }
        let sp = &self.shadow_gate_policy;
        if !sp.max_benign_divergence_pct.is_finite() || sp.max_benign_divergence_pct != 0.0 {
            return Err(ProtocolError::BeePolicyViolation(format!(
                "max_benign_divergence_pct must equal 0.0, got {}",
                sp.max_benign_divergence_pct
            )));
        }
        if !sp.max_cpu_overhead_pct.is_finite()
            || sp.max_cpu_overhead_pct <= 0.0
            || sp.max_cpu_overhead_pct > BEE_MAX_CPU_OVERHEAD_PCT
        {
            return Err(ProtocolError::BeePolicyViolation(format!(
                "max_cpu_overhead_pct must be in (0.0, {BEE_MAX_CPU_OVERHEAD_PCT}], got {}",
                sp.max_cpu_overhead_pct
            )));
        }
        if sp.watchdog_detach_ms == 0 || sp.watchdog_detach_ms > BEE_MAX_WATCHDOG_DETACH_MS {
            return Err(ProtocolError::BeePolicyViolation(format!(
                "watchdog_detach_ms must be in 1..={BEE_MAX_WATCHDOG_DETACH_MS}, got {}",
                sp.watchdog_detach_ms
            )));
        }
        if !is_valid_blake3_digest(&self.artifact_blake3) {
            return Err(ProtocolError::BeePolicyViolation(format!(
                "artifact_blake3 `{}` is not canonical blake3:<64-hex>",
                self.artifact_blake3
            )));
        }
        if self.target_symbols.is_empty() {
            return Err(ProtocolError::BeePolicyViolation(
                "target_symbols must be non-empty".to_owned(),
            ));
        }
        Ok(())
    }

    /// Validates guardrails and signs this `.bee` manifest in-place.
    pub fn sign(&mut self, signing_key: &SigningKey) -> Result<(), ProtocolError> {
        self.validate_policy(None)?;
        self.sig = sign_domain_jcs(BEE_MANIFEST_DOMAIN_SEP, self, &["sig"], signing_key)?;
        Ok(())
    }

    /// Validates guardrails and strictly verifies the Ed25519 signature.
    pub fn verify(
        &self,
        verifying_key: &VerifyingKey,
        now_unix_sec: Option<u64>,
    ) -> Result<(), ProtocolError> {
        self.validate_policy(now_unix_sec)?;
        verify_domain_jcs(
            BEE_MANIFEST_DOMAIN_SEP,
            self,
            &["sig"],
            &self.sig,
            verifying_key,
        )
    }
}

/// Packages a signed [`BeeShieldManifest`] and artifact bytes into a deterministic `.bee` tar
/// capsule (`application/vnd.bulkhead.bee.v1+tar`) containing strictly `manifest.json` and
/// `manifest.artifact_path`.
pub fn build_bee_archive(
    manifest: &BeeShieldManifest,
    artifact_bytes: &[u8],
) -> Result<Vec<u8>, ProtocolError> {
    manifest.validate_policy(None)?;
    let actual_digest = blake3_digest(artifact_bytes);
    if actual_digest != manifest.artifact_blake3 {
        return Err(ProtocolError::BeePolicyViolation(format!(
            "artifact BLAKE3 `{actual_digest}` does not match manifest `{}`",
            manifest.artifact_blake3
        )));
    }
    let artifact_path = sanitize_bee_entry_path(&manifest.artifact_path)?;
    if artifact_path == "manifest.json" {
        return Err(ProtocolError::InvalidBeeArchive(
            "artifact_path cannot equal `manifest.json`".to_owned(),
        ));
    }
    let manifest_bytes = serde_json::to_vec_pretty(manifest)?;
    let mut out = Vec::new();
    {
        let mut builder = Builder::new(&mut out);

        let mut mh = Header::new_gnu();
        mh.set_size(manifest_bytes.len() as u64);
        mh.set_mode(0o644);
        mh.set_mtime(manifest.issued_at);
        mh.set_uid(0);
        mh.set_gid(0);
        mh.set_cksum();
        builder
            .append_data(&mut mh, "manifest.json", manifest_bytes.as_slice())
            .map_err(|e| {
                ProtocolError::InvalidBeeArchive(format!("tar write manifest.json: {e}"))
            })?;

        let mut ah = Header::new_gnu();
        ah.set_size(artifact_bytes.len() as u64);
        ah.set_mode(0o644);
        ah.set_mtime(manifest.issued_at);
        ah.set_uid(0);
        ah.set_gid(0);
        ah.set_cksum();
        builder
            .append_data(&mut ah, &artifact_path, artifact_bytes)
            .map_err(|e| {
                ProtocolError::InvalidBeeArchive(format!("tar write `{artifact_path}`: {e}"))
            })?;

        builder
            .finish()
            .map_err(|e| ProtocolError::InvalidBeeArchive(format!("tar finish: {e}")))?;
    }
    if out.len() > BEE_MAX_CAPSULE_BYTES {
        return Err(ProtocolError::InvalidBeeArchive(format!(
            "capsule size {} exceeds {BEE_MAX_CAPSULE_BYTES} byte limit",
            out.len()
        )));
    }
    Ok(out)
}

/// Strictly unpacks a `.bee` tar capsule (`application/vnd.bulkhead.bee.v1+tar`), rejecting
/// tar bombs, symlinks, duplicate entries, unexpected unmanifested entries, or digest mismatches.
pub fn extract_bee_archive(tar_bytes: &[u8]) -> Result<ExtractedBeeArchive, ProtocolError> {
    if tar_bytes.len() > BEE_MAX_CAPSULE_BYTES {
        return Err(ProtocolError::InvalidBeeArchive(format!(
            "capsule size {} exceeds {BEE_MAX_CAPSULE_BYTES} byte limit",
            tar_bytes.len()
        )));
    }
    let mut archive = Archive::new(tar_bytes);
    let entries = archive
        .entries()
        .map_err(|e| ProtocolError::InvalidBeeArchive(format!("tar read error: {e}")))?;

    let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut total_unpacked: usize = 0;

    for entry_res in entries {
        let mut entry = entry_res
            .map_err(|e| ProtocolError::InvalidBeeArchive(format!("tar entry error: {e}")))?;
        if entry.header().entry_type() != EntryType::Regular {
            return Err(ProtocolError::InvalidBeeArchive(
                "non-regular file entry forbidden in .bee archive".to_owned(),
            ));
        }
        let raw_path = entry
            .path()
            .map_err(|e| ProtocolError::InvalidBeeArchive(format!("invalid tar path: {e}")))?
            .to_string_lossy()
            .into_owned();
        let norm_path = sanitize_bee_entry_path(&raw_path)?;
        let declared_size = entry.header().size().unwrap_or(u64::MAX);
        if declared_size > BEE_MAX_CAPSULE_BYTES as u64 {
            return Err(ProtocolError::InvalidBeeArchive(format!(
                "entry `{norm_path}` exceeds {BEE_MAX_CAPSULE_BYTES} byte limit"
            )));
        }
        let mut buf = Vec::new();
        let limit = (BEE_MAX_CAPSULE_BYTES.saturating_sub(total_unpacked) + 1) as u64;
        entry
            .by_ref()
            .take(limit)
            .read_to_end(&mut buf)
            .map_err(|e| ProtocolError::InvalidBeeArchive(format!("read `{norm_path}`: {e}")))?;
        total_unpacked = total_unpacked.saturating_add(buf.len());
        if total_unpacked > BEE_MAX_CAPSULE_BYTES {
            return Err(ProtocolError::InvalidBeeArchive(format!(
                "unpacked size exceeds {BEE_MAX_CAPSULE_BYTES} byte limit"
            )));
        }
        if files.insert(norm_path.clone(), buf).is_some() {
            return Err(ProtocolError::InvalidBeeArchive(format!(
                "duplicate entry `{norm_path}` in .bee archive"
            )));
        }
    }

    let manifest_bytes = files.get("manifest.json").ok_or_else(|| {
        ProtocolError::InvalidBeeArchive("missing required `manifest.json`".to_owned())
    })?;
    let manifest: BeeShieldManifest = serde_json::from_slice(manifest_bytes)?;
    let artifact_key = sanitize_bee_entry_path(&manifest.artifact_path)?;
    if artifact_key == "manifest.json" {
        return Err(ProtocolError::InvalidBeeArchive(
            "artifact_path cannot equal `manifest.json`".to_owned(),
        ));
    }
    let artifact_bytes = files.remove(&artifact_key).ok_or_else(|| {
        ProtocolError::InvalidBeeArchive(format!("missing declared artifact `{artifact_key}`"))
    })?;
    for path in files.keys() {
        if path != "manifest.json" {
            return Err(ProtocolError::InvalidBeeArchive(format!(
                "unexpected unmanifested entry `{path}` in .bee archive"
            )));
        }
    }
    let actual_digest = blake3_digest(&artifact_bytes);
    if actual_digest != manifest.artifact_blake3 {
        return Err(ProtocolError::BeePolicyViolation(format!(
            "artifact BLAKE3 `{actual_digest}` does not match manifest `{}`",
            manifest.artifact_blake3
        )));
    }
    Ok(ExtractedBeeArchive {
        manifest,
        artifact_bytes,
    })
}
