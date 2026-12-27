//! `BULKHEAD` EU Cyber Resilience Act (`EU-2024-2847`) `<24h` active-exploitation incident bundle
//! (`EuCraIncidentBundleV1`) wire types and bounded, symlink/traversal-safe `.tar.gz` reproducer
//! parser for seeding `CAISSON` PoV verification suites.

use std::collections::BTreeMap;
use std::io::{Cursor, Read as _, Write as _};

use ed25519_dalek::{SigningKey, VerifyingKey};
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use intentseal_verify::{canonicalize_jcs, canonicalize_jcs_without_keys};
use serde::{Deserialize, Serialize};
use tar::{Archive, Builder, EntryType, Header};

use crate::bee::sanitize_bee_entry_path;
use crate::digest::{sha256_digest, sign_domain_jcs, verify_domain_jcs};
use crate::error::ProtocolError;
use crate::sbm::ObservedEdgeV1;

/// EU Cyber Resilience Act regulation reference (`EU-2024-2847`).
pub const EU_CRA_REGULATION: &str = "EU-2024-2847";

/// Statutory early-warning reporting window in hours for active exploitation under EU CRA.
pub const EU_CRA_EARLY_WARNING_HOURS: u32 = 24;

/// Canonical schema string for signed `<24h` EU CRA incident bundles emitted by `BULKHEAD`.
pub const EU_CRA_INCIDENT_SCHEMA_V1: &str = "bulkhead.eu_cra.incident_bundle/v1";

/// NUL-terminated domain separator for `EuCraIncidentBundleV1` Ed25519 signatures (35 bytes).
pub const EU_CRA_INCIDENT_DOMAIN_SEP: &[u8] = b"bulkhead.eu_cra.incident_bundle/v1\0";

/// Canonical archive entry path of the incident JSON inside a `BULKHEAD` forensic `.tar.gz`.
pub const EU_CRA_ARCHIVE_BUNDLE_PATH: &str = "eu_cra_bundle.json";

/// Canonical archive entry path of the causal subgraph JSON when archived alongside the bundle.
pub const EU_CRA_ARCHIVE_SUBGRAPH_PATH: &str = "causal_subgraph.json";

/// Default maximum compressed and decompressed size (`8 MiB`) accepted by the `.tar.gz` parser.
pub const EU_CRA_MAX_ARCHIVE_BYTES: usize = 8 * 1024 * 1024;

/// Maximum number of tar entries permitted inside an EU CRA `.tar.gz` reproducer bundle.
pub const EU_CRA_MAX_ARCHIVE_ENTRIES: usize = 256;

/// Persistence artifact category captured atomically prior to container reaping by `BULKHEAD`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PersistenceArtifactKind {
    /// OverlayFS Copy-on-Write upperdir diff.
    #[serde(rename = "COW_OVERLAY_DIFF")]
    CowOverlayDiff,
    /// Anonymous in-memory `memfd` image dump.
    #[serde(rename = "MEMFD_DUMP")]
    MemfdDump,
    /// Anonymous `PROT_EXEC` memory region dump.
    #[serde(rename = "PROT_EXEC_DUMP")]
    ProtExecDump,
    /// Cron job / crontab persistence modification.
    #[serde(rename = "CRON_ENTRY")]
    CronEntry,
    /// Systemd unit or drop-in file modification.
    #[serde(rename = "SYSTEMD_UNIT")]
    SystemdUnit,
    /// `/etc/ld.so.preload` dynamic linker hijack entry.
    #[serde(rename = "LD_SO_PRELOAD")]
    LdSoPreload,
    /// SSH `authorized_keys` modification.
    #[serde(rename = "SSH_AUTHORIZED_KEYS")]
    SshAuthorizedKeys,
    /// Unauthorized loaded eBPF program or link inventory record.
    #[serde(rename = "LOADED_BPF_PROG")]
    LoadedBpfProg,
}

/// Cryptographically hashed pre-prune persistence evidence item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistenceArtifactRecord {
    /// Kind of persistence surface captured.
    pub kind: PersistenceArtifactKind,
    /// Host path, overlayfs relative path, or kernel object identifier.
    pub path_or_id: String,
    /// Canonical `"sha256:<64-lowercase-hex>"` digest of the captured bytes.
    pub sha256: String,
    /// Captured byte size.
    pub size_bytes: u64,
    /// Capture timestamp in Unix milliseconds.
    pub captured_at_ms: u64,
}

/// Node inside a compressed `BULKHEAD` OCSF [`CausalSubgraph`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CausalSubgraphNode {
    /// Stable node identifier within this subgraph.
    pub node_id: u32,
    /// Node category (`PROCESS`, `SOCKET`, `FILE`, `MEMFD`, `BPF_PROG`, `CANARY`, `SINK`).
    pub kind: String,
    /// Human-readable label (executable path, URI, or kernel object descriptor).
    pub label: String,
    /// Container/pod cgroup v2 identifier.
    pub cgroup_id: u64,
    /// Associated lineage epoch (`16-char lowercase hex`).
    pub epoch_prefix: String,
    /// Effective confidentiality taint mask.
    pub taint_c: u32,
    /// Effective integrity taint mask.
    pub taint_i: u16,
    /// True if this node is pinned as an untrusted/causal ancestor root.
    pub pinned_ancestor: bool,
    /// True if this node belongs to a declared multi-tenant shared daemon.
    pub is_shared_daemon: bool,
    /// True if this node is a protected high-value sink.
    pub is_protected_sink: bool,
}

/// Aggregated directed edge inside a compressed `BULKHEAD` OCSF [`CausalSubgraph`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CausalSubgraphEdge {
    /// Source node ID in [`CausalSubgraph::nodes`].
    pub src_node_id: u32,
    /// Destination node ID in [`CausalSubgraph::nodes`].
    pub dst_node_id: u32,
    /// Canonical operation label (`FORK`, `EXEC`, `OPEN`, `MMAP_X`, `MEMFD`, `CONNECT`, `TLS`, `BPF`, `CANARY`).
    pub op: String,
    /// Number of raw kernel events collapsed into this causal edge.
    pub count: u64,
    /// Confidentiality taint bitmask joined across collapsed events.
    pub taint_c: u32,
    /// Integrity taint bitmask joined across collapsed events.
    pub taint_i: u16,
    /// First-seen Unix timestamp (ms) in this aggregation window.
    pub first_seen_ms: u64,
    /// Last-seen Unix timestamp (ms) in this aggregation window.
    pub last_seen_ms: u64,
    /// Whether this edge matched `BuildTrustBundle/v1` baseline.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matches_baseline: Option<bool>,
    /// True if this edge was ancestor-pinned and immune to backpressure throttling.
    pub ancestor_pinned: bool,
}

/// Distilled OCSF causal subgraph embedded in `BULKHEAD`'s [`EuCraIncidentBundleV1`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CausalSubgraph {
    /// Unique UUIDv7 identifier for this subgraph export.
    pub subgraph_id: String,
    /// SPIFFE ID of the reporting `BULKHEAD` node.
    pub node_spiffe_id: String,
    /// Window start timestamp in Unix milliseconds.
    pub window_start_ms: u64,
    /// Window end timestamp in Unix milliseconds.
    pub window_end_ms: u64,
    /// Causal root PIDs preserved via ancestor-pinning.
    #[serde(default)]
    pub root_pids: Vec<u64>,
    /// Distinct 16-char lowercase hex `epoch_prefix` values represented.
    #[serde(default)]
    pub lineage_epochs: Vec<String>,
    /// Deduplicated nodes in the causal subgraph.
    #[serde(default)]
    pub nodes: Vec<CausalSubgraphNode>,
    /// Deduplicated aggregated edges in the causal subgraph.
    #[serde(default)]
    pub edges: Vec<CausalSubgraphEdge>,
    /// Total raw kernel events ingested during this window.
    pub raw_events_ingested: u64,
    /// Total compressed causal edges emitted in `edges`.
    pub compressed_edges_emitted: u64,
    /// Compression ratio in `[0.0, 1.0]`.
    pub compression_ratio: f64,
    /// Count of ancestor-pinned edges/nodes preserved unconditionally.
    pub ancestor_pinned_count: u64,
    /// Optional Ed25519 signature over `b"ocsf.causal_subgraph/v1\0" || JCS(without "sig")`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sig: Option<String>,
}

impl CausalSubgraph {
    /// Computes canonical `"sha256:<64-lowercase-hex>"` over RFC 8785 JCS of this subgraph.
    pub fn sha256_digest(&self) -> Result<String, ProtocolError> {
        let jcs = canonicalize_jcs(self)?;
        Ok(sha256_digest(jcs.as_bytes()))
    }
}

/// OCSF v1.3.0 `SecurityFinding` record embedded in `BULKHEAD`'s [`EuCraIncidentBundleV1`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OcsfSecurityFinding {
    /// Schema string (`"ocsf.bulkhead.security_finding/v1"`).
    pub schema: String,
    /// OCSF schema version (`"1.3.0"`).
    pub ocsf_version: String,
    /// OCSF class UID (`2001` Security Finding or `2004` Detection Finding).
    pub class_uid: u32,
    /// OCSF category UID (`2` = Findings).
    pub category_uid: u32,
    /// OCSF activity ID (`1` = Create, `2` = Update, `3` = Close).
    pub activity_id: u32,
    /// OCSF severity level (`0..=6`).
    pub severity_id: u8,
    /// OCSF finding status (`1..=4`).
    pub status_id: u32,
    /// Event detection timestamp in Unix milliseconds.
    pub time_ms: u64,
    /// Globally unique finding identifier (UUIDv7).
    pub finding_uid: String,
    /// Short finding title.
    pub title: String,
    /// Detailed deterministic finding message.
    pub message: String,
    /// SPIFFE ID of the reporting `BULKHEAD` node.
    pub node_spiffe_id: String,
    /// 32-char lowercase hex OpenTelemetry `trace_id`.
    pub trace_id: String,
    /// Optional 32-char lowercase hex `X-Caplock-Lineage`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lineage_hex: Option<String>,
    /// Joined confidentiality taint bitmask.
    pub taint_c: u32,
    /// Joined integrity taint lattice bitmask.
    pub taint_i: u16,
    /// Optional machine-readable trigger reason (`AIRLOCK_MINCUT`, `JIT_LLM_EXEC`, etc.).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trigger_reason: Option<String>,
    /// Optional embedded compressed [`CausalSubgraph`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub causal_subgraph: Option<CausalSubgraph>,
    /// Deterministic map of evidence artifact names to cryptographic digests.
    #[serde(default)]
    pub evidence_digests: BTreeMap<String, String>,
    /// Optional deterministic remediation action taken.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remediation: Option<String>,
}

/// Signed `<24h` EU Cyber Resilience Act (`EU-2024-2847`) active-exploitation incident bundle
/// produced by `BULKHEAD` (`bulkhead.eu_cra.incident_bundle/v1`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EuCraIncidentBundleV1 {
    /// Must equal [`EU_CRA_INCIDENT_SCHEMA_V1`].
    pub schema: String,
    /// Regulation identifier (must equal [`EU_CRA_REGULATION`]).
    pub regulation: String,
    /// Globally unique bundle identifier (UUIDv7).
    pub bundle_id: String,
    /// Statutory early-warning deadline in hours (must equal [`EU_CRA_EARLY_WARNING_HOURS`]).
    pub early_warning_deadline_hours: u32,
    /// Initial active-exploitation detection timestamp (Unix ms).
    pub detected_at_ms: u64,
    /// Bundle generation timestamp (Unix ms).
    pub generated_at_ms: u64,
    /// True iff `generated_at_ms >= detected_at_ms` and elapsed time `<= 24 hours`.
    pub within_24h_sla: bool,
    /// SPIFFE ID of the reporting `BULKHEAD` node.
    pub node_spiffe_id: String,
    /// Optional `BuildTrustBundle/v1` digest of the affected workload.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build_trust_bundle_digest: Option<String>,
    /// ELF `NT_GNU_BUILD_ID` values of affected binaries in memory.
    #[serde(default)]
    pub affected_elf_build_ids: Vec<String>,
    /// Optional correlated `Airlock` causal min-cut UUIDv7.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub causal_cut_id: Option<String>,
    /// Primary OCSF v1.3.0 security finding.
    pub security_finding: OcsfSecurityFinding,
    /// Compressed ancestor-pinned causal subgraph.
    pub causal_subgraph: CausalSubgraph,
    /// Pre-prune persistence artifacts.
    #[serde(default)]
    pub persistence_artifacts: Vec<PersistenceArtifactRecord>,
    /// Correlated `ObservedEdgeV1` entries for `IRONFORGE` feedback loop.
    #[serde(default)]
    pub observed_edges: Vec<ObservedEdgeV1>,
    /// Optional link/path to sanitized reproducer artifact.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reproducer_ref: Option<String>,
    /// Canonical `"sha256:<64-hex>"` digest of the bundle payload excluding `bundle_sha256` and `sig`.
    pub bundle_sha256: String,
    /// `"ed25519:base64url:<86-char-unpadded>"` over `b"bulkhead.eu_cra.incident_bundle/v1\0" || JCS(without "sig")`.
    pub sig: String,
}

impl EuCraIncidentBundleV1 {
    /// Maximum elapsed milliseconds permitted for the statutory EU CRA `<24h` early-warning SLA.
    pub const MAX_24H_SLA_MS: u64 = (EU_CRA_EARLY_WARNING_HOURS as u64) * 3_600 * 1_000;

    /// Computes whether `(generated_at_ms - detected_at_ms) <= 24 hours` with zero underflow.
    #[must_use]
    pub const fn compute_within_24h_sla(detected_at_ms: u64, generated_at_ms: u64) -> bool {
        generated_at_ms >= detected_at_ms
            && (generated_at_ms - detected_at_ms) <= Self::MAX_24H_SLA_MS
    }

    /// Validates schema, regulation, statutory SLA flag consistency, and `bundle_sha256` JCS
    /// commitment (without checking the Ed25519 signature).
    pub fn validate_structure(&self) -> Result<(), ProtocolError> {
        if self.schema != EU_CRA_INCIDENT_SCHEMA_V1 {
            return Err(ProtocolError::SchemaMismatch {
                expected: EU_CRA_INCIDENT_SCHEMA_V1,
                actual: self.schema.clone(),
            });
        }
        if self.regulation != EU_CRA_REGULATION {
            return Err(ProtocolError::InvalidContract(format!(
                "EU CRA regulation mismatch: expected `{EU_CRA_REGULATION}`, got `{}`",
                self.regulation
            )));
        }
        if self.early_warning_deadline_hours != EU_CRA_EARLY_WARNING_HOURS {
            return Err(ProtocolError::InvalidContract(format!(
                "EU CRA early_warning_deadline_hours must be {EU_CRA_EARLY_WARNING_HOURS}, got {}",
                self.early_warning_deadline_hours
            )));
        }
        let expected_sla = Self::compute_within_24h_sla(self.detected_at_ms, self.generated_at_ms);
        if self.within_24h_sla != expected_sla {
            return Err(ProtocolError::InvalidContract(
                "EU CRA within_24h_sla flag disagrees with detected_at_ms/generated_at_ms"
                    .to_owned(),
            ));
        }
        let body_jcs = canonicalize_jcs_without_keys(self, &["bundle_sha256", "sig"])?;
        let expected_sha = sha256_digest(body_jcs.as_bytes());
        if self.bundle_sha256 != expected_sha {
            return Err(ProtocolError::InvalidDigestFormat {
                field: "bundle_sha256",
                value: self.bundle_sha256.clone(),
            });
        }
        Ok(())
    }

    /// Recomputes `within_24h_sla`, `bundle_sha256`, and signs this incident bundle in-place.
    pub fn seal_and_sign(&mut self, signing_key: &SigningKey) -> Result<(), ProtocolError> {
        self.schema = EU_CRA_INCIDENT_SCHEMA_V1.to_owned();
        self.regulation = EU_CRA_REGULATION.to_owned();
        self.early_warning_deadline_hours = EU_CRA_EARLY_WARNING_HOURS;
        self.within_24h_sla =
            Self::compute_within_24h_sla(self.detected_at_ms, self.generated_at_ms);

        let body_jcs = canonicalize_jcs_without_keys(self, &["bundle_sha256", "sig"])?;
        self.bundle_sha256 = sha256_digest(body_jcs.as_bytes());
        self.sig = sign_domain_jcs(EU_CRA_INCIDENT_DOMAIN_SEP, self, &["sig"], signing_key)?;
        Ok(())
    }

    /// Validates structure, `bundle_sha256`, and strictly verifies the Ed25519 signature.
    pub fn verify(&self, verifying_key: &VerifyingKey) -> Result<(), ProtocolError> {
        self.validate_structure()?;
        verify_domain_jcs(
            EU_CRA_INCIDENT_DOMAIN_SEP,
            self,
            &["sig"],
            &self.sig,
            verifying_key,
        )
    }
}

/// Extracted contents of a `BULKHEAD` EU CRA `.tar.gz` reproducer bundle.
#[derive(Debug, Clone, PartialEq)]
pub struct ParsedEuCraIncidentArchive {
    /// Parsed and structurally validated `eu_cra_bundle.json`.
    pub incident_bundle: EuCraIncidentBundleV1,
    /// Extracted reproducer payload entries (`reproducer*`, `reproducers/*`, `artifacts/*`, or
    /// relative `reproducer_ref`).
    pub reproducer_entries: BTreeMap<String, Vec<u8>>,
    /// All sanitized regular-file entries from the archive.
    pub entries: BTreeMap<String, Vec<u8>>,
    /// `true` iff `incident_bundle.sig` passed strict Ed25519 verification against a caller key.
    pub signature_verified: bool,
}

/// Parses a `BULKHEAD` EU CRA `.tar.gz` reproducer bundle using the default `8 MiB` ceiling.
///
/// Enforces bounded gzip decompression (anti-gzip-bomb), entry count limits, symlink/device/FIFO
/// refusal, path-traversal sanitization, duplicate-entry rejection, structural/digest checks,
/// optional `causal_subgraph.json` parity, and optional strict Ed25519 signature verification.
pub fn parse_eu_cra_incident_tar_gz(
    tar_gz_bytes: &[u8],
    verifying_key: Option<&VerifyingKey>,
) -> Result<ParsedEuCraIncidentArchive, ProtocolError> {
    parse_eu_cra_incident_tar_gz_with_limit(tar_gz_bytes, verifying_key, EU_CRA_MAX_ARCHIVE_BYTES)
}

/// Parses a `BULKHEAD` EU CRA `.tar.gz` reproducer bundle with an explicit decompressed byte limit.
pub fn parse_eu_cra_incident_tar_gz_with_limit(
    tar_gz_bytes: &[u8],
    verifying_key: Option<&VerifyingKey>,
    max_decompressed_bytes: usize,
) -> Result<ParsedEuCraIncidentArchive, ProtocolError> {
    if max_decompressed_bytes == 0 {
        return Err(ProtocolError::InvalidContract(
            "max_decompressed_bytes must be >= 1".to_owned(),
        ));
    }
    if tar_gz_bytes.len() > max_decompressed_bytes {
        return Err(ProtocolError::InvalidContract(format!(
            "EU CRA .tar.gz input size {} exceeds limit {max_decompressed_bytes}",
            tar_gz_bytes.len()
        )));
    }

    let gz = GzDecoder::new(Cursor::new(tar_gz_bytes));
    let mut tar_bytes = Vec::new();
    let limit_plus_one = (max_decompressed_bytes as u64).saturating_add(1);
    gz.take(limit_plus_one)
        .read_to_end(&mut tar_bytes)
        .map_err(|e| ProtocolError::InvalidContract(format!("invalid EU CRA gzip stream: {e}")))?;
    if tar_bytes.len() > max_decompressed_bytes {
        return Err(ProtocolError::InvalidContract(format!(
            "EU CRA decompressed tar size exceeds limit {max_decompressed_bytes}"
        )));
    }

    let mut archive = Archive::new(Cursor::new(tar_bytes));
    let raw_entries = archive
        .entries()
        .map_err(|e| ProtocolError::InvalidContract(format!("invalid EU CRA tar archive: {e}")))?;

    let mut entries: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut entry_count: usize = 0;
    let mut total_payload: usize = 0;

    for entry_res in raw_entries {
        entry_count = entry_count.saturating_add(1);
        if entry_count > EU_CRA_MAX_ARCHIVE_ENTRIES {
            return Err(ProtocolError::InvalidContract(format!(
                "EU CRA archive entry count exceeds hard limit {EU_CRA_MAX_ARCHIVE_ENTRIES}"
            )));
        }
        let mut entry = entry_res.map_err(|e| {
            ProtocolError::InvalidContract(format!("malformed EU CRA tar entry: {e}"))
        })?;
        let entry_type = entry.header().entry_type();
        let raw_path = entry
            .path()
            .map_err(|e| ProtocolError::InvalidContract(format!("invalid EU CRA entry path: {e}")))?
            .to_str()
            .ok_or_else(|| {
                ProtocolError::InvalidContract("non-UTF-8 path in EU CRA tar archive".to_owned())
            })?
            .to_owned();

        if entry_type == EntryType::Directory {
            let trimmed = raw_path.strip_suffix('/').unwrap_or(&raw_path);
            if !trimmed.is_empty() && trimmed != "." {
                let _ = sanitize_bee_entry_path(trimmed)?;
            }
            continue;
        }
        if entry_type != EntryType::Regular {
            return Err(ProtocolError::InvalidContract(format!(
                "forbidden non-regular tar entry `{raw_path}` ({entry_type:?}) in EU CRA bundle"
            )));
        }

        let norm_path = sanitize_bee_entry_path(&raw_path)?;
        let declared_size = entry.header().size().unwrap_or(u64::MAX);
        if declared_size > max_decompressed_bytes as u64 {
            return Err(ProtocolError::InvalidContract(format!(
                "EU CRA entry `{norm_path}` declared size {declared_size} exceeds limit {max_decompressed_bytes}"
            )));
        }

        let rem = max_decompressed_bytes.saturating_sub(total_payload);
        let mut content = Vec::new();
        entry
            .by_ref()
            .take((rem as u64).saturating_add(1))
            .read_to_end(&mut content)
            .map_err(|e| {
                ProtocolError::InvalidContract(format!(
                    "failed reading EU CRA entry `{norm_path}`: {e}"
                ))
            })?;
        total_payload = total_payload.saturating_add(content.len());
        if total_payload > max_decompressed_bytes {
            return Err(ProtocolError::InvalidContract(format!(
                "EU CRA unpacked payload size exceeds limit {max_decompressed_bytes}"
            )));
        }
        if entries.insert(norm_path.clone(), content).is_some() {
            return Err(ProtocolError::InvalidContract(format!(
                "duplicate entry `{norm_path}` in EU CRA bundle"
            )));
        }
    }

    let bundle_bytes = entries.get(EU_CRA_ARCHIVE_BUNDLE_PATH).ok_or_else(|| {
        ProtocolError::InvalidContract(format!(
            "missing required `{EU_CRA_ARCHIVE_BUNDLE_PATH}` in EU CRA archive"
        ))
    })?;
    let incident_bundle: EuCraIncidentBundleV1 = serde_json::from_slice(bundle_bytes)?;
    let signature_verified = match verifying_key {
        Some(vk) => {
            incident_bundle.verify(vk)?;
            true
        }
        None => {
            incident_bundle.validate_structure()?;
            false
        }
    };

    if let Some(subgraph_bytes) = entries.get(EU_CRA_ARCHIVE_SUBGRAPH_PATH) {
        let archived_sg: CausalSubgraph = serde_json::from_slice(subgraph_bytes)?;
        let archived_sha = archived_sg.sha256_digest()?;
        let embedded_sha = incident_bundle.causal_subgraph.sha256_digest()?;
        if archived_sha != embedded_sha {
            return Err(ProtocolError::InvalidContract(format!(
                "`{EU_CRA_ARCHIVE_SUBGRAPH_PATH}` digest `{archived_sha}` diverges from embedded causal_subgraph `{embedded_sha}`"
            )));
        }
    }

    let normalized_repro_ref = incident_bundle
        .reproducer_ref
        .as_deref()
        .and_then(|r| sanitize_bee_entry_path(r).ok());

    let mut reproducer_entries = BTreeMap::new();
    for (path, bytes) in &entries {
        let is_repro = path == "reproducer"
            || path.starts_with("reproducer.")
            || path.starts_with("reproducers/")
            || path.starts_with("artifacts/")
            || normalized_repro_ref.as_deref() == Some(path.as_str());
        if is_repro {
            reproducer_entries.insert(path.clone(), bytes.clone());
        }
    }

    Ok(ParsedEuCraIncidentArchive {
        incident_bundle,
        reproducer_entries,
        entries,
        signature_verified,
    })
}

/// Deterministically builds a bounded `.tar.gz` archive containing `eu_cra_bundle.json` and any
/// sanitized extra reproducer/forensic entries.
pub fn build_eu_cra_incident_tar_gz(
    bundle: &EuCraIncidentBundleV1,
    extra_entries: &BTreeMap<String, Vec<u8>>,
) -> Result<Vec<u8>, ProtocolError> {
    bundle.validate_structure()?;
    let bundle_json = serde_json::to_vec_pretty(bundle)?;
    let mtime = bundle.generated_at_ms / 1_000;

    let mut tar_out = Vec::new();
    {
        let mut builder = Builder::new(&mut tar_out);

        let mut bh = Header::new_gnu();
        bh.set_size(bundle_json.len() as u64);
        bh.set_mode(0o644);
        bh.set_mtime(mtime);
        bh.set_uid(0);
        bh.set_gid(0);
        bh.set_cksum();
        builder
            .append_data(&mut bh, EU_CRA_ARCHIVE_BUNDLE_PATH, bundle_json.as_slice())
            .map_err(|e| {
                ProtocolError::InvalidContract(format!(
                    "tar write {EU_CRA_ARCHIVE_BUNDLE_PATH}: {e}"
                ))
            })?;

        for (raw_path, data) in extra_entries {
            let clean = sanitize_bee_entry_path(raw_path)?;
            if clean == EU_CRA_ARCHIVE_BUNDLE_PATH {
                return Err(ProtocolError::InvalidContract(format!(
                    "extra_entries cannot overwrite `{EU_CRA_ARCHIVE_BUNDLE_PATH}`"
                )));
            }
            let mut eh = Header::new_gnu();
            eh.set_size(data.len() as u64);
            eh.set_mode(0o644);
            eh.set_mtime(mtime);
            eh.set_uid(0);
            eh.set_gid(0);
            eh.set_cksum();
            builder
                .append_data(&mut eh, &clean, data.as_slice())
                .map_err(|e| ProtocolError::InvalidContract(format!("tar write `{clean}`: {e}")))?;
        }

        builder
            .finish()
            .map_err(|e| ProtocolError::InvalidContract(format!("tar finish: {e}")))?;
    }

    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder
        .write_all(&tar_out)
        .map_err(|e| ProtocolError::InvalidContract(format!("gzip write: {e}")))?;
    encoder
        .finish()
        .map_err(|e| ProtocolError::InvalidContract(format!("gzip finish: {e}")))
}
