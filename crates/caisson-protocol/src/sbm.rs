//! Security-Boundary Manifest (`SBM/v1`), OCSF `ObservedEdge` (`ocsf.bulkhead.observed_edge/v1`),
//! and `ContainmentTrigger/v1` wire contracts shared with `IRONFORGE`, `CAPLOCK`, and `BULKHEAD`.

use ed25519_dalek::{SigningKey, VerifyingKey};
use intentseal_verify::canonicalize_jcs;
use serde::{Deserialize, Serialize};

use crate::digest::{blake3_digest, is_valid_lowercase_hex, sign_domain_jcs, verify_domain_jcs};
use crate::error::ProtocolError;

/// Canonical schema identifier for `SBM/v1` (Security-Boundary Manifest).
pub const SBM_SCHEMA_V1: &str = "ironforge.sbm/v1";

/// Canonical `SBM/v1` barrier kind for CAISSON LangSec `.bee` boundary guards (aligned with `IRONFORGE v0.4.0`).
pub const SBM_BARRIER_CAISSON_LANGSEC_GUARD: &str = "CAISSON_LANGSEC_GUARD";

/// Canonical `SBM/v1` barrier kind for CAISSON `CAPLOCK` C7 declassifiers (aligned with `IRONFORGE v0.4.0`).
pub const SBM_BARRIER_CAISSON_C7_DECLASSIFIER: &str = "CAISSON_C7_DECLASSIFIER";

/// Canonical schema identifier for `BULKHEAD` -> `IRONFORGE` OCSF `ObservedEdge` telemetry.
pub const OCSF_OBSERVED_EDGE_SCHEMA_V1: &str = "ocsf.bulkhead.observed_edge/v1";

/// Canonical OCSF specification version (`"1.3.0"`).
pub const OCSF_VERSION_V1_3_0: &str = "1.3.0";

/// Canonical schema identifier for `ContainmentTrigger/v1` (`CAPLOCK` -> `BULKHEAD`).
pub const CONTAINMENT_TRIGGER_SCHEMA_V1: &str = "containment_trigger/v1";

/// NUL-terminated domain separator for `ContainmentTrigger/v1` (23 bytes).
pub const CONTAINMENT_TRIGGER_DOMAIN_SEP: &[u8] = b"containment_trigger/v1\0";

/// Provenance source of a flow edge inside `SBM/v1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FlowSourceKind {
    /// Statically extracted from source AST or LangSec guard compiler (`caisson-guard`).
    #[serde(rename = "static")]
    Static,
    /// Empirically stitched from `BULKHEAD` OCSF `ObservedEdge` runtime telemetry.
    #[serde(rename = "otel_runtime")]
    OtelRuntime,
}

/// Privilege tier of a security-boundary sink in `SBM/v1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SinkTier {
    /// Cloud IAM, RBAC, or identity privilege-escalation sink.
    #[serde(rename = "TIER0_IAM")]
    Tier0Iam,
    /// Secret store, KMS, vault, or signing key sink.
    #[serde(rename = "TIER0_SECRET")]
    Tier0Secret,
    /// Arbitrary command, shell, container, or `memfd` execution sink.
    #[serde(rename = "TIER0_EXEC")]
    Tier0Exec,
    /// Financial ledger, refund, payout, or billing mutation sink.
    #[serde(rename = "TIER0_BILLING")]
    Tier0Billing,
    /// Non-Tier-0 standard sink.
    #[serde(rename = "TIER1_STANDARD")]
    Tier1Standard,
}

/// Entrypoint relation: `entry(id, trust_zone, route, file)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SbmEntry {
    /// Unique entrypoint identifier.
    pub id: String,
    /// Trust zone (e.g., `"EXTERNAL_OR_MCP"`).
    pub trust_zone: String,
    /// Route, RPC method, or wire framing entrypoint.
    pub route: String,
    /// Repository-relative source file path.
    pub file: String,
}

/// Security barrier relation: `barrier(id, kind, ast_digest, policy_digest)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SbmBarrier {
    /// Unique barrier identifier (e.g., `"barrier::caisson::tls_clienthello"`).
    pub id: String,
    /// Barrier kind (e.g., `"LANGSEC_BEE_SHIELD"`, `"CAPLOCK_C7_DECLASSIFIER"`).
    pub kind: String,
    /// `"blake3:<64-hex>"` content-addressed digest of the normalized guard AST/IR.
    pub ast_digest: String,
    /// `"blake3:<64-hex>"` digest of the compiled Wasm module or finite output schema.
    pub policy_digest: String,
}

/// Security sink relation: `sink(id, tier, resource, iac_arn)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SbmSink {
    /// Unique sink identifier.
    pub id: String,
    /// Sink privilege tier.
    pub tier: SinkTier,
    /// Resource URI or downstream service target.
    pub resource: String,
    /// Associated IaC ARN or empty string.
    pub iac_arn: String,
}

/// Guarded flow relation: `flows_guarded(entry_id, barrier_id, sink_id, source_kind)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SbmGuardedFlow {
    /// Source entrypoint identifier.
    pub entry_id: String,
    /// Interposed LangSec barrier identifier.
    pub barrier_id: String,
    /// Destination sink identifier.
    pub sink_id: String,
    /// Extraction provenance.
    pub source_kind: FlowSourceKind,
}

/// Unguarded flow relation: `flows_unguarded(entry_id, sink_id, source_kind)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SbmUnguardedFlow {
    /// Source entrypoint identifier.
    pub entry_id: String,
    /// Destination sink identifier.
    pub sink_id: String,
    /// Extraction provenance.
    pub source_kind: FlowSourceKind,
}

/// Complete `SBM/v1` Security-Boundary Manifest emitted by CAISSON into `IRONFORGE`'s ledger.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SbmManifestV1 {
    /// Must equal [`SBM_SCHEMA_V1`] (`"ironforge.sbm/v1"`).
    pub schema: String,
    /// Git commit SHA or spec revision represented by this manifest.
    pub commit_sha: String,
    /// Discovered trust-zone entrypoints.
    #[serde(default)]
    pub entries: Vec<SbmEntry>,
    /// Content-addressed LangSec security barriers.
    #[serde(default)]
    pub barriers: Vec<SbmBarrier>,
    /// Protected downstream sinks.
    #[serde(default)]
    pub sinks: Vec<SbmSink>,
    /// Barrier-protected entry-to-sink flows.
    #[serde(default)]
    pub guarded_flows: Vec<SbmGuardedFlow>,
    /// Direct unguarded entry-to-sink flows.
    #[serde(default)]
    pub unguarded_flows: Vec<SbmUnguardedFlow>,
}

impl SbmManifestV1 {
    /// Creates an empty `SBM/v1` manifest for `commit_sha`.
    #[must_use]
    pub fn new(commit_sha: impl Into<String>) -> Self {
        Self {
            schema: SBM_SCHEMA_V1.to_owned(),
            commit_sha: commit_sha.into(),
            entries: Vec::new(),
            barriers: Vec::new(),
            sinks: Vec::new(),
            guarded_flows: Vec::new(),
            unguarded_flows: Vec::new(),
        }
    }

    /// Serializes this manifest to canonical RFC 8785 JCS JSON.
    pub fn to_canonical_jcs(&self) -> Result<String, ProtocolError> {
        Ok(canonicalize_jcs(self)?)
    }

    /// Computes `"blake3:<64-hex>"` over the canonical JCS bytes of this manifest.
    pub fn compute_digest(&self) -> Result<String, ProtocolError> {
        Ok(blake3_digest(self.to_canonical_jcs()?.as_bytes()))
    }
}

/// Exact sink classification emitted inside `BULKHEAD` OCSF `ObservedEdge` records.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ObservedSinkKind {
    /// Outbound or inbound TLS-encrypted network stream.
    #[serde(rename = "NETWORK_TLS")]
    NetworkTls,
    /// Plain TCP network socket.
    #[serde(rename = "NETWORK_TCP")]
    NetworkTcp,
    /// Sensitive file read access.
    #[serde(rename = "FILE_READ")]
    FileRead,
    /// Sensitive file write mutation.
    #[serde(rename = "FILE_WRITE")]
    FileWrite,
    /// Local IPC pipe or Unix domain socket edge.
    #[serde(rename = "IPC_PIPE")]
    IpcPipe,
    /// Anonymous `memfd` execution.
    #[serde(rename = "MEMFD_EXEC")]
    MemfdExec,
    /// Cloud control-plane API invocation.
    #[serde(rename = "CLOUD_API")]
    CloudApi,
    /// Asynchronous message bus edge.
    #[serde(rename = "ASYNC_BUS")]
    AsyncBus,
}

/// OCSF `ObservedEdge` JSON schema (`ocsf.bulkhead.observed_edge/v1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservedEdgeV1 {
    /// Must equal [`OCSF_OBSERVED_EDGE_SCHEMA_V1`].
    pub schema: String,
    /// OCSF schema version (`"1.3.0"`).
    pub ocsf_version: String,
    /// OCSF event class UID.
    pub class_uid: u32,
    /// 32-character lowercase hex OpenTelemetry `trace_id`.
    pub trace_id: String,
    /// Observation timestamp in Unix milliseconds.
    pub observed_at_ms: u64,
    /// SPIFFE workload identity of the reporting `BULKHEAD` node.
    pub node_spiffe_id: String,
    /// Source process path.
    pub source_proc: String,
    /// Optional GNU ELF build ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_elf_build_id: Option<String>,
    /// Optional route or entrypoint hint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_entry_hint: Option<String>,
    /// Observed destination sink URI.
    pub sink_uri: String,
    /// Classification of the observed sink.
    pub sink_kind: ObservedSinkKind,
    /// Optional 32-char lowercase hex `X-Caplock-Lineage` tag.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lineage_hex: Option<String>,
    /// 32-bit `FIDES` confidentiality compartment bitmask.
    pub taint_c: u32,
    /// 16-bit `FIDES` integrity lattice bitmask.
    pub taint_i: u16,
    /// Aggregated edge count (`>= 1`).
    pub count: u64,
    /// First observation timestamp in Unix milliseconds.
    pub first_seen_ms: u64,
    /// Most recent observation timestamp in Unix milliseconds.
    pub last_seen_ms: u64,
    /// Whether this runtime edge matched the `BuildTrustBundle/v1` baseline.
    pub matches_bundle_baseline: bool,
    /// Optional reproducer reference.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reproducer_ref: Option<String>,
}

impl ObservedEdgeV1 {
    /// Validates `ObservedEdgeV1` formatting and timestamp invariants.
    pub fn validate(&self) -> Result<(), ProtocolError> {
        if self.schema != OCSF_OBSERVED_EDGE_SCHEMA_V1 {
            return Err(ProtocolError::SchemaMismatch {
                expected: OCSF_OBSERVED_EDGE_SCHEMA_V1,
                actual: self.schema.clone(),
            });
        }
        if !is_valid_lowercase_hex(&self.trace_id, 32) {
            return Err(ProtocolError::InvalidHexField {
                field: "trace_id",
                expected_len: 32,
                actual: self.trace_id.clone(),
            });
        }
        if let Some(ref lineage) = self.lineage_hex {
            if !is_valid_lowercase_hex(lineage, 32) {
                return Err(ProtocolError::InvalidHexField {
                    field: "lineage_hex",
                    expected_len: 32,
                    actual: lineage.clone(),
                });
            }
        }
        if self.count == 0 || self.last_seen_ms < self.first_seen_ms {
            return Err(ProtocolError::InvalidObservedEdge(
                "count must be >= 1 and last_seen_ms >= first_seen_ms",
            ));
        }
        Ok(())
    }
}

/// Trigger reason emitted inside `ContainmentTrigger/v1` (`CAPLOCK` -> `BULKHEAD`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ContainmentTriggerReason {
    /// Canary tripwire triggered.
    #[serde(rename = "CHEAT_CANARY_HIT")]
    CheatCanaryHit,
    /// Execution-bound data permit substitution detected.
    #[serde(rename = "EBDP_SUBSTITUTION")]
    EbdpSubstitution,
    /// Pinned MCP or C7 declassifier manifest digest drifted.
    #[serde(rename = "MANIFEST_DRIFT")]
    ManifestDrift,
    /// Hard-Context-Split or C7 declassifier fail-closed taint violation.
    #[serde(rename = "TAINT_VIOLATION")]
    TaintViolation,
    /// Agent spend cap breached.
    #[serde(rename = "SPEND_CAP_BREACH")]
    SpendCapBreach,
}

/// Signed `ContainmentTrigger/v1` (`CAPLOCK` -> `BULKHEAD`) wire message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContainmentTriggerV1 {
    /// Must equal [`CONTAINMENT_TRIGGER_SCHEMA_V1`].
    pub schema: String,
    /// Source `CAPLOCK` proxy SPIFFE ID.
    pub source_spiffe_id: String,
    /// Exact 16 lowercase hex chars (big-endian `u64` `epoch_prefix`).
    pub epoch_prefix: String,
    /// Target agent SPIFFE ID.
    pub spiffe_id: String,
    /// PID or kernel socket cookie.
    pub pid_or_sock_cookie: u64,
    /// Containment reason.
    pub trigger_reason: ContainmentTriggerReason,
    /// `"sha256:<64-hex>"` digest of the OCSF security finding.
    pub ocsf_sha256: String,
    /// Event timestamp in Unix milliseconds.
    pub timestamp_ms: u64,
    /// `"ed25519:base64url:<86-char>"` over `b"containment_trigger/v1\0" || JCS(without "sig")`.
    pub sig: String,
}

impl ContainmentTriggerV1 {
    /// Signs this `ContainmentTrigger/v1` in-place.
    pub fn sign(&mut self, signing_key: &SigningKey) -> Result<(), ProtocolError> {
        self.sig = sign_domain_jcs(CONTAINMENT_TRIGGER_DOMAIN_SEP, self, &["sig"], signing_key)?;
        Ok(())
    }

    /// Strictly verifies this `ContainmentTrigger/v1` signature.
    pub fn verify(&self, verifying_key: &VerifyingKey) -> Result<(), ProtocolError> {
        if self.schema != CONTAINMENT_TRIGGER_SCHEMA_V1 {
            return Err(ProtocolError::SchemaMismatch {
                expected: CONTAINMENT_TRIGGER_SCHEMA_V1,
                actual: self.schema.clone(),
            });
        }
        verify_domain_jcs(
            CONTAINMENT_TRIGGER_DOMAIN_SEP,
            self,
            &["sig"],
            &self.sig,
            verifying_key,
        )
    }
}
