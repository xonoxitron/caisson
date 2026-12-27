//! OASIS SARIF 2.1.0 diagnostic report emitter for CAISSON safe-dialect, `--facts`,
//! `wasmparser`, vacuity, and dual-lineage verification findings.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// Canonical OASIS SARIF 2.1.0 JSON schema URI.
pub const SARIF_SCHEMA_URI_V2_1_0: &str = "https://json.schemastore.org/sarif-2.1.0.json";

/// Canonical SARIF version string (`"2.1.0"`).
pub const SARIF_VERSION_2_1_0: &str = "2.1.0";

/// CAISSON repository information URI for SARIF tool driver metadata.
pub const CAISSON_INFORMATION_URI: &str = "https://github.com/xonoxitron/caisson";

/// SARIF result severity level.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SarifLevel {
    /// Fatal security or policy violation.
    Error,
    /// Non-fatal security warning.
    Warning,
    /// Informational note.
    Note,
}

/// SARIF message object.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SarifMessage {
    /// Plain-text diagnostic message.
    pub text: String,
}

/// SARIF artifact location reference.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SarifArtifactLocation {
    /// Relative source file URI.
    pub uri: String,
}

/// SARIF 1-indexed source code region.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SarifRegion {
    /// 1-indexed starting line number.
    pub start_line: u32,
    /// Optional 1-indexed starting column number.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_column: Option<u32>,
}

/// SARIF physical file location.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SarifPhysicalLocation {
    /// Source file artifact location.
    pub artifact_location: SarifArtifactLocation,
    /// Optional region within the source file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<SarifRegion>,
}

/// SARIF location wrapper.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SarifLocation {
    /// Physical source location.
    pub physical_location: SarifPhysicalLocation,
}

/// SARIF rule descriptor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SarifReportingDescriptor {
    /// Stable rule ID (e.g., `"CAISSON-DSL-001"`).
    pub id: String,
    /// Short rule summary.
    pub short_description: SarifMessage,
}

/// SARIF tool driver metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SarifDriver {
    /// Tool name (`"caisson"`).
    pub name: String,
    /// Semantic version string.
    pub version: String,
    /// Information URI.
    pub information_uri: String,
    /// Declared SARIF rules.
    #[serde(default)]
    pub rules: Vec<SarifReportingDescriptor>,
}

/// SARIF tool wrapper.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SarifTool {
    /// Primary analysis driver.
    pub driver: SarifDriver,
}

/// Single SARIF finding result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SarifResult {
    /// Rule identifier (e.g., `"CAISSON-DSL-001"`).
    pub rule_id: String,
    /// Severity level.
    pub level: SarifLevel,
    /// Human-readable diagnostic message.
    pub message: SarifMessage,
    /// Source locations for this diagnostic.
    #[serde(default)]
    pub locations: Vec<SarifLocation>,
    /// Deterministic partial fingerprints keyed by algorithm name.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub partial_fingerprints: BTreeMap<String, String>,
}

/// Single SARIF analysis run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SarifRun {
    /// Analysis tool descriptor.
    pub tool: SarifTool,
    /// Emitted findings.
    #[serde(default)]
    pub results: Vec<SarifResult>,
}

/// Top-level OASIS SARIF 2.1.0 log envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SarifLog {
    /// Schema URI ([`SARIF_SCHEMA_URI_V2_1_0`]).
    #[serde(rename = "$schema")]
    pub schema: String,
    /// Version ([`SARIF_VERSION_2_1_0`]).
    pub version: String,
    /// Analysis runs.
    pub runs: Vec<SarifRun>,
}

impl SarifLog {
    /// Constructs a canonical CAISSON SARIF 2.1.0 log from `results` and declared `rules`.
    #[must_use]
    pub fn from_results(
        version: impl Into<String>,
        rules: Vec<SarifReportingDescriptor>,
        results: Vec<SarifResult>,
    ) -> Self {
        Self {
            schema: SARIF_SCHEMA_URI_V2_1_0.to_owned(),
            version: SARIF_VERSION_2_1_0.to_owned(),
            runs: vec![SarifRun {
                tool: SarifTool {
                    driver: SarifDriver {
                        name: "caisson".to_owned(),
                        version: version.into(),
                        information_uri: CAISSON_INFORMATION_URI.to_owned(),
                        rules,
                    },
                },
                results,
            }],
        }
    }
}
