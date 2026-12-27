//! CycloneDX 1.6 Software Bill of Materials (SBOM) builder for CAISSON source-only guard
//! closures, pinned `ftlc-caisson` / `clang` toolchains, and compiled `.wasm` artifacts.

use intentseal_verify::canonicalize_jcs;
use serde::{Deserialize, Serialize};

use crate::digest::blake3_digest;
use crate::error::ProtocolError;

/// Canonical CycloneDX BOM format identifier (`"CycloneDX"`).
pub const CYCLONEDX_BOM_FORMAT: &str = "CycloneDX";

/// Canonical CycloneDX specification version (`"1.6"`).
pub const CYCLONEDX_SPEC_VERSION: &str = "1.6";

/// Canonical CycloneDX 1.6 JSON schema URI.
pub const CYCLONEDX_SCHEMA_URI_1_6: &str = "http://cyclonedx.org/schema/bom-1.6.schema.json";

/// CycloneDX cryptographic hash entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CycloneDxHash {
    /// Algorithm name (e.g., `"SHA-256"` or `"BLAKE3"`).
    pub alg: String,
    /// Lowercase hex digest value.
    pub content: String,
}

/// CycloneDX custom key-value property.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CycloneDxProperty {
    /// Property key (e.g., `"caisson:lineage"`).
    pub name: String,
    /// Property value.
    pub value: String,
}

/// CycloneDX component record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CycloneDxComponent {
    /// Component type (`"application"`, `"library"`, `"file"`, `"firmware"`).
    #[serde(rename = "type")]
    pub component_type: String,
    /// Optional BOM reference ID.
    #[serde(rename = "bom-ref", default, skip_serializing_if = "Option::is_none")]
    pub bom_ref: Option<String>,
    /// Component name.
    pub name: String,
    /// Component version.
    pub version: String,
    /// Optional Package URL (`purl`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub purl: Option<String>,
    /// Cryptographic digests.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hashes: Vec<CycloneDxHash>,
    /// Additional CAISSON provenance properties.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub properties: Vec<CycloneDxProperty>,
}

/// CycloneDX tool metadata entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CycloneDxTool {
    /// Tool vendor (`"xonoxitron"`).
    pub vendor: String,
    /// Tool name (`"caisson"`).
    pub name: String,
    /// Tool version.
    pub version: String,
}

/// CycloneDX BOM metadata section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CycloneDxMetadata {
    /// Deterministic RFC 3339 UTC timestamp string.
    pub timestamp: String,
    /// Tools used to build this SBOM.
    pub tools: Vec<CycloneDxTool>,
    /// Primary root component (compiled `.wasm` guard or declassifier).
    pub component: CycloneDxComponent,
}

/// Complete CycloneDX 1.6 SBOM document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CycloneDx16Sbom {
    /// Schema URI ([`CYCLONEDX_SCHEMA_URI_1_6`]).
    #[serde(rename = "$schema")]
    pub schema: String,
    /// BOM format ([`CYCLONEDX_BOM_FORMAT`]).
    pub bom_format: String,
    /// Specification version ([`CYCLONEDX_SPEC_VERSION`]).
    pub spec_version: String,
    /// Deterministic URN serial number (`"urn:uuid:..."`).
    pub serial_number: String,
    /// BOM revision counter (`1`).
    pub version: u32,
    /// BOM metadata and root artifact component.
    pub metadata: CycloneDxMetadata,
    /// Source-only guard files, schemas, shims, and pinned compilers.
    #[serde(default)]
    pub components: Vec<CycloneDxComponent>,
}

impl CycloneDx16Sbom {
    /// Serializes this SBOM to canonical RFC 8785 JCS JSON.
    pub fn to_canonical_jcs(&self) -> Result<String, ProtocolError> {
        Ok(canonicalize_jcs(self)?)
    }

    /// Computes `"blake3:<64-hex>"` over the canonical JCS bytes of this SBOM.
    pub fn compute_digest(&self) -> Result<String, ProtocolError> {
        Ok(blake3_digest(self.to_canonical_jcs()?.as_bytes()))
    }

    /// Computes the canonical `BuildTrustBundle/v1` `eu_cra_2027_dossier.sbom_ref` string:
    /// `"cyclonedx-1.6://blake3:<64-hex>"`.
    pub fn sbom_ref(&self) -> Result<String, ProtocolError> {
        Ok(format!("cyclonedx-1.6://{}", self.compute_digest()?))
    }
}

/// Deterministic builder for [`CycloneDx16Sbom`].
#[derive(Debug, Clone)]
pub struct CycloneDx16Builder {
    serial_number: String,
    timestamp: String,
    root: CycloneDxComponent,
    components: Vec<CycloneDxComponent>,
}

impl CycloneDx16Builder {
    /// Creates a new CycloneDX 1.6 SBOM builder for a compiled CAISSON artifact.
    #[must_use]
    pub fn new(
        artifact_name: impl Into<String>,
        artifact_version: impl Into<String>,
        timestamp: impl Into<String>,
        serial_uuid: impl Into<String>,
    ) -> Self {
        let name = artifact_name.into();
        let version = artifact_version.into();
        Self {
            serial_number: format!("urn:uuid:{}", serial_uuid.into()),
            timestamp: timestamp.into(),
            root: CycloneDxComponent {
                component_type: "application".to_owned(),
                bom_ref: Some(format!("caisson:{name}@{version}")),
                name,
                version,
                purl: None,
                hashes: Vec::new(),
                properties: Vec::new(),
            },
            components: Vec::new(),
        }
    }

    /// Sets the root component Package URL (`purl`).
    #[must_use]
    pub fn with_root_purl(mut self, purl: impl Into<String>) -> Self {
        self.root.purl = Some(purl.into());
        self
    }

    /// Adds a hash to the root component.
    #[must_use]
    pub fn with_root_hash(mut self, alg: impl Into<String>, content: impl Into<String>) -> Self {
        self.root.hashes.push(CycloneDxHash {
            alg: alg.into(),
            content: content.into(),
        });
        self
    }

    /// Appends a source, schema, shim, or toolchain component.
    #[must_use]
    pub fn add_component(mut self, component: CycloneDxComponent) -> Self {
        self.components.push(component);
        self
    }

    /// Finalizes the deterministic [`CycloneDx16Sbom`].
    #[must_use]
    pub fn build(mut self) -> CycloneDx16Sbom {
        self.components
            .sort_by(|a, b| (&a.name, &a.version).cmp(&(&b.name, &b.version)));
        CycloneDx16Sbom {
            schema: CYCLONEDX_SCHEMA_URI_1_6.to_owned(),
            bom_format: CYCLONEDX_BOM_FORMAT.to_owned(),
            spec_version: CYCLONEDX_SPEC_VERSION.to_owned(),
            serial_number: self.serial_number,
            version: 1,
            metadata: CycloneDxMetadata {
                timestamp: self.timestamp,
                tools: vec![CycloneDxTool {
                    vendor: "xonoxitron".to_owned(),
                    name: "caisson".to_owned(),
                    version: env!("CARGO_PKG_VERSION").to_owned(),
                }],
                component: self.root,
            },
            components: self.components,
        }
    }
}
