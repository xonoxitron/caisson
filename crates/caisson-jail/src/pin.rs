//! Toolchain manifest pinning (`plugins/ftlc.pin.toml`) and constant-time SHA-256 binary
//! verification for Plane-A compilers (`ftlc-caisson` and `clang++`).

use std::fs::{self, File};
use std::io::Read as _;
use std::path::Path;

use caisson_protocol::{MAX_STACK_FRAME_BYTES, MAX_WASM_MEMORY_BYTES};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::stage::{
    read_regular_file_hardened, validate_host_input_path, validate_relative_path,
    MAX_STAGE_FILE_BYTES,
};
use crate::JailError;

/// Maximum compiler binary size streamed during SHA-256 pin computation (`256 MiB`).
pub const MAX_PINNED_BINARY_BYTES: u64 = 256 * 1024 * 1024;

/// Mandatory baseline forbidden object output extensions required in every pin manifest.
const REQUIRED_MANIFEST_FORBIDDEN_OBJECTS: &[&str] = &[".o", ".a", ".so"];

/// Upstream FTLC source provenance requirements from `[upstream]` in `plugins/ftlc.pin.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpstreamSection {
    /// Upstream repository URL.
    pub repository: String,
    /// Minimum required upstream FTLC semantic version.
    pub min_version: String,
    /// Upstream license expression.
    pub license: String,
    /// Whether `stage2 == stage3` reproducible bootstrap identity is mandatory (must be `true`).
    pub stage2_eq_stage3_required: bool,
}

/// Target-specific SHA-256 binary pin definitions from `[binary_pin]` in `plugins/ftlc.pin.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BinaryPinSection {
    /// Expected pinned compiler binary name (e.g., `"ftlc-caisson"`).
    pub binary_name: String,
    /// Optional SHA-256 hex digest for `x86_64` Linux builds (empty string if unpopulated).
    #[serde(default)]
    pub sha256_x86_64_linux: String,
    /// Optional SHA-256 hex digest for `aarch64` Linux builds (empty string if unpopulated).
    #[serde(default)]
    pub sha256_aarch64_linux: String,
    /// Optional SHA-256 hex digest for `aarch64` macOS builds (empty string if unpopulated).
    #[serde(default)]
    pub sha256_aarch64_darwin: String,
    /// Optional SHA-256 hex digest for `x86_64` macOS builds (empty string if unpopulated).
    #[serde(default)]
    pub sha256_x86_64_darwin: String,
}

impl BinaryPinSection {
    /// Returns the configured non-empty SHA-256 pin for `(arch, os)`, if present.
    #[must_use]
    pub fn pin_for_target(&self, arch: &str, os: &str) -> Option<&str> {
        let candidate = match (arch, os) {
            ("x86_64", "linux") => self.sha256_x86_64_linux.as_str(),
            ("aarch64", "linux") => self.sha256_aarch64_linux.as_str(),
            ("aarch64", "macos") => self.sha256_aarch64_darwin.as_str(),
            ("x86_64", "macos") => self.sha256_x86_64_darwin.as_str(),
            _ => "",
        };
        let trimmed = candidate.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed)
        }
    }

    /// Returns the configured non-empty SHA-256 pin for the current host `(ARCH, OS)`.
    #[must_use]
    pub fn pin_for_current_host(&self) -> Option<&str> {
        self.pin_for_target(std::env::consts::ARCH, std::env::consts::OS)
    }

    /// Returns `true` if at least one target platform has a non-empty SHA-256 pin configured.
    #[must_use]
    pub fn any_pin_configured(&self) -> bool {
        [
            self.sha256_x86_64_linux.as_str(),
            self.sha256_aarch64_linux.as_str(),
            self.sha256_aarch64_darwin.as_str(),
            self.sha256_x86_64_darwin.as_str(),
        ]
        .iter()
        .any(|p| !p.trim().is_empty())
    }
}

/// First-party `FTLC_PLUGIN` allowlist from `[first_party_plugins]` in `plugins/ftlc.pin.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirstPartyPluginsSection {
    /// Audited first-party plugin relative source paths compiled into `ftlc-caisson`.
    pub allowed: Vec<String>,
    /// Third-party plugin loading flag -- MUST be `false` (fail-closed).
    pub allow_third_party_plugins: bool,
}

/// Hardening constraints from `[hardening]` in `plugins/ftlc.pin.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HardeningSection {
    /// Forbidden object / shared-library artifact suffixes rejected from `/out`.
    pub forbid_object_outputs: Vec<String>,
    /// Forbidden OS header prefixes rejected before staging (e.g., `linux/`, `sys/`, `asm/`).
    pub forbid_header_prefixes: Vec<String>,
    /// Static stack-frame ceiling in bytes (`<= 16_384`).
    pub max_stack_frame_bytes: u32,
    /// Wasm linear memory ceiling in bytes (`<= 1_048_576`).
    pub max_wasm_memory_bytes: u32,
}

/// Parsed and policy-validated representation of `plugins/ftlc.pin.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FtlcPinManifest {
    /// Upstream FTLC version and reproducibility constraints.
    pub upstream: UpstreamSection,
    /// Target SHA-256 binary pins.
    pub binary_pin: BinaryPinSection,
    /// Audited first-party plugin allowlist and third-party ban flag.
    pub first_party_plugins: FirstPartyPluginsSection,
    /// Object output bans, header bans, and static memory/stack ceilings.
    pub hardening: HardeningSection,
}

impl FtlcPinManifest {
    /// Parses a TOML manifest string and immediately validates all fail-closed invariants.
    pub fn parse_toml(toml_str: &str) -> Result<Self, JailError> {
        let parsed: Self = toml::from_str(toml_str)
            .map_err(|err| JailError::InvalidPinManifest(err.to_string()))?;
        parsed.validate()?;
        Ok(parsed)
    }

    /// Loads and validates `ftlc.pin.toml` from disk using hardened regular-file I/O
    /// (rejecting symlinks, FIFOs/devices, `> 1 MiB` files, and `(dev, ino)` TOCTOU swaps).
    pub fn load_from_file(path: &Path) -> Result<Self, JailError> {
        let bytes = read_regular_file_hardened(path, MAX_STAGE_FILE_BYTES)?;
        let text = std::str::from_utf8(&bytes).map_err(|err| {
            JailError::InvalidPinManifest(format!(
                "pin manifest `{}` is not valid UTF-8: {err}",
                path.display()
            ))
        })?;
        Self::parse_toml(text)
    }

    /// Validates all fail-closed policy invariants on this manifest.
    pub fn validate(&self) -> Result<(), JailError> {
        if self.first_party_plugins.allow_third_party_plugins {
            return Err(JailError::ThirdPartyPluginsForbidden);
        }
        if !self.upstream.stage2_eq_stage3_required {
            return Err(JailError::InvalidPinManifest(
                "upstream.stage2_eq_stage3_required must be true".to_owned(),
            ));
        }
        if self.upstream.repository.trim().is_empty() || self.upstream.min_version.trim().is_empty()
        {
            return Err(JailError::InvalidPinManifest(
                "upstream.repository and upstream.min_version must be non-empty".to_owned(),
            ));
        }
        if self.binary_pin.binary_name.trim().is_empty()
            || self.binary_pin.binary_name.contains('/')
            || self.binary_pin.binary_name.contains('\\')
            || self.binary_pin.binary_name.contains('\0')
            || self.binary_pin.binary_name.contains("..")
        {
            return Err(JailError::InvalidPinManifest(format!(
                "binary_pin.binary_name `{}` must be a clean executable basename",
                self.binary_pin.binary_name
            )));
        }

        for (field, value) in [
            ("sha256_x86_64_linux", &self.binary_pin.sha256_x86_64_linux),
            (
                "sha256_aarch64_linux",
                &self.binary_pin.sha256_aarch64_linux,
            ),
            (
                "sha256_aarch64_darwin",
                &self.binary_pin.sha256_aarch64_darwin,
            ),
            (
                "sha256_x86_64_darwin",
                &self.binary_pin.sha256_x86_64_darwin,
            ),
        ] {
            let trimmed = value.trim();
            if !trimmed.is_empty() && !is_valid_sha256_pin_str(trimmed) {
                return Err(JailError::InvalidPinManifest(format!(
                    "binary_pin.{field} `{trimmed}` is not a valid 64-hex SHA-256 digest"
                )));
            }
        }

        if self.first_party_plugins.allowed.is_empty() {
            return Err(JailError::InvalidPinManifest(
                "first_party_plugins.allowed must list at least one audited first-party plugin"
                    .to_owned(),
            ));
        }
        for plugin_path in &self.first_party_plugins.allowed {
            validate_relative_path(plugin_path, &[]).map_err(|err| {
                JailError::InvalidPinManifest(format!(
                    "invalid first-party plugin path `{plugin_path}`: {err}"
                ))
            })?;
        }

        if self.hardening.max_stack_frame_bytes == 0
            || self.hardening.max_stack_frame_bytes > MAX_STACK_FRAME_BYTES
        {
            return Err(JailError::InvalidPinManifest(format!(
                "hardening.max_stack_frame_bytes={} must be in 1..={MAX_STACK_FRAME_BYTES}",
                self.hardening.max_stack_frame_bytes
            )));
        }
        if self.hardening.max_wasm_memory_bytes == 0
            || self.hardening.max_wasm_memory_bytes > MAX_WASM_MEMORY_BYTES
        {
            return Err(JailError::InvalidPinManifest(format!(
                "hardening.max_wasm_memory_bytes={} must be in 1..={MAX_WASM_MEMORY_BYTES}",
                self.hardening.max_wasm_memory_bytes
            )));
        }
        for required_ext in REQUIRED_MANIFEST_FORBIDDEN_OBJECTS {
            let present = self
                .hardening
                .forbid_object_outputs
                .iter()
                .any(|ext| ext.eq_ignore_ascii_case(required_ext));
            if !present {
                return Err(JailError::InvalidPinManifest(format!(
                    "hardening.forbid_object_outputs must include `{required_ext}`"
                )));
            }
        }
        Ok(())
    }
}

/// Parses an optional `"sha256:"`-prefixed 64-character hex string into a 32-byte digest.
#[must_use]
pub(crate) fn decode_sha256_pin_bytes(pin: &str) -> Option<[u8; 32]> {
    let trimmed = pin.trim();
    let hex_part = trimmed
        .strip_prefix("sha256:")
        .or_else(|| trimmed.strip_prefix("SHA256:"))
        .unwrap_or(trimmed);
    if hex_part.len() != 64 || !hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0u8; 32];
    hex::decode_to_slice(hex_part, &mut out).ok()?;
    Some(out)
}

/// Returns `true` iff `pin` is a valid 64-hex SHA-256 digest (with optional `"sha256:"` prefix).
#[must_use]
pub(crate) fn is_valid_sha256_pin_str(pin: &str) -> bool {
    decode_sha256_pin_bytes(pin).is_some()
}

/// Constant-time equality comparison for two 32-byte SHA-256 digests.
///
/// Combines `blake3::Hash` equality (backed by `constant_time_eq::constant_time_eq_32`) with a
/// `std::hint::black_box` XOR fold so comparisons never short-circuit on prefix bytes while
/// preserving zero `unsafe` and a strictly locked dependency graph.
#[must_use]
pub(crate) fn ct_eq_32(lhs: &[u8; 32], rhs: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for (&a, &b) in lhs.iter().zip(rhs.iter()) {
        diff |= std::hint::black_box(a ^ b);
    }
    let xor_eq = std::hint::black_box(diff) == 0;
    let hash_eq = blake3::Hash::from_bytes(*lhs) == blake3::Hash::from_bytes(*rhs);
    xor_eq & hash_eq
}

/// Computes the raw 32-byte SHA-256 digest of a regular, non-symlinked compiler binary.
///
/// Rejects symlinked binaries (`SymlinkBinaryRejected`), FIFOs/sockets/devices/directories
/// (`UnsupportedFileType`), oversized binaries (`InputTooLarge`), and Unix `(dev, ino)`
/// TOCTOU swaps (`ToctouMismatch`).
fn compute_binary_sha256_bytes(path: &Path) -> Result<[u8; 32], JailError> {
    validate_host_input_path(path)?;

    let pre_meta = fs::symlink_metadata(path)?;
    if pre_meta.file_type().is_symlink() {
        return Err(JailError::SymlinkBinaryRejected(path.display().to_string()));
    }
    if !pre_meta.file_type().is_file() {
        return Err(JailError::UnsupportedFileType {
            path: path.display().to_string(),
            detail: describe_file_type(&pre_meta.file_type()),
        });
    }
    if pre_meta.len() > MAX_PINNED_BINARY_BYTES {
        return Err(JailError::InputTooLarge {
            path: path.display().to_string(),
            actual_bytes: pre_meta.len(),
            max_bytes: MAX_PINNED_BINARY_BYTES,
        });
    }

    let file = File::open(path)?;
    let opened_meta = file.metadata()?;
    if !opened_meta.file_type().is_file() {
        return Err(JailError::UnsupportedFileType {
            path: path.display().to_string(),
            detail: describe_file_type(&opened_meta.file_type()),
        });
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        crate::stage::verify_same_inode(
            path,
            pre_meta.dev(),
            pre_meta.ino(),
            opened_meta.dev(),
            opened_meta.ino(),
        )?;
    }

    let mut limited = file.take(MAX_PINNED_BINARY_BYTES.saturating_add(1));
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total: u64 = 0;

    loop {
        let n = limited.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > MAX_PINNED_BINARY_BYTES {
            return Err(JailError::InputTooLarge {
                path: path.display().to_string(),
                actual_bytes: total,
                max_bytes: MAX_PINNED_BINARY_BYTES,
            });
        }
        hasher.update(&buf[..n]);
    }

    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    Ok(out)
}

/// Computes the lowercase 64-character SHA-256 hex digest of a non-symlinked regular binary.
pub fn compute_binary_sha256(path: &Path) -> Result<String, JailError> {
    let digest = compute_binary_sha256_bytes(path)?;
    Ok(hex::encode(digest))
}

/// Computes the SHA-256 digest of `path` (rejecting symlinks, FIFOs/devices, and TOCTOU swaps)
/// and compares it against `expected_hex` in constant time.
///
/// Accepts raw 64-char hex or `"sha256:<64-hex>"` and returns the lowercase 64-char actual hex
/// digest on success.
pub fn verify_binary_sha256(path: &Path, expected_hex: &str) -> Result<String, JailError> {
    let actual_bytes = compute_binary_sha256_bytes(path)?;
    let actual_hex = hex::encode(actual_bytes);
    let Some(expected_bytes) = decode_sha256_pin_bytes(expected_hex) else {
        return Err(JailError::BinaryPinMismatch {
            path: path.display().to_string(),
            expected: expected_hex.to_owned(),
            actual: actual_hex,
        });
    };

    if !ct_eq_32(&actual_bytes, &expected_bytes) {
        return Err(JailError::BinaryPinMismatch {
            path: path.display().to_string(),
            expected: hex::encode(expected_bytes),
            actual: actual_hex,
        });
    }

    tracing::debug!(
        path = %path.display(),
        sha256 = %actual_hex,
        "verified compiler binary SHA-256 pin"
    );
    Ok(actual_hex)
}

/// Resolves the required SHA-256 pin for live execution from policy and optional pin manifest.
///
/// Fail-closed rules:
/// - Validates `manifest` if provided (rejecting `allow_third_party_plugins == true`).
/// - Rejects empty policy pin strings (`Some("")`) as [`JailError::UnpinnedLiveExecution`].
/// - If both policy and manifest specify a host pin, they MUST match in constant time.
/// - If the manifest configures a pin for any platform but lacks a pin for the current host
///   (and no explicit policy pin overrides it), rejects with [`JailError::UnpinnedLiveExecution`].
/// - If `require_pin` is `true` and no pin is available, rejects with
///   [`JailError::UnpinnedLiveExecution`].
pub fn resolve_required_pin(
    tool: &str,
    policy_pin: Option<&str>,
    manifest: Option<&FtlcPinManifest>,
    require_pin: bool,
) -> Result<Option<String>, JailError> {
    if let Some(m) = manifest {
        m.validate()?;
    }

    let cleaned_policy_pin = match policy_pin {
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Err(JailError::UnpinnedLiveExecution {
                    tool: tool.to_owned(),
                    reason: "policy SHA-256 pin is empty".to_owned(),
                });
            }
            Some(trimmed)
        }
        None => None,
    };

    let manifest_host_pin = manifest.and_then(|m| m.binary_pin.pin_for_current_host());
    let manifest_any_pin = manifest.is_some_and(|m| m.binary_pin.any_pin_configured());

    match (cleaned_policy_pin, manifest_host_pin) {
        (Some(p), Some(m)) => {
            let p_bytes = decode_sha256_pin_bytes(p).ok_or_else(|| {
                JailError::InvalidPolicy(format!("invalid policy SHA-256 pin `{p}`"))
            })?;
            let m_bytes = decode_sha256_pin_bytes(m).ok_or_else(|| {
                JailError::InvalidPinManifest(format!("invalid manifest SHA-256 pin `{m}`"))
            })?;
            if !ct_eq_32(&p_bytes, &m_bytes) {
                return Err(JailError::BinaryPinMismatch {
                    path: tool.to_owned(),
                    expected: hex::encode(m_bytes),
                    actual: hex::encode(p_bytes),
                });
            }
            Ok(Some(hex::encode(p_bytes)))
        }
        (Some(p), None) => Ok(Some(p.to_owned())),
        (None, Some(m)) => Ok(Some(m.to_owned())),
        (None, None) => {
            if manifest_any_pin {
                return Err(JailError::UnpinnedLiveExecution {
                    tool: tool.to_owned(),
                    reason: format!(
                        "pin manifest configures SHA-256 pins for other targets, but no pin is configured for host {}-{}",
                        std::env::consts::ARCH,
                        std::env::consts::OS
                    ),
                });
            }
            if require_pin {
                return Err(JailError::UnpinnedLiveExecution {
                    tool: tool.to_owned(),
                    reason: "live policy requires a verified SHA-256 binary pin".to_owned(),
                });
            }
            Ok(None)
        }
    }
}

/// Verifies a compiler binary before execution: always rejects symlinks and non-regular files,
/// enforces `manifest.validate()`, rejects unpinned live execution when a pin is configured or
/// required, and verifies the constant-time SHA-256 digest when pinned.
pub fn verify_live_binary_pin(
    tool: &str,
    binary_path: &Path,
    policy_pin: Option<&str>,
    manifest: Option<&FtlcPinManifest>,
    require_pin: bool,
) -> Result<String, JailError> {
    let resolved_pin = resolve_required_pin(tool, policy_pin, manifest, require_pin)?;
    match resolved_pin {
        Some(expected) => verify_binary_sha256(binary_path, &expected),
        None => compute_binary_sha256(binary_path),
    }
}

/// Formats a human-readable description of a non-regular [`fs::FileType`].
pub(crate) fn describe_file_type(ft: &fs::FileType) -> String {
    if ft.is_symlink() {
        return "symlink".to_owned();
    }
    if ft.is_dir() {
        return "directory".to_owned();
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt as _;
        if ft.is_fifo() {
            return "fifo (named pipe)".to_owned();
        }
        if ft.is_socket() {
            return "unix socket".to_owned();
        }
        if ft.is_char_device() {
            return "character device".to_owned();
        }
        if ft.is_block_device() {
            return "block device".to_owned();
        }
    }
    "non-regular file".to_owned()
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use tempfile::TempDir;

    use super::*;

    fn valid_manifest_toml(extra_pin_line: &str, allow_third_party: bool) -> String {
        format!(
            r#"
[upstream]
repository = "https://github.com/rysana-os/ftlc"
min_version = "0.4.28"
license = "MIT WITH Runtime-exception"
stage2_eq_stage3_required = true

[binary_pin]
binary_name = "ftlc-caisson"
{extra_pin_line}

[first_party_plugins]
allowed = [
    "plugins/src/caisson_re.cpp",
    "plugins/src/caisson_json.cpp",
    "plugins/src/caisson_wire.cpp",
    "plugins/src/caisson_guard.cpp",
]
allow_third_party_plugins = {allow_third_party}

[hardening]
forbid_object_outputs = [".o", ".a", ".so"]
forbid_header_prefixes = ["linux/", "sys/", "asm/"]
max_stack_frame_bytes = 16384
max_wasm_memory_bytes = 1048576
"#
        )
    }

    #[test]
    fn parses_real_repo_ftlc_pin_toml() {
        let pin_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("plugins")
            .join("ftlc.pin.toml");
        let canonical = fs::canonicalize(&pin_path).expect("canonicalize repo ftlc.pin.toml");
        let manifest = FtlcPinManifest::load_from_file(&canonical).expect("parse ftlc.pin.toml");
        assert!(!manifest.first_party_plugins.allow_third_party_plugins);
        assert!(manifest.upstream.stage2_eq_stage3_required);
        assert_eq!(manifest.binary_pin.binary_name, "ftlc-caisson");
        assert_eq!(manifest.first_party_plugins.allowed.len(), 4);
        assert_eq!(manifest.hardening.max_stack_frame_bytes, 16_384);
        assert_eq!(manifest.hardening.max_wasm_memory_bytes, 1_048_576);
    }

    #[test]
    fn rejects_third_party_plugins_enabled() {
        let toml = valid_manifest_toml("sha256_x86_64_linux = \"\"", true);
        let err = FtlcPinManifest::parse_toml(&toml).expect_err("must fail closed");
        assert!(matches!(err, JailError::ThirdPartyPluginsForbidden));
    }

    #[test]
    fn rejects_missing_third_party_plugins_field() {
        let toml = r#"
[upstream]
repository = "https://github.com/rysana-os/ftlc"
min_version = "0.4.28"
license = "MIT WITH Runtime-exception"
stage2_eq_stage3_required = true

[binary_pin]
binary_name = "ftlc-caisson"

[first_party_plugins]
allowed = ["plugins/src/caisson_guard.cpp"]

[hardening]
forbid_object_outputs = [".o", ".a", ".so"]
forbid_header_prefixes = ["linux/", "sys/", "asm/"]
max_stack_frame_bytes = 16384
max_wasm_memory_bytes = 1048576
"#;
        let err = FtlcPinManifest::parse_toml(toml).expect_err("missing flag must fail");
        assert!(matches!(err, JailError::InvalidPinManifest(_)));
    }

    #[test]
    fn rejects_stage2_ne_stage3_manifest() {
        let toml = valid_manifest_toml("sha256_x86_64_linux = \"\"", false).replace(
            "stage2_eq_stage3_required = true",
            "stage2_eq_stage3_required = false",
        );
        let err = FtlcPinManifest::parse_toml(&toml).expect_err("must require stage2==stage3");
        assert!(matches!(err, JailError::InvalidPinManifest(_)));
    }

    #[test]
    fn rejects_malformed_sha256_pin_in_manifest() {
        let toml = valid_manifest_toml("sha256_x86_64_linux = \"not-hex\"", false);
        let err = FtlcPinManifest::parse_toml(&toml).expect_err("malformed pin must fail");
        assert!(matches!(err, JailError::InvalidPinManifest(_)));
    }

    #[test]
    fn rejects_weakened_hardening_ceilings_in_manifest() {
        let bad_stack = valid_manifest_toml("sha256_x86_64_linux = \"\"", false).replace(
            "max_stack_frame_bytes = 16384",
            "max_stack_frame_bytes = 32768",
        );
        assert!(matches!(
            FtlcPinManifest::parse_toml(&bad_stack),
            Err(JailError::InvalidPinManifest(_))
        ));

        let missing_so = valid_manifest_toml("sha256_x86_64_linux = \"\"", false).replace(
            "forbid_object_outputs = [\".o\", \".a\", \".so\"]",
            "forbid_object_outputs = [\".o\", \".a\"]",
        );
        assert!(matches!(
            FtlcPinManifest::parse_toml(&missing_so),
            Err(JailError::InvalidPinManifest(_))
        ));
    }

    #[test]
    fn verify_binary_sha256_accepts_matching_digest_and_prefixed_uppercase() {
        let tmp = TempDir::new().expect("tempdir");
        let bin = tmp.path().join("ftlc-caisson");
        fs::write(&bin, b"#!/bin/sh\nexit 0\n").expect("write bin");

        let digest = compute_binary_sha256(&bin).expect("compute digest");
        assert_eq!(digest.len(), 64);

        let verified = verify_binary_sha256(&bin, &digest).expect("verify raw hex");
        assert_eq!(verified, digest);

        let prefixed = format!("sha256:{}", digest.to_ascii_uppercase());
        let verified_prefixed = verify_binary_sha256(&bin, &prefixed).expect("verify prefixed");
        assert_eq!(verified_prefixed, digest);
    }

    #[test]
    fn verify_binary_sha256_rejects_mismatch() {
        let tmp = TempDir::new().expect("tempdir");
        let bin = tmp.path().join("ftlc-caisson");
        fs::write(&bin, b"caisson-pinned-binary-v1").expect("write bin");

        let actual = compute_binary_sha256(&bin).expect("compute digest");
        let flipped_first = if actual.starts_with('0') { '1' } else { '0' };
        let wrong = format!("{flipped_first}{}", &actual[1..]);

        let err = verify_binary_sha256(&bin, &wrong).expect_err("pin mismatch must fail");
        assert!(matches!(err, JailError::BinaryPinMismatch { .. }));
    }

    #[cfg(unix)]
    #[test]
    fn verify_binary_sha256_rejects_symlink_binary() {
        use std::os::unix::fs::symlink;

        let tmp = TempDir::new().expect("tempdir");
        let real_bin = tmp.path().join("real-ftlc");
        let link_bin = tmp.path().join("link-ftlc");
        fs::write(&real_bin, b"binary-content").expect("write real bin");
        symlink(&real_bin, &link_bin).expect("create symlink");

        let digest = compute_binary_sha256(&real_bin).expect("hash real bin");
        let err = verify_binary_sha256(&link_bin, &digest).expect_err("symlink binary rejected");
        assert!(matches!(err, JailError::SymlinkBinaryRejected(_)));
    }

    #[cfg(unix)]
    #[test]
    fn verify_binary_sha256_rejects_fifo_nonblocking() {
        use std::process::Command;

        let tmp = TempDir::new().expect("tempdir");
        let fifo = tmp.path().join("evil-compiler.fifo");
        let status = Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .expect("run mkfifo");
        assert!(status.success(), "mkfifo must succeed");

        let err = compute_binary_sha256(&fifo).expect_err("FIFO must be refused non-blocking");
        assert!(matches!(err, JailError::UnsupportedFileType { .. }));
    }

    #[test]
    fn rejects_unpinned_live_execution_when_pin_configured_or_required() {
        let valid_hash = "a".repeat(64);
        // Pin configured for a *different* target platform than the current host
        let other_target_field = match (std::env::consts::ARCH, std::env::consts::OS) {
            ("x86_64", "linux") => "sha256_aarch64_darwin",
            _ => "sha256_x86_64_linux",
        };
        let toml = valid_manifest_toml(&format!("{other_target_field} = \"{valid_hash}\""), false);
        let manifest = FtlcPinManifest::parse_toml(&toml).expect("parse manifest");

        let err = resolve_required_pin("ftlc-caisson", None, Some(&manifest), false)
            .expect_err("configured pin for another target must reject unpinned host");
        assert!(matches!(err, JailError::UnpinnedLiveExecution { .. }));

        let empty_policy_err = resolve_required_pin("ftlc-caisson", Some("   "), None, false)
            .expect_err("empty policy pin must fail");
        assert!(matches!(
            empty_policy_err,
            JailError::UnpinnedLiveExecution { .. }
        ));

        let required_err = resolve_required_pin("ftlc-caisson", None, None, true)
            .expect_err("require_pin=true with no pin must fail");
        assert!(matches!(
            required_err,
            JailError::UnpinnedLiveExecution { .. }
        ));
    }

    #[test]
    fn rejects_conflicting_policy_and_manifest_pins() {
        let host_field = match (std::env::consts::ARCH, std::env::consts::OS) {
            ("x86_64", "linux") => "sha256_x86_64_linux",
            ("aarch64", "linux") => "sha256_aarch64_linux",
            ("aarch64", "macos") => "sha256_aarch64_darwin",
            ("x86_64", "macos") => "sha256_x86_64_darwin",
            _ => return,
        };
        let pin_a = "a".repeat(64);
        let pin_b = "b".repeat(64);
        let toml = valid_manifest_toml(&format!("{host_field} = \"{pin_a}\""), false);
        let manifest = FtlcPinManifest::parse_toml(&toml).expect("parse manifest");

        let err = resolve_required_pin("ftlc-caisson", Some(&pin_b), Some(&manifest), true)
            .expect_err("conflicting pins must fail");
        assert!(matches!(err, JailError::BinaryPinMismatch { .. }));
    }
}
