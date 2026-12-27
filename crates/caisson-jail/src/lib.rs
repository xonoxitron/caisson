//! # `caisson-jail`
//!
//! Plane-A ephemeral unprivileged Linux sandbox runner for SHA-256-pinned `ftlc-caisson` and
//! `clang` toolchains:
//! - Ephemeral user/net/pid/ipc/mount namespaces (`unshare` / `CLONE_NEWUSER|NEWNET|NEWPID|NEWIPC|NEWNS`)
//! - Resource limits (`RLIMIT_AS`, `RLIMIT_CPU`, `RLIMIT_FSIZE`, `RLIMIT_NPROC`, `RLIMIT_NOFILE`)
//! - Strict SHA-256 binary pinning + `stage2 == stage3` manifest verification
//! - Strict path-traversal / symlink / absolute-path bans on `__load`, `#include`, `#embed`
//! - Hard rejection of `.o` / `.a` object artifacts exiting `/out`
//! - Cross-OS mock/live dual-mode testability across Linux and macOS.

#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};

use caisson_protocol::CaissonFactsReportV1;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use thiserror::Error;

/// Default Plane-A memory ceiling (`1 GiB`).
pub const DEFAULT_RLIMIT_AS_BYTES: u64 = 1024 * 1024 * 1024;

/// Default Plane-A CPU time limit (`5 seconds`).
pub const DEFAULT_RLIMIT_CPU_SECS: u64 = 5;

/// Default Plane-A maximum output file size (`32 MiB`).
pub const DEFAULT_RLIMIT_FSIZE_BYTES: u64 = 32 * 1024 * 1024;

/// Default Plane-A maximum process/thread count (`16`).
pub const DEFAULT_RLIMIT_NPROC: u64 = 16;

/// Default Plane-A maximum open file descriptors (`64`).
pub const DEFAULT_RLIMIT_NOFILE: u64 = 64;

/// Errors returned by `caisson-jail` sandbox policy, binary pinning, or process execution.
#[derive(Debug, Error)]
pub enum JailError {
    /// I/O error staging jail inputs or reading outputs.
    #[error("jail I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Pinned compiler binary SHA-256 mismatch.
    #[error(
        "pinned toolchain SHA-256 mismatch for `{path}`: expected `{expected}`, actual `{actual}`"
    )]
    BinaryPinMismatch {
        /// Binary path.
        path: String,
        /// Expected SHA-256 hex digest.
        expected: String,
        /// Actual computed SHA-256 hex digest.
        actual: String,
    },

    /// Forbidden symlink, absolute path, or `..` traversal detected before staging.
    #[error("forbidden path escape detected: `{0}`")]
    PathEscape(String),

    /// Forbidden `.o` or `.a` object file attempted to exit Plane-A `/out`.
    #[error("forbidden object artifact `{0}` rejected from Plane-A output")]
    ForbiddenObjectArtifact(String),

    /// Required external toolchain binary was not found in live mode.
    #[error("toolchain binary `{0}` unavailable in live mode")]
    ToolchainUnavailable(String),

    /// Sandboxed compiler process exited non-zero or exceeded limits.
    #[error("jailed compiler `{tool}` failed (code={code:?}): {stderr}")]
    ExecutionFailed {
        /// Tool name (`ftlc-caisson` or `clang++`).
        tool: String,
        /// Optional exit code.
        code: Option<i32>,
        /// Captured stderr snippet.
        stderr: String,
    },
}

/// Plane-A execution mode (live jailed toolchain vs deterministic cross-OS mock mode).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum JailMode {
    /// Execute live SHA-256-pinned `ftlc-caisson` and/or `clang++` inside Linux namespace jail.
    Live,
    /// Deterministic mock/native fallback mode for cross-OS development & CI without `ftlc`/`clang`.
    Mock,
}

/// Sandbox resource and isolation configuration for Plane A.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JailPolicy {
    /// Execution mode (`Live` or `Mock`).
    pub mode: JailMode,
    /// Hard address-space limit in bytes.
    pub rlimit_as_bytes: u64,
    /// Hard CPU time limit in seconds.
    pub rlimit_cpu_secs: u64,
    /// Hard max file size in bytes.
    pub rlimit_fsize_bytes: u64,
    /// Hard process/thread cap.
    pub rlimit_nproc: u64,
    /// Hard open file descriptor cap.
    pub rlimit_nofile: u64,
    /// Optional expected SHA-256 hex digest of `ftlc-caisson`.
    pub ftlc_sha256_pin: Option<String>,
    /// Optional expected SHA-256 hex digest of `clang++`.
    pub clang_sha256_pin: Option<String>,
}

impl Default for JailPolicy {
    fn default() -> Self {
        Self {
            mode: JailMode::Mock,
            rlimit_as_bytes: DEFAULT_RLIMIT_AS_BYTES,
            rlimit_cpu_secs: DEFAULT_RLIMIT_CPU_SECS,
            rlimit_fsize_bytes: DEFAULT_RLIMIT_FSIZE_BYTES,
            rlimit_nproc: DEFAULT_RLIMIT_NPROC,
            rlimit_nofile: DEFAULT_RLIMIT_NOFILE,
            ftlc_sha256_pin: None,
            clang_sha256_pin: None,
        }
    }
}

/// Host toolchain and Linux namespace capability probe report returned by [`probe_host_capabilities`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostJailCapabilities {
    /// Target operating system (`"linux"`, `"macos"`, etc.).
    pub os: String,
    /// Target CPU architecture.
    pub arch: String,
    /// Whether unprivileged `unshare` namespace isolation is available on this host.
    pub unshare_available: bool,
    /// Optional discovered path to `ftlc-caisson` / `ftlc`.
    pub ftlc_path: Option<PathBuf>,
    /// Optional discovered path to `clang++` / `clang`.
    pub clang_path: Option<PathBuf>,
    /// Effective recommended execution mode.
    pub recommended_mode: JailMode,
}

/// Output captured from a Plane-A sandboxed compilation run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JailCompileOutput {
    /// Mode used (`Live` or `Mock`).
    pub mode: JailMode,
    /// Compiled Wasm bytecode (if emitted by toolchain).
    pub wasm_bytes: Vec<u8>,
    /// Optional parsed `--facts` static certification report.
    pub facts_report: Option<CaissonFactsReportV1>,
    /// Captured stderr diagnostics (scrubbed).
    pub stderr: String,
}

/// Computes lowercase SHA-256 hex digest of a file on disk and compares it against `expected_hex`.
pub fn verify_binary_sha256(path: &Path, expected_hex: &str) -> Result<String, JailError> {
    let bytes = std::fs::read(path)?;
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    let actual = hex::encode(hasher.finalize());
    if actual != expected_hex.to_ascii_lowercase() {
        return Err(JailError::BinaryPinMismatch {
            path: path.display().to_string(),
            expected: expected_hex.to_owned(),
            actual,
        });
    }
    Ok(actual)
}

/// Probes host OS, Linux `unshare` availability, and optional `ftlc`/`clang` binaries.
#[must_use]
pub fn probe_host_capabilities() -> HostJailCapabilities {
    let find_in_path = |bin: &str| -> Option<PathBuf> {
        let path_var = std::env::var_os("PATH")?;
        std::env::split_paths(&path_var)
            .map(|dir| dir.join(bin))
            .find(|p| p.is_file())
    };
    let unshare_available = cfg!(target_os = "linux") && find_in_path("unshare").is_some();
    let ftlc_path = find_in_path("ftlc-caisson").or_else(|| find_in_path("ftlc"));
    let clang_path = find_in_path("clang++").or_else(|| find_in_path("clang"));
    let recommended_mode = if unshare_available && ftlc_path.is_some() && clang_path.is_some() {
        JailMode::Live
    } else {
        JailMode::Mock
    };
    HostJailCapabilities {
        os: std::env::consts::OS.to_owned(),
        arch: std::env::consts::ARCH.to_owned(),
        unshare_available,
        ftlc_path,
        clang_path,
        recommended_mode,
    }
}
