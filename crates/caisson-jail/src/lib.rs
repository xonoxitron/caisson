//! # `caisson-jail`
//!
//! Plane-A ephemeral unprivileged sandbox runner for SHA-256-pinned `ftlc-caisson` and
//! `clang` toolchains:
//! - Toolchain pin manifest parsing & fail-closed third-party plugin bans ([`pin`])
//! - Pre-stage input hardening (symlinks, FIFOs/devices, `..`, absolute paths, NUL bytes,
//!   `<linux/*>`/`<sys/*>` headers, `> 1 MiB` caps, and Unix `(dev, ino)` TOCTOU checks) ([`stage`])
//! - Ephemeral Linux namespace (`unshare`) + `prlimit` + kill/reap timeout sandbox runner
//!   with post-run `.o`/`.a`/`.so`/`.dylib`/`.dll` scrubbing and deterministic cross-OS
//!   mock/native mode across Linux and macOS ([`runner`])

#![forbid(unsafe_code)]

pub mod pin;
pub mod runner;
pub mod stage;

use std::path::PathBuf;

use caisson_protocol::CaissonFactsReportV1;
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub use crate::pin::{
    compute_binary_sha256, resolve_required_pin, verify_binary_sha256, verify_live_binary_pin,
    BinaryPinSection, FirstPartyPluginsSection, FtlcPinManifest, HardeningSection, UpstreamSection,
};
pub use crate::runner::{
    check_forbidden_artifact_name, compile_portable_cpp_with_clang_wasm, probe_host_capabilities,
    probe_jail_readiness, probe_jail_readiness_with_pin, run_command_with_timeout,
    run_jailed_compile, scrub_output_directory, JailCompileRequest, JailReadinessReport,
    MockArtifactBundle, TimedCommandOutput, FORBIDDEN_OBJECT_EXTENSIONS,
};
pub use crate::stage::{
    read_regular_file_hardened, read_relative_file_hardened, scan_spec_directives, stage_inputs,
    stage_spec_bytes, stage_spec_file, validate_host_input_path, validate_relative_path,
    verify_same_inode, StagePolicy, StagedWorkspace, DEFAULT_FORBIDDEN_HEADER_PREFIXES,
    MAX_STAGE_FILE_BYTES, MAX_STAGE_TOTAL_BYTES,
};

/// Default Plane-A address-space memory ceiling (`1 GiB`).
pub const DEFAULT_RLIMIT_AS_BYTES: u64 = 1024 * 1024 * 1024;

/// Hard maximum permitted Plane-A address-space memory ceiling (`4 GiB`).
pub const MAX_RLIMIT_AS_BYTES: u64 = 4 * 1024 * 1024 * 1024;

/// Default Plane-A CPU time limit (`5 seconds`).
pub const DEFAULT_RLIMIT_CPU_SECS: u64 = 5;

/// Hard maximum permitted Plane-A CPU time limit (`30 seconds`).
pub const MAX_RLIMIT_CPU_SECS: u64 = 30;

/// Default Plane-A maximum output file size (`32 MiB`).
pub const DEFAULT_RLIMIT_FSIZE_BYTES: u64 = 32 * 1024 * 1024;

/// Hard maximum permitted Plane-A output file size (`128 MiB`).
pub const MAX_RLIMIT_FSIZE_BYTES: u64 = 128 * 1024 * 1024;

/// Default Plane-A maximum process/thread count (`16`).
pub const DEFAULT_RLIMIT_NPROC: u64 = 16;

/// Hard maximum permitted Plane-A process/thread count (`64`).
pub const MAX_RLIMIT_NPROC: u64 = 64;

/// Default Plane-A maximum open file descriptors (`64`).
pub const DEFAULT_RLIMIT_NOFILE: u64 = 64;

/// Hard maximum permitted Plane-A open file descriptors (`256`).
pub const MAX_RLIMIT_NOFILE: u64 = 256;

/// Default Plane-A wall-clock execution timeout (`10 seconds`).
pub const DEFAULT_WALL_TIMEOUT_SECS: u64 = 10;

/// Hard maximum permitted Plane-A wall-clock execution timeout (`60 seconds`).
pub const MAX_WALL_TIMEOUT_SECS: u64 = 60;

/// Errors returned by `caisson-jail` sandbox policy, binary pinning, staging, or execution.
#[derive(Debug, Error)]
pub enum JailError {
    /// I/O error staging jail inputs, inspecting metadata, or reading outputs.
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

    /// Compiler binary path is a symbolic link (always rejected fail-closed).
    #[error("symlinked compiler binary rejected fail-closed: `{0}`")]
    SymlinkBinaryRejected(String),

    /// Pin manifest attempted to enable third-party `FTLC_PLUGIN` loading.
    #[error(
        "third-party FTLC plugins are strictly forbidden (allow_third_party_plugins must be false)"
    )]
    ThirdPartyPluginsForbidden,

    /// Toolchain pin manifest failed TOML parsing or policy validation.
    #[error("invalid toolchain pin manifest: {0}")]
    InvalidPinManifest(String),

    /// Live execution attempted without satisfying a required or configured SHA-256 pin.
    #[error("unpinned live execution rejected for `{tool}`: {reason}")]
    UnpinnedLiveExecution {
        /// Tool name (e.g., `"ftlc-caisson"`).
        tool: String,
        /// Failure rationale.
        reason: String,
    },

    /// Forbidden symlink, absolute path, NUL byte, backslash, or `..` traversal detected.
    #[error("forbidden path escape detected: `{0}`")]
    PathEscape(String),

    /// Forbidden OS header prefix (`<linux/*>`, `<sys/*>`, `<asm/*>`) referenced in spec.
    #[error("forbidden OS header directive rejected: `{0}`")]
    ForbiddenHeader(String),

    /// Input or binary path is not a regular file (e.g., FIFO, socket, device, or directory).
    #[error("unsupported non-regular file type for `{path}`: {detail}")]
    UnsupportedFileType {
        /// Path that failed regular-file verification.
        path: String,
        /// Observed file type detail.
        detail: String,
    },

    /// Staged input or output file exceeded configured byte ceiling.
    #[error("file `{path}` size {actual_bytes} bytes exceeds limit of {max_bytes} bytes")]
    InputTooLarge {
        /// Path that exceeded the size cap.
        path: String,
        /// Observed size in bytes.
        actual_bytes: u64,
        /// Hard maximum permitted bytes.
        max_bytes: u64,
    },

    /// Post-open `(dev, ino)` metadata did not match pre-open `symlink_metadata` (TOCTOU swap).
    #[error("TOCTOU inode mismatch detected while opening `{path}`")]
    ToctouMismatch {
        /// Path where `(dev, ino)` changed between stat and open.
        path: String,
    },

    /// Forbidden object/shared-library artifact (`.o`, `.a`, `.so`, `.dylib`, `.dll`) in `/out`.
    #[error("forbidden object artifact `{0}` rejected from Plane-A output")]
    ForbiddenObjectArtifact(String),

    /// Sandbox resource-limit, timeout, or argument policy failed validation.
    #[error("invalid jail policy: {0}")]
    InvalidPolicy(String),

    /// Required external toolchain binary or Linux namespace support was unavailable in live mode.
    #[error("toolchain or sandbox prerequisite unavailable in live mode: {0}")]
    ToolchainUnavailable(String),

    /// Sandboxed child exceeded wall-clock timeout and was killed and reaped.
    #[error("jailed compiler `{tool}` timed out after {timeout_secs}s and was killed")]
    ExecutionTimeout {
        /// Tool name.
        tool: String,
        /// Wall-clock timeout in seconds.
        timeout_secs: u64,
    },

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
    /// Hard address-space limit in bytes (`1..=MAX_RLIMIT_AS_BYTES`).
    pub rlimit_as_bytes: u64,
    /// Hard CPU time limit in seconds (`1..=MAX_RLIMIT_CPU_SECS`).
    pub rlimit_cpu_secs: u64,
    /// Hard max file size in bytes (`1..=MAX_RLIMIT_FSIZE_BYTES`).
    pub rlimit_fsize_bytes: u64,
    /// Hard process/thread cap (`1..=MAX_RLIMIT_NPROC`).
    pub rlimit_nproc: u64,
    /// Hard open file descriptor cap (`1..=MAX_RLIMIT_NOFILE`).
    pub rlimit_nofile: u64,
    /// Hard wall-clock timeout in seconds (`1..=MAX_WALL_TIMEOUT_SECS`).
    pub wall_timeout_secs: u64,
    /// Optional expected SHA-256 hex digest of `ftlc-caisson`.
    pub ftlc_sha256_pin: Option<String>,
    /// Optional expected SHA-256 hex digest of `clang++`.
    pub clang_sha256_pin: Option<String>,
    /// When `true`, live execution fails closed unless a non-empty SHA-256 pin is verified.
    pub require_binary_pin: bool,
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
            wall_timeout_secs: DEFAULT_WALL_TIMEOUT_SECS,
            ftlc_sha256_pin: None,
            clang_sha256_pin: None,
            require_binary_pin: false,
        }
    }
}

impl JailPolicy {
    /// Constructs a strict Plane-A live-mode policy requiring SHA-256 binary pinning.
    #[must_use]
    pub fn strict_live(ftlc_sha256_pin: Option<String>) -> Self {
        Self {
            mode: JailMode::Live,
            ftlc_sha256_pin,
            require_binary_pin: true,
            ..Self::default()
        }
    }

    /// Validates all `RLIMIT_*`, timeout ceilings, and optional SHA-256 pin syntax fail-closed.
    pub fn validate(&self) -> Result<(), JailError> {
        if self.rlimit_as_bytes == 0 || self.rlimit_as_bytes > MAX_RLIMIT_AS_BYTES {
            return Err(JailError::InvalidPolicy(format!(
                "rlimit_as_bytes={} must be in 1..={MAX_RLIMIT_AS_BYTES}",
                self.rlimit_as_bytes
            )));
        }
        if self.rlimit_cpu_secs == 0 || self.rlimit_cpu_secs > MAX_RLIMIT_CPU_SECS {
            return Err(JailError::InvalidPolicy(format!(
                "rlimit_cpu_secs={} must be in 1..={MAX_RLIMIT_CPU_SECS}",
                self.rlimit_cpu_secs
            )));
        }
        if self.rlimit_fsize_bytes == 0 || self.rlimit_fsize_bytes > MAX_RLIMIT_FSIZE_BYTES {
            return Err(JailError::InvalidPolicy(format!(
                "rlimit_fsize_bytes={} must be in 1..={MAX_RLIMIT_FSIZE_BYTES}",
                self.rlimit_fsize_bytes
            )));
        }
        if self.rlimit_nproc == 0 || self.rlimit_nproc > MAX_RLIMIT_NPROC {
            return Err(JailError::InvalidPolicy(format!(
                "rlimit_nproc={} must be in 1..={MAX_RLIMIT_NPROC}",
                self.rlimit_nproc
            )));
        }
        if self.rlimit_nofile == 0 || self.rlimit_nofile > MAX_RLIMIT_NOFILE {
            return Err(JailError::InvalidPolicy(format!(
                "rlimit_nofile={} must be in 1..={MAX_RLIMIT_NOFILE}",
                self.rlimit_nofile
            )));
        }
        if self.wall_timeout_secs == 0 || self.wall_timeout_secs > MAX_WALL_TIMEOUT_SECS {
            return Err(JailError::InvalidPolicy(format!(
                "wall_timeout_secs={} must be in 1..={MAX_WALL_TIMEOUT_SECS}",
                self.wall_timeout_secs
            )));
        }
        if let Some(pin) = self.ftlc_sha256_pin.as_deref() {
            if pin.trim().is_empty() {
                return Err(JailError::UnpinnedLiveExecution {
                    tool: "ftlc-caisson".to_owned(),
                    reason: "configured ftlc_sha256_pin is empty".to_owned(),
                });
            }
            if !pin::is_valid_sha256_pin_str(pin) {
                return Err(JailError::InvalidPolicy(format!(
                    "ftlc_sha256_pin `{pin}` is not a valid 64-hex SHA-256 digest"
                )));
            }
        }
        if let Some(pin) = self.clang_sha256_pin.as_deref() {
            if pin.trim().is_empty() {
                return Err(JailError::UnpinnedLiveExecution {
                    tool: "clang++".to_owned(),
                    reason: "configured clang_sha256_pin is empty".to_owned(),
                });
            }
            if !pin::is_valid_sha256_pin_str(pin) {
                return Err(JailError::InvalidPolicy(format!(
                    "clang_sha256_pin `{pin}` is not a valid 64-hex SHA-256 digest"
                )));
            }
        }
        Ok(())
    }
}

/// Host toolchain and Linux namespace capability probe report returned by [`probe_host_capabilities`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostJailCapabilities {
    /// Target operating system (`"linux"`, `"macos"`, etc.).
    pub os: String,
    /// Target CPU architecture.
    pub arch: String,
    /// Whether unprivileged `unshare` namespace isolation is operational on this host.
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
    /// Canonical `"blake3:<64-hex>"` digest of the staged specification input.
    pub staged_spec_blake3: String,
    /// Compiled Wasm bytecode (if emitted by toolchain or supplied in mock mode).
    pub wasm_bytes: Vec<u8>,
    /// Optional parsed `--facts` static certification report.
    pub facts_report: Option<CaissonFactsReportV1>,
    /// Scrubbed relative output filenames observed inside the isolated `/out` directory.
    pub output_files: Vec<String>,
    /// Captured stderr diagnostics (scrubbed and size-bounded).
    pub stderr: String,
}
