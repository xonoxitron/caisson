//! Ephemeral Plane-A sandbox runner supporting both Linux unprivileged namespace isolation
//! (`unshare` + `prlimit` + kill/reap timeout) and deterministic cross-OS mock/native execution
//! across Linux and macOS, plus host readiness probing for `caisson doctor --json`.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use caisson_protocol::CaissonFactsReportV1;
use serde::{Deserialize, Serialize};

use crate::pin::{describe_file_type, verify_live_binary_pin, FtlcPinManifest};
use crate::stage::{read_regular_file_hardened, stage_inputs, validate_relative_path, StagePolicy};
use crate::{HostJailCapabilities, JailCompileOutput, JailError, JailMode, JailPolicy};

/// Mandatory baseline forbidden object and shared-library extensions rejected from Plane-A `/out`.
pub const FORBIDDEN_OBJECT_EXTENSIONS: &[&str] = &[".o", ".a", ".so", ".dylib", ".dll"];

/// Maximum captured stdout/stderr bytes retained per child process (`256 KiB`).
const MAX_CAPTURED_STREAM_BYTES: usize = 256 * 1024;

/// Maximum directory nesting depth walked during post-run output scrubbing.
const MAX_SCRUB_DEPTH: usize = 8;

/// Timeout used when probing Linux unprivileged user namespace readiness (`2 seconds`).
#[cfg(target_os = "linux")]
const USERNS_PROBE_TIMEOUT: Duration = Duration::from_secs(2);

/// Caller-provided deterministic artifact bundle used in [`JailMode::Mock`] (Linux & macOS).
///
/// Every materialized output still flows through the isolated `out/` scratch directory,
/// `rlimit_fsize_bytes` enforcement, and post-run `.o`/`.a`/`.so`/`.dylib`/`.dll` scrubbing.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MockArtifactBundle {
    /// Compiled Wasm MVP bytecode to materialize as `guard.wasm`.
    pub wasm_bytes: Vec<u8>,
    /// Optional static `--facts` certification report to materialize as `facts.json`.
    pub facts_report: Option<CaissonFactsReportV1>,
    /// Additional named scratch outputs to materialize into `/out` before scrubbing
    /// (enables deterministic red-team testing of `.o`/`.a`/`.so`/`.dylib`/`.dll` rejection).
    pub extra_outputs: BTreeMap<String, Vec<u8>>,
    /// Optional synthetic stderr text to return.
    pub stderr: String,
}

/// Complete compilation request submitted to [`run_jailed_compile`].
#[derive(Debug, Clone)]
pub struct JailCompileRequest {
    /// Path to the primary `.csn` or `.caisson.cpp` specification file on disk.
    pub spec_path: PathBuf,
    /// Optional base directory for resolving `extra_relative_inputs`.
    pub include_base_dir: Option<PathBuf>,
    /// Optional relative include/schema paths to harden and stage alongside `spec_path`.
    pub extra_relative_inputs: Vec<String>,
    /// Optional parsed `plugins/ftlc.pin.toml` manifest enforcing plugin/pin/hardening policy.
    pub pin_manifest: Option<FtlcPinManifest>,
    /// Optional explicit path to the compiler binary (`ftlc-caisson` or `clang++`).
    pub compiler_binary: Option<PathBuf>,
    /// Optional additional compiler CLI flags (object-output flags such as `-c` are forbidden).
    pub extra_compiler_args: Vec<String>,
    /// Optional caller-provided artifacts materialized in [`JailMode::Mock`].
    pub mock_artifacts: Option<MockArtifactBundle>,
}

impl JailCompileRequest {
    /// Creates a minimal compilation request for `spec_path`.
    #[must_use]
    pub fn new(spec_path: PathBuf) -> Self {
        Self {
            spec_path,
            include_base_dir: None,
            extra_relative_inputs: Vec::new(),
            pin_manifest: None,
            compiler_binary: None,
            extra_compiler_args: Vec::new(),
            mock_artifacts: None,
        }
    }
}

/// Detailed Plane-A host readiness report returned by [`probe_jail_readiness`] for
/// `caisson doctor --json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JailReadinessReport {
    /// Target operating system (`"linux"`, `"macos"`, etc.).
    pub os: String,
    /// Target CPU architecture (`"x86_64"`, `"aarch64"`, etc.).
    pub arch: String,
    /// Discovered path to `unshare`, if present on Linux.
    pub unshare_binary: Option<PathBuf>,
    /// Discovered path to `prlimit`, if present on Linux.
    pub prlimit_binary: Option<PathBuf>,
    /// True iff unprivileged `unshare --user --map-root-user --net --pid --ipc --mount --fork`
    /// succeeded during live probing.
    pub userns_permitted: bool,
    /// Human-readable diagnostic describing namespace probe status.
    pub userns_detail: String,
    /// Discovered path to `ftlc-caisson` or `ftlc`, if installed.
    pub ftlc_path: Option<PathBuf>,
    /// Discovered path to `clang++` or `clang`, if installed.
    pub clang_path: Option<PathBuf>,
    /// Result of validating `plugins/ftlc.pin.toml` if discovered or explicitly supplied.
    pub pin_manifest_valid: Option<bool>,
    /// True iff a SHA-256 binary pin is configured for the current host in the pin manifest.
    pub pin_configured_for_host: bool,
    /// True iff Linux live namespace jail execution with `ftlc-caisson` is ready on this host.
    pub live_mode_ready: bool,
    /// True iff deterministic cross-OS mock/native mode is ready (always `true`).
    pub mock_mode_ready: bool,
    /// Recommended Plane-A execution mode for this host.
    pub recommended_mode: JailMode,
    /// Actionable status notes for operators and CI diagnostics.
    pub notes: Vec<String>,
}

/// Checks whether a candidate output filename represents a forbidden object or shared-library
/// artifact (`.o`, `.a`, `.so`, `.dylib`, `.dll`, versioned `.so.*`/`.dylib.*`, or any extra
/// manifest-configured suffix).
pub fn check_forbidden_artifact_name(
    name: &str,
    extra_forbidden_exts: &[String],
) -> Result<(), JailError> {
    let lowered = name.trim().to_ascii_lowercase();
    for ext in FORBIDDEN_OBJECT_EXTENSIONS
        .iter()
        .copied()
        .chain(extra_forbidden_exts.iter().map(String::as_str))
    {
        let ext_lower = ext.trim().to_ascii_lowercase();
        if ext_lower.is_empty() {
            continue;
        }
        if lowered.ends_with(&ext_lower) {
            return Err(JailError::ForbiddenObjectArtifact(name.to_owned()));
        }
    }
    if lowered.contains(".so.") || lowered.contains(".dylib.") {
        return Err(JailError::ForbiddenObjectArtifact(name.to_owned()));
    }
    Ok(())
}

/// Recursively inspects the isolated Plane-A output directory after compilation, rejecting any
/// symlink, non-regular file (FIFO/socket/device), or forbidden `.o`/`.a`/`.so`/`.dylib`/`.dll`
/// artifact before any output leaves Plane A.
///
/// Returns the deterministically sorted list of verified relative output filenames.
pub fn scrub_output_directory(
    out_dir: &Path,
    extra_forbidden_exts: &[String],
) -> Result<Vec<String>, JailError> {
    let mut verified_files = Vec::new();
    let mut stack: Vec<(PathBuf, PathBuf, usize)> =
        vec![(out_dir.to_path_buf(), PathBuf::new(), 0)];

    while let Some((dir_path, rel_prefix, depth)) = stack.pop() {
        if depth > MAX_SCRUB_DEPTH {
            return Err(JailError::PathEscape(format!(
                "output directory nesting depth exceeded {MAX_SCRUB_DEPTH}"
            )));
        }
        for entry in fs::read_dir(&dir_path)? {
            let entry = entry?;
            let path = entry.path();
            let file_name = entry.file_name();
            let rel_path = rel_prefix.join(&file_name);
            let rel_str = rel_path.to_string_lossy().into_owned();

            let meta = fs::symlink_metadata(&path)?;
            if meta.file_type().is_symlink() {
                return Err(JailError::PathEscape(format!(
                    "symlink output rejected from Plane-A /out: `{rel_str}`"
                )));
            }
            if meta.file_type().is_dir() {
                stack.push((path, rel_path, depth + 1));
                continue;
            }
            if !meta.file_type().is_file() {
                return Err(JailError::UnsupportedFileType {
                    path: rel_str,
                    detail: describe_file_type(&meta.file_type()),
                });
            }

            check_forbidden_artifact_name(&rel_str, extra_forbidden_exts)?;
            verified_files.push(rel_str);
        }
    }

    verified_files.sort();
    Ok(verified_files)
}

/// Validates additional compiler flags, forbidding object-compilation flags (`-c`, `--compile`).
fn validate_compiler_args(args: &[String]) -> Result<(), JailError> {
    for arg in args {
        if arg.contains('\0') {
            return Err(JailError::InvalidPolicy(
                "compiler argument contains NUL byte".to_owned(),
            ));
        }
        if arg == "-c" || arg == "--compile" {
            return Err(JailError::InvalidPolicy(
                "object compilation flag `-c` / `--compile` is forbidden in Plane-A".to_owned(),
            ));
        }
    }
    Ok(())
}

/// Executes a Plane-A sandboxed compilation in either [`JailMode::Live`] (Linux namespaces +
/// `prlimit` + timeout) or [`JailMode::Mock`] (deterministic cross-OS sandbox).
///
/// Both modes enforce identical policy validation, pin manifest validation (`allow_third_party_plugins
/// == false`), binary symlink/SHA-256 checks (when a compiler binary is provided), pre-stage
/// hardening (symlinks, FIFOs/devices, `..`, absolute paths, NULs, `<linux/*>`/`<sys/*>`, `> 1 MiB`,
/// Unix `(dev, ino)` TOCTOU), `rlimit_fsize_bytes` enforcement, and post-run `.o`/`.a`/`.so`/
/// `.dylib`/`.dll` scrubbing.
pub fn run_jailed_compile(
    request: &JailCompileRequest,
    policy: &JailPolicy,
) -> Result<JailCompileOutput, JailError> {
    policy.validate()?;
    validate_compiler_args(&request.extra_compiler_args)?;

    if let Some(manifest) = request.pin_manifest.as_ref() {
        manifest.validate()?;
    }

    let stage_policy = match request.pin_manifest.as_ref() {
        Some(manifest) => StagePolicy::from_pin_manifest(manifest),
        None => StagePolicy::default(),
    };
    let extra_forbidden_exts: Vec<String> = request
        .pin_manifest
        .as_ref()
        .map(|m| m.hardening.forbid_object_outputs.clone())
        .unwrap_or_default();

    let extra_refs: Vec<&str> = request
        .extra_relative_inputs
        .iter()
        .map(String::as_str)
        .collect();
    let staged = stage_inputs(
        &request.spec_path,
        request.include_base_dir.as_deref(),
        &extra_refs,
        &stage_policy,
    )?;

    match policy.mode {
        JailMode::Mock => {
            if let Some(bin_path) = request.compiler_binary.as_deref() {
                verify_live_binary_pin(
                    "ftlc-caisson",
                    bin_path,
                    policy.ftlc_sha256_pin.as_deref(),
                    request.pin_manifest.as_ref(),
                    policy.require_binary_pin,
                )?;
            }

            let mock = request.mock_artifacts.clone().unwrap_or_default();
            if mock.wasm_bytes.len() as u64 > policy.rlimit_fsize_bytes {
                return Err(JailError::InputTooLarge {
                    path: "guard.wasm".to_owned(),
                    actual_bytes: mock.wasm_bytes.len() as u64,
                    max_bytes: policy.rlimit_fsize_bytes,
                });
            }
            let wasm_out_path = staged.out_dir().join("guard.wasm");
            fs::write(&wasm_out_path, &mock.wasm_bytes)?;

            if let Some(facts) = mock.facts_report.as_ref() {
                let facts_json = serde_json::to_vec_pretty(facts).map_err(|err| {
                    JailError::InvalidPolicy(format!("failed to serialize mock facts: {err}"))
                })?;
                if facts_json.len() as u64 > policy.rlimit_fsize_bytes {
                    return Err(JailError::InputTooLarge {
                        path: "facts.json".to_owned(),
                        actual_bytes: facts_json.len() as u64,
                        max_bytes: policy.rlimit_fsize_bytes,
                    });
                }
                fs::write(staged.out_dir().join("facts.json"), facts_json)?;
            }

            for (rel_name, bytes) in &mock.extra_outputs {
                let safe_rel = validate_relative_path(rel_name, &[])?;
                if bytes.len() as u64 > policy.rlimit_fsize_bytes {
                    return Err(JailError::InputTooLarge {
                        path: rel_name.clone(),
                        actual_bytes: bytes.len() as u64,
                        max_bytes: policy.rlimit_fsize_bytes,
                    });
                }
                let dest = staged.out_dir().join(&safe_rel);
                if let Some(parent) = dest.parent() {
                    fs::create_dir_all(parent)?;
                }
                fs::write(&dest, bytes)?;
            }

            let output_files = scrub_output_directory(staged.out_dir(), &extra_forbidden_exts)?;
            let wasm_bytes = read_regular_file_hardened(&wasm_out_path, policy.rlimit_fsize_bytes)?;

            Ok(JailCompileOutput {
                mode: JailMode::Mock,
                staged_spec_blake3: staged.staged_spec_blake3().to_owned(),
                wasm_bytes,
                facts_report: mock.facts_report,
                output_files,
                stderr: truncate_captured_text(&mock.stderr),
            })
        }
        JailMode::Live => {
            #[cfg(target_os = "linux")]
            {
                run_linux_live_compile(request, policy, &staged, &extra_forbidden_exts)
            }
            #[cfg(not(target_os = "linux"))]
            {
                let _ = (staged, extra_forbidden_exts);
                Err(JailError::ToolchainUnavailable(format!(
                    "Linux namespace jail (`unshare`) is unavailable on `{}`; use JailMode::Mock on non-Linux hosts",
                    std::env::consts::OS
                )))
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn run_linux_live_compile(
    request: &JailCompileRequest,
    policy: &JailPolicy,
    staged: &crate::stage::StagedWorkspace,
    extra_forbidden_exts: &[String],
) -> Result<JailCompileOutput, JailError> {
    let unshare_path = find_in_path("unshare").ok_or_else(|| {
        JailError::ToolchainUnavailable("`unshare` binary not found in PATH".to_owned())
    })?;
    let (userns_ok, userns_detail) = probe_linux_userns(&unshare_path);
    if !userns_ok {
        return Err(JailError::ToolchainUnavailable(format!(
            "Linux unprivileged user namespace unavailable: {userns_detail}"
        )));
    }

    let compiler_path = match request.compiler_binary.clone() {
        Some(p) => p,
        None => find_in_path("ftlc-caisson")
            .or_else(|| find_in_path("ftlc"))
            .ok_or_else(|| {
                JailError::ToolchainUnavailable(
                    "`ftlc-caisson` (or `ftlc`) compiler binary not found in PATH".to_owned(),
                )
            })?,
    };

    match fs::symlink_metadata(&compiler_path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(JailError::SymlinkBinaryRejected(
                compiler_path.display().to_string(),
            ));
        }
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Err(JailError::ToolchainUnavailable(format!(
                "compiler binary `{}` does not exist",
                compiler_path.display()
            )));
        }
        Err(err) => return Err(JailError::Io(err)),
    }

    verify_live_binary_pin(
        "ftlc-caisson",
        &compiler_path,
        policy.ftlc_sha256_pin.as_deref(),
        request.pin_manifest.as_ref(),
        policy.require_binary_pin,
    )?;

    let out_wasm_path = staged.out_dir().join("guard.wasm");
    let out_facts_path = staged.out_dir().join("facts.json");

    let mut cmd = Command::new(&unshare_path);
    cmd.env_clear();
    cmd.env("FTLC_JOBS", "4");
    cmd.env("LC_ALL", "C");
    cmd.env("TMPDIR", staged.out_dir());
    cmd.current_dir(staged.out_dir());
    cmd.args([
        "--user",
        "--map-root-user",
        "--net",
        "--pid",
        "--ipc",
        "--mount",
        "--fork",
    ]);

    if let Some(prlimit_path) = find_in_path("prlimit") {
        cmd.arg(prlimit_path);
        cmd.arg(format!("--as={}", policy.rlimit_as_bytes));
        cmd.arg(format!("--cpu={}", policy.rlimit_cpu_secs));
        cmd.arg(format!("--fsize={}", policy.rlimit_fsize_bytes));
        cmd.arg(format!("--nproc={}", policy.rlimit_nproc));
        cmd.arg(format!("--nofile={}", policy.rlimit_nofile));
        cmd.arg("--");
    }

    cmd.arg(&compiler_path);
    cmd.arg("--target=wasm32-wasi");
    cmd.arg("-O3");
    cmd.arg(format!("--facts={}", out_facts_path.display()));
    cmd.arg("-o");
    cmd.arg(&out_wasm_path);
    for arg in &request.extra_compiler_args {
        cmd.arg(arg);
    }
    cmd.arg(staged.staged_spec_path());

    let outcome = run_command_with_timeout(
        &mut cmd,
        "ftlc-caisson",
        Duration::from_secs(policy.wall_timeout_secs),
    )?;

    // Always scrub /out even on non-zero exit so forbidden artifacts are surfaced immediately.
    let output_files = scrub_output_directory(staged.out_dir(), extra_forbidden_exts)?;

    if !outcome.status.success() {
        return Err(JailError::ExecutionFailed {
            tool: "ftlc-caisson".to_owned(),
            code: outcome.status.code(),
            stderr: outcome.stderr,
        });
    }

    let wasm_bytes = read_regular_file_hardened(&out_wasm_path, policy.rlimit_fsize_bytes)?;
    if wasm_bytes.is_empty() {
        return Err(JailError::ExecutionFailed {
            tool: "ftlc-caisson".to_owned(),
            code: outcome.status.code(),
            stderr:
                "live jailed compiler produced empty guard.wasm (0 bytes); refusing silent fallback"
                    .to_owned(),
        });
    }
    let facts_report = if out_facts_path.exists() {
        let raw_facts = read_regular_file_hardened(&out_facts_path, policy.rlimit_fsize_bytes)?;
        let parsed: CaissonFactsReportV1 =
            serde_json::from_slice(&raw_facts).map_err(|err| JailError::ExecutionFailed {
                tool: "ftlc-caisson".to_owned(),
                code: outcome.status.code(),
                stderr: format!("invalid --facts JSON output: {err}"),
            })?;
        Some(parsed)
    } else {
        None
    };

    Ok(JailCompileOutput {
        mode: JailMode::Live,
        staged_spec_blake3: staged.staged_spec_blake3().to_owned(),
        wasm_bytes,
        facts_report,
        output_files,
        stderr: outcome.stderr,
    })
}

/// Captured exit status and size-bounded stdout/stderr from a timed child execution.
#[derive(Debug)]
pub struct TimedCommandOutput {
    /// Final process exit status.
    pub status: ExitStatus,
    /// Bounded UTF-8-lossy stdout output (up to 256 KiB).
    pub stdout: String,
    /// Bounded UTF-8-lossy stderr output (up to 256 KiB).
    pub stderr: String,
}

/// Spawns `cmd` with null stdin and bounded piped stdout/stderr, enforcing `timeout` by killing
/// and reaping the child process so zero zombie processes can leak.
pub fn run_command_with_timeout(
    cmd: &mut Command,
    tool: &str,
    timeout: Duration,
) -> Result<TimedCommandOutput, JailError> {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn()?;
    wait_child_with_timeout(&mut child, tool, timeout)
}

fn wait_child_with_timeout(
    child: &mut Child,
    tool: &str,
    timeout: Duration,
) -> Result<TimedCommandOutput, JailError> {
    let stdout_handle = child.stdout.take().map(spawn_bounded_reader);
    let stderr_handle = child.stderr.take().map(spawn_bounded_reader);

    let start = Instant::now();
    let status = loop {
        match child.try_wait()? {
            Some(status) => break status,
            None => {
                if start.elapsed() >= timeout {
                    // Kill and unconditionally reap child so zero zombie processes remain.
                    let _ = child.kill();
                    let _ = child.wait();
                    join_reader(stdout_handle);
                    join_reader(stderr_handle);
                    return Err(JailError::ExecutionTimeout {
                        tool: tool.to_owned(),
                        timeout_secs: timeout.as_secs(),
                    });
                }
                thread::sleep(Duration::from_millis(5));
            }
        }
    };

    let stdout_bytes = join_reader(stdout_handle);
    let stderr_bytes = join_reader(stderr_handle);
    Ok(TimedCommandOutput {
        status,
        stdout: String::from_utf8_lossy(&stdout_bytes).into_owned(),
        stderr: String::from_utf8_lossy(&stderr_bytes).into_owned(),
    })
}

fn spawn_bounded_reader<R: std::io::Read + Send + 'static>(
    mut reader: R,
) -> thread::JoinHandle<Vec<u8>> {
    thread::spawn(move || {
        let mut retained = Vec::new();
        let mut buf = [0u8; 8192];
        while let Ok(n) = reader.read(&mut buf) {
            if n == 0 {
                break;
            }
            if retained.len() < MAX_CAPTURED_STREAM_BYTES {
                let remaining = MAX_CAPTURED_STREAM_BYTES - retained.len();
                let take = n.min(remaining);
                retained.extend_from_slice(&buf[..take]);
            }
        }
        retained
    })
}

fn join_reader(handle: Option<thread::JoinHandle<Vec<u8>>>) -> Vec<u8> {
    match handle {
        Some(h) => h.join().unwrap_or_default(),
        None => Vec::new(),
    }
}

fn truncate_captured_text(s: &str) -> String {
    if s.len() <= MAX_CAPTURED_STREAM_BYTES {
        return s.to_owned();
    }
    let mut end = MAX_CAPTURED_STREAM_BYTES;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_owned()
}

fn find_in_path(bin: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    std::env::split_paths(&path_var)
        .map(|dir| dir.join(bin))
        .find(|p| p.is_file())
}

#[cfg(target_os = "linux")]
fn probe_linux_userns(unshare_path: &Path) -> (bool, String) {
    let mut cmd = Command::new(unshare_path);
    cmd.env_clear();
    cmd.args([
        "--user",
        "--map-root-user",
        "--net",
        "--pid",
        "--ipc",
        "--mount",
        "--fork",
        "true",
    ]);
    match run_command_with_timeout(&mut cmd, "unshare-probe", USERNS_PROBE_TIMEOUT) {
        Ok(out) if out.status.success() => (
            true,
            "unprivileged user/net/pid/ipc/mount namespaces operational".to_owned(),
        ),
        Ok(out) => {
            let detail = out.stderr.trim();
            if detail.is_empty() {
                (
                    false,
                    format!("unshare probe exited with status {:?}", out.status.code()),
                )
            } else {
                (false, format!("restricted by host kernel/policy: {detail}"))
            }
        }
        Err(err) => (false, format!("unshare probe failed: {err}")),
    }
}

/// Probes host OS, Linux unprivileged namespace readiness, optional `prlimit`/`ftlc`/`clang`
/// toolchains, and optional `plugins/ftlc.pin.toml` manifest validity for `caisson doctor --json`.
#[must_use]
pub fn probe_jail_readiness() -> JailReadinessReport {
    let default_pin = Path::new("plugins/ftlc.pin.toml");
    let pin_opt = if default_pin.exists() {
        Some(default_pin)
    } else {
        None
    };
    probe_jail_readiness_with_pin(pin_opt)
}

/// Variant of [`probe_jail_readiness`] accepting an explicit optional path to `ftlc.pin.toml`.
#[must_use]
pub fn probe_jail_readiness_with_pin(pin_manifest_path: Option<&Path>) -> JailReadinessReport {
    let os = std::env::consts::OS.to_owned();
    let arch = std::env::consts::ARCH.to_owned();
    let ftlc_path = find_in_path("ftlc-caisson").or_else(|| find_in_path("ftlc"));
    let clang_path = find_in_path("clang++").or_else(|| find_in_path("clang"));

    #[cfg(target_os = "linux")]
    let (unshare_binary, prlimit_binary, userns_permitted, userns_detail) = {
        let unshare_bin = find_in_path("unshare");
        let prlimit_bin = find_in_path("prlimit");
        let (permitted, detail) = match unshare_bin.as_deref() {
            Some(path) => probe_linux_userns(path),
            None => (false, "`unshare` utility not found in PATH".to_owned()),
        };
        (unshare_bin, prlimit_bin, permitted, detail)
    };

    #[cfg(not(target_os = "linux"))]
    let (unshare_binary, prlimit_binary, userns_permitted, userns_detail) = (
        None,
        None,
        false,
        format!("non-Linux host `{os}`; cross-OS deterministic Mock/Native mode active"),
    );

    let mut notes = Vec::new();
    let (pin_manifest_valid, pin_configured_for_host) = match pin_manifest_path {
        Some(path) => match FtlcPinManifest::load_from_file(path) {
            Ok(manifest) => {
                let host_pinned = manifest.binary_pin.pin_for_current_host().is_some();
                if !host_pinned {
                    notes.push(format!(
                        "pin manifest `{}` is valid (allow_third_party_plugins=false), but host {arch}-{os} SHA-256 pin is not yet populated",
                        path.display()
                    ));
                }
                (Some(true), host_pinned)
            }
            Err(err) => {
                notes.push(format!(
                    "pin manifest `{}` failed validation: {err}",
                    path.display()
                ));
                (Some(false), false)
            }
        },
        None => (None, false),
    };

    if !userns_permitted {
        notes.push(userns_detail.clone());
    }
    if ftlc_path.is_none() {
        notes.push(
            "`ftlc-caisson` not installed in PATH; deterministic Mock/Native mode ready".to_owned(),
        );
    }
    if clang_path.is_none() {
        notes.push(
            "`clang++` not installed in PATH; pure-Rust dual-emitter Wasm mode ready".to_owned(),
        );
    }

    let live_mode_ready = cfg!(target_os = "linux") && userns_permitted && ftlc_path.is_some();
    let recommended_mode = if live_mode_ready {
        JailMode::Live
    } else {
        JailMode::Mock
    };

    JailReadinessReport {
        os,
        arch,
        unshare_binary,
        prlimit_binary,
        userns_permitted,
        userns_detail,
        ftlc_path,
        clang_path,
        pin_manifest_valid,
        pin_configured_for_host,
        live_mode_ready,
        mock_mode_ready: true,
        recommended_mode,
        notes,
    }
}

/// Compiles portable C++23 source (`portable_cpp`) into a zero-import Wasm32 MVP binary using
/// an external `clang++` (`--target=wasm32 -O2 -nostdlib`) toolchain if installed on the host.
///
/// Fails closed with [`JailError::ToolchainUnavailable`] when `clang++` or `wasm-ld` is absent,
/// and enforces `wall_timeout_secs`, binary symlink rejection, and non-empty Wasm output.
pub fn compile_portable_cpp_with_clang_wasm(
    portable_cpp: &str,
    include_dir: Option<&Path>,
    policy: &JailPolicy,
) -> Result<Vec<u8>, JailError> {
    policy.validate()?;
    let clang_path = find_in_path("clang++").or_else(|| find_in_path("clang")).ok_or_else(|| {
        JailError::ToolchainUnavailable(
            "`clang++`/`clang` not found in PATH; pass `--lineage native` to use CAISSON's pure-Rust Wasm MVP compiler + IR abstract interpreter".to_owned(),
        )
    })?;
    if find_in_path("wasm-ld").is_none() {
        return Err(JailError::ToolchainUnavailable(
            "`wasm-ld` (lld) not found in PATH for `--target=wasm32`; pass `--lineage native` to use CAISSON's pure-Rust Wasm MVP compiler + IR abstract interpreter".to_owned(),
        ));
    }
    if fs::symlink_metadata(&clang_path)?.file_type().is_symlink() {
        return Err(JailError::SymlinkBinaryRejected(
            clang_path.display().to_string(),
        ));
    }
    if let Some(pin) = policy.clang_sha256_pin.as_deref() {
        crate::pin::verify_binary_sha256(&clang_path, pin)?;
    }

    let tmp = tempfile::Builder::new()
        .prefix("caisson-clang-wasm-")
        .tempdir()?;
    let src_path = tmp.path().join("guard.cpp");
    let out_wasm = tmp.path().join("guard.wasm");
    fs::write(&src_path, portable_cpp.as_bytes())?;

    let mut cmd = Command::new(&clang_path);
    cmd.env_clear();
    cmd.env("LC_ALL", "C");
    cmd.env("TMPDIR", tmp.path());
    cmd.args([
        "--target=wasm32",
        "-std=c++23",
        "-O2",
        "-fno-exceptions",
        "-fno-rtti",
        "-nostdlib",
        "-Wl,--no-entry",
        "-Wl,--export=caisson_inspect_frame",
        "-Wl,--export=memory",
    ]);
    if let Some(inc) = include_dir {
        cmd.arg("-I").arg(inc);
    }
    cmd.arg("-o").arg(&out_wasm).arg(&src_path);

    let outcome = run_command_with_timeout(
        &mut cmd,
        "clang++",
        Duration::from_secs(policy.wall_timeout_secs),
    )?;
    if !outcome.status.success() {
        return Err(JailError::ExecutionFailed {
            tool: "clang++".to_owned(),
            code: outcome.status.code(),
            stderr: outcome.stderr,
        });
    }
    let wasm_bytes = read_regular_file_hardened(&out_wasm, policy.rlimit_fsize_bytes)?;
    if wasm_bytes.is_empty() {
        return Err(JailError::ExecutionFailed {
            tool: "clang++".to_owned(),
            code: outcome.status.code(),
            stderr: "clang++ produced empty guard.wasm (0 bytes); refusing silent fallback"
                .to_owned(),
        });
    }
    Ok(wasm_bytes)
}

/// Probes host OS, Linux `unshare` operational readiness, and optional `ftlc`/`clang` binaries.
#[must_use]
pub fn probe_host_capabilities() -> HostJailCapabilities {
    let readiness = probe_jail_readiness();
    HostJailCapabilities {
        os: readiness.os,
        arch: readiness.arch,
        unshare_available: readiness.userns_permitted,
        ftlc_path: readiness.ftlc_path,
        clang_path: readiness.clang_path,
        recommended_mode: readiness.recommended_mode,
    }
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::*;
    use crate::pin::compute_binary_sha256;
    use crate::{
        MAX_RLIMIT_AS_BYTES, MAX_RLIMIT_CPU_SECS, MAX_RLIMIT_FSIZE_BYTES, MAX_RLIMIT_NOFILE,
        MAX_RLIMIT_NPROC, MAX_WALL_TIMEOUT_SECS,
    };

    fn write_valid_spec(dir: &Path) -> PathBuf {
        let p = dir.join("guard.csn");
        fs::write(&p, b"guard \"test\" {\n    spec_id = \"s1\"\n}\n").expect("write spec");
        p
    }

    #[test]
    fn policy_validation_rejects_zero_and_excessive_rlimits_and_timeout() {
        JailPolicy::default()
            .validate()
            .expect("default policy valid");

        let mut p = JailPolicy {
            rlimit_as_bytes: 0,
            ..Default::default()
        };
        assert!(matches!(p.validate(), Err(JailError::InvalidPolicy(_))));
        p.rlimit_as_bytes = MAX_RLIMIT_AS_BYTES + 1;
        assert!(matches!(p.validate(), Err(JailError::InvalidPolicy(_))));

        let mut p = JailPolicy {
            rlimit_cpu_secs: 0,
            ..Default::default()
        };
        assert!(matches!(p.validate(), Err(JailError::InvalidPolicy(_))));
        p.rlimit_cpu_secs = MAX_RLIMIT_CPU_SECS + 1;
        assert!(matches!(p.validate(), Err(JailError::InvalidPolicy(_))));

        let mut p = JailPolicy {
            rlimit_fsize_bytes: 0,
            ..Default::default()
        };
        assert!(matches!(p.validate(), Err(JailError::InvalidPolicy(_))));
        p.rlimit_fsize_bytes = MAX_RLIMIT_FSIZE_BYTES + 1;
        assert!(matches!(p.validate(), Err(JailError::InvalidPolicy(_))));

        let mut p = JailPolicy {
            rlimit_nproc: 0,
            ..Default::default()
        };
        assert!(matches!(p.validate(), Err(JailError::InvalidPolicy(_))));
        p.rlimit_nproc = MAX_RLIMIT_NPROC + 1;
        assert!(matches!(p.validate(), Err(JailError::InvalidPolicy(_))));

        let mut p = JailPolicy {
            rlimit_nofile: 0,
            ..Default::default()
        };
        assert!(matches!(p.validate(), Err(JailError::InvalidPolicy(_))));
        p.rlimit_nofile = MAX_RLIMIT_NOFILE + 1;
        assert!(matches!(p.validate(), Err(JailError::InvalidPolicy(_))));

        let mut p = JailPolicy {
            wall_timeout_secs: 0,
            ..Default::default()
        };
        assert!(matches!(p.validate(), Err(JailError::InvalidPolicy(_))));
        p.wall_timeout_secs = MAX_WALL_TIMEOUT_SECS + 1;
        assert!(matches!(p.validate(), Err(JailError::InvalidPolicy(_))));

        let p = JailPolicy {
            ftlc_sha256_pin: Some(String::new()),
            ..Default::default()
        };
        assert!(matches!(
            p.validate(),
            Err(JailError::UnpinnedLiveExecution { .. })
        ));

        let p = JailPolicy {
            clang_sha256_pin: Some("not-a-valid-hash".to_owned()),
            ..Default::default()
        };
        assert!(matches!(p.validate(), Err(JailError::InvalidPolicy(_))));
    }

    #[test]
    fn mock_runner_succeeds_with_valid_spec_and_native_wasm() {
        let tmp = TempDir::new().expect("tempdir");
        let spec_path = write_valid_spec(tmp.path());

        let mut req = JailCompileRequest::new(spec_path);
        req.mock_artifacts = Some(MockArtifactBundle {
            wasm_bytes: vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00],
            facts_report: None,
            extra_outputs: BTreeMap::from([("guard.sbm.json".to_owned(), b"{}".to_vec())]),
            stderr: "ok".to_owned(),
        });

        let out = run_jailed_compile(&req, &JailPolicy::default()).expect("mock compile succeeds");
        assert_eq!(out.mode, JailMode::Mock);
        assert_eq!(
            out.wasm_bytes,
            vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]
        );
        assert!(out.staged_spec_blake3.starts_with("blake3:"));
        assert_eq!(out.output_files, vec!["guard.sbm.json", "guard.wasm"]);
        assert_eq!(out.stderr, "ok");
    }

    #[test]
    fn mock_runner_rejects_forbidden_object_artifacts() {
        let tmp = TempDir::new().expect("tempdir");
        let spec_path = write_valid_spec(tmp.path());

        for bad_name in [
            "guard.o",
            "libguard.a",
            "libguard.so",
            "libguard.so.1",
            "libguard.dylib",
            "guard.dll",
            "UPPER.O",
            "nested/evil.a",
        ] {
            let mut req = JailCompileRequest::new(spec_path.clone());
            req.mock_artifacts = Some(MockArtifactBundle {
                wasm_bytes: vec![0x00, 0x61, 0x73, 0x6d],
                facts_report: None,
                extra_outputs: BTreeMap::from([(bad_name.to_owned(), b"ELF-leak".to_vec())]),
                stderr: String::new(),
            });

            let err = run_jailed_compile(&req, &JailPolicy::default())
                .expect_err("forbidden object artifact must be rejected");
            assert!(
                matches!(err, JailError::ForbiddenObjectArtifact(_)),
                "expected ForbiddenObjectArtifact for `{bad_name}`, got {err:?}"
            );
        }
    }

    #[test]
    fn mock_runner_enforces_fsize_rlimit_cap() {
        let tmp = TempDir::new().expect("tempdir");
        let spec_path = write_valid_spec(tmp.path());

        let policy = JailPolicy {
            rlimit_fsize_bytes: 64,
            ..Default::default()
        };

        let mut req = JailCompileRequest::new(spec_path);
        req.mock_artifacts = Some(MockArtifactBundle {
            wasm_bytes: vec![0x42; 65],
            ..MockArtifactBundle::default()
        });

        let err = run_jailed_compile(&req, &policy).expect_err("output > rlimit_fsize rejected");
        assert!(matches!(err, JailError::InputTooLarge { .. }));
    }

    #[cfg(unix)]
    #[test]
    fn mock_runner_rejects_symlink_fifo_and_forbidden_headers() {
        use std::os::unix::fs::symlink;

        let tmp = TempDir::new().expect("tempdir");
        let real = write_valid_spec(tmp.path());
        let link = tmp.path().join("link.csn");
        symlink(&real, &link).expect("symlink");

        let sym_err = run_jailed_compile(&JailCompileRequest::new(link), &JailPolicy::default())
            .expect_err("symlink spec rejected");
        assert!(matches!(sym_err, JailError::PathEscape(_)));

        let fifo = tmp.path().join("pipe.csn");
        let st = Command::new("mkfifo").arg(&fifo).status().expect("mkfifo");
        assert!(st.success());
        let fifo_err = run_jailed_compile(&JailCompileRequest::new(fifo), &JailPolicy::default())
            .expect_err("fifo spec rejected");
        assert!(matches!(fifo_err, JailError::UnsupportedFileType { .. }));

        let bad_hdr = tmp.path().join("seccomp.caisson.cpp");
        fs::write(&bad_hdr, b"#include <linux/seccomp.h>\n").expect("write bad hdr");
        let hdr_err = run_jailed_compile(&JailCompileRequest::new(bad_hdr), &JailPolicy::default())
            .expect_err("linux/seccomp.h rejected");
        assert!(matches!(hdr_err, JailError::ForbiddenHeader(_)));
    }

    #[cfg(unix)]
    #[test]
    fn mock_runner_rejects_pin_mismatch_and_symlink_binary() {
        use std::os::unix::fs::symlink;

        let tmp = TempDir::new().expect("tempdir");
        let spec = write_valid_spec(tmp.path());
        let real_bin = tmp.path().join("ftlc-caisson");
        fs::write(&real_bin, b"mock-compiler-binary").expect("write bin");
        let link_bin = tmp.path().join("ftlc-link");
        symlink(&real_bin, &link_bin).expect("symlink bin");

        let real_hash = compute_binary_sha256(&real_bin).expect("hash bin");
        let bad_hash = "0".repeat(64);
        assert_ne!(real_hash, bad_hash);

        let mut mismatch_req = JailCompileRequest::new(spec.clone());
        mismatch_req.compiler_binary = Some(real_bin.clone());
        let mut policy = JailPolicy {
            ftlc_sha256_pin: Some(bad_hash),
            ..Default::default()
        };
        let err = run_jailed_compile(&mismatch_req, &policy).expect_err("pin mismatch fails");
        assert!(matches!(err, JailError::BinaryPinMismatch { .. }));

        let mut sym_req = JailCompileRequest::new(spec);
        sym_req.compiler_binary = Some(link_bin);
        policy.ftlc_sha256_pin = Some(real_hash);
        let sym_err = run_jailed_compile(&sym_req, &policy).expect_err("symlink binary fails");
        assert!(matches!(sym_err, JailError::SymlinkBinaryRejected(_)));
    }

    #[test]
    fn rejects_dash_c_compiler_flag_in_extra_args() {
        let tmp = TempDir::new().expect("tempdir");
        let mut req = JailCompileRequest::new(write_valid_spec(tmp.path()));
        req.extra_compiler_args.push("-c".to_owned());

        let err = run_jailed_compile(&req, &JailPolicy::default())
            .expect_err("-c object flag must be rejected");
        assert!(matches!(err, JailError::InvalidPolicy(_)));
    }

    #[test]
    fn live_mode_falls_back_cleanly_to_toolchain_unavailable_when_missing() {
        let tmp = TempDir::new().expect("tempdir");
        let mut req = JailCompileRequest::new(write_valid_spec(tmp.path()));
        req.compiler_binary = Some(tmp.path().join("nonexistent-ftlc-caisson"));

        let policy = JailPolicy::strict_live(Some("a".repeat(64)));
        let err = run_jailed_compile(&req, &policy)
            .expect_err("live mode with missing binary/userns must return ToolchainUnavailable");
        assert!(
            matches!(err, JailError::ToolchainUnavailable(_)),
            "expected ToolchainUnavailable, got {err:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn timeout_kills_and_reaps_child_without_zombie() {
        let mut cmd = Command::new("sleep");
        cmd.arg("30");

        let start = Instant::now();
        let err = run_command_with_timeout(&mut cmd, "sleep-test", Duration::from_millis(150))
            .expect_err("long-running child must time out");
        let elapsed = start.elapsed();

        assert!(matches!(err, JailError::ExecutionTimeout { .. }));
        assert!(
            elapsed < Duration::from_secs(3),
            "kill+reap took too long: {elapsed:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn scrub_output_directory_rejects_nested_object_and_symlink_output() {
        use std::os::unix::fs::symlink;

        let tmp = TempDir::new().expect("tempdir");
        let nested = tmp.path().join("sub");
        fs::create_dir(&nested).expect("mkdir");
        fs::write(nested.join("leak.o"), b"obj").expect("write .o");
        let obj_err = scrub_output_directory(tmp.path(), &[]).expect_err("nested .o rejected");
        assert!(matches!(obj_err, JailError::ForbiddenObjectArtifact(_)));

        let tmp2 = TempDir::new().expect("tempdir");
        let target = tmp2.path().join("good.wasm");
        fs::write(&target, b"\0asm").expect("write wasm");
        symlink(&target, tmp2.path().join("escape.wasm")).expect("symlink output");
        let sym_err = scrub_output_directory(tmp2.path(), &[]).expect_err("symlink out rejected");
        assert!(matches!(sym_err, JailError::PathEscape(_)));
    }

    #[test]
    fn probe_jail_readiness_and_host_capabilities_serialize_cleanly() {
        let pin_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("plugins")
            .join("ftlc.pin.toml");
        let canonical = fs::canonicalize(&pin_path).expect("canonicalize ftlc.pin.toml");

        let report = probe_jail_readiness_with_pin(Some(&canonical));
        assert!(report.mock_mode_ready);
        assert_eq!(report.pin_manifest_valid, Some(true));
        assert_eq!(report.os, std::env::consts::OS);
        assert_eq!(report.arch, std::env::consts::ARCH);

        let json = serde_json::to_string_pretty(&report).expect("serialize readiness JSON");
        assert!(json.contains("\"mock_mode_ready\": true"));

        let caps = probe_host_capabilities();
        assert_eq!(caps.os, std::env::consts::OS);
        assert_eq!(caps.arch, std::env::consts::ARCH);
    }

    #[test]
    fn mock_runner_rejects_manually_constructed_third_party_plugin_manifest() {
        let pin_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("plugins")
            .join("ftlc.pin.toml");
        let canonical = fs::canonicalize(&pin_path).expect("canonicalize ftlc.pin.toml");
        let mut manifest = FtlcPinManifest::load_from_file(&canonical).expect("load manifest");
        manifest.first_party_plugins.allow_third_party_plugins = true;

        let tmp = TempDir::new().expect("tempdir");
        let mut req = JailCompileRequest::new(write_valid_spec(tmp.path()));
        req.pin_manifest = Some(manifest);

        let err = run_jailed_compile(&req, &JailPolicy::default())
            .expect_err("runner must re-validate manifest fail-closed");
        assert!(matches!(err, JailError::ThirdPartyPluginsForbidden));
    }

    #[cfg(unix)]
    #[test]
    fn run_command_with_timeout_captures_stdout_on_success() {
        let mut cmd = Command::new("printf");
        cmd.arg("caisson-ok");

        let out = run_command_with_timeout(&mut cmd, "printf-test", Duration::from_secs(2))
            .expect("printf must succeed");
        assert!(out.status.success());
        assert_eq!(out.stdout, "caisson-ok");
        assert!(out.stderr.is_empty());
    }
}
