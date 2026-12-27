//! Pre-stage input hardening and isolated `tempfile::TempDir` staging for Plane-A compilation.
//!
//! Enforces:
//! - Symlink rejection via `fs::symlink_metadata().file_type().is_symlink()` (including every
//!   intermediate directory component for relative extra inputs)
//! - Non-blocking refusal of FIFOs, Unix sockets, character/block devices, and directories via
//!   `!meta.file_type().is_file()` before `File::open`
//! - Strict bans on `..`, absolute paths, NUL bytes, backslashes, and `<linux/*>`/`<sys/*>`/`<asm/*>`
//! - File size ceiling (`<= 1 MiB`) enforced both pre-open and via bounded streaming read
//! - Post-open Unix `(dev, ino)` TOCTOU identity verification
//! - Read-only staged `spec/` directory and isolated writable `out/` scratch directory.

use std::fs::{self, File};
use std::io::Read as _;
use std::path::{Component, Path, PathBuf};

use caisson_protocol::blake3_digest;
use tempfile::TempDir;

use crate::pin::{describe_file_type, FtlcPinManifest};
use crate::JailError;

/// Hard maximum byte size of a single staged specification or include file (`1 MiB`).
pub const MAX_STAGE_FILE_BYTES: u64 = 1024 * 1024;

/// Hard maximum total staged input bytes across primary spec + extra relative files (`4 MiB`).
pub const MAX_STAGE_TOTAL_BYTES: u64 = 4 * 1024 * 1024;

/// Default forbidden OS header prefixes banned in `#include`, `#embed`, `__load`, and `__import`.
pub const DEFAULT_FORBIDDEN_HEADER_PREFIXES: &[&str] = &["linux/", "sys/", "asm/"];

/// Policy governing Plane-A pre-stage hardening and isolated staging layout.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StagePolicy {
    /// Maximum size of any individual staged input file (default: `1 MiB`).
    pub max_file_bytes: u64,
    /// Maximum total bytes staged into the isolated workspace (default: `4 MiB`).
    pub max_total_bytes: u64,
    /// Forbidden OS header prefixes (lowercased, e.g., `["linux/", "sys/", "asm/"]`).
    pub forbidden_header_prefixes: Vec<String>,
    /// Whether to scan spec contents for forbidden `#include`/`#embed`/`__load`/`__import` targets.
    pub scan_source_directives: bool,
    /// Whether to mark staged `spec/` files and directories read-only on Unix.
    pub readonly_spec_dir: bool,
}

impl Default for StagePolicy {
    fn default() -> Self {
        Self {
            max_file_bytes: MAX_STAGE_FILE_BYTES,
            max_total_bytes: MAX_STAGE_TOTAL_BYTES,
            forbidden_header_prefixes: DEFAULT_FORBIDDEN_HEADER_PREFIXES
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
            scan_source_directives: true,
            readonly_spec_dir: true,
        }
    }
}

impl StagePolicy {
    /// Builds a [`StagePolicy`] incorporating all forbidden header prefixes from an
    /// [`FtlcPinManifest`], always retaining [`DEFAULT_FORBIDDEN_HEADER_PREFIXES`] fail-closed.
    #[must_use]
    pub fn from_pin_manifest(manifest: &FtlcPinManifest) -> Self {
        let mut policy = Self::default();
        for prefix in &manifest.hardening.forbid_header_prefixes {
            let normalized = prefix.trim().to_ascii_lowercase();
            if !normalized.is_empty()
                && !policy
                    .forbidden_header_prefixes
                    .iter()
                    .any(|p| p == &normalized)
            {
                policy.forbidden_header_prefixes.push(normalized);
            }
        }
        policy
    }
}

/// Isolated ephemeral Plane-A workspace backed by [`tempfile::TempDir`].
///
/// Layout:
/// - `<root>/spec/`: read-only staged specification & optional relative inputs
/// - `<root>/out/`: isolated writable compiler scratch output directory
///
/// On [`Drop`], Unix read-only permissions on `spec/` are restored to owner-writable so the
/// underlying [`TempDir`] removes every file cleanly without leaving orphaned temp directories.
#[derive(Debug)]
pub struct StagedWorkspace {
    _tempdir: TempDir,
    root_dir: PathBuf,
    spec_dir: PathBuf,
    out_dir: PathBuf,
    staged_spec_path: PathBuf,
    staged_spec_blake3: String,
    staged_extra_files: Vec<PathBuf>,
    total_staged_bytes: u64,
}

impl StagedWorkspace {
    /// Root path of the isolated ephemeral staging directory.
    #[must_use]
    pub fn root_dir(&self) -> &Path {
        &self.root_dir
    }

    /// Path to the read-only staged input directory (`<root>/spec`).
    #[must_use]
    pub fn spec_dir(&self) -> &Path {
        &self.spec_dir
    }

    /// Path to the isolated compiler output scratch directory (`<root>/out`).
    #[must_use]
    pub fn out_dir(&self) -> &Path {
        &self.out_dir
    }

    /// Path to the staged primary specification file inside `spec/`.
    #[must_use]
    pub fn staged_spec_path(&self) -> &Path {
        &self.staged_spec_path
    }

    /// Canonical `"blake3:<64-hex>"` digest of the staged specification bytes.
    #[must_use]
    pub fn staged_spec_blake3(&self) -> &str {
        &self.staged_spec_blake3
    }

    /// Relative paths of any extra staged include/schema files inside `spec/`.
    #[must_use]
    pub fn staged_extra_files(&self) -> &[PathBuf] {
        &self.staged_extra_files
    }

    /// Total staged input bytes across the primary spec and extra files.
    #[must_use]
    pub fn total_staged_bytes(&self) -> u64 {
        self.total_staged_bytes
    }
}

impl Drop for StagedWorkspace {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            restore_writable_tree_best_effort(&self.spec_dir);
        }
    }
}

/// Verifies that a host filesystem path contains no NUL bytes, is non-empty, and contains no `..`
/// parent-directory traversal components.
pub fn validate_host_input_path(path: &Path) -> Result<(), JailError> {
    if path.as_os_str().is_empty() {
        return Err(JailError::PathEscape("empty input path".to_owned()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt as _;
        if path.as_os_str().as_bytes().contains(&0) {
            return Err(JailError::PathEscape(
                "input path contains NUL byte".to_owned(),
            ));
        }
    }
    #[cfg(not(unix))]
    {
        if path.to_string_lossy().contains('\0') {
            return Err(JailError::PathEscape(
                "input path contains NUL byte".to_owned(),
            ));
        }
    }
    for comp in path.components() {
        if matches!(comp, Component::ParentDir) {
            return Err(JailError::PathEscape(format!(
                "parent traversal `..` forbidden in path `{}`",
                path.display()
            )));
        }
    }
    Ok(())
}

/// Validates a relative input, include, or `__load`/`#include`/`#embed` target path.
///
/// Rejects:
/// - empty strings, NUL bytes, CR/LF control characters, backslashes (`\`)
/// - absolute paths (`/etc/passwd`, `~user`, Windows drive prefixes `C:`)
/// - parent traversal (`..`) in any segment
/// - forbidden OS header prefixes (`linux/`, `sys/`, `asm/`, plus `extra_forbidden_prefixes`)
pub fn validate_relative_path(
    raw: &str,
    extra_forbidden_prefixes: &[String],
) -> Result<PathBuf, JailError> {
    if raw.is_empty() || raw.trim().is_empty() {
        return Err(JailError::PathEscape("empty relative path".to_owned()));
    }
    if raw.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n') {
        return Err(JailError::PathEscape(format!(
            "control or NUL byte forbidden in path `{}`",
            raw.escape_debug()
        )));
    }
    if raw.contains('\\') {
        return Err(JailError::PathEscape(format!(
            "backslash separator forbidden in path `{raw}`"
        )));
    }

    let trimmed = raw.trim();
    if trimmed.starts_with('/') || trimmed.starts_with('~') || has_windows_drive_prefix(trimmed) {
        return Err(JailError::PathEscape(format!(
            "absolute path forbidden: `{trimmed}`"
        )));
    }

    let mut normalized = PathBuf::new();
    let mut normalized_parts: Vec<&str> = Vec::new();
    for segment in trimmed.split('/') {
        if segment.is_empty() || segment == "." {
            continue;
        }
        if segment == ".." {
            return Err(JailError::PathEscape(format!(
                "parent traversal `..` forbidden in `{trimmed}`"
            )));
        }
        normalized.push(segment);
        normalized_parts.push(segment);
    }

    if normalized_parts.is_empty() {
        return Err(JailError::PathEscape(format!(
            "path `{trimmed}` resolves to empty relative target"
        )));
    }

    // Secondary Path::components() defense-in-depth check.
    for comp in normalized.components() {
        match comp {
            Component::Normal(_) => {}
            Component::ParentDir
            | Component::RootDir
            | Component::Prefix(_)
            | Component::CurDir => {
                return Err(JailError::PathEscape(format!(
                    "disallowed path component in `{trimmed}`"
                )));
            }
        }
    }

    let lowered_rel = normalized_parts.join("/").to_ascii_lowercase();
    for forbidden in DEFAULT_FORBIDDEN_HEADER_PREFIXES
        .iter()
        .copied()
        .chain(extra_forbidden_prefixes.iter().map(String::as_str))
    {
        let f_lower = forbidden.trim().to_ascii_lowercase();
        if f_lower.is_empty() {
            continue;
        }
        let stem = f_lower.trim_end_matches('/');
        if lowered_rel.starts_with(&f_lower) || lowered_rel == stem {
            return Err(JailError::ForbiddenHeader(trimmed.to_owned()));
        }
    }

    Ok(normalized)
}

/// Pure helper verifying post-open Unix `(dev, ino)` identity against pre-open `symlink_metadata`.
pub fn verify_same_inode(
    path: &Path,
    pre_dev: u64,
    pre_ino: u64,
    post_dev: u64,
    post_ino: u64,
) -> Result<(), JailError> {
    if pre_dev != post_dev || pre_ino != post_ino {
        return Err(JailError::ToctouMismatch {
            path: path.display().to_string(),
        });
    }
    Ok(())
}

/// Hardened regular-file reader that refuses symlinks, FIFOs/sockets/devices/directories,
/// `..` traversals, NUL bytes, oversized files, and Unix `(dev, ino)` TOCTOU swaps.
pub fn read_regular_file_hardened(path: &Path, max_bytes: u64) -> Result<Vec<u8>, JailError> {
    validate_host_input_path(path)?;

    let pre_meta = fs::symlink_metadata(path)?;
    if pre_meta.file_type().is_symlink() {
        return Err(JailError::PathEscape(format!(
            "symlink input rejected fail-closed: `{}`",
            path.display()
        )));
    }
    if !pre_meta.file_type().is_file() {
        return Err(JailError::UnsupportedFileType {
            path: path.display().to_string(),
            detail: describe_file_type(&pre_meta.file_type()),
        });
    }
    if pre_meta.len() > max_bytes {
        return Err(JailError::InputTooLarge {
            path: path.display().to_string(),
            actual_bytes: pre_meta.len(),
            max_bytes,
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
    if opened_meta.len() > max_bytes {
        return Err(JailError::InputTooLarge {
            path: path.display().to_string(),
            actual_bytes: opened_meta.len(),
            max_bytes,
        });
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        verify_same_inode(
            path,
            pre_meta.dev(),
            pre_meta.ino(),
            opened_meta.dev(),
            opened_meta.ino(),
        )?;
    }

    let mut bytes = Vec::with_capacity(usize::try_from(opened_meta.len()).unwrap_or(0));
    let mut limited = file.take(max_bytes.saturating_add(1));
    limited.read_to_end(&mut bytes)?;

    if bytes.len() as u64 > max_bytes {
        return Err(JailError::InputTooLarge {
            path: path.display().to_string(),
            actual_bytes: bytes.len() as u64,
            max_bytes,
        });
    }

    Ok(bytes)
}

/// Hardened reader for a relative file under `base_dir`, walking every path component under
/// `base_dir` to reject intermediate directory symlinks as well as leaf symlinks, FIFOs/devices,
/// oversized files, and Unix `(dev, ino)` TOCTOU swaps.
pub fn read_relative_file_hardened(
    base_dir: &Path,
    rel_path: &str,
    max_bytes: u64,
    extra_forbidden_prefixes: &[String],
) -> Result<(PathBuf, Vec<u8>), JailError> {
    let normalized = validate_relative_path(rel_path, extra_forbidden_prefixes)?;

    let components: Vec<_> = normalized.components().collect();
    let mut cursor = base_dir.to_path_buf();
    for (idx, comp) in components.iter().enumerate() {
        if let Component::Normal(seg) = comp {
            cursor.push(seg);
        } else {
            return Err(JailError::PathEscape(format!(
                "non-normal component in relative path `{rel_path}`"
            )));
        }
        let meta = fs::symlink_metadata(&cursor)?;
        if meta.file_type().is_symlink() {
            return Err(JailError::PathEscape(format!(
                "symlink component rejected inside staged root: `{}`",
                cursor.display()
            )));
        }
        let is_last = idx + 1 == components.len();
        if !is_last && !meta.file_type().is_dir() {
            return Err(JailError::UnsupportedFileType {
                path: cursor.display().to_string(),
                detail: describe_file_type(&meta.file_type()),
            });
        }
    }

    let bytes = read_regular_file_hardened(&cursor, max_bytes)?;
    Ok((normalized, bytes))
}

/// Scans specification source bytes for NUL bytes, invalid UTF-8, and forbidden
/// `#include`, `#include_next`, `#embed`, `__load`, and `__import` path directives.
///
/// Returns the list of validated relative directive targets found in the source.
pub fn scan_spec_directives(
    spec_label: &str,
    content: &[u8],
    extra_forbidden_prefixes: &[String],
) -> Result<Vec<String>, JailError> {
    if content.contains(&0) {
        return Err(JailError::PathEscape(format!(
            "spec `{spec_label}` contains forbidden NUL byte"
        )));
    }
    let text = std::str::from_utf8(content).map_err(|err| {
        JailError::PathEscape(format!("spec `{spec_label}` is not valid UTF-8: {err}"))
    })?;

    // Collapse C/C++ backslash-newline continuations so split directives cannot evade inspection.
    let logical = collapse_line_continuations(text);
    let mut verified_targets = Vec::new();

    for line in logical.lines() {
        let trimmed = line.trim_start();
        if let Some(after_hash) = trimmed.strip_prefix('#') {
            let directive = after_hash.trim_start();
            for kw in ["include_next", "include", "embed"] {
                if let Some(rest) = strip_directive_keyword(directive, kw) {
                    let target = extract_delimited_target(rest, true).ok_or_else(|| {
                        JailError::PathEscape(format!(
                            "unquoted or computed `#{kw}` directive forbidden in `{spec_label}`"
                        ))
                    })?;
                    validate_relative_path(target, extra_forbidden_prefixes)?;
                    verified_targets.push(target.to_owned());
                    break;
                }
            }
        }

        // Scan anywhere on the line for FTLC `__load(...)` or `__import(...)` directives.
        for kw in ["__load", "__import"] {
            scan_inline_keyword_targets(
                line,
                kw,
                spec_label,
                extra_forbidden_prefixes,
                &mut verified_targets,
            )?;
        }
    }

    Ok(verified_targets)
}

/// Stages a single specification file from disk into an isolated [`StagedWorkspace`].
pub fn stage_spec_file(
    spec_path: &Path,
    policy: &StagePolicy,
) -> Result<StagedWorkspace, JailError> {
    stage_inputs(spec_path, None, &[], policy)
}

/// Stages a primary specification file and optional relative include/schema files under
/// `include_base_dir` into an isolated [`StagedWorkspace`].
pub fn stage_inputs(
    spec_path: &Path,
    include_base_dir: Option<&Path>,
    extra_relative_paths: &[&str],
    policy: &StagePolicy,
) -> Result<StagedWorkspace, JailError> {
    validate_stage_policy(policy)?;
    let spec_bytes = read_regular_file_hardened(spec_path, policy.max_file_bytes)?;
    let filename = spec_path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| {
            JailError::PathEscape(format!(
                "spec path `{}` lacks a valid UTF-8 filename",
                spec_path.display()
            ))
        })?;
    let safe_filename = validate_stage_basename(filename)?;

    if policy.scan_source_directives {
        scan_spec_directives(
            &safe_filename,
            &spec_bytes,
            &policy.forbidden_header_prefixes,
        )?;
    }

    let mut total_bytes = spec_bytes.len() as u64;
    if total_bytes > policy.max_total_bytes {
        return Err(JailError::InputTooLarge {
            path: spec_path.display().to_string(),
            actual_bytes: total_bytes,
            max_bytes: policy.max_total_bytes,
        });
    }

    let mut extra_loaded: Vec<(PathBuf, Vec<u8>)> = Vec::with_capacity(extra_relative_paths.len());
    if !extra_relative_paths.is_empty() {
        let base_dir = include_base_dir
            .or_else(|| spec_path.parent())
            .ok_or_else(|| {
                JailError::PathEscape(
                    "extra relative inputs require a parent or include_base_dir".to_owned(),
                )
            })?;
        for rel in extra_relative_paths {
            let (norm_rel, bytes) = read_relative_file_hardened(
                base_dir,
                rel,
                policy.max_file_bytes,
                &policy.forbidden_header_prefixes,
            )?;
            total_bytes = total_bytes.saturating_add(bytes.len() as u64);
            if total_bytes > policy.max_total_bytes {
                return Err(JailError::InputTooLarge {
                    path: norm_rel.display().to_string(),
                    actual_bytes: total_bytes,
                    max_bytes: policy.max_total_bytes,
                });
            }
            if policy.scan_source_directives {
                scan_spec_directives(
                    &norm_rel.display().to_string(),
                    &bytes,
                    &policy.forbidden_header_prefixes,
                )?;
            }
            extra_loaded.push((norm_rel, bytes));
        }
    }

    materialize_staged_workspace(
        &safe_filename,
        &spec_bytes,
        &extra_loaded,
        total_bytes,
        policy,
    )
}

/// Stages in-memory specification bytes into an isolated [`StagedWorkspace`], enforcing the exact
/// same basename validation, size ceiling, NUL ban, and source directive hardening.
pub fn stage_spec_bytes(
    filename: &str,
    spec_bytes: &[u8],
    policy: &StagePolicy,
) -> Result<StagedWorkspace, JailError> {
    validate_stage_policy(policy)?;
    let safe_filename = validate_stage_basename(filename)?;
    let len = spec_bytes.len() as u64;
    if len > policy.max_file_bytes {
        return Err(JailError::InputTooLarge {
            path: safe_filename,
            actual_bytes: len,
            max_bytes: policy.max_file_bytes,
        });
    }
    if len > policy.max_total_bytes {
        return Err(JailError::InputTooLarge {
            path: safe_filename,
            actual_bytes: len,
            max_bytes: policy.max_total_bytes,
        });
    }
    if policy.scan_source_directives {
        scan_spec_directives(
            &safe_filename,
            spec_bytes,
            &policy.forbidden_header_prefixes,
        )?;
    }

    materialize_staged_workspace(&safe_filename, spec_bytes, &[], len, policy)
}

fn validate_stage_policy(policy: &StagePolicy) -> Result<(), JailError> {
    if policy.max_file_bytes == 0 || policy.max_file_bytes > MAX_STAGE_FILE_BYTES {
        return Err(JailError::InvalidPolicy(format!(
            "stage max_file_bytes={} must be in 1..={MAX_STAGE_FILE_BYTES}",
            policy.max_file_bytes
        )));
    }
    if policy.max_total_bytes == 0 || policy.max_total_bytes > MAX_STAGE_TOTAL_BYTES {
        return Err(JailError::InvalidPolicy(format!(
            "stage max_total_bytes={} must be in 1..={MAX_STAGE_TOTAL_BYTES}",
            policy.max_total_bytes
        )));
    }
    Ok(())
}

fn validate_stage_basename(filename: &str) -> Result<String, JailError> {
    let trimmed = filename.trim();
    if trimmed.is_empty()
        || trimmed == "."
        || trimmed == ".."
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n')
    {
        return Err(JailError::PathEscape(format!(
            "invalid staged filename `{filename}`"
        )));
    }
    Ok(trimmed.to_owned())
}

fn materialize_staged_workspace(
    safe_filename: &str,
    spec_bytes: &[u8],
    extra_loaded: &[(PathBuf, Vec<u8>)],
    total_staged_bytes: u64,
    policy: &StagePolicy,
) -> Result<StagedWorkspace, JailError> {
    let tempdir = tempfile::Builder::new().prefix("caisson-jail-").tempdir()?;
    let root_dir = tempdir.path().to_path_buf();
    let spec_dir = root_dir.join("spec");
    let out_dir = root_dir.join("out");

    fs::create_dir(&spec_dir)?;
    fs::create_dir(&out_dir)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&root_dir, fs::Permissions::from_mode(0o700))?;
        fs::set_permissions(&spec_dir, fs::Permissions::from_mode(0o700))?;
        fs::set_permissions(&out_dir, fs::Permissions::from_mode(0o700))?;
    }

    let staged_spec_path = spec_dir.join(safe_filename);
    fs::write(&staged_spec_path, spec_bytes)?;

    let mut staged_extra_files = Vec::with_capacity(extra_loaded.len());
    for (rel, bytes) in extra_loaded {
        let dest = spec_dir.join(rel);
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&dest, bytes)?;
        staged_extra_files.push(rel.clone());
    }

    #[cfg(unix)]
    if policy.readonly_spec_dir {
        apply_readonly_tree(&spec_dir)?;
    }
    #[cfg(not(unix))]
    let _ = policy.readonly_spec_dir;

    let staged_spec_blake3 = blake3_digest(spec_bytes);
    tracing::debug!(
        spec = %staged_spec_path.display(),
        bytes = total_staged_bytes,
        blake3 = %staged_spec_blake3,
        "staged hardened Plane-A workspace"
    );

    Ok(StagedWorkspace {
        _tempdir: tempdir,
        root_dir,
        spec_dir,
        out_dir,
        staged_spec_path,
        staged_spec_blake3,
        staged_extra_files,
        total_staged_bytes,
    })
}

fn has_windows_drive_prefix(s: &str) -> bool {
    let bytes = s.as_bytes();
    bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}

fn collapse_line_continuations(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            if i + 2 < bytes.len() && bytes[i + 1] == b'\r' && bytes[i + 2] == b'\n' {
                i += 3;
                continue;
            }
            if i + 1 < bytes.len() && bytes[i + 1] == b'\n' {
                i += 2;
                continue;
            }
        }
        if let Some(ch) = input[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

fn strip_directive_keyword<'a>(directive: &'a str, kw: &str) -> Option<&'a str> {
    let rest = directive.strip_prefix(kw)?;
    match rest.as_bytes().first().copied() {
        Some(b' ' | b'\t' | b'"' | b'<') => Some(rest.trim_start()),
        _ => None,
    }
}

fn extract_delimited_target(rest: &str, allow_angle: bool) -> Option<&str> {
    let trimmed = rest.trim_start();
    if let Some(after_quote) = trimmed.strip_prefix('"') {
        let end = after_quote.find('"')?;
        return Some(&after_quote[..end]);
    }
    if let Some(after_single) = trimmed.strip_prefix('\'') {
        let end = after_single.find('\'')?;
        return Some(&after_single[..end]);
    }
    if allow_angle {
        if let Some(after_lt) = trimmed.strip_prefix('<') {
            let end = after_lt.find('>')?;
            return Some(&after_lt[..end]);
        }
    }
    None
}

fn scan_inline_keyword_targets(
    line: &str,
    kw: &str,
    spec_label: &str,
    extra_forbidden_prefixes: &[String],
    out: &mut Vec<String>,
) -> Result<(), JailError> {
    let mut offset = 0usize;
    while let Some(rel_pos) = line[offset..].find(kw) {
        let pos = offset + rel_pos;
        let prev_ok = pos == 0
            || !line.as_bytes()[pos - 1].is_ascii_alphanumeric()
                && line.as_bytes()[pos - 1] != b'_';
        let after_idx = pos + kw.len();
        let after = &line[after_idx..];
        let after_trimmed = after.trim_start();

        let looks_like_call = after_trimmed.starts_with('(')
            || after_trimmed.starts_with('"')
            || after_trimmed.starts_with('\'')
            || after_trimmed.starts_with('<');

        if prev_ok && looks_like_call {
            let arg_slice = after_trimmed.strip_prefix('(').unwrap_or(after_trimmed);
            let target = extract_delimited_target(arg_slice, true).ok_or_else(|| {
                JailError::PathEscape(format!(
                    "unquoted or computed `{kw}` target forbidden in `{spec_label}`"
                ))
            })?;
            validate_relative_path(target, extra_forbidden_prefixes)?;
            out.push(target.to_owned());
        }
        offset = after_idx;
    }
    Ok(())
}

#[cfg(unix)]
fn apply_readonly_tree(root: &Path) -> Result<(), JailError> {
    use std::os::unix::fs::PermissionsExt as _;

    // Iterative post-order walk: chmod files first, then directories bottom-up so parent dirs
    // stay traversable/writable while descending.
    let mut dirs_to_visit = vec![root.to_path_buf()];
    let mut dirs_postorder = Vec::new();
    while let Some(dir) = dirs_to_visit.pop() {
        dirs_postorder.push(dir.clone());
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            let path = entry.path();
            let ft = entry.file_type()?;
            if ft.is_dir() {
                dirs_to_visit.push(path);
            } else if ft.is_file() {
                fs::set_permissions(&path, fs::Permissions::from_mode(0o400))?;
            }
        }
    }
    for dir in dirs_postorder.into_iter().rev() {
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o500))?;
    }
    Ok(())
}

#[cfg(unix)]
fn restore_writable_tree_best_effort(root: &Path) {
    use std::os::unix::fs::PermissionsExt as _;

    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
        if let Ok(entries) = fs::read_dir(&dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if let Ok(ft) = entry.file_type() {
                    if ft.is_dir() {
                        stack.push(path);
                    } else if ft.is_file() {
                        let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use super::*;

    fn repo_root() -> PathBuf {
        let candidate = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..");
        fs::canonicalize(&candidate).expect("canonicalize repo root")
    }

    #[test]
    fn stages_all_valid_repo_example_specs_and_cleans_up_on_drop() {
        let root = repo_root();
        let valid_specs = [
            root.join("examples/guards/cve_2026_41022_tls_clienthello.csn"),
            root.join("examples/guards/cve_2026_41022_tls_clienthello.caisson.cpp"),
            root.join("examples/guards/cve_2026_51904_http_smuggling.csn"),
            root.join("examples/declassifiers/mcp_github_issue_declassifier.csn"),
        ];

        for spec in valid_specs {
            let staged_root;
            {
                let ws = stage_spec_file(&spec, &StagePolicy::default())
                    .expect("valid example spec must stage");
                assert!(ws.staged_spec_path().is_file());
                assert!(ws.out_dir().is_dir());
                assert!(ws.staged_spec_blake3().starts_with("blake3:"));
                assert!(ws.total_staged_bytes() > 0);

                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt as _;
                    let file_mode = fs::metadata(ws.staged_spec_path())
                        .expect("spec metadata")
                        .permissions()
                        .mode()
                        & 0o777;
                    assert_eq!(file_mode, 0o400, "staged spec must be read-only");
                    let dir_mode = fs::metadata(ws.spec_dir())
                        .expect("spec_dir metadata")
                        .permissions()
                        .mode()
                        & 0o777;
                    assert_eq!(dir_mode, 0o500, "staged spec_dir must be read-only");
                }
                staged_root = ws.root_dir().to_path_buf();
            }
            assert!(
                !staged_root.exists(),
                "ephemeral workspace must be fully removed on drop"
            );
        }
    }

    #[test]
    fn rejects_repo_malicious_pointer_and_load_fixture() {
        let fixture = repo_root().join("examples/unsafe_rejected/malicious_pointer_and_load.csn");
        let err = stage_spec_file(&fixture, &StagePolicy::default())
            .expect_err("malicious fixture must be rejected before staging");
        assert!(
            matches!(
                err,
                JailError::ForbiddenHeader(_) | JailError::PathEscape(_)
            ),
            "unexpected error: {err:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlink_spec_file() {
        use std::os::unix::fs::symlink;

        let tmp = TempDir::new().expect("tempdir");
        let real = tmp.path().join("real.csn");
        let link = tmp.path().join("escape.csn");
        fs::write(&real, b"guard \"ok\" {}").expect("write real");
        symlink(&real, &link).expect("create symlink");

        let err =
            stage_spec_file(&link, &StagePolicy::default()).expect_err("symlink spec rejected");
        assert!(matches!(err, JailError::PathEscape(_)));
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlink_intermediate_directory_in_extra_inputs() {
        use std::os::unix::fs::symlink;

        let tmp = TempDir::new().expect("tempdir");
        let outside = TempDir::new().expect("outside tempdir");
        fs::write(outside.path().join("secret.json"), b"{\"secret\":true}").expect("write secret");

        let spec = tmp.path().join("guard.csn");
        fs::write(&spec, b"guard \"ok\" {}").expect("write spec");
        let link_dir = tmp.path().join("schemas");
        symlink(outside.path(), &link_dir).expect("symlink dir");

        let err = stage_inputs(
            &spec,
            Some(tmp.path()),
            &["schemas/secret.json"],
            &StagePolicy::default(),
        )
        .expect_err("symlinked intermediate dir must be rejected");
        assert!(matches!(err, JailError::PathEscape(_)));
    }

    #[cfg(unix)]
    #[test]
    fn rejects_fifo_spec_without_blocking() {
        use std::process::Command;

        let tmp = TempDir::new().expect("tempdir");
        let fifo = tmp.path().join("hang.csn");
        let status = Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .expect("run mkfifo");
        assert!(status.success(), "mkfifo must succeed");

        let start = Instant::now();
        let err = stage_spec_file(&fifo, &StagePolicy::default())
            .expect_err("FIFO must be rejected non-blocking");
        assert!(
            start.elapsed().as_secs() < 2,
            "FIFO rejection must not block on open"
        );
        assert!(matches!(err, JailError::UnsupportedFileType { .. }));
    }

    #[test]
    fn rejects_directory_as_spec_file() {
        let tmp = TempDir::new().expect("tempdir");
        let dir = tmp.path().join("subdir");
        fs::create_dir(&dir).expect("mkdir");

        let err =
            stage_spec_file(&dir, &StagePolicy::default()).expect_err("directory must be rejected");
        assert!(matches!(err, JailError::UnsupportedFileType { .. }));
    }

    #[test]
    fn rejects_parent_dir_traversal_in_path_and_include() {
        assert!(matches!(
            validate_relative_path("../secret.csn", &[]),
            Err(JailError::PathEscape(_))
        ));
        assert!(matches!(
            validate_relative_path("a/b/../../etc/passwd", &[]),
            Err(JailError::PathEscape(_))
        ));
        assert!(matches!(
            validate_host_input_path(Path::new("/tmp/foo/../bar.csn")),
            Err(JailError::PathEscape(_))
        ));
        assert!(matches!(
            scan_spec_directives("test.cpp", b"#include \"../../etc/passwd\"\n", &[]),
            Err(JailError::PathEscape(_))
        ));
    }

    #[test]
    fn rejects_absolute_paths_and_etc_passwd_load() {
        assert!(matches!(
            validate_relative_path("/etc/passwd", &[]),
            Err(JailError::PathEscape(_))
        ));
        assert!(matches!(
            validate_relative_path("~/secrets.json", &[]),
            Err(JailError::PathEscape(_))
        ));
        assert!(matches!(
            validate_relative_path("C:/Windows/win.ini", &[]),
            Err(JailError::PathEscape(_))
        ));
        assert!(matches!(
            scan_spec_directives("test.cpp", b"auto s = __load(\"/etc/passwd\");\n", &[]),
            Err(JailError::PathEscape(_))
        ));
        assert!(matches!(
            scan_spec_directives("test.cpp", b"#embed \"/etc/shadow\"\n", &[]),
            Err(JailError::PathEscape(_))
        ));
        assert!(matches!(
            scan_spec_directives("test.cpp", b"__import('/etc/passwd');\n", &[]),
            Err(JailError::PathEscape(_))
        ));
    }

    #[test]
    fn rejects_nul_bytes_in_paths_and_spec_content() {
        assert!(matches!(
            validate_relative_path("safe.csn\0evil", &[]),
            Err(JailError::PathEscape(_))
        ));
        assert!(matches!(
            stage_spec_bytes("guard.csn", b"guard \"x\" {\0}", &StagePolicy::default()),
            Err(JailError::PathEscape(_))
        ));
    }

    #[test]
    fn rejects_forbidden_linux_sys_asm_headers_and_line_continuation_bypass() {
        for sample in [
            b"#include <linux/seccomp.h>\n".as_slice(),
            b"# include <sys/socket.h>\n".as_slice(),
            b"#include \"asm/unistd.h\"\n".as_slice(),
            b"#include_next <linux/sched.h>\n".as_slice(),
            b"#in\\\nclude <linux/seccomp.h>\n".as_slice(),
            b"auto x = __load(\"sys/ptrace.h\");\n".as_slice(),
        ] {
            let err = scan_spec_directives("redteam.cpp", sample, &[])
                .expect_err("OS header must be rejected");
            assert!(
                matches!(err, JailError::ForbiddenHeader(_)),
                "expected ForbiddenHeader for {:?}, got {err:?}",
                String::from_utf8_lossy(sample)
            );
        }

        // Safe relative / standard headers remain allowed.
        let targets = scan_spec_directives(
            "ok.cpp",
            b"#include \"caisson/guard.hpp\"\n#include <cstdint>\n",
            &[],
        )
        .expect("safe headers must pass");
        assert_eq!(targets, vec!["caisson/guard.hpp", "cstdint"]);
    }

    #[test]
    fn rejects_computed_unquoted_include_and_load() {
        assert!(matches!(
            scan_spec_directives("macro.cpp", b"#include EVIL_HEADER_MACRO\n", &[]),
            Err(JailError::PathEscape(_))
        ));
        assert!(matches!(
            scan_spec_directives("macro.cpp", b"auto x = __load(dynamic_path);\n", &[]),
            Err(JailError::PathEscape(_))
        ));
    }

    #[test]
    fn rejects_oversized_file_over_1_mib_and_allows_exact_1_mib() {
        let tmp = TempDir::new().expect("tempdir");

        let exact_path = tmp.path().join("exact_1mib.csn");
        let exact_bytes = vec![b'a'; MAX_STAGE_FILE_BYTES as usize];
        fs::write(&exact_path, &exact_bytes).expect("write exact 1 MiB");
        let ws = stage_spec_file(&exact_path, &StagePolicy::default())
            .expect("exact 1 MiB must succeed");
        assert_eq!(ws.total_staged_bytes(), MAX_STAGE_FILE_BYTES);

        let oversized_path = tmp.path().join("over_1mib.csn");
        let oversized_bytes = vec![b'a'; (MAX_STAGE_FILE_BYTES as usize) + 1];
        fs::write(&oversized_path, &oversized_bytes).expect("write 1 MiB + 1");
        let err = stage_spec_file(&oversized_path, &StagePolicy::default())
            .expect_err("1 MiB + 1 byte must be rejected");
        assert!(matches!(
            err,
            JailError::InputTooLarge {
                actual_bytes,
                max_bytes: MAX_STAGE_FILE_BYTES,
                ..
            } if actual_bytes == MAX_STAGE_FILE_BYTES + 1
        ));
    }

    #[test]
    fn verify_same_inode_detects_toctou_dev_and_ino_swap() {
        let p = Path::new("/tmp/spec.csn");
        verify_same_inode(p, 42, 1337, 42, 1337).expect("matching (dev, ino) passes");

        let dev_err = verify_same_inode(p, 42, 1337, 43, 1337).expect_err("dev swap caught");
        assert!(matches!(dev_err, JailError::ToctouMismatch { .. }));

        let ino_err = verify_same_inode(p, 42, 1337, 42, 1338).expect_err("ino swap caught");
        assert!(matches!(ino_err, JailError::ToctouMismatch { .. }));
    }
}
