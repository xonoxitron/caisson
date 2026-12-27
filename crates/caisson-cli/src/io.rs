//! Symlink-safe atomic file I/O, bounded readers, timestamp helpers, and key/seal resolvers.

use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, bail, Context as _, Result};
use caisson_sign::{
    export_public_key_hex, load_verifying_key_from_hex_or_path, load_verifying_key_strict,
};
use intentseal_verify::{IntentSealV1, QuorumScheme, StaticKeyResolver};
use serde::Serialize;

/// Hard maximum specification or JSON metadata file size read by the CLI (`1 MiB`).
pub const MAX_SPEC_READ_BYTES: u64 = caisson_jail::MAX_STAGE_FILE_BYTES;

/// Hard maximum binary artifact (`.bee` tar / `.wasm`) file size read by the CLI (`2 MiB`).
pub const MAX_ARTIFACT_READ_BYTES: u64 = 2 * 1024 * 1024;

/// Monotonic counter for unique atomic temporary sibling files.
static TMP_FILE_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Returns the current UTC Unix timestamp in seconds (or `0` if the system clock precedes epoch).
#[must_use]
pub fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Computes the companion `.pub` sidecar path for a seal or key file (`<path>.pub`).
#[must_use]
pub fn companion_pubkey_path(path: &Path) -> PathBuf {
    let mut os = OsString::from(path.as_os_str());
    os.push(".pub");
    PathBuf::from(os)
}

/// Ensures `dir` exists as a safe directory.
///
/// Permits valid symlinked parent directories (e.g., macOS `/tmp -> /private/tmp`) while
/// strictly refusing leaf symlinks on `dir`, non-directory leaf paths, and dangling parent
/// symlinks.
pub fn ensure_safe_dir(dir: &Path, label: &str) -> Result<()> {
    if dir.as_os_str().is_empty() {
        bail!("refusing to use empty directory path for {label}");
    }

    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                // Allow top-level existing directory symlink ONLY if it resolves to a real dir?
                // Wait: leaf symlink must ALWAYS be refused fail-closed!
                bail!(
                    "refusing to write {label} into leaf symlink directory `{}`",
                    dir.display()
                );
            }
            if !meta.file_type().is_dir() {
                bail!(
                    "refusing to write {label}: path `{}` exists and is not a directory",
                    dir.display()
                );
            }
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            if let Some(parent) = dir.parent().filter(|p| !p.as_os_str().is_empty()) {
                ensure_safe_parent_dir(parent, label)?;
            }
            fs::create_dir(dir).with_context(|| {
                format!("failed creating directory `{}` for {label}", dir.display())
            })?;
            Ok(())
        }
        Err(err) => Err(err).with_context(|| {
            format!(
                "failed inspecting directory `{}` for {label}",
                dir.display()
            )
        }),
    }
}

/// Ensures `parent` exists and is reachable without crossing a dangling or non-directory symlink.
///
/// Permits valid symlinked parent directories resolving to a real directory (such as macOS
/// `/tmp -> /private/tmp`).
pub fn ensure_safe_parent_dir(parent: &Path, label: &str) -> Result<()> {
    match fs::metadata(parent) {
        Ok(meta) => {
            if !meta.is_dir() {
                bail!(
                    "refusing to write {label}: parent path `{}` is not a directory",
                    parent.display()
                );
            }
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            for ancestor in parent.ancestors() {
                if ancestor.as_os_str().is_empty() {
                    break;
                }
                match fs::symlink_metadata(ancestor) {
                    Ok(sym_meta) => {
                        if sym_meta.file_type().is_symlink() {
                            match fs::metadata(ancestor) {
                                Ok(target_meta) if target_meta.is_dir() => break,
                                Ok(_) => {
                                    bail!(
                                        "refusing to write {label}: symlinked parent `{}` does not target a directory",
                                        ancestor.display()
                                    );
                                }
                                Err(_) => {
                                    bail!(
                                        "refusing to write {label} through dangling parent symlink `{}`",
                                        ancestor.display()
                                    );
                                }
                            }
                        }
                        if !sym_meta.is_dir() {
                            bail!(
                                "refusing to write {label}: parent ancestor `{}` is not a directory",
                                ancestor.display()
                            );
                        }
                        break;
                    }
                    Err(anc_err) if anc_err.kind() == std::io::ErrorKind::NotFound => continue,
                    Err(anc_err) => {
                        return Err(anc_err).with_context(|| {
                            format!(
                                "failed inspecting ancestor `{}` for {label}",
                                ancestor.display()
                            )
                        });
                    }
                }
            }
            fs::create_dir_all(parent).with_context(|| {
                format!(
                    "failed creating parent directory `{}` for {label}",
                    parent.display()
                )
            })?;
            Ok(())
        }
        Err(err) => {
            if fs::symlink_metadata(parent).is_ok() {
                bail!(
                    "refusing to write {label} through broken parent symlink `{}`: {err}",
                    parent.display()
                );
            }
            Err(err).with_context(|| {
                format!(
                    "failed inspecting parent directory `{}` for {label}",
                    parent.display()
                )
            })
        }
    }
}

/// Atomically writes `bytes` to `path` while strictly forbidding leaf symlinks, non-regular
/// destinations, and dangling parent symlinks (allowing valid symlinked parent directories like
/// macOS `/tmp -> /private/tmp`).
pub fn write_bytes_safe(path: &Path, bytes: &[u8], label: &str) -> Result<()> {
    if path.as_os_str().is_empty() {
        bail!("refusing to write {label} to empty path");
    }

    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                bail!(
                    "refusing to write {label} through leaf symlink `{}`",
                    path.display()
                );
            }
            if !meta.file_type().is_file() {
                bail!(
                    "refusing to write {label} to non-regular file `{}`",
                    path.display()
                );
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(err).with_context(|| {
                format!(
                    "failed inspecting destination `{}` for {label}",
                    path.display()
                )
            });
        }
    }

    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    ensure_safe_parent_dir(parent, label)?;

    let pid = std::process::id();
    for _ in 0..32 {
        let seq = TMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let tmp_path = parent.join(format!(".caisson-out-{pid}-{seq}.tmp"));

        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o644);
        }

        match opts.open(&tmp_path) {
            Ok(mut file) => {
                if let Err(err) = file
                    .write_all(bytes)
                    .and_then(|()| file.flush())
                    .and_then(|()| file.sync_all())
                {
                    drop(file);
                    let _ = fs::remove_file(&tmp_path);
                    return Err(err).with_context(|| {
                        format!(
                            "failed writing temporary file for {label} `{}`",
                            path.display()
                        )
                    });
                }
                drop(file);

                match fs::symlink_metadata(path) {
                    Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_file() => {
                        let _ = fs::remove_file(&tmp_path);
                        bail!(
                            "refusing to overwrite leaf symlink or non-regular {label} `{}`",
                            path.display()
                        );
                    }
                    Ok(_) => {}
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                    Err(err) => {
                        let _ = fs::remove_file(&tmp_path);
                        return Err(err).with_context(|| {
                            format!(
                                "failed re-checking destination `{}` for {label}",
                                path.display()
                            )
                        });
                    }
                }

                if let Err(err) = fs::rename(&tmp_path, path) {
                    let _ = fs::remove_file(&tmp_path);
                    return Err(err).with_context(|| {
                        format!(
                            "failed renaming temporary file to {label} `{}`",
                            path.display()
                        )
                    });
                }
                return Ok(());
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => {
                return Err(err).with_context(|| {
                    format!(
                        "failed creating sibling temporary file for {label} `{}`",
                        path.display()
                    )
                });
            }
        }
    }

    bail!(
        "exhausted temporary filename attempts while writing {label} `{}`",
        path.display()
    )
}

/// Serializes `value` as pretty JSON with a trailing newline and writes it atomically via
/// [`write_bytes_safe`].
pub fn write_json_pretty_safe<T: Serialize>(path: &Path, value: &T, label: &str) -> Result<()> {
    let mut rendered = serde_json::to_string_pretty(value)
        .with_context(|| format!("failed serializing {label}"))?;
    rendered.push('\n');
    write_bytes_safe(path, rendered.as_bytes(), label)
}

/// Strictly reads a bounded regular file while rejecting symlinks, non-regular files (FIFOs,
/// sockets, directories, devices), Unix `(dev, ino)` TOCTOU swaps, and oversized inputs.
pub fn read_bytes_safe(path: &Path, max_bytes: u64, label: &str) -> Result<Vec<u8>> {
    let meta = fs::symlink_metadata(path)
        .with_context(|| format!("failed stating {label} `{}`", path.display()))?;
    if meta.file_type().is_symlink() {
        bail!(
            "refusing to read {label} through symlink `{}`",
            path.display()
        );
    }
    if !meta.file_type().is_file() {
        bail!(
            "refusing to read {label} from non-regular file `{}`",
            path.display()
        );
    }

    let file =
        File::open(path).with_context(|| format!("failed opening {label} `{}`", path.display()))?;
    let fd_meta = file
        .metadata()
        .with_context(|| format!("failed fstat on {label} `{}`", path.display()))?;
    if !fd_meta.file_type().is_file() {
        bail!(
            "refusing to read {label} from non-regular file descriptor `{}`",
            path.display()
        );
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if meta.dev() != fd_meta.dev() || meta.ino() != fd_meta.ino() {
            bail!(
                "TOCTOU inode mismatch while opening {label} `{}`",
                path.display()
            );
        }
    }

    let mut buf = Vec::new();
    let limit = max_bytes.saturating_add(1);
    file.take(limit)
        .read_to_end(&mut buf)
        .with_context(|| format!("failed reading {label} `{}`", path.display()))?;
    if (buf.len() as u64) > max_bytes {
        bail!(
            "{label} `{}` exceeds maximum permitted size ({max_bytes} bytes)",
            path.display()
        );
    }
    Ok(buf)
}

/// Strictly reads a UTF-8 regular file bounded to `max_bytes`.
pub fn read_string_safe(path: &Path, max_bytes: u64, label: &str) -> Result<String> {
    let raw = read_bytes_safe(path, max_bytes, label)?;
    String::from_utf8(raw)
        .map_err(|e| anyhow!("{label} `{}` is not valid UTF-8: {e}", path.display()))
}

/// Builds a [`StaticKeyResolver`] for verifying an [`IntentSealV1`] from either an explicit
/// `--seal-pubkey` / `--pubkey` argument (hex or regular file path) or a non-symlink companion
/// `<seal_path>.pub` sidecar emitted by `caisson seal mint-frost`.
///
/// Fails closed if neither source provides a valid canonical non-small-order Ed25519 verifying key.
pub fn resolve_seal_key_resolver(
    seal: &IntentSealV1,
    seal_path: &Path,
    explicit_pubkey: Option<&str>,
) -> Result<(StaticKeyResolver, String)> {
    let mut resolver = StaticKeyResolver::new();

    match seal.quorum.scheme {
        QuorumScheme::FrostEd25519Sha512 => {
            let vk = match explicit_pubkey {
                Some(raw) => load_verifying_key_from_hex_or_path(raw).with_context(|| {
                    format!("failed loading explicit FROST verifying key `{raw}`")
                })?,
                None => {
                    let companion = companion_pubkey_path(seal_path);
                    if fs::symlink_metadata(&companion).is_err() {
                        bail!(
                            "missing FROST group verifying key: pass `--seal-pubkey <HEX|PATH>` (no companion `{}` found)",
                            companion.display()
                        );
                    }
                    load_verifying_key_strict(&companion).with_context(|| {
                        format!(
                            "failed loading companion FROST verifying key `{}`",
                            companion.display()
                        )
                    })?
                }
            };
            let bytes = vk.to_bytes();
            resolver.set_default_frost_group_key(bytes);
            resolver
                .insert_frost_group_key_for_origin(seal.target.relying_party_origin.clone(), bytes);
            Ok((resolver, export_public_key_hex(&vk)))
        }
        QuorumScheme::Ed25519Single | QuorumScheme::Ed25519ThresholdMultisig => {
            let raw = match explicit_pubkey {
                Some(s) => s.to_owned(),
                None => {
                    let companion = companion_pubkey_path(seal_path);
                    if fs::symlink_metadata(&companion).is_err() {
                        bail!(
                            "missing signer verifying key(s): pass `--seal-pubkey <HEX|PATH>` (comma-separated for multisig)"
                        );
                    }
                    read_string_safe(&companion, 4096, "companion signer verifying key")?
                }
            };
            let specs: Vec<&str> = raw
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect();
            if specs.len() != seal.quorum.signers.len() {
                bail!(
                    "seal has {} signer(s) but {} verifying key(s) were supplied",
                    seal.quorum.signers.len(),
                    specs.len()
                );
            }
            let mut hexes = Vec::with_capacity(specs.len());
            for (did, key_spec) in seal.quorum.signers.iter().zip(specs.iter()) {
                let vk = load_verifying_key_from_hex_or_path(key_spec).with_context(|| {
                    format!("failed loading verifying key for signer `{did}` from `{key_spec}`")
                })?;
                resolver.insert_signer_key(did.clone(), vk.to_bytes());
                hexes.push(export_public_key_hex(&vk));
            }
            Ok((resolver, hexes.join(",")))
        }
    }
}
