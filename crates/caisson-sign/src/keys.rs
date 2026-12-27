//! Airgapped Plane-B Ed25519 key generation, `Zeroizing` key wrappers, atomic `0o600` key
//! persistence, strict symlink/permission-enforcing key loaders, and canonical non-small-order
//! Ed25519 verifying key validation.

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{Read as _, Write as _};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use caisson_protocol::compute_keyid;
use ed25519_dalek::{SigningKey, VerifyingKey};
use rand::rngs::OsRng;
use rand_core::RngCore as _;
use zeroize::Zeroizing;

use crate::error::SignError;

/// Maximum bytes read when loading an on-disk signing or verifying key file (`4 KiB`).
const MAX_KEY_FILE_BYTES: u64 = 4096;

/// Monotonic per-process counter for unique sibling temporary key files.
static TMP_FILE_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Canonical little-endian `y`-coordinates (bit 255 cleared) of all 8 small-order torsion points
/// `E[8]` on twisted Edwards25519 (`-x^2 + y^2 = 1 + d*x^2*y^2 mod (2^255 - 19)`):
/// - `y = 0`: order-4 `(±sqrt(-1), 0)`
/// - `y = 1`: order-1 identity `(0, 1)` (both sign bits)
/// - `y = y_8`, `y = p - y_8`: four order-8 points `(±x_8, ±y_8)`
/// - `y = p - 1`: order-2 `(0, -1)` (both sign bits)
const EIGHT_TORSION_Y_LE: [[u8; 32]; 5] = [
    // y = 0
    [0x00; 32],
    // y = 1
    [
        0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00,
    ],
    // y = y_8 (order 8)
    [
        0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef, 0x98,
        0xf0, 0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53,
        0xfc, 0x05,
    ],
    // y = p - y_8 (order 8)
    [
        0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67,
        0x0f, 0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac,
        0x03, 0x7a,
    ],
    // y = p - 1 = 2^255 - 20 (order 2)
    [
        0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
];

/// Zeroize-on-drop wrapper around a raw 32-byte Ed25519 secret signing seed.
///
/// Redacts secret material in [`fmt::Debug`] so key bytes can never leak into logs or error traces.
#[derive(Clone)]
pub struct SecretKeySeed {
    bytes: Zeroizing<[u8; 32]>,
}

impl fmt::Debug for SecretKeySeed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretKeySeed([REDACTED])")
    }
}

impl SecretKeySeed {
    /// Wraps a 32-byte Ed25519 secret seed, rejecting all-zero uninitialized seeds.
    pub fn from_bytes(bytes: [u8; 32]) -> Result<Self, SignError> {
        let seed = Zeroizing::new(bytes);
        if seed.iter().all(|&b| b == 0) {
            return Err(SignError::KeyHygiene(
                "all-zero Ed25519 signing seed is forbidden".to_owned(),
            ));
        }
        Ok(Self { bytes: seed })
    }

    /// Extracts a zeroizing seed wrapper from an [`ed25519_dalek::SigningKey`].
    pub fn from_signing_key(signing_key: &SigningKey) -> Result<Self, SignError> {
        Self::from_bytes(signing_key.to_bytes())
    }

    /// Borrows the raw 32-byte secret seed.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.bytes
    }

    /// Encodes the 32-byte secret seed as a zeroizing 64-character lowercase hex string.
    #[must_use]
    pub fn to_hex_zeroizing(&self) -> Zeroizing<String> {
        Zeroizing::new(hex::encode(self.bytes.as_slice()))
    }

    /// Constructs an [`ed25519_dalek::SigningKey`] from this seed.
    #[must_use]
    pub fn to_signing_key(&self) -> SigningKey {
        SigningKey::from_bytes(&self.bytes)
    }

    /// Derives the corresponding [`ed25519_dalek::VerifyingKey`].
    #[must_use]
    pub fn verifying_key(&self) -> VerifyingKey {
        self.to_signing_key().verifying_key()
    }

    /// Exports the 64-character lowercase hex public key.
    #[must_use]
    pub fn public_key_hex(&self) -> String {
        export_public_key_hex(&self.verifying_key())
    }

    /// Exports the canonical `"blake3:<64-lowercase-hex>"` key identifier.
    #[must_use]
    pub fn keyid(&self) -> String {
        export_keyid(&self.verifying_key())
    }
}

/// Complete freshly generated Plane-B Ed25519 signing keypair with redacted debug output and
/// zeroize-on-drop secret key wrappers.
pub struct GeneratedKeypair {
    /// Zeroize-on-drop 32-byte Ed25519 secret seed wrapper.
    pub secret: SecretKeySeed,
    /// Ed25519 signing key (`ed25519-dalek` zeroizes on drop).
    pub signing_key: SigningKey,
    /// Ed25519 verifying (public) key.
    pub verifying_key: VerifyingKey,
    /// 64-character lowercase hex representation of `verifying_key`.
    pub public_key_hex: String,
    /// Canonical `"blake3:<64-lowercase-hex>"` DSSE / key identifier.
    pub keyid: String,
}

impl fmt::Debug for GeneratedKeypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GeneratedKeypair")
            .field("secret", &"[REDACTED]")
            .field("public_key_hex", &self.public_key_hex)
            .field("keyid", &self.keyid)
            .finish()
    }
}

/// Returns `true` iff `compressed` encodes a canonical Ed25519 point (`y < 2^255 - 19` after
/// masking sign bit 255) that is NOT one of the 8 small-order torsion points `E[8]`.
///
/// Matches `CAPLOCK v0.4.0` (`is_canonical_non_small_order_ed25519_key`) bit-for-bit.
#[inline]
#[must_use]
pub fn is_canonical_non_small_order_ed25519_key(compressed: &[u8; 32]) -> bool {
    let mut y = *compressed;
    y[31] &= 0x7F;

    // Reject non-canonical y >= p = 2^255 - 19 (p in LE is [0xED, 0xFF, ..., 0xFF, 0x7F]).
    if y[31] == 0x7F && y[0] >= 0xED {
        let mut middle_all_ff = true;
        let mut idx = 1_usize;
        while idx < 31 {
            if y[idx] != 0xFF {
                middle_all_ff = false;
                break;
            }
            idx += 1;
        }
        if middle_all_ff {
            return false;
        }
    }

    // Reject all 8 small-order points E[8] regardless of sign bit.
    for torsion_y in &EIGHT_TORSION_Y_LE {
        if &y == torsion_y {
            return false;
        }
    }

    true
}

/// Generates a fresh Ed25519 signing keypair using the operating system CSPRNG ([`OsRng`]).
#[must_use]
pub fn generate_signing_keypair() -> GeneratedKeypair {
    let mut raw = Zeroizing::new([0u8; 32]);
    loop {
        OsRng.fill_bytes(raw.as_mut_slice());
        if !raw.iter().all(|&b| b == 0) {
            break;
        }
    }
    let secret = SecretKeySeed { bytes: raw };
    let signing_key = secret.to_signing_key();
    let verifying_key = signing_key.verifying_key();
    let public_key_hex = export_public_key_hex(&verifying_key);
    let keyid = export_keyid(&verifying_key);
    GeneratedKeypair {
        secret,
        signing_key,
        verifying_key,
        public_key_hex,
        keyid,
    }
}

/// Deterministically derives a [`GeneratedKeypair`] from a caller-supplied 32-byte seed,
/// rejecting all-zero weak seeds.
pub fn generate_signing_keypair_from_seed(seed: [u8; 32]) -> Result<GeneratedKeypair, SignError> {
    let secret = SecretKeySeed::from_bytes(seed)?;
    let signing_key = secret.to_signing_key();
    let verifying_key = signing_key.verifying_key();
    validate_verifying_key_strict(&verifying_key)?;
    let public_key_hex = export_public_key_hex(&verifying_key);
    let keyid = export_keyid(&verifying_key);
    Ok(GeneratedKeypair {
        secret,
        signing_key,
        verifying_key,
        public_key_hex,
        keyid,
    })
}

/// Exports an Ed25519 [`VerifyingKey`] as a 64-character lowercase hexadecimal string.
#[must_use]
pub fn export_public_key_hex(verifying_key: &VerifyingKey) -> String {
    hex::encode(verifying_key.to_bytes())
}

/// Exports the canonical `"blake3:<64-lowercase-hex>"` key identifier for a [`VerifyingKey`].
#[must_use]
pub fn export_keyid(verifying_key: &VerifyingKey) -> String {
    compute_keyid(verifying_key)
}

/// Strictly validates that `bytes` represent a canonical, non-weak, non-small-order Ed25519
/// verifying key.
pub fn parse_verifying_key_bytes_strict(bytes: &[u8; 32]) -> Result<VerifyingKey, SignError> {
    if !is_canonical_non_small_order_ed25519_key(bytes) {
        return Err(SignError::KeyHygiene(
            "non-canonical (y >= 2^255 - 19) or small-order E[8] Ed25519 verifying key rejected"
                .to_owned(),
        ));
    }
    let vk = VerifyingKey::from_bytes(bytes)
        .map_err(|e| SignError::KeyHygiene(format!("invalid Ed25519 verifying key: {e}")))?;
    if vk.is_weak() {
        return Err(SignError::KeyHygiene(
            "weak/small-order Ed25519 verifying key rejected".to_owned(),
        ));
    }
    Ok(vk)
}

/// Strictly validates an already-parsed [`VerifyingKey`] against canonicality and weak-key checks.
pub fn validate_verifying_key_strict(verifying_key: &VerifyingKey) -> Result<(), SignError> {
    let bytes = verifying_key.to_bytes();
    if !is_canonical_non_small_order_ed25519_key(&bytes) || verifying_key.is_weak() {
        return Err(SignError::KeyHygiene(
            "non-canonical or weak/small-order Ed25519 verifying key rejected".to_owned(),
        ));
    }
    Ok(())
}

/// Parses a 64-character hexadecimal Ed25519 public key strictly, rejecting weak or non-canonical
/// curve points.
pub fn parse_verifying_key_hex(hex_str: &str) -> Result<VerifyingKey, SignError> {
    let trimmed = hex_str.trim();
    if trimmed.len() != 64 {
        return Err(SignError::KeyHygiene(format!(
            "Ed25519 public key hex must be exactly 64 characters, got {}",
            trimmed.len()
        )));
    }
    let decoded = hex::decode(trimmed)
        .map_err(|e| SignError::KeyHygiene(format!("invalid Ed25519 public key hex: {e}")))?;
    let bytes: [u8; 32] = decoded
        .try_into()
        .map_err(|_| SignError::KeyHygiene("decoded public key must be 32 bytes".to_owned()))?;
    parse_verifying_key_bytes_strict(&bytes)
}

/// Loads a public Ed25519 verifying key from either a 64-hex string or a regular file path
/// (strictly refusing symlinks, non-regular files, and weak/non-canonical keys).
pub fn load_verifying_key_from_hex_or_path(hex_or_path: &str) -> Result<VerifyingKey, SignError> {
    let trimmed = hex_or_path.trim();
    if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return parse_verifying_key_hex(trimmed);
    }
    load_verifying_key_strict(Path::new(trimmed))
}

/// Strictly loads an Ed25519 verifying key (32 raw bytes or 64 hex chars) from a regular file,
/// rejecting symlinks, non-regular files, Unix `(dev, ino)` TOCTOU swaps, oversized files, and
/// weak/non-canonical keys.
pub fn load_verifying_key_strict(path: &Path) -> Result<VerifyingKey, SignError> {
    let raw = read_regular_file_bounded(path, "verifying key", false)?;
    if raw.len() == 32 {
        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(&raw);
        return parse_verifying_key_bytes_strict(&bytes);
    }
    let text = String::from_utf8(raw).map_err(|_| {
        SignError::KeyHygiene("verifying key file must be 32 raw bytes or 64 hex chars".to_owned())
    })?;
    parse_verifying_key_hex(&text)
}

/// Atomically writes an Ed25519 [`SigningKey`] as 64 lowercase hex characters (`+ '\n'`) with
/// strict `0o600` permissions on Unix (`create_new` sibling temp file + atomic `rename`).
///
/// Security invariants:
/// - Rejects all-zero weak signing keys
/// - Rejects leaf symlinks and non-regular destination targets (directories, FIFOs, sockets, devices)
/// - Rejects dangling parent symlinks (including nested nonexistent paths under a dangling symlink)
/// - Permits valid symlinked parent directories resolving to a real directory (e.g., macOS
///   `/tmp -> /private/tmp`)
/// - Creates the sibling temporary file with `O_CREAT | O_EXCL` (`create_new(true)`) and `0o600`
///   permissions on `#[cfg(unix)]`, then atomically swaps it into `path`
/// - Zeroizes all intermediate secret byte and hex buffers on drop.
pub fn write_signing_key_0600(path: &Path, signing_key: &SigningKey) -> Result<(), SignError> {
    let seed = SecretKeySeed::from_signing_key(signing_key)?;
    validate_verifying_key_strict(&signing_key.verifying_key())?;
    let hex_content = Zeroizing::new(format!("{}\n", seed.to_hex_zeroizing().as_str()));
    write_atomic_no_leaf_symlink(path, hex_content.as_bytes(), "signing key", true)
}

/// Atomically writes an Ed25519 [`VerifyingKey`] as 64 lowercase hex characters (`+ '\n'`),
/// enforcing the same leaf-symlink and dangling-parent protections as [`write_signing_key_0600`].
pub fn write_verifying_key_hex(path: &Path, verifying_key: &VerifyingKey) -> Result<(), SignError> {
    validate_verifying_key_strict(verifying_key)?;
    let hex_content = format!("{}\n", export_public_key_hex(verifying_key));
    write_atomic_no_leaf_symlink(path, hex_content.as_bytes(), "verifying key", false)
}

/// Strictly loads an Ed25519 [`SigningKey`] (32 raw bytes or 64 hex characters) from disk:
/// - Rejects symlinks and non-regular files (directories, FIFOs, sockets, device nodes)
/// - Rejects Unix `(dev, ino)` TOCTOU swaps between `lstat` and `fstat`
/// - Enforces exact `0o600` mode on the opened file descriptor on `#[cfg(unix)]`
/// - Bounds reads to 4 KiB and zeroizes all temporary secret buffers
/// - Rejects all-zero weak seeds and validates canonical non-weak derived verifying keys.
pub fn load_signing_key_strict(path: &Path) -> Result<SigningKey, SignError> {
    let raw = Zeroizing::new(read_regular_file_bounded(path, "signing key", true)?);
    let seed: Zeroizing<[u8; 32]> = if raw.len() == 32 {
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&raw);
        Zeroizing::new(arr)
    } else {
        let utf8 = Zeroizing::new(String::from_utf8(raw.to_vec()).map_err(|_| {
            SignError::KeyHygiene(
                "signing key must be 32 raw bytes or 64 hex characters".to_owned(),
            )
        })?);
        let trimmed = utf8.trim();
        if trimmed.len() != 64 {
            return Err(SignError::KeyHygiene(format!(
                "signing key hex must be exactly 64 characters, got {}",
                trimmed.len()
            )));
        }
        let decoded = Zeroizing::new(
            hex::decode(trimmed)
                .map_err(|e| SignError::KeyHygiene(format!("invalid hex signing key: {e}")))?,
        );
        if decoded.len() != 32 {
            return Err(SignError::KeyHygiene(
                "decoded signing key must be exactly 32 bytes".to_owned(),
            ));
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&decoded);
        Zeroizing::new(arr)
    };

    let wrapped = SecretKeySeed::from_bytes(*seed)?;
    let signing_key = wrapped.to_signing_key();
    validate_verifying_key_strict(&signing_key.verifying_key())?;
    Ok(signing_key)
}

fn read_regular_file_bounded(
    path: &Path,
    label: &str,
    require_mode_0600: bool,
) -> Result<Vec<u8>, SignError> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() {
        return Err(SignError::KeyHygiene(format!(
            "refusing to read {label} through symlink `{}`",
            path.display()
        )));
    }
    if !meta.file_type().is_file() {
        return Err(SignError::KeyHygiene(format!(
            "refusing to read {label} from non-regular file `{}`",
            path.display()
        )));
    }

    let file = File::open(path)?;
    let fd_meta = file.metadata()?;
    if !fd_meta.file_type().is_file() {
        return Err(SignError::KeyHygiene(format!(
            "refusing to read {label} from non-regular descriptor `{}`",
            path.display()
        )));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        if meta.dev() != fd_meta.dev() || meta.ino() != fd_meta.ino() {
            return Err(SignError::KeyHygiene(format!(
                "refusing to read {label} `{}`: file changed between lstat and open (TOCTOU)",
                path.display()
            )));
        }
        if require_mode_0600 {
            let mode = fd_meta.permissions().mode() & 0o777;
            if mode != 0o600 {
                return Err(SignError::KeyHygiene(format!(
                    "private key `{}` has mode {mode:04o}; strict 0600 required",
                    path.display()
                )));
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = require_mode_0600;
    }

    let mut buf = Vec::new();
    let limit = MAX_KEY_FILE_BYTES.saturating_add(1);
    file.take(limit).read_to_end(&mut buf)?;
    if (buf.len() as u64) > MAX_KEY_FILE_BYTES {
        return Err(SignError::KeyHygiene(format!(
            "{label} `{}` exceeds maximum permitted key file size ({MAX_KEY_FILE_BYTES} bytes)",
            path.display()
        )));
    }
    Ok(buf)
}

fn ensure_safe_parent_dir(parent: &Path, label: &str) -> Result<(), SignError> {
    match fs::metadata(parent) {
        Ok(meta) => {
            if !meta.is_dir() {
                return Err(SignError::KeyHygiene(format!(
                    "refusing to write {label}: parent path `{}` is not a directory",
                    parent.display()
                )));
            }
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            // Walk ancestors from deepest to root to detect dangling parent symlinks
            // (including nested paths such as `<dangling_symlink>/sub/key.hex`) while allowing
            // valid symlinked directories like macOS `/tmp -> /private/tmp`.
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
                                    return Err(SignError::KeyHygiene(format!(
                                        "refusing to write {label}: symlinked parent `{}` does not target a directory",
                                        ancestor.display()
                                    )));
                                }
                                Err(_) => {
                                    return Err(SignError::KeyHygiene(format!(
                                        "refusing to write {label} through dangling parent symlink `{}`",
                                        ancestor.display()
                                    )));
                                }
                            }
                        }
                        if !sym_meta.is_dir() {
                            return Err(SignError::KeyHygiene(format!(
                                "refusing to write {label}: parent ancestor `{}` is not a directory",
                                ancestor.display()
                            )));
                        }
                        break;
                    }
                    Err(anc_err) if anc_err.kind() == std::io::ErrorKind::NotFound => continue,
                    Err(anc_err) => return Err(SignError::Io(anc_err)),
                }
            }
            fs::create_dir_all(parent)?;
            Ok(())
        }
        Err(err) => {
            if fs::symlink_metadata(parent).is_ok() {
                return Err(SignError::KeyHygiene(format!(
                    "refusing to write {label} through broken parent symlink `{}`: {err}",
                    parent.display()
                )));
            }
            Err(SignError::Io(err))
        }
    }
}

fn write_atomic_no_leaf_symlink(
    path: &Path,
    bytes: &[u8],
    label: &str,
    mode_0600: bool,
) -> Result<(), SignError> {
    if path.as_os_str().is_empty() {
        return Err(SignError::KeyHygiene(format!(
            "refusing to write {label} to empty path"
        )));
    }

    // Refuse symlinked or non-regular destination before touching disk.
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(SignError::KeyHygiene(format!(
                    "refusing to write {label} through leaf symlink `{}`",
                    path.display()
                )));
            }
            if !meta.file_type().is_file() {
                return Err(SignError::KeyHygiene(format!(
                    "refusing to write {label} to non-regular file `{}`",
                    path.display()
                )));
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(SignError::Io(err)),
    }

    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    ensure_safe_parent_dir(parent, label)?;

    let pid = std::process::id();
    for _ in 0..32 {
        let seq = TMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let tmp_path = parent.join(format!(".caisson-key-{pid}-{seq}.tmp"));

        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(if mode_0600 { 0o600 } else { 0o644 });
        }

        match opts.open(&tmp_path) {
            Ok(mut file) => {
                #[cfg(unix)]
                if mode_0600 {
                    use std::os::unix::fs::PermissionsExt as _;
                    if let Err(err) = file.set_permissions(fs::Permissions::from_mode(0o600)) {
                        drop(file);
                        let _ = fs::remove_file(&tmp_path);
                        return Err(SignError::Io(err));
                    }
                }
                #[cfg(not(unix))]
                {
                    let _ = mode_0600;
                }

                if let Err(err) = file
                    .write_all(bytes)
                    .and_then(|()| file.flush())
                    .and_then(|()| file.sync_all())
                {
                    drop(file);
                    let _ = fs::remove_file(&tmp_path);
                    return Err(SignError::Io(err));
                }
                drop(file);

                // Re-verify destination is not a leaf symlink or non-regular file before rename.
                match fs::symlink_metadata(path) {
                    Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_file() => {
                        let _ = fs::remove_file(&tmp_path);
                        return Err(SignError::KeyHygiene(format!(
                            "refusing to overwrite leaf symlink or non-regular {label} `{}`",
                            path.display()
                        )));
                    }
                    Ok(_) => {}
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                    Err(err) => {
                        let _ = fs::remove_file(&tmp_path);
                        return Err(SignError::Io(err));
                    }
                }

                if let Err(err) = fs::rename(&tmp_path, path) {
                    let _ = fs::remove_file(&tmp_path);
                    return Err(SignError::Io(err));
                }
                return Ok(());
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(SignError::Io(err)),
        }
    }

    Err(SignError::KeyHygiene(format!(
        "exhausted temporary filename attempts while writing {label} `{}`",
        path.display()
    )))
}
