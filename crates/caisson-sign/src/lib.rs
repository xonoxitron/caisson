//! # `caisson-sign`
//!
//! Plane-B Airgapped Signer, Publication Quorum Gate & Packager:
//! - Airgapped Ed25519 key generation, `Zeroizing` key wrappers, atomic `0o600` persistence
//!   (rejecting leaf symlinks and dangling parent symlinks while supporting symlinked parent
//!   directories such as macOS `/tmp -> /private/tmp`), and strict key loaders rejecting
//!   non-regular files, symlinks, and weak/non-canonical curve points ([`keys`])
//! - Out-of-band `NO_AI_AUTHORED_SPECS` publication quorum gate via `#![no_std]`
//!   [`intentseal_verify`] and real RFC 9591 FROST Ed25519-SHA512 2-of-3 quorum seal minter
//!   emitting canonical `oob-fido2-screen-token:<16-hex>` attestations ([`quorum`])
//! - Signed `BULKHEAD v0.4.0`-compatible `.bee` `EnvoyWasm` tar capsule packager + offline
//!   verifier, `CAPLOCK v0.4.0`-compatible C7 `CaissonDeclassifierManifest/v1` signer + offline
//!   verifier, `ProofLockV1` / `FormalCertificateV1` / `CycloneDx16Sbom` emitters, and
//!   `BuildTrustBundle/v1` DSSE PAE pinning & signing ([`package`]).

#![forbid(unsafe_code)]

pub mod error;
pub mod keys;
pub mod package;
pub mod quorum;

pub use crate::error::SignError;
pub use crate::keys::{
    export_keyid, export_public_key_hex, generate_signing_keypair,
    generate_signing_keypair_from_seed, is_canonical_non_small_order_ed25519_key,
    load_signing_key_strict, load_verifying_key_from_hex_or_path, load_verifying_key_strict,
    parse_verifying_key_bytes_strict, parse_verifying_key_hex, validate_verifying_key_strict,
    write_signing_key_0600, write_verifying_key_hex, GeneratedKeypair, SecretKeySeed,
};
pub use crate::package::{
    forge_signed_bee_capsule, forge_signed_declassifier, sign_and_package_bee,
    sign_declassifier_manifest, update_and_resign_trust_bundle_dsse, update_and_sign_trust_bundle,
    verify_bee_archive_offline, verify_declassifier_offline, BeeForgeRequest,
    DeclassifierForgeRequest, ForgedBeeCapsule, ForgedDeclassifier, SignedTrustBundleUpdate,
    VerifiedBeeArchive, VerifiedDeclassifier, CAISSON_DECLASSIFIER_URI_PREFIX,
};
pub use crate::quorum::{
    derive_oob_device_attestation, mint_frost_2of3_quorum_seal, mint_frost_quorum_seal_with_keyset,
    mint_multisig_2of3_quorum_seal, validate_oob_device_attestation, verify_publication_quorum,
    verify_publication_quorum_with_policy, FrostQuorumSealParams, MintedFrostQuorumSeal,
    APPROVED_OOB_ATTESTATION_PREFIXES, DEFAULT_OOB_ATTESTATION_PREFIX,
    FORBIDDEN_WORKSTATION_PREFIXES, MIN_OOB_EVIDENCE_HEX_LEN,
};
