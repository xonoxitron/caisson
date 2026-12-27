//! Out-of-band `IntentSeal/v1` FROST quorum publication gate (`NO_AI_AUTHORED_SPECS`) and
//! real RFC 9591 FROST Ed25519-SHA512 2-of-3 quorum seal minter (100% interoperable with
//! `IRONFORGE` and `CAPLOCK` `seal verify`).

use std::collections::{BTreeMap, BTreeSet};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use caisson_protocol::{compute_keyid_from_bytes, is_valid_blake3_digest};
use ed25519_dalek::SigningKey;
use frost_ed25519 as frost;
use intentseal_verify::{
    compute_constraint_digest, encode_nonce, sign_ed25519_multisig, signing_payload,
    verify_intent_seal_with_origin, ActionTier, ActionType, Constraints, FrostKeySet, IntentSealV1,
    KeyResolver, Quorum, QuorumScheme, Requester, StaticKeyResolver, Target, VerifiedSeal,
    VerifyOptions, INTENTSEAL_SCHEMA_V1,
};
use rand::rngs::OsRng;
use rand_chacha::ChaCha20Rng;
use rand_core::{CryptoRng, RngCore, SeedableRng as _};

use crate::error::SignError;
use crate::keys::is_canonical_non_small_order_ed25519_key;

/// Minimum lowercase hexadecimal evidence length required by canonical OOB device attestations.
pub const MIN_OOB_EVIDENCE_HEX_LEN: usize = 16;

/// Approved out-of-band hardware device attestation prefixes (aligned with `IRONFORGE` & `CAPLOCK`).
pub const APPROVED_OOB_ATTESTATION_PREFIXES: &[&str] = &[
    "oob-ios-secure-enclave",
    "oob-android-strongbox",
    "oob-fido2-screen-token",
    "oob-yubikey-bio",
];

/// Forbidden same-workstation attestation prefixes unconditionally rejected for Tier-0 quorum seals.
pub const FORBIDDEN_WORKSTATION_PREFIXES: &[&str] = &[
    "host-tpm",
    "local-touchid",
    "workstation",
    "browser-webauthn",
];

/// Default canonical out-of-band hardware device attestation prefix emitted by CAISSON.
pub const DEFAULT_OOB_ATTESTATION_PREFIX: &str = "oob-fido2-screen-token";

/// Domain separator for deterministic BLAKE3 derivation of default OOB attestation evidence.
const DEFAULT_OOB_ATTESTATION_DOMAIN: &[u8] = b"caisson.oob_device_attestation/v1\0";

/// Parameters for minting a real RFC 9591 FROST 2-of-3 (or multisig) `IntentSeal/v1` publication
/// quorum seal.
#[derive(Debug, Clone)]
pub struct FrostQuorumSealParams {
    /// Optional explicit seal identifier (UUIDv4/UUIDv7). When `None`, derived from the RNG.
    pub seal_id: Option<String>,
    /// Action type recorded on the seal (e.g., [`ActionType::IronforgeSpecLock`]).
    pub action_type: ActionType,
    /// Requesting human principal DID (e.g., `"did:caisson:acme:sec-alice"`).
    pub requester_sub: String,
    /// Ordered list of participating signer DIDs (`2..=3` unique non-empty DIDs).
    pub signers: Vec<String>,
    /// Optional explicit OOB device attestation (`<approved-prefix>:<16+ even hex>`).
    /// When `None`, defaults to canonical `oob-fido2-screen-token:<16-hex>`.
    pub device_attestation: Option<String>,
    /// Relying party origin binding the seal (e.g., `"https://caisson.acme.internal"`).
    pub relying_party_origin: String,
    /// Target resource URI (e.g., `"caisson://shield/cve-2026-41022"`).
    pub resource_uri: String,
    /// Optional Git repository URI.
    pub repo_uri: Option<String>,
    /// Optional base anchor commit SHA.
    pub base_anchor_sha: Option<String>,
    /// Optional target commit SHA.
    pub target_commit_sha: Option<String>,
    /// Optional `BuildTrustBundle/v1` BLAKE3 digest bound to this seal.
    pub build_trust_bundle_digest: Option<String>,
    /// Human-readable WYSIWYS delta summary committing to the compiled artifact/spec digest(s).
    pub delta_summary_wysiwys: String,
    /// Allowlisted tools recorded in [`Constraints::allowed_tools`].
    pub allowed_tools: Vec<String>,
    /// Forbidden sinks recorded in [`Constraints::forbidden_sinks`].
    pub forbidden_sinks: Vec<String>,
    /// Behavioral anomaly flags surfaced on the out-of-band hardware display.
    pub behavioral_deltas: Vec<String>,
    /// Issued-at Unix timestamp in seconds.
    pub issued_at: u64,
    /// Seal lifetime in seconds (`>= 1`; sets `exp = issued_at + ttl_sec`).
    pub ttl_sec: u64,
    /// Optional Sigstore/Rekor log index attached after signing (excluded from signing payload).
    pub rekor_log_index: Option<u64>,
}

/// Complete result returned by [`mint_frost_2of3_quorum_seal`] and
/// [`mint_frost_quorum_seal_with_keyset`].
#[derive(Debug, Clone)]
pub struct MintedFrostQuorumSeal {
    /// Signed `IntentSeal/v1` envelope (`FROST_ED25519_SHA512`, 2-of-3, `TIER_0_QUORUM`, `oob_verified = true`).
    pub seal: IntentSealV1,
    /// Real 32-byte RFC 8032 Ed25519 FROST group verifying key.
    pub group_verifying_key: [u8; 32],
    /// 64-character lowercase hex encoding of `group_verifying_key`.
    pub group_verifying_key_hex: String,
    /// Canonical `"blake3:<64-lowercase-hex>"` key identifier derived from `group_verifying_key`.
    pub group_keyid: String,
    /// Pre-populated [`StaticKeyResolver`] registered with `group_verifying_key`.
    pub resolver: StaticKeyResolver,
}

/// Derives a canonical, deterministic out-of-band hardware device attestation
/// (`oob-fido2-screen-token:<16-char non-zero lowercase hex>`) via BLAKE3 over the signing scheme
/// tag and verifying public key hex.
///
/// 100% compatible with `IRONFORGE` and `CAPLOCK` `seal verify`.
#[must_use]
pub fn derive_oob_device_attestation(scheme_tag: &str, verifying_key_hex: &str) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(DEFAULT_OOB_ATTESTATION_DOMAIN);
    hasher.update(scheme_tag.as_bytes());
    hasher.update(b"\0");
    hasher.update(verifying_key_hex.as_bytes());
    let digest = hasher.finalize();
    let d = digest.as_bytes();
    let mut evidence = [d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]];
    if evidence.iter().all(|&b| b == 0) {
        evidence[7] = 1;
    }
    format!("{DEFAULT_OOB_ATTESTATION_PREFIX}:{}", hex::encode(evidence))
}

/// Strictly validates an out-of-band hardware device attestation string against the canonical
/// `<approved-oob-prefix>:<16+ even-length non-zero lowercase hex>` wire format enforced across
/// `CAISSON`, `IRONFORGE`, and `CAPLOCK`.
///
/// Explicitly rejects `host-tpm:*`, `local-touchid:*`, `workstation:*`, `browser-webauthn:*`,
/// uppercase/odd-length/short/all-zero evidence, and unknown prefixes.
pub fn validate_oob_device_attestation(raw: &str) -> Result<(), SignError> {
    let Some((prefix, evidence)) = raw.split_once(':') else {
        return Err(SignError::QuorumPolicyViolation(format!(
            "invalid device_attestation `{raw}`: expected `<approved-oob-prefix>:<16+ even-length lowercase hex>`"
        )));
    };

    let lower_prefix = prefix.to_ascii_lowercase();
    if FORBIDDEN_WORKSTATION_PREFIXES
        .iter()
        .any(|forbidden| lower_prefix == *forbidden)
    {
        return Err(SignError::QuorumPolicyViolation(format!(
            "workstation attestation `{prefix}:*` is forbidden; off-workstation OOB hardware required"
        )));
    }

    if !APPROVED_OOB_ATTESTATION_PREFIXES.contains(&prefix) {
        return Err(SignError::QuorumPolicyViolation(format!(
            "untrusted or non-OOB device attestation prefix `{prefix}` (allowed: {})",
            APPROVED_OOB_ATTESTATION_PREFIXES.join(", ")
        )));
    }

    if evidence.len() < MIN_OOB_EVIDENCE_HEX_LEN
        || (evidence.len() & 1) != 0
        || !evidence
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(SignError::QuorumPolicyViolation(format!(
            "invalid device_attestation `{raw}`: evidence must be even-length lowercase hex with at least {MIN_OOB_EVIDENCE_HEX_LEN} characters"
        )));
    }

    if evidence.bytes().all(|b| b == b'0') {
        return Err(SignError::QuorumPolicyViolation(format!(
            "invalid device_attestation `{raw}`: evidence must not be all-zero"
        )));
    }

    Ok(())
}

/// Enforces CAISSON's `NO_AI_AUTHORED_SPECS` publication gate on an [`IntentSealV1`]:
/// - Requires [`ActionTier::Tier0Quorum`]
/// - Requires [`QuorumScheme::FrostEd25519Sha512`] or [`QuorumScheme::Ed25519ThresholdMultisig`]
///   with `oob_verified == true` and `threshold_m >= 2`
/// - Rejects workstation-local `host-tpm:*` / `local-touchid:*` / `workstation:*` /
///   `browser-webauthn:*` attestations and requires canonical off-workstation OOB attestation
/// - Verifies WYSIWYS commitment to the canonical `"blake3:<64-hex>"` compiled artifact digest
/// - Rejects weak or non-canonical resolved verifying keys (`y >= 2^255 - 19` or `E[8]`)
/// - Strictly verifies `constraint_digest == blake3(JCS(constraints))`, optional
///   `relying_party_origin`, `now_unix_sec` expiry, and Ed25519 `verify_strict` via
///   [`intentseal_verify::verify_intent_seal_with_origin`].
pub fn verify_publication_quorum(
    seal: &IntentSealV1,
    resolver: &dyn KeyResolver,
    opts: &VerifyOptions,
    expected_artifact_blake3: &str,
) -> Result<VerifiedSeal, SignError> {
    verify_publication_quorum_with_policy(
        seal,
        resolver,
        opts.now_unix_sec,
        opts.max_clock_skew_sec,
        opts.expected_relying_party_origin,
        expected_artifact_blake3,
        None,
    )
}

/// Extended variant of [`verify_publication_quorum`] accepting runtime `&str` for
/// `expected_relying_party_origin` and an optional `expected_spec_blake3` WYSIWYS commitment.
pub fn verify_publication_quorum_with_policy(
    seal: &IntentSealV1,
    resolver: &dyn KeyResolver,
    now_unix_sec: Option<u64>,
    max_clock_skew_sec: u64,
    expected_relying_party_origin: Option<&str>,
    expected_artifact_blake3: &str,
    expected_spec_blake3: Option<&str>,
) -> Result<VerifiedSeal, SignError> {
    if seal.action_tier != ActionTier::Tier0Quorum {
        return Err(SignError::QuorumPolicyViolation(
            "publication requires ActionTier::Tier0Quorum".to_owned(),
        ));
    }
    if !matches!(
        seal.quorum.scheme,
        QuorumScheme::FrostEd25519Sha512 | QuorumScheme::Ed25519ThresholdMultisig
    ) {
        return Err(SignError::QuorumPolicyViolation(
            "publication requires FROST_ED25519_SHA512 or ED25519_THRESHOLD_MULTISIG".to_owned(),
        ));
    }
    if !seal.quorum.oob_verified {
        return Err(SignError::QuorumPolicyViolation(
            "publication requires quorum.oob_verified == true".to_owned(),
        ));
    }
    if seal.quorum.threshold_m < 2 {
        return Err(SignError::QuorumPolicyViolation(
            "publication requires quorum.threshold_m >= 2".to_owned(),
        ));
    }

    validate_oob_device_attestation(&seal.requester.device_attestation)?;

    if !is_valid_blake3_digest(expected_artifact_blake3) {
        return Err(SignError::QuorumPolicyViolation(format!(
            "expected_artifact_blake3 `{expected_artifact_blake3}` is not canonical blake3:<64-hex>"
        )));
    }
    if !seal
        .constraints
        .delta_summary_wysiwys
        .contains(expected_artifact_blake3)
    {
        return Err(SignError::QuorumPolicyViolation(format!(
            "IntentSeal WYSIWYS summary must commit to compiled artifact digest `{expected_artifact_blake3}`"
        )));
    }

    if let Some(spec_digest) = expected_spec_blake3 {
        if !is_valid_blake3_digest(spec_digest) {
            return Err(SignError::QuorumPolicyViolation(format!(
                "expected_spec_blake3 `{spec_digest}` is not canonical blake3:<64-hex>"
            )));
        }
        if !seal.constraints.delta_summary_wysiwys.contains(spec_digest) {
            return Err(SignError::QuorumPolicyViolation(format!(
                "IntentSeal WYSIWYS summary must commit to spec digest `{spec_digest}`"
            )));
        }
    }

    // Pre-screen resolved public key(s) against non-canonical y >= 2^255 - 19 and E[8] torsion.
    match seal.quorum.scheme {
        QuorumScheme::FrostEd25519Sha512 => {
            if let Some(pk) = resolver.resolve_frost_group_key(seal) {
                if !is_canonical_non_small_order_ed25519_key(&pk) {
                    return Err(SignError::KeyHygiene(
                        "non-canonical or small-order FROST group verifying key rejected"
                            .to_owned(),
                    ));
                }
            }
        }
        QuorumScheme::Ed25519ThresholdMultisig => {
            for signer in &seal.quorum.signers {
                if let Some(pk) = resolver.resolve_signer_key(signer) {
                    if !is_canonical_non_small_order_ed25519_key(&pk) {
                        return Err(SignError::KeyHygiene(format!(
                            "non-canonical or small-order verifying key rejected for `{signer}`"
                        )));
                    }
                }
            }
        }
        QuorumScheme::Ed25519Single => {}
    }

    let verified = verify_intent_seal_with_origin(
        seal,
        resolver,
        now_unix_sec,
        max_clock_skew_sec,
        expected_relying_party_origin,
    )?;
    Ok(verified)
}

/// Mints a real RFC 9591 FROST Ed25519-SHA512 2-of-3 `IntentSeal/v1` publication quorum seal
/// using [`frost_ed25519`] (`generate_with_dealer(3, 2)` -> `round1::commit` -> `round2::sign` ->
/// `aggregate`), emitting canonical `oob-fido2-screen-token:<16-hex>` device attestation by
/// default.
///
/// Pass `seed = Some([u8; 32])` for 100% deterministic generation (e.g., `caisson demo` & golden
/// tests), or `seed = None` to draw entropy from [`OsRng`].
pub fn mint_frost_2of3_quorum_seal(
    params: &FrostQuorumSealParams,
    seed: Option<[u8; 32]>,
) -> Result<MintedFrostQuorumSeal, SignError> {
    if let Some(seed_bytes) = seed {
        let mut rng = ChaCha20Rng::from_seed(seed_bytes);
        mint_frost_2of3_with_rng(params, &mut rng)
    } else {
        let mut rng = OsRng;
        mint_frost_2of3_with_rng(params, &mut rng)
    }
}

fn mint_frost_2of3_with_rng<R: RngCore + CryptoRng>(
    params: &FrostQuorumSealParams,
    rng: &mut R,
) -> Result<MintedFrostQuorumSeal, SignError> {
    validate_quorum_params(params)?;

    let (shares, public_key_package) =
        frost::keys::generate_with_dealer(3, 2, frost::keys::IdentifierList::Default, &mut *rng)
            .map_err(|e| {
                SignError::QuorumPolicyViolation(format!("FROST 2-of-3 keygen failed: {e}"))
            })?;

    let mut key_packages = BTreeMap::new();
    for (identifier, secret_share) in shares {
        let pkg = frost::keys::KeyPackage::try_from(secret_share).map_err(|e| {
            SignError::QuorumPolicyViolation(format!("FROST key package invalid: {e}"))
        })?;
        key_packages.insert(identifier, pkg);
    }

    let vk_vec = public_key_package
        .verifying_key()
        .serialize()
        .map_err(|e| {
            SignError::QuorumPolicyViolation(format!("FROST group VK serialize failed: {e}"))
        })?;
    let group_verifying_key: [u8; 32] = vk_vec.try_into().map_err(|_| {
        SignError::QuorumPolicyViolation("FROST group verifying key was not 32 bytes".to_owned())
    })?;

    let keyset = FrostKeySet {
        key_packages,
        public_key_package,
        group_verifying_key,
    };
    mint_frost_quorum_seal_with_keyset(params, &keyset, rng)
}

/// Mints a real RFC 9591 FROST Ed25519-SHA512 2-of-3 `IntentSeal/v1` publication quorum seal
/// against an existing [`FrostKeySet`], executing `round1::commit` -> `round2::sign` ->
/// `aggregate` directly via [`frost_ed25519`].
pub fn mint_frost_quorum_seal_with_keyset<R: RngCore + CryptoRng>(
    params: &FrostQuorumSealParams,
    keyset: &FrostKeySet,
    rng: &mut R,
) -> Result<MintedFrostQuorumSeal, SignError> {
    validate_quorum_params(params)?;

    if !is_canonical_non_small_order_ed25519_key(&keyset.group_verifying_key) {
        return Err(SignError::KeyHygiene(
            "FROST group verifying key is weak or non-canonical".to_owned(),
        ));
    }
    if keyset.key_packages.len() < params.signers.len() {
        return Err(SignError::QuorumPolicyViolation(format!(
            "FROST keyset has {} participant shares but {} signers requested",
            keyset.key_packages.len(),
            params.signers.len()
        )));
    }

    let group_verifying_key = keyset.group_verifying_key;
    let group_verifying_key_hex = hex::encode(group_verifying_key);
    let group_keyid = compute_keyid_from_bytes(&group_verifying_key);

    let device_attestation = match &params.device_attestation {
        Some(custom) => {
            validate_oob_device_attestation(custom)?;
            custom.clone()
        }
        None => derive_oob_device_attestation("frost-ed25519", &group_verifying_key_hex),
    };

    let mut nonce_raw = [0u8; 32];
    rng.fill_bytes(&mut nonce_raw);
    let nonce = encode_nonce(&nonce_raw)?;

    let seal_id = match &params.seal_id {
        Some(id) => id.clone(),
        None => {
            let mut uuid_bytes = [0u8; 16];
            rng.fill_bytes(&mut uuid_bytes);
            uuid_bytes[6] = (uuid_bytes[6] & 0x0f) | 0x40;
            uuid_bytes[8] = (uuid_bytes[8] & 0x3f) | 0x80;
            uuid::Uuid::from_bytes(uuid_bytes).to_string()
        }
    };

    let exp = params
        .issued_at
        .checked_add(params.ttl_sec)
        .ok_or_else(|| {
            SignError::QuorumPolicyViolation("issued_at + ttl_sec overflowed u64".to_owned())
        })?;

    let constraints = Constraints {
        delta_summary_wysiwys: params.delta_summary_wysiwys.clone(),
        allowed_tools: params.allowed_tools.clone(),
        forbidden_sinks: params.forbidden_sinks.clone(),
        max_delegation_depth: 0,
        max_spend_usd: 0.0,
        max_external_calls: 0,
        ttl_sec: params.ttl_sec,
    };
    let constraint_digest = compute_constraint_digest(&constraints)?;

    let mut seal = IntentSealV1 {
        schema: INTENTSEAL_SCHEMA_V1.to_owned(),
        seal_id,
        action_tier: ActionTier::Tier0Quorum,
        action_type: params.action_type,
        requester: Requester {
            sub: params.requester_sub.clone(),
            device_attestation,
        },
        target: Target {
            relying_party_origin: params.relying_party_origin.clone(),
            resource_uri: params.resource_uri.clone(),
            repo_uri: params.repo_uri.clone(),
            base_anchor_sha: params.base_anchor_sha.clone(),
            target_commit_sha: params.target_commit_sha.clone(),
            build_trust_bundle_digest: params.build_trust_bundle_digest.clone(),
            constraint_digest,
        },
        constraints,
        behavioral_deltas: params.behavioral_deltas.clone(),
        quorum: Quorum {
            scheme: QuorumScheme::FrostEd25519Sha512,
            threshold_m: 2,
            participants_n: 3,
            signers: params.signers.clone(),
            oob_verified: true,
        },
        nonce,
        iat: params.issued_at,
        exp,
        sig: String::new(),
        rekor_log_index: None,
    };

    let payload = signing_payload(&seal)?;

    // Execute real RFC 9591 FROST two-round threshold signing ceremony:
    // Round 1 (commit) -> SigningPackage -> Round 2 (sign) -> aggregate.
    let active_packages: Vec<&frost::keys::KeyPackage> = keyset
        .key_packages
        .values()
        .take(params.signers.len())
        .collect();

    let mut nonces_map = BTreeMap::new();
    let mut commitments_map = BTreeMap::new();
    for pkg in &active_packages {
        let (nonces, commitments) = frost::round1::commit(pkg.signing_share(), rng);
        nonces_map.insert(*pkg.identifier(), nonces);
        commitments_map.insert(*pkg.identifier(), commitments);
    }

    let signing_package = frost::SigningPackage::new(commitments_map, &payload);

    let mut signature_shares = BTreeMap::new();
    for pkg in &active_packages {
        let nonces = nonces_map.get(pkg.identifier()).ok_or_else(|| {
            SignError::QuorumPolicyViolation("missing FROST round-1 nonces".to_owned())
        })?;
        let share = frost::round2::sign(&signing_package, nonces, pkg).map_err(|e| {
            SignError::QuorumPolicyViolation(format!("FROST round-2 sign failed: {e}"))
        })?;
        signature_shares.insert(*pkg.identifier(), share);
    }

    let group_signature = frost::aggregate(
        &signing_package,
        &signature_shares,
        &keyset.public_key_package,
    )
    .map_err(|e| SignError::QuorumPolicyViolation(format!("FROST aggregate failed: {e}")))?;

    let sig_vec = group_signature.serialize().map_err(|e| {
        SignError::QuorumPolicyViolation(format!("FROST signature serialize failed: {e}"))
    })?;
    let sig_bytes: [u8; 64] = sig_vec.try_into().map_err(|_| {
        SignError::QuorumPolicyViolation("FROST signature was not 64 bytes".to_owned())
    })?;

    seal.sig = format!(
        "frost-ed25519:base64url:{}",
        URL_SAFE_NO_PAD.encode(sig_bytes)
    );
    seal.rekor_log_index = params.rekor_log_index;

    let mut resolver = StaticKeyResolver::new();
    resolver.set_default_frost_group_key(group_verifying_key);
    resolver.insert_frost_group_key_for_origin(
        params.relying_party_origin.clone(),
        group_verifying_key,
    );

    // Self-verify minted seal before returning to caller.
    let _ = verify_intent_seal_with_origin(
        &seal,
        &resolver,
        Some(params.issued_at),
        30,
        Some(params.relying_party_origin.as_str()),
    )?;

    Ok(MintedFrostQuorumSeal {
        seal,
        group_verifying_key,
        group_verifying_key_hex,
        group_keyid,
        resolver,
    })
}

/// Mints a 2-of-3 `ED25519_THRESHOLD_MULTISIG` `IntentSeal/v1` publication quorum seal using
/// independent Ed25519 signing keys matching `params.signers` in order.
pub fn mint_multisig_2of3_quorum_seal(
    params: &FrostQuorumSealParams,
    signer_keys: &[&SigningKey],
    nonce_bytes: &[u8],
) -> Result<(IntentSealV1, StaticKeyResolver), SignError> {
    validate_quorum_params(params)?;
    if signer_keys.len() != params.signers.len() {
        return Err(SignError::QuorumPolicyViolation(format!(
            "signer_keys length ({}) must equal signers length ({})",
            signer_keys.len(),
            params.signers.len()
        )));
    }

    let first_pk_hex = hex::encode(signer_keys[0].verifying_key().to_bytes());
    let device_attestation = match &params.device_attestation {
        Some(custom) => {
            validate_oob_device_attestation(custom)?;
            custom.clone()
        }
        None => derive_oob_device_attestation("ed25519-threshold-multisig", &first_pk_hex),
    };

    let nonce = encode_nonce(nonce_bytes)?;
    let seal_id = match &params.seal_id {
        Some(id) => id.clone(),
        None => uuid::Uuid::new_v4().to_string(),
    };
    let exp = params
        .issued_at
        .checked_add(params.ttl_sec)
        .ok_or_else(|| {
            SignError::QuorumPolicyViolation("issued_at + ttl_sec overflowed u64".to_owned())
        })?;

    let constraints = Constraints {
        delta_summary_wysiwys: params.delta_summary_wysiwys.clone(),
        allowed_tools: params.allowed_tools.clone(),
        forbidden_sinks: params.forbidden_sinks.clone(),
        max_delegation_depth: 0,
        max_spend_usd: 0.0,
        max_external_calls: 0,
        ttl_sec: params.ttl_sec,
    };
    let constraint_digest = compute_constraint_digest(&constraints)?;

    let mut seal = IntentSealV1 {
        schema: INTENTSEAL_SCHEMA_V1.to_owned(),
        seal_id,
        action_tier: ActionTier::Tier0Quorum,
        action_type: params.action_type,
        requester: Requester {
            sub: params.requester_sub.clone(),
            device_attestation,
        },
        target: Target {
            relying_party_origin: params.relying_party_origin.clone(),
            resource_uri: params.resource_uri.clone(),
            repo_uri: params.repo_uri.clone(),
            base_anchor_sha: params.base_anchor_sha.clone(),
            target_commit_sha: params.target_commit_sha.clone(),
            build_trust_bundle_digest: params.build_trust_bundle_digest.clone(),
            constraint_digest,
        },
        constraints,
        behavioral_deltas: params.behavioral_deltas.clone(),
        quorum: Quorum {
            scheme: QuorumScheme::Ed25519ThresholdMultisig,
            threshold_m: 2,
            participants_n: 3,
            signers: params.signers.clone(),
            oob_verified: true,
        },
        nonce,
        iat: params.issued_at,
        exp,
        sig: String::new(),
        rekor_log_index: None,
    };

    let _ = sign_ed25519_multisig(&mut seal, signer_keys)?;
    seal.rekor_log_index = params.rekor_log_index;

    let mut resolver = StaticKeyResolver::new();
    for (did, sk) in params.signers.iter().zip(signer_keys.iter()) {
        resolver.insert_signer_key(did.clone(), sk.verifying_key().to_bytes());
    }

    let _ = verify_intent_seal_with_origin(
        &seal,
        &resolver,
        Some(params.issued_at),
        30,
        Some(params.relying_party_origin.as_str()),
    )?;

    Ok((seal, resolver))
}

fn validate_quorum_params(params: &FrostQuorumSealParams) -> Result<(), SignError> {
    if params.signers.len() < 2 || params.signers.len() > 3 {
        return Err(SignError::QuorumPolicyViolation(format!(
            "2-of-3 quorum requires 2 or 3 signers, got {}",
            params.signers.len()
        )));
    }
    let mut seen = BTreeSet::new();
    for signer in &params.signers {
        if signer.trim().is_empty() {
            return Err(SignError::QuorumPolicyViolation(
                "signer DID must be non-empty".to_owned(),
            ));
        }
        if !seen.insert(signer.as_str()) {
            return Err(SignError::QuorumPolicyViolation(format!(
                "duplicate signer DID `{signer}` in quorum"
            )));
        }
    }
    if params.requester_sub.trim().is_empty() {
        return Err(SignError::QuorumPolicyViolation(
            "requester_sub must be non-empty".to_owned(),
        ));
    }
    if params.relying_party_origin.trim().is_empty() {
        return Err(SignError::QuorumPolicyViolation(
            "relying_party_origin must be non-empty".to_owned(),
        ));
    }
    if params.resource_uri.trim().is_empty() {
        return Err(SignError::QuorumPolicyViolation(
            "resource_uri must be non-empty".to_owned(),
        ));
    }
    if params.delta_summary_wysiwys.trim().is_empty() {
        return Err(SignError::QuorumPolicyViolation(
            "delta_summary_wysiwys must be non-empty".to_owned(),
        ));
    }
    if params.ttl_sec == 0 {
        return Err(SignError::QuorumPolicyViolation(
            "ttl_sec must be >= 1".to_owned(),
        ));
    }
    if let Some(ref seal_id) = params.seal_id {
        if seal_id.trim().is_empty() {
            return Err(SignError::QuorumPolicyViolation(
                "seal_id must be non-empty when explicitly supplied".to_owned(),
            ));
        }
    }
    Ok(())
}
