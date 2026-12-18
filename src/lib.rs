#![no_std]
#![forbid(unsafe_code)]

//! Allocation-free SEDA Fast signature verification for Solana programs.
//!
//! This crate verifies both SEDA Fast signature schemes against a trusted 20-byte Ethereum signer
//! address derived from SEDA Fast's secp256k1 public key (`GET /info`):
//!
//! - **Default scheme** ([`DataResult`], [`derive_result_id`], [`recover_signer`], [`verify`],
//!   [`verify_and_get_result`]): SEDA Fast signs the Result ID, which authenticates protocol
//!   version `0.0.1`. This crate uses the same fixed version as the Solidity `FastVerifier`.
//! - **`simple-v1` scheme** ([`SimpleV1Result`], [`derive_simple_v1_digest`],
//!   [`verify_simple_v1`], [`verify_simple_v1_and_get_result`]): signs the 124-byte
//!   `SEDA_FAST_SIMPLE_V1` preimage binding the configured organization UUID, `dr_id`,
//!   `block_timestamp`, `exit_code`, and `result`.
//!
//! Both schemes enforce 65-byte `r || s || v` signatures, low-`S` (`s <= floor(n / 2)`),
//! `0 < r < n`, `0 < s`, `v` in `{0, 1, 27, 28}`, and a non-zero recovered Ethereum address.
//!
//! # Security
//!
//! Signature verification proves only that `expected_signer` signed the derived digest. Consuming
//! programs must additionally enforce:
//!
//! - **Trusted configuration**: Load `expected_signer`, the allowed scheme, and (for `simple-v1`)
//!   `expected_organization_id` from a program constant or a canonical, owner-checked configuration
//!   PDA—never from untrusted instruction data.
//! - **Request binding**: Check that `dr_id` matches the expected data request or feed.
//! - **Execution status**: Failed executions (`exit_code != 0`) are signed by SEDA Fast too.
//!   Require `exit_code == 0` (and `consensus` when using [`DataResult`]) before trusting `result`.
//! - **Freshness**: Compare `block_timestamp` (Unix milliseconds) against a trusted clock using
//!   matching units, and enforce age/skew bounds and monotonicity where needed.
//! - **Replay protection (do not key on raw signature bytes)**: Each valid `(r, s)` signature
//!   verifies under both compact (`0`/`1`) and Ethereum (`27`/`28`) recovery byte encodings, so
//!   every valid 65-byte signature has two distinct byte representations. Record consumption of
//!   the signed digest ([`derive_result_id`] / [`derive_simple_v1_digest`]) or a signed
//!   application nonce—never the raw 65-byte signature slice.
//! - **Application/chain binding**: Responses can verify on any program or chain sharing the same
//!   trusted signer (and organization ID for `simple-v1`); bind chain/program identity in a signed
//!   field when cross-deployment replay is a concern.
//!
//! # Target and sBPF support
//!
//! On Solana targets, hashing and secp256k1 recovery call the native `sol_keccak256` and
//! `sol_secp256k1_recover` syscalls through `solana-nostd-keccak` and
//! `solana-nostd-secp256k1-recover` with their `static-syscalls` feature enabled.
//!
//! - **Supported sBPF versions**: sBPFv3 and newer targets that enable SIMD-0178 static syscalls
//!   (verified on `sbpfv3-solana-solana` with platform-tools v1.57 and Mollusk).
//! - **Unsupported sBPF versions**: sBPFv0 through sBPFv2 (including `sbf-solana-solana` without
//!   static syscalls) are not supported because Blueshift `0.2.0` gates static syscall emission on
//!   the Cargo feature rather than `target_feature = "static-syscalls"`, emitting fixed murmur3
//!   syscall IDs instead of dynamic `extern "C"` relocations.
//! - **Host targets**: Ignore `static-syscalls` and fall back to pure-Rust `sha3` and `k256`
//!   implementations for off-chain tests and tooling.

use core::fmt;
use solana_nostd_keccak::hash_into;
use solana_nostd_secp256k1_recover::secp256k1_recover;

// Keccak-256 of "0.0.1".
const PROTOCOL_VERSION_HASH: [u8; 32] = [
    0xae, 0x20, 0x9a, 0x0b, 0x48, 0xf2, 0x1c, 0x05, 0x42, 0x80, 0xf2, 0x45, 0x5d, 0x32, 0xcf, 0x30,
    0x93, 0x87, 0x64, 0x48, 0x79, 0xd9, 0xac, 0xbd, 0x8f, 0xfc, 0x19, 0x91, 0x63, 0x81, 0x18, 0x85,
];

const CURVE_ORDER: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe,
    0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x41,
];

const HALF_CURVE_ORDER: [u8; 32] = [
    0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0x5d, 0x57, 0x6e, 0x73, 0x57, 0xa4, 0x50, 0x1d, 0xdf, 0xe9, 0x2f, 0x46, 0x68, 0x1b, 0x20, 0xa0,
];

/// Signed fields of a default SEDA Fast response.
///
/// SEDA Fast hashes `dataResult.version` into the signed Result ID. This struct omits the
/// field because [`derive_result_id`] uses the precomputed hash of the current protocol
/// version, `0.0.1`. Verification does not check the version string in the response.
///
/// Pass the raw bytes decoded from `dataResult.result` (not the top-level `result` field,
/// which may use a different encoding).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DataResult<'a> {
    pub dr_id: &'a [u8; 32],
    pub gas_used: u128,
    pub block_height: u64,
    /// Unix timestamp in milliseconds.
    pub block_timestamp: u64,
    pub consensus: bool,
    pub exit_code: u8,
    pub result: &'a [u8],
    pub payback_address: &'a [u8],
    pub seda_payload: &'a [u8],
}

/// Response fields signed by SEDA Fast with `signatureType=simple-v1`.
///
/// Pass the raw bytes decoded from `dataResult.result` (not the top-level `result` field).
/// Fields exclusive to [`DataResult`] (`consensus`, `block_height`, `gas_used`,
/// `payback_address`, `seda_payload`) are not authenticated under `simple-v1`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SimpleV1Result<'a> {
    pub dr_id: &'a [u8; 32],
    /// Unix timestamp in milliseconds.
    pub block_timestamp: u64,
    pub exit_code: u8,
    pub result: &'a [u8],
}

/// Errors returned when validating a signature or authenticating its recovered signer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerificationError {
    /// The signature must contain exactly 65 bytes.
    InvalidSignatureLength,
    /// The recovery ID, scalar, or recovery result is invalid.
    InvalidSignature,
    /// The signature's S scalar exceeds half the secp256k1 group order.
    InvalidSignatureS([u8; 32]),
    /// Signature recovery succeeded, but the recovered Ethereum address did not match `expected`.
    SignerMismatch {
        recovered: [u8; 20],
        expected: [u8; 20],
    },
}

impl fmt::Display for VerificationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSignatureLength => f.write_str("signature must be exactly 65 bytes"),
            Self::InvalidSignature => f.write_str("invalid secp256k1 signature"),
            Self::InvalidSignatureS(_) => {
                f.write_str("signature S scalar exceeds half the secp256k1 curve order")
            }
            Self::SignerMismatch { .. } => {
                f.write_str("recovered signer does not match expected signer")
            }
        }
    }
}

impl core::error::Error for VerificationError {}

fn keccak(data: &[u8]) -> [u8; 32] {
    keccakv(&[data])
}

fn keccakv(data: &[&[u8]]) -> [u8; 32] {
    let mut out = [0; 32];
    hash_into(data, &mut out);
    out
}

/// Derives the 32-byte default Result ID (`SedaDataTypes.deriveResultId`) that SEDA Fast signs.
///
/// Returns the Keccak-256 digest of the 194-byte big-endian preimage. Its first 32 bytes
/// are `PROTOCOL_VERSION_HASH`, the precomputed Keccak-256 hash of `"0.0.1"`.
pub fn derive_result_id(result: &DataResult<'_>) -> [u8; 32] {
    let mut preimage = [0; 194];
    preimage[..32].copy_from_slice(&PROTOCOL_VERSION_HASH);
    preimage[32..64].copy_from_slice(result.dr_id);
    preimage[64] = u8::from(result.consensus);
    preimage[65] = result.exit_code;
    preimage[66..98].copy_from_slice(&keccak(result.result));
    preimage[98..106].copy_from_slice(&result.block_height.to_be_bytes());
    preimage[106..114].copy_from_slice(&result.block_timestamp.to_be_bytes());
    preimage[114..130].copy_from_slice(&result.gas_used.to_be_bytes());
    preimage[130..162].copy_from_slice(&keccak(result.payback_address));
    preimage[162..194].copy_from_slice(&keccak(result.seda_payload));
    keccak(&preimage)
}

/// Derives the 32-byte `simple-v1` digest for a response and organization UUID.
///
/// Pass the canonical lowercase, hyphenated UTF-8 organization UUID from `GET /verify` as
/// `organization_id` (not the 16 raw UUID bytes); its UTF-8 bytes are hashed as supplied.
/// Returns Keccak-256 over the 124-byte concatenation of `"SEDA_FAST_SIMPLE_V1"`,
/// `keccak256(organization_id)`, `dr_id`, big-endian `block_timestamp`, `exit_code`, and
/// `keccak256(result)`.
pub fn derive_simple_v1_digest(result: &SimpleV1Result<'_>, organization_id: &str) -> [u8; 32] {
    keccakv(&[
        b"SEDA_FAST_SIMPLE_V1",
        &keccak(organization_id.as_bytes()),
        result.dr_id,
        &result.block_timestamp.to_be_bytes(),
        &[result.exit_code],
        &keccak(result.result),
    ])
}

/// Recovers the signer's 20-byte Ethereum address from a default SEDA Fast response and signature.
///
/// # Security
///
/// Callers invoking `recover_signer` directly must compare the returned address against a trusted
/// signer from program configuration (or prefer [`verify`] / [`verify_and_get_result`]).
///
/// # Errors
///
/// Returns [`VerificationError::InvalidSignatureLength`], [`VerificationError::InvalidSignatureS`],
/// or [`VerificationError::InvalidSignature`] if the signature is malformed, has a high `S`
/// scalar, uses an unsupported recovery byte, or fails secp256k1 key recovery.
pub fn recover_signer(
    result: &DataResult<'_>,
    signature: &[u8],
) -> Result<[u8; 20], VerificationError> {
    let (signature, is_odd) = validate_signature(signature)?;
    recover_digest_signer(&derive_result_id(result), signature, is_odd)
}

fn validate_signature(signature: &[u8]) -> Result<(&[u8; 64], bool), VerificationError> {
    let signature: &[u8; 65] = signature
        .try_into()
        .map_err(|_| VerificationError::InvalidSignatureLength)?;
    let [compact_signature @ .., v] = signature;
    let (r, s) = compact_signature.split_at(32);

    // Match OpenZeppelin's high-S error precedence.
    if s > HALF_CURVE_ORDER.as_slice() {
        let mut high_s = [0; 32];
        high_s.copy_from_slice(s);
        return Err(VerificationError::InvalidSignatureS(high_s));
    }

    let is_odd = match v {
        0 | 27 => false,
        1 | 28 => true,
        _ => return Err(VerificationError::InvalidSignature),
    };
    if r == [0; 32] || r >= CURVE_ORDER.as_slice() || s == [0; 32] {
        return Err(VerificationError::InvalidSignature);
    }

    Ok((compact_signature, is_odd))
}

fn recover_digest_signer(
    digest: &[u8; 32],
    signature: &[u8; 64],
    is_odd: bool,
) -> Result<[u8; 20], VerificationError> {
    let public_key = secp256k1_recover(digest, is_odd, signature)
        .map_err(|_| VerificationError::InvalidSignature)?;

    let mut signer = [0; 20];
    signer.copy_from_slice(&keccak(&public_key)[12..]);
    if signer == [0; 20] {
        return Err(VerificationError::InvalidSignature);
    }
    Ok(signer)
}

/// Verifies a default SEDA Fast signature against a trusted `expected_signer`.
///
/// # Security
///
/// This function checks only signature authenticity. Callers must still validate `dr_id`,
/// `consensus`, `exit_code`, `block_timestamp` freshness, and replay protection (keyed on
/// [`derive_result_id`] or a signed nonce—not raw signature bytes, because both `v = 0/27` and
/// `v = 1/28` encodings verify).
///
/// # Errors
///
/// Returns [`VerificationError::SignerMismatch`] if recovery succeeds for a different address, or
/// a signature validation error if `signature` is malformed or fails recovery.
pub fn verify(
    result: &DataResult<'_>,
    signature: &[u8],
    expected_signer: &[u8; 20],
) -> Result<(), VerificationError> {
    require_signer(recover_signer(result, signature)?, expected_signer)
}

fn require_signer(
    recovered: [u8; 20],
    expected_signer: &[u8; 20],
) -> Result<(), VerificationError> {
    if recovered != *expected_signer {
        return Err(VerificationError::SignerMismatch {
            recovered,
            expected: *expected_signer,
        });
    }
    Ok(())
}

/// Verifies a default SEDA Fast signature and borrows `result.result`.
///
/// See [`verify`] for required caller checks (`dr_id`, `consensus`, `exit_code`, freshness, and
/// digest-based replay protection).
///
/// # Errors
///
/// Propagates all errors from [`verify`].
pub fn verify_and_get_result<'a>(
    result: &DataResult<'a>,
    signature: &[u8],
    expected_signer: &[u8; 20],
) -> Result<&'a [u8], VerificationError> {
    verify(result, signature, expected_signer)?;
    Ok(result.result)
}

/// Verifies a `simple-v1` SEDA Fast signature for a trusted organization UUID and signer.
///
/// Pass the canonical lowercase, hyphenated UTF-8 organization UUID from `GET /verify` as
/// `expected_organization_id`; its bytes are hashed as supplied.
///
/// # Security
///
/// Load both `expected_organization_id` and `expected_signer` from trusted program configuration.
/// Callers must still validate `dr_id`, `exit_code` (failed executions are signed too),
/// `block_timestamp` freshness, and replay protection (keyed on [`derive_simple_v1_digest`] or a
/// signed nonce—not raw signature bytes, because both `v = 0/27` and `v = 1/28` encodings verify).
///
/// # Errors
///
/// Returns [`VerificationError::SignerMismatch`] if recovery succeeds for a different address, or
/// a signature validation error if `signature` is malformed or fails recovery.
pub fn verify_simple_v1(
    result: &SimpleV1Result<'_>,
    expected_organization_id: &str,
    signature: &[u8],
    expected_signer: &[u8; 20],
) -> Result<(), VerificationError> {
    let (signature, is_odd) = validate_signature(signature)?;
    let digest = derive_simple_v1_digest(result, expected_organization_id);
    let recovered = recover_digest_signer(&digest, signature, is_odd)?;
    require_signer(recovered, expected_signer)
}

/// Verifies a `simple-v1` SEDA Fast signature and borrows `result.result`.
///
/// See [`verify_simple_v1`] for required caller checks (`dr_id`, `exit_code`, freshness, and
/// digest-based replay protection).
///
/// # Errors
///
/// Propagates all errors from [`verify_simple_v1`].
pub fn verify_simple_v1_and_get_result<'a>(
    result: &SimpleV1Result<'a>,
    expected_organization_id: &str,
    signature: &[u8],
    expected_signer: &[u8; 20],
) -> Result<&'a [u8], VerificationError> {
    verify_simple_v1(result, expected_organization_id, signature, expected_signer)?;
    Ok(result.result)
}
