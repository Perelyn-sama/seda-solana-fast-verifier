#![no_std]
#![forbid(unsafe_code)]

//! SEDA Fast signature verification compatible with the Solidity FastVerifier.

use core::fmt;
use solana_keccak_hasher::{hash, hashv};
use solana_secp256k1_recover::secp256k1_recover;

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

/// Signed fields of a SEDA Fast response.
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

/// Response fields signed by SEDA Fast with `simple-v1`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SimpleV1Result<'a> {
    pub dr_id: &'a [u8; 32],
    /// Unix timestamp in milliseconds.
    pub block_timestamp: u64,
    pub exit_code: u8,
    pub result: &'a [u8],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerificationError {
    /// The signature must contain exactly 65 bytes.
    InvalidSignatureLength,
    /// The recovery ID, scalar, or recovery result is invalid.
    InvalidSignature,
    /// The signature's S scalar exceeds half the secp256k1 group order.
    InvalidSignatureS([u8; 32]),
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

/// Derives the Solidity result ID that SEDA signs.
pub fn derive_result_id(result: &DataResult<'_>) -> [u8; 32] {
    let mut preimage = [0; 194];
    preimage[..32].copy_from_slice(&PROTOCOL_VERSION_HASH);
    preimage[32..64].copy_from_slice(result.dr_id);
    preimage[64] = u8::from(result.consensus);
    preimage[65] = result.exit_code;
    preimage[66..98].copy_from_slice(hash(result.result).as_bytes());
    preimage[98..106].copy_from_slice(&result.block_height.to_be_bytes());
    preimage[106..114].copy_from_slice(&result.block_timestamp.to_be_bytes());
    preimage[114..130].copy_from_slice(&result.gas_used.to_be_bytes());
    preimage[130..162].copy_from_slice(hash(result.payback_address).as_bytes());
    preimage[162..194].copy_from_slice(hash(result.seda_payload).as_bytes());
    hash(&preimage).to_bytes()
}

/// Derives the Simple-v1 digest using the lowercase, hyphenated organization UUID.
pub fn derive_simple_v1_digest(result: &SimpleV1Result<'_>, organization_id: &str) -> [u8; 32] {
    hashv(&[
        b"SEDA_FAST_SIMPLE_V1",
        hash(organization_id.as_bytes()).as_bytes(),
        result.dr_id,
        &result.block_timestamp.to_be_bytes(),
        &[result.exit_code],
        hash(result.result).as_bytes(),
    ])
    .to_bytes()
}

/// Recovers the signer's 20-byte Ethereum address.
pub fn recover_signer(
    result: &DataResult<'_>,
    signature: &[u8],
) -> Result<[u8; 20], VerificationError> {
    let (signature, recovery_id) = validate_signature(signature)?;
    recover_digest_signer(&derive_result_id(result), signature, recovery_id)
}

fn validate_signature(signature: &[u8]) -> Result<(&[u8; 64], u8), VerificationError> {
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

    let recovery_id = match v {
        0 | 27 => 0,
        1 | 28 => 1,
        _ => return Err(VerificationError::InvalidSignature),
    };
    if r == [0; 32] || r >= CURVE_ORDER.as_slice() || s == [0; 32] {
        return Err(VerificationError::InvalidSignature);
    }

    Ok((compact_signature, recovery_id))
}

fn recover_digest_signer(
    digest: &[u8; 32],
    signature: &[u8; 64],
    recovery_id: u8,
) -> Result<[u8; 20], VerificationError> {
    let public_key = secp256k1_recover(digest, recovery_id, signature)
        .map_err(|_| VerificationError::InvalidSignature)?;

    let mut signer = [0; 20];
    signer.copy_from_slice(&hash(&public_key.to_bytes()).as_bytes()[12..]);
    if signer == [0; 20] {
        return Err(VerificationError::InvalidSignature);
    }
    Ok(signer)
}

/// Verifies a signature against the expected signer.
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

/// Verifies the signature and borrows the payload.
pub fn verify_and_get_result<'a>(
    result: &DataResult<'a>,
    signature: &[u8],
    expected_signer: &[u8; 20],
) -> Result<&'a [u8], VerificationError> {
    verify(result, signature, expected_signer)?;
    Ok(result.result)
}

/// Verifies a Simple-v1 signature for the configured organization and signer.
pub fn verify_simple_v1(
    result: &SimpleV1Result<'_>,
    expected_organization_id: &str,
    signature: &[u8],
    expected_signer: &[u8; 20],
) -> Result<(), VerificationError> {
    let (signature, recovery_id) = validate_signature(signature)?;
    let digest = derive_simple_v1_digest(result, expected_organization_id);
    let recovered = recover_digest_signer(&digest, signature, recovery_id)?;
    require_signer(recovered, expected_signer)
}

/// Verifies a Simple-v1 signature and borrows the payload.
pub fn verify_simple_v1_and_get_result<'a>(
    result: &SimpleV1Result<'a>,
    expected_organization_id: &str,
    signature: &[u8],
    expected_signer: &[u8; 20],
) -> Result<&'a [u8], VerificationError> {
    verify_simple_v1(result, expected_organization_id, signature, expected_signer)?;
    Ok(result.result)
}
