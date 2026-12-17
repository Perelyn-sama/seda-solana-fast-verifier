use seda_solana_fast_verifier::{
    derive_result_id, recover_signer, verify, verify_and_get_result, DataResult, VerificationError,
};

mod fixtures;

use fixtures::*;

#[test]
fn recorded_result_id_matches_spec() {
    assert_eq!(derive_result_id(&RECORDED_RESULT), RECORDED_RESULT_ID);
}

#[test]
fn synthetic_result_id_matches_spec() {
    assert_eq!(derive_result_id(&SYNTHETIC_RESULT), SYNTHETIC_RESULT_ID);
}

#[test]
fn verifies_recorded_signature_and_borrows_payload() {
    assert_eq!(
        recover_signer(&RECORDED_RESULT, &RECORDED_SIGNATURE),
        Ok(RECORDED_SIGNER)
    );
    assert_eq!(
        verify(&RECORDED_RESULT, &RECORDED_SIGNATURE, &RECORDED_SIGNER),
        Ok(())
    );
    let payload =
        verify_and_get_result(&RECORDED_RESULT, &RECORDED_SIGNATURE, &RECORDED_SIGNER).unwrap();
    assert!(core::ptr::eq(payload, RECORDED_RESULT.result));
}

#[test]
fn normalizes_both_recovery_ids() {
    let mut signature = RECORDED_SIGNATURE;
    signature[64] = 27;
    assert_eq!(
        recover_signer(&RECORDED_RESULT, &signature),
        Ok(RECORDED_SIGNER)
    );

    signature[64] = 1;
    let other_signer = recover_signer(&RECORDED_RESULT, &signature).unwrap();
    assert_ne!(other_signer, RECORDED_SIGNER);
    signature[64] = 28;
    assert_eq!(
        recover_signer(&RECORDED_RESULT, &signature),
        Ok(other_signer)
    );
}

#[test]
fn wrong_signer_returns_signer_mismatch() {
    let expected = [0x42; 20];
    let mismatch = VerificationError::SignerMismatch {
        recovered: RECORDED_SIGNER,
        expected,
    };
    assert_eq!(
        verify(&RECORDED_RESULT, &RECORDED_SIGNATURE, &expected),
        Err(mismatch)
    );
    assert_eq!(
        verify_and_get_result(&RECORDED_RESULT, &RECORDED_SIGNATURE, &expected),
        Err(mismatch)
    );
}

#[test]
fn modified_payload_fails_verification() {
    let mut bytes = *RECORDED_PAYLOAD;
    bytes[0] ^= 1;
    let result = DataResult {
        result: &bytes,
        ..RECORDED_RESULT
    };
    let recovered = recover_signer(&result, &RECORDED_SIGNATURE).unwrap();
    assert_ne!(recovered, RECORDED_SIGNER);
    assert_eq!(
        verify(&result, &RECORDED_SIGNATURE, &RECORDED_SIGNER),
        Err(VerificationError::SignerMismatch {
            recovered,
            expected: RECORDED_SIGNER,
        })
    );
}

#[test]
fn response_version_is_unsigned_metadata() {
    let result = DataResult {
        version: "9.9.9",
        ..RECORDED_RESULT
    };
    assert_eq!(derive_result_id(&result), RECORDED_RESULT_ID);
    assert_eq!(
        verify(&result, &RECORDED_SIGNATURE, &RECORDED_SIGNER),
        Ok(())
    );
}

#[test]
fn malformed_length_is_an_error_for_both_entry_points() {
    for signature in [&[][..], &RECORDED_SIGNATURE[..64], &[0; 66]] {
        assert_eq!(
            verify(&RECORDED_RESULT, signature, &RECORDED_SIGNER),
            Err(VerificationError::InvalidSignatureLength)
        );
        assert_eq!(
            verify_and_get_result(&RECORDED_RESULT, signature, &RECORDED_SIGNER),
            Err(VerificationError::InvalidSignatureLength)
        );
    }
}

#[test]
fn rejects_unsupported_recovery_ids() {
    for v in [2, 3, 26, 29, 35, 36, 255] {
        let mut signature = RECORDED_SIGNATURE;
        signature[64] = v;
        assert_eq!(
            recover_signer(&RECORDED_RESULT, &signature),
            Err(VerificationError::InvalidSignature)
        );
    }
}

#[test]
fn rejects_high_s_at_the_first_invalid_value() {
    let high_s = FIRST_HIGH_S;
    let mut signature = RECORDED_SIGNATURE;
    signature[32..64].copy_from_slice(&high_s);
    assert_eq!(
        verify(&RECORDED_RESULT, &signature, &RECORDED_SIGNER),
        Err(VerificationError::InvalidSignatureS(high_s))
    );

    signature[63] -= 1;
    assert!(recover_signer(&RECORDED_RESULT, &signature).is_ok());
}

#[test]
fn rejects_zero_and_out_of_range_scalars() {
    let mut signature = RECORDED_SIGNATURE;
    signature[..32].fill(0);
    assert_eq!(
        recover_signer(&RECORDED_RESULT, &signature),
        Err(VerificationError::InvalidSignature)
    );

    signature[..32].fill(0xff);
    assert_eq!(
        recover_signer(&RECORDED_RESULT, &signature),
        Err(VerificationError::InvalidSignature)
    );

    signature = RECORDED_SIGNATURE;
    signature[32..64].fill(0);
    assert_eq!(
        recover_signer(&RECORDED_RESULT, &signature),
        Err(VerificationError::InvalidSignature)
    );
}

#[test]
fn rejects_failed_recovery_for_in_range_scalars() {
    let mut signature = RECORDED_SIGNATURE;
    signature[..32].fill(0);
    // x = 5 has no corresponding secp256k1 point.
    signature[31] = 5;
    assert_eq!(
        recover_signer(&RECORDED_RESULT, &signature),
        Err(VerificationError::InvalidSignature)
    );
}
