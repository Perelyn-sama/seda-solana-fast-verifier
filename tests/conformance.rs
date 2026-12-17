use seda_solana_fast_verifier::{
    derive_result_id, derive_simple_v1_digest, recover_signer, verify, verify_and_get_result,
    verify_simple_v1, verify_simple_v1_and_get_result, DataResult, SimpleV1Result,
    VerificationError,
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
fn simple_v1_matches_the_solidity_packed_vector() {
    assert_eq!(
        derive_simple_v1_digest(&SIMPLE_V1_RESULT, SIMPLE_ORGANIZATION_ID),
        SIMPLE_V1_DIGEST
    );

    let mut signature = SIMPLE_V1_SIGNATURE;
    for v in [signature[64], signature[64] + 27] {
        signature[64] = v;
        let payload = verify_simple_v1_and_get_result(
            &SIMPLE_V1_RESULT,
            SIMPLE_ORGANIZATION_ID,
            &signature,
            &SYNTHETIC_SIGNER,
        )
        .unwrap();
        assert!(core::ptr::eq(payload, SIMPLE_V1_RESULT.result));
    }
}

#[test]
fn simple_v1_binds_the_organization_and_every_response_field() {
    let uppercase_org = SIMPLE_ORGANIZATION_ID.to_ascii_uppercase();
    for organization_id in [OTHER_ORGANIZATION_ID, uppercase_org.as_str()] {
        assert!(matches!(
            verify_simple_v1(
                &SIMPLE_V1_RESULT,
                organization_id,
                &SIMPLE_V1_SIGNATURE,
                &SYNTHETIC_SIGNER,
            ),
            Err(VerificationError::SignerMismatch { .. })
        ));
    }

    let mut payload = *RECORDED_PAYLOAD;
    payload[0] ^= 1;
    let changed = [
        SimpleV1Result {
            dr_id: SYNTHETIC_RESULT.dr_id,
            ..SIMPLE_V1_RESULT
        },
        SimpleV1Result {
            block_timestamp: SIMPLE_V1_RESULT.block_timestamp + 1,
            ..SIMPLE_V1_RESULT
        },
        SimpleV1Result {
            exit_code: 1,
            ..SIMPLE_V1_RESULT
        },
        SimpleV1Result {
            result: &payload,
            ..SIMPLE_V1_RESULT
        },
    ];
    for result in changed {
        assert!(matches!(
            verify_simple_v1_and_get_result(
                &result,
                SIMPLE_ORGANIZATION_ID,
                &SIMPLE_V1_SIGNATURE,
                &SYNTHETIC_SIGNER,
            ),
            Err(VerificationError::SignerMismatch { .. })
        ));
    }
}

#[test]
fn signatures_are_bound_to_their_scheme_even_for_the_same_signer() {
    assert_eq!(
        verify(&RECORDED_RESULT, &DEFAULT_TEST_SIGNATURE, &SYNTHETIC_SIGNER),
        Ok(())
    );
    assert!(matches!(
        verify(&RECORDED_RESULT, &SIMPLE_V1_SIGNATURE, &SYNTHETIC_SIGNER),
        Err(VerificationError::SignerMismatch { .. })
    ));
    assert!(matches!(
        verify_simple_v1(
            &SIMPLE_V1_RESULT,
            SIMPLE_ORGANIZATION_ID,
            &DEFAULT_TEST_SIGNATURE,
            &SYNTHETIC_SIGNER,
        ),
        Err(VerificationError::SignerMismatch { .. })
    ));
}

#[test]
fn simple_v1_enforces_the_shared_signature_rules() {
    let verify_signature = |signature: &[u8]| {
        verify_simple_v1(
            &SIMPLE_V1_RESULT,
            SIMPLE_ORGANIZATION_ID,
            signature,
            &SYNTHETIC_SIGNER,
        )
    };
    assert_eq!(
        verify_signature(&SIMPLE_V1_SIGNATURE[..64]),
        Err(VerificationError::InvalidSignatureLength)
    );
    let mut signature = SIMPLE_V1_SIGNATURE;
    signature[64] = 2;
    assert_eq!(
        verify_signature(&signature),
        Err(VerificationError::InvalidSignature)
    );
    signature[32..64].copy_from_slice(&FIRST_HIGH_S);
    assert_eq!(
        verify_signature(&signature),
        Err(VerificationError::InvalidSignatureS(FIRST_HIGH_S))
    );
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

#[test]
fn verifies_live_mainnet_default_and_simple_v1_responses() {
    assert_eq!(
        derive_result_id(&MAINNET_DEFAULT_RESULT),
        MAINNET_DEFAULT_RESULT_ID
    );
    let mut default_sig = MAINNET_DEFAULT_SIGNATURE;
    for v in [0, 27] {
        default_sig[64] = v;
        assert_eq!(
            recover_signer(&MAINNET_DEFAULT_RESULT, &default_sig),
            Ok(MAINNET_SIGNER)
        );
        assert_eq!(
            verify(&MAINNET_DEFAULT_RESULT, &default_sig, &MAINNET_SIGNER),
            Ok(())
        );
        let payload =
            verify_and_get_result(&MAINNET_DEFAULT_RESULT, &default_sig, &MAINNET_SIGNER).unwrap();
        assert!(core::ptr::eq(payload, MAINNET_DEFAULT_PAYLOAD));
    }

    assert_eq!(
        derive_simple_v1_digest(&MAINNET_SIMPLE_V1_RESULT, MAINNET_ORGANIZATION_ID),
        MAINNET_SIMPLE_V1_DIGEST
    );
    let mut simple_sig = MAINNET_SIMPLE_V1_SIGNATURE;
    for v in [1, 28] {
        simple_sig[64] = v;
        assert_eq!(
            verify_simple_v1(
                &MAINNET_SIMPLE_V1_RESULT,
                MAINNET_ORGANIZATION_ID,
                &simple_sig,
                &MAINNET_SIGNER,
            ),
            Ok(())
        );
        let payload = verify_simple_v1_and_get_result(
            &MAINNET_SIMPLE_V1_RESULT,
            MAINNET_ORGANIZATION_ID,
            &simple_sig,
            &MAINNET_SIGNER,
        )
        .unwrap();
        assert!(core::ptr::eq(payload, MAINNET_SIMPLE_V1_PAYLOAD));
    }

    assert!(matches!(
        verify(
            &MAINNET_SIMPLE_V1_AS_DEFAULT_RESULT,
            &MAINNET_SIMPLE_V1_SIGNATURE,
            &MAINNET_SIGNER,
        ),
        Err(VerificationError::SignerMismatch { .. })
    ));
    let default_as_simple = SimpleV1Result {
        dr_id: MAINNET_DEFAULT_RESULT.dr_id,
        block_timestamp: MAINNET_DEFAULT_RESULT.block_timestamp,
        exit_code: MAINNET_DEFAULT_RESULT.exit_code,
        result: MAINNET_DEFAULT_RESULT.result,
    };
    assert!(matches!(
        verify_simple_v1(
            &default_as_simple,
            MAINNET_ORGANIZATION_ID,
            &MAINNET_DEFAULT_SIGNATURE,
            &MAINNET_SIGNER,
        ),
        Err(VerificationError::SignerMismatch { .. })
    ));
    let uppercase_org = MAINNET_ORGANIZATION_ID.to_ascii_uppercase();
    assert!(matches!(
        verify_simple_v1(
            &MAINNET_SIMPLE_V1_RESULT,
            &uppercase_org,
            &MAINNET_SIMPLE_V1_SIGNATURE,
            &MAINNET_SIGNER,
        ),
        Err(VerificationError::SignerMismatch { .. })
    ));
}

#[test]
fn simple_v1_verifies_nonzero_exit_code_and_empty_result_digest() {
    assert_eq!(
        derive_simple_v1_digest(&SIMPLE_V1_NONZERO_EXIT_RESULT, SIMPLE_ORGANIZATION_ID),
        SIMPLE_V1_NONZERO_EXIT_DIGEST
    );

    let mut signature = SIMPLE_V1_NONZERO_EXIT_SIGNATURE;
    for v in [1, 28] {
        signature[64] = v;
        assert_eq!(
            verify_simple_v1(
                &SIMPLE_V1_NONZERO_EXIT_RESULT,
                SIMPLE_ORGANIZATION_ID,
                &signature,
                &SIMPLE_V1_NONZERO_EXIT_SIGNER,
            ),
            Ok(())
        );
        let payload = verify_simple_v1_and_get_result(
            &SIMPLE_V1_NONZERO_EXIT_RESULT,
            SIMPLE_ORGANIZATION_ID,
            &signature,
            &SIMPLE_V1_NONZERO_EXIT_SIGNER,
        )
        .unwrap();
        assert!(core::ptr::eq(payload, SIMPLE_V1_NONZERO_EXIT_RESULT.result));
    }

    let zero_exit = SimpleV1Result {
        exit_code: 0,
        ..SIMPLE_V1_NONZERO_EXIT_RESULT
    };
    assert!(matches!(
        verify_simple_v1(
            &zero_exit,
            SIMPLE_ORGANIZATION_ID,
            &SIMPLE_V1_NONZERO_EXIT_SIGNATURE,
            &SIMPLE_V1_NONZERO_EXIT_SIGNER,
        ),
        Err(VerificationError::SignerMismatch { .. })
    ));

    let empty_result = SimpleV1Result {
        result: &[],
        ..SIMPLE_V1_RESULT
    };
    assert_eq!(
        derive_simple_v1_digest(&empty_result, SIMPLE_ORGANIZATION_ID),
        SIMPLE_V1_EMPTY_RESULT_DIGEST
    );
}

#[test]
fn result_equality_and_error_traits() {
    assert_eq!(RECORDED_RESULT, RECORDED_RESULT);
    assert_ne!(RECORDED_RESULT, SYNTHETIC_RESULT);
    assert_eq!(SIMPLE_V1_RESULT, SIMPLE_V1_RESULT);
    assert_ne!(SIMPLE_V1_RESULT, SIMPLE_V1_NONZERO_EXIT_RESULT);

    let errors = [
        VerificationError::InvalidSignatureLength,
        VerificationError::InvalidSignature,
        VerificationError::InvalidSignatureS(FIRST_HIGH_S),
        VerificationError::SignerMismatch {
            recovered: RECORDED_SIGNER,
            expected: SYNTHETIC_SIGNER,
        },
    ];
    for err in errors {
        let dyn_err: &dyn core::error::Error = &err;
        assert!(!dyn_err.to_string().is_empty());
    }
}
