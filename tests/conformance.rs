use seda_solana_fast_verifier::{
    derive_result_id, recover_signer, verify, verify_and_get_result, DataResult, VerificationError,
};

const RECORDED_DR_ID: [u8; 32] = [
    0x6b, 0x38, 0xcc, 0x56, 0xfd, 0xdb, 0x93, 0xf7, 0x06, 0xb5, 0xb6, 0x33, 0x58, 0xc2, 0x44, 0xd9,
    0x8f, 0x2b, 0xbe, 0xff, 0x53, 0xdf, 0x57, 0xdf, 0x3c, 0xa9, 0x58, 0x25, 0xd1, 0x9a, 0x9b, 0x8f,
];
const RECORDED_RESULT_ID: [u8; 32] = [
    0xf2, 0xc3, 0x16, 0x05, 0xa9, 0x46, 0x1d, 0x61, 0x0f, 0x1c, 0xed, 0x4b, 0x48, 0x22, 0x85, 0x30,
    0x10, 0x2c, 0x8e, 0xc1, 0xa2, 0x20, 0x16, 0x1e, 0xc9, 0x18, 0x86, 0xda, 0x76, 0xbc, 0x67, 0x33,
];
const RECORDED_SIGNER: [u8; 20] = [
    0x59, 0x3c, 0xeb, 0xb1, 0x7c, 0x11, 0x6d, 0x48, 0xd6, 0x9b, 0x10, 0x87, 0x11, 0xf2, 0xd8, 0xc4,
    0x19, 0xed, 0x87, 0x58,
];
const RECORDED_SIGNATURE: [u8; 65] = [
    0x41, 0x5d, 0x75, 0x3d, 0xd4, 0x35, 0x17, 0x8a, 0x98, 0x11, 0x5b, 0xe0, 0xbd, 0x54, 0x88, 0x5c,
    0x28, 0x51, 0xff, 0x3b, 0x95, 0x25, 0x93, 0x8e, 0x55, 0xec, 0x13, 0x48, 0x8b, 0x4f, 0x14, 0x90,
    0x2d, 0xbc, 0xc3, 0x5c, 0x57, 0xab, 0x4e, 0x82, 0xb6, 0x7d, 0xeb, 0xec, 0xcd, 0x26, 0x50, 0xd7,
    0x7e, 0x7d, 0xa6, 0x92, 0xc1, 0x41, 0x39, 0x16, 0xa6, 0xf4, 0x8a, 0xb8, 0xa8, 0xcd, 0x43, 0xd0,
    0x00,
];
const SYNTHETIC_DR_ID: [u8; 32] = [
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
];
const SYNTHETIC_RESULT_ID: [u8; 32] = [
    0x67, 0x95, 0xd2, 0x20, 0x62, 0xe3, 0xf5, 0x29, 0x3a, 0x37, 0x27, 0x47, 0x10, 0xc5, 0x98, 0x90,
    0x9d, 0x1b, 0xfc, 0x13, 0xa9, 0x90, 0x42, 0xa8, 0x22, 0x86, 0xe2, 0xe7, 0xb8, 0xe1, 0x70, 0xf2,
];

const RECORDED_PAYLOAD: &[u8; 392] = include_bytes!("fixtures/recorded-result.json");
const RECORDED_RESULT: DataResult<'static> = DataResult {
    dr_id: &RECORDED_DR_ID,
    gas_used: 46_032_096_729_375,
    block_height: 0,
    block_timestamp: 1_767_017_226_247,
    consensus: true,
    exit_code: 0,
    version: "0.0.1",
    result: RECORDED_PAYLOAD,
    payback_address: &[],
    seda_payload: &[],
};

#[test]
fn recorded_result_id_matches_spec() {
    assert_eq!(derive_result_id(&RECORDED_RESULT), RECORDED_RESULT_ID);
}

#[test]
fn synthetic_result_id_matches_spec() {
    let result = DataResult {
        dr_id: &SYNTHETIC_DR_ID,
        gas_used: 0x2122232425262728292a2b2c2d2e2f30,
        block_height: 0x0102030405060708,
        block_timestamp: 0x1112131415161718,
        consensus: false,
        exit_code: 7,
        version: "0.0.1",
        result: &[0x00, 0xff, 0x10, 0x20],
        payback_address: &[0xa1, 0xb2],
        seda_payload: &[0xc3, 0xd4, 0xe5],
    };
    assert_eq!(derive_result_id(&result), SYNTHETIC_RESULT_ID);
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
    let high_s = [
        0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x5d, 0x57, 0x6e, 0x73, 0x57, 0xa4, 0x50, 0x1d, 0xdf, 0xe9, 0x2f, 0x46, 0x68, 0x1b,
        0x20, 0xa1,
    ];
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
