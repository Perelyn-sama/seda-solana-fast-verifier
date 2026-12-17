use mollusk_svm::{
    result::{InstructionResult, ProgramResult},
    Mollusk,
};
use solana_instruction::Instruction;
use solana_program_error::ProgramError;
use solana_pubkey::Pubkey;
use solana_sdk_ids::bpf_loader_upgradeable;

#[path = "../../fixtures/mod.rs"]
mod fixtures;

use fixtures::*;

const PROGRAM_ID: Pubkey = Pubkey::new_from_array([42; 32]);
const EMPTY_RESULT_ID: [u8; 32] = [
    0x11, 0x99, 0x35, 0x4d, 0x54, 0x8b, 0xb3, 0x42, 0x6b, 0x31, 0xf9, 0x15, 0xae, 0xf6, 0x88, 0xbe,
    0xda, 0x6f, 0xfb, 0x26, 0xfe, 0xe9, 0xae, 0xe7, 0x47, 0x6d, 0x00, 0xe7, 0x2a, 0x2f, 0x57, 0x00,
];
const CURVE_ORDER: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe,
    0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x41,
];
const GENERATOR_X: [u8; 32] = [
    0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0, 0x62, 0x95, 0xce, 0x87, 0x0b, 0x07,
    0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9, 0x59, 0xf2, 0x81, 0x5b, 0x16, 0xf8, 0x17, 0x98,
];
// Curve order minus the recorded S, used with flipped parity.
const RECORDED_TWIN_S: [u8; 32] = [
    0xd2, 0x43, 0x3c, 0xa3, 0xa8, 0x54, 0xb1, 0x7d, 0x49, 0x82, 0x14, 0x13, 0x32, 0xd9, 0xaf, 0x27,
    0x3c, 0x31, 0x36, 0x53, 0xee, 0x07, 0x67, 0x25, 0x18, 0xdd, 0xd3, 0xd4, 0x27, 0x68, 0xfd, 0x71,
];

// A test key signed SYNTHETIC_RESULT_ID directly with recovery ID 1.
const SYNTHETIC_SIGNATURE: [u8; 65] = [
    0xa1, 0xcb, 0xef, 0xeb, 0x9c, 0x3b, 0xaf, 0x99, 0x14, 0x77, 0x7b, 0x9d, 0x23, 0x0e, 0x36, 0xe0,
    0x9e, 0x93, 0xfe, 0x17, 0xc0, 0xba, 0x3f, 0x73, 0x7c, 0x08, 0xaf, 0x5b, 0xa0, 0x3d, 0x38, 0xdd,
    0x0d, 0x38, 0xf7, 0x94, 0xee, 0x72, 0x49, 0x81, 0x88, 0x77, 0xb6, 0xea, 0x3a, 0x9f, 0x0d, 0xab,
    0xd8, 0x77, 0x9f, 0x58, 0xb8, 0x4b, 0xae, 0xd6, 0x51, 0x31, 0x45, 0xcf, 0x6c, 0x10, 0xb4, 0x02,
    0x01,
];

fn svm() -> Mollusk {
    let path = std::env::var_os("SEDA_FAST_TEST_ELF")
        .expect("run scripts/test-sbf.sh from the repository");
    let elf = std::fs::read(path).expect("read the compiled sBPF test program");
    let mut svm = Mollusk::default();
    svm.add_program_with_loader_and_elf(&PROGRAM_ID, &bpf_loader_upgradeable::ID, &elf);
    svm
}

fn invoke(
    svm: &Mollusk,
    operation: u8,
    fixture: u8,
    signer: &[u8; 20],
    fixture_data: &[u8],
) -> InstructionResult {
    let mut data = vec![operation, fixture];
    data.extend_from_slice(signer);
    data.extend_from_slice(fixture_data);
    svm.process_instruction(&Instruction::new_with_bytes(PROGRAM_ID, &data, vec![]), &[])
}

fn assert_success(result: InstructionResult, expected_data: &[u8]) {
    assert_eq!(result.program_result, ProgramResult::Success);
    assert_eq!(result.return_data, expected_data);
}

fn assert_error(result: InstructionResult, code: u32) {
    assert_eq!(
        result.program_result,
        ProgramResult::Failure(ProgramError::Custom(code))
    );
    assert!(result.return_data.is_empty());
}

#[test]
fn hashes_conformance_results_and_empty_slices() {
    let svm = svm();
    assert_success(invoke(&svm, b'd', 0, &[0; 20], &[]), &RECORDED_RESULT_ID);
    assert_success(invoke(&svm, b'd', 1, &[0; 20], &[]), &SYNTHETIC_RESULT_ID);
    assert_success(
        invoke(&svm, b'd', 2, &[0; 20], &RECORDED_SIGNATURE),
        &EMPTY_RESULT_ID,
    );
}

#[test]
fn recovers_and_verifies_both_encodings_of_each_recovery_id() {
    let svm = svm();
    let vectors = [
        (
            0,
            [0, 27],
            RECORDED_SIGNER,
            RECORDED_SIGNATURE,
            RECORDED_RESULT.result,
        ),
        (
            1,
            [1, 28],
            SYNTHETIC_SIGNER,
            SYNTHETIC_SIGNATURE,
            SYNTHETIC_RESULT.result,
        ),
    ];
    for (fixture, recovery_ids, signer, mut signature, payload) in vectors {
        for v in recovery_ids {
            signature[64] = v;
            assert_success(invoke(&svm, b'r', fixture, &signer, &signature), &signer);
            assert_success(invoke(&svm, b'v', fixture, &signer, &signature), &[]);
            assert_success(invoke(&svm, b'p', fixture, &signer, &signature), payload);
        }
    }
}

#[test]
fn rejects_malformed_signatures_before_recovery() {
    let mut svm = svm();
    // The recovery syscall costs 25,000 CU.
    svm.compute_budget.compute_unit_limit = 2_000;

    for signature in [&[][..], &RECORDED_SIGNATURE[..64], &[0; 66]] {
        assert_error(invoke(&svm, b'r', 0, &RECORDED_SIGNER, signature), 1);
    }
    let mut signature = RECORDED_SIGNATURE;
    for v in [2, 3, 29, 30, 255] {
        signature[64] = v;
        assert_error(invoke(&svm, b'v', 0, &RECORDED_SIGNER, &signature), 2);
    }

    signature = RECORDED_SIGNATURE;
    for r in [[0; 32], CURVE_ORDER, [0xff; 32]] {
        signature[..32].copy_from_slice(&r);
        assert_error(invoke(&svm, b'v', 0, &RECORDED_SIGNER, &signature), 2);
    }
    signature = RECORDED_SIGNATURE;
    signature[32..64].fill(0);
    assert_error(invoke(&svm, b'v', 0, &RECORDED_SIGNER, &signature), 2);

    signature[32..64].copy_from_slice(&FIRST_HIGH_S);
    assert_error(invoke(&svm, b'v', 0, &RECORDED_SIGNER, &signature), 3);
    signature[64] = 2;
    assert_error(invoke(&svm, b'v', 0, &RECORDED_SIGNER, &signature), 3);

    signature[32..64].copy_from_slice(&RECORDED_TWIN_S);
    for v in [1, 28] {
        signature[64] = v;
        assert_error(invoke(&svm, b'v', 0, &RECORDED_SIGNER, &signature), 3);
    }
}

#[test]
fn recovers_with_s_at_half_curve_order() {
    let svm = svm();
    let mut signature = RECORDED_SIGNATURE;
    signature[32..64].copy_from_slice(&FIRST_HIGH_S);
    signature[63] -= 1;

    let result = invoke(&svm, b'r', 0, &RECORDED_SIGNER, &signature);
    assert_eq!(result.program_result, ProgramResult::Success);
    assert_eq!(result.return_data.len(), 20);
    assert!(result.compute_units_consumed >= svm.compute_budget.secp256k1_recover_cost);
}

#[test]
fn rejects_signer_mismatches_and_syscall_recovery_failure() {
    let svm = svm();
    let recovery_cost = svm.compute_budget.secp256k1_recover_cost;
    for operation in *b"vp" {
        for signer in [[0x42; 20], [0; 20]] {
            let result = invoke(&svm, operation, 0, &signer, &RECORDED_SIGNATURE);
            assert!(result.compute_units_consumed >= recovery_cost);
            assert_error(result, 4);
        }
    }

    let mut signature = RECORDED_SIGNATURE;
    signature[..32].fill(0);
    signature[31] = 5; // This in-range x coordinate has no secp256k1 point.
    let result = invoke(&svm, b'r', 0, &RECORDED_SIGNER, &signature);
    assert!(result.compute_units_consumed >= recovery_cost);
    assert_error(result, 2);

    // With R = G (even y -> v = 0) and s = digest, sR - digest * G is the point at infinity.
    signature[..32].copy_from_slice(&GENERATOR_X);
    signature[32..64].copy_from_slice(&SYNTHETIC_RESULT_ID);
    signature[64] = 0;
    let result = invoke(&svm, b'r', 1, &SYNTHETIC_SIGNER, &signature);
    assert!(result.compute_units_consumed >= recovery_cost);
    assert_error(result, 2);
}

#[test]
fn hashes_and_verifies_payload_borrowed_from_instruction_data() {
    let svm = svm();
    let mut fixture_data = RECORDED_SIGNATURE.to_vec();
    fixture_data.extend_from_slice(RECORDED_PAYLOAD);

    assert_success(
        invoke(&svm, b'd', 2, &RECORDED_SIGNER, &fixture_data),
        &RECORDED_RESULT_ID,
    );
    assert_success(
        invoke(&svm, b'p', 2, &RECORDED_SIGNER, &fixture_data),
        RECORDED_PAYLOAD,
    );

    fixture_data[RECORDED_SIGNATURE.len()] ^= 1;
    for operation in *b"vp" {
        let result = invoke(&svm, operation, 2, &RECORDED_SIGNER, &fixture_data);
        assert!(result.compute_units_consumed >= svm.compute_budget.secp256k1_recover_cost);
        assert_error(result, 4);
    }
}

#[test]
fn hashes_and_verifies_simple_v1_payload() {
    let svm = svm();
    let mut data = SIMPLE_V1_SIGNATURE.to_vec();
    data.extend_from_slice(RECORDED_PAYLOAD);
    assert_eq!(
        seda_solana_fast_verifier::derive_simple_v1_digest(
            &SIMPLE_V1_RESULT,
            SIMPLE_ORGANIZATION_ID
        ),
        SIMPLE_V1_DIGEST
    );
    assert_success(
        invoke(&svm, b'd', 3, &SYNTHETIC_SIGNER, &data),
        &SIMPLE_V1_DIGEST,
    );
    let other_digest = seda_solana_fast_verifier::derive_simple_v1_digest(
        &SIMPLE_V1_RESULT,
        OTHER_ORGANIZATION_ID,
    );
    assert_ne!(other_digest, SIMPLE_V1_DIGEST);
    assert_success(
        invoke(&svm, b'd', 4, &SYNTHETIC_SIGNER, &data),
        &other_digest,
    );

    for v in [SIMPLE_V1_SIGNATURE[64], SIMPLE_V1_SIGNATURE[64] + 27] {
        data[64] = v;
        assert_success(invoke(&svm, b'v', 3, &SYNTHETIC_SIGNER, &data), &[]);
        assert_success(
            invoke(&svm, b'p', 3, &SYNTHETIC_SIGNER, &data),
            RECORDED_PAYLOAD,
        );
    }

    // Empty result slice through sol_keccak256 via hashv.
    assert_success(
        invoke(&svm, b'd', 3, &[0; 20], &SIMPLE_V1_SIGNATURE),
        &SIMPLE_V1_EMPTY_RESULT_DIGEST,
    );

    // Nonzero exit_code vector (exit_code = 7, v = 1 and 28).
    assert_success(
        invoke(&svm, b'd', 5, &[0; 20], &[]),
        &SIMPLE_V1_NONZERO_EXIT_DIGEST,
    );
    let mut nz_sig = SIMPLE_V1_NONZERO_EXIT_SIGNATURE;
    for v in [1, 28] {
        nz_sig[64] = v;
        assert_success(
            invoke(&svm, b'v', 5, &SIMPLE_V1_NONZERO_EXIT_SIGNER, &nz_sig),
            &[],
        );
        assert_success(
            invoke(&svm, b'p', 5, &SIMPLE_V1_NONZERO_EXIT_SIGNER, &nz_sig),
            SIMPLE_V1_NONZERO_EXIT_RESULT.result,
        );
    }
}

#[test]
fn simple_v1_rejects_wrong_organization_scheme_payload_and_high_s() {
    let mut svm = svm();
    let recovery_cost = svm.compute_budget.secp256k1_recover_cost;
    let mut data = SIMPLE_V1_SIGNATURE.to_vec();
    data.extend_from_slice(RECORDED_PAYLOAD);

    let wrong_org = invoke(&svm, b'p', 4, &SYNTHETIC_SIGNER, &data);
    assert!(wrong_org.compute_units_consumed >= recovery_cost);
    assert_error(wrong_org, 4);

    let simple_sig_on_default = invoke(&svm, b'v', 2, &SYNTHETIC_SIGNER, &data);
    assert!(simple_sig_on_default.compute_units_consumed >= recovery_cost);
    assert_error(simple_sig_on_default, 4);

    data[SIMPLE_V1_SIGNATURE.len()] ^= 1;
    let tampered_payload = invoke(&svm, b'p', 3, &SYNTHETIC_SIGNER, &data);
    assert!(tampered_payload.compute_units_consumed >= recovery_cost);
    assert_error(tampered_payload, 4);
    data[SIMPLE_V1_SIGNATURE.len()] ^= 1;

    data[..65].copy_from_slice(&DEFAULT_TEST_SIGNATURE);
    assert_success(invoke(&svm, b'v', 2, &SYNTHETIC_SIGNER, &data), &[]);
    let default_sig_on_simple = invoke(&svm, b'v', 3, &SYNTHETIC_SIGNER, &data);
    assert!(default_sig_on_simple.compute_units_consumed >= recovery_cost);
    assert_error(default_sig_on_simple, 4);

    // Pre-syscall validation rejects malformed and high-S signatures well below recovery_cost.
    svm.compute_budget.compute_unit_limit = 2_000;
    data[32..64].copy_from_slice(&FIRST_HIGH_S);
    data[64] = 2;
    assert_error(invoke(&svm, b'v', 3, &SYNTHETIC_SIGNER, &data), 3);

    for bad_sig in [&[][..], &SIMPLE_V1_NONZERO_EXIT_SIGNATURE[..64], &[0; 66]] {
        assert_error(
            invoke(&svm, b'v', 5, &SIMPLE_V1_NONZERO_EXIT_SIGNER, bad_sig),
            1,
        );
    }
    let mut bad_v = SIMPLE_V1_NONZERO_EXIT_SIGNATURE;
    bad_v[64] = 2;
    assert_error(
        invoke(&svm, b'v', 5, &SIMPLE_V1_NONZERO_EXIT_SIGNER, &bad_v),
        2,
    );
}

#[test]
fn verifies_live_mainnet_default_and_simple_v1_responses() {
    let svm = svm();
    let recovery_cost = svm.compute_budget.secp256k1_recover_cost;

    assert_eq!(
        seda_solana_fast_verifier::derive_result_id(&MAINNET_DEFAULT_RESULT),
        MAINNET_DEFAULT_RESULT_ID
    );
    assert_success(
        invoke(&svm, b'd', 6, &[0; 20], &[]),
        &MAINNET_DEFAULT_RESULT_ID,
    );
    let mut default_sig = MAINNET_DEFAULT_SIGNATURE;
    for v in [0, 27] {
        default_sig[64] = v;
        assert_success(
            invoke(&svm, b'r', 6, &MAINNET_SIGNER, &default_sig),
            &MAINNET_SIGNER,
        );
        assert_success(invoke(&svm, b'v', 6, &MAINNET_SIGNER, &default_sig), &[]);
        assert_success(
            invoke(&svm, b'p', 6, &MAINNET_SIGNER, &default_sig),
            MAINNET_DEFAULT_PAYLOAD,
        );
    }

    assert_eq!(
        seda_solana_fast_verifier::derive_simple_v1_digest(
            &MAINNET_SIMPLE_V1_RESULT,
            MAINNET_ORGANIZATION_ID,
        ),
        MAINNET_SIMPLE_V1_DIGEST
    );
    assert_success(
        invoke(&svm, b'd', 8, &[0; 20], &[]),
        &MAINNET_SIMPLE_V1_DIGEST,
    );
    let mut simple_sig = MAINNET_SIMPLE_V1_SIGNATURE;
    for v in [1, 28] {
        simple_sig[64] = v;
        assert_success(invoke(&svm, b'v', 8, &MAINNET_SIGNER, &simple_sig), &[]);
        assert_success(
            invoke(&svm, b'p', 8, &MAINNET_SIGNER, &simple_sig),
            MAINNET_SIMPLE_V1_PAYLOAD,
        );
    }

    // Live responses must not cross-verify under the other scheme even with the same signer and drId.
    let wrong_scheme_default = invoke(&svm, b'v', 7, &MAINNET_SIGNER, &MAINNET_SIMPLE_V1_SIGNATURE);
    assert!(wrong_scheme_default.compute_units_consumed >= recovery_cost);
    assert_error(wrong_scheme_default, 4);

    let wrong_scheme_simple = invoke(&svm, b'v', 9, &MAINNET_SIGNER, &MAINNET_DEFAULT_SIGNATURE);
    assert!(wrong_scheme_simple.compute_units_consumed >= recovery_cost);
    assert_error(wrong_scheme_simple, 4);

    // Silence unused-constant warning for the shared cross-scheme fixture.
    assert_eq!(
        MAINNET_SIMPLE_V1_AS_DEFAULT_RESULT.dr_id,
        MAINNET_DEFAULT_RESULT.dr_id
    );
}
