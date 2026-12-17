#![cfg_attr(target_os = "solana", no_std)]
#![cfg(target_os = "solana")]

use pinocchio::{cpi::set_return_data, error::ProgramError, AccountView, Address, ProgramResult};
use seda_solana_fast_verifier::{
    derive_result_id, derive_simple_v1_digest, recover_signer, verify, verify_and_get_result,
    verify_simple_v1, verify_simple_v1_and_get_result, DataResult, SimpleV1Result,
    VerificationError,
};

#[path = "../../fixtures/mod.rs"]
pub mod fixtures;

use fixtures::{
    MAINNET_DEFAULT_RESULT, MAINNET_ORGANIZATION_ID, MAINNET_SIMPLE_V1_AS_DEFAULT_RESULT,
    MAINNET_SIMPLE_V1_RESULT, OTHER_ORGANIZATION_ID, RECORDED_RESULT, SIMPLE_ORGANIZATION_ID,
    SIMPLE_V1_NONZERO_EXIT_RESULT, SIMPLE_V1_RESULT, SYNTHETIC_RESULT,
};

pinocchio::program_entrypoint!(process_instruction, 1);
pinocchio::nostd_panic_handler!();
pinocchio::no_allocator!();

fn process_instruction(_: &Address, _: &mut [AccountView], data: &[u8]) -> ProgramResult {
    let (&[operation, fixture], data) = data
        .split_first_chunk::<2>()
        .ok_or(ProgramError::InvalidInstructionData)?;
    let (expected_signer, data) = data
        .split_first_chunk::<20>()
        .ok_or(ProgramError::InvalidInstructionData)?;

    let (result, signature) = match fixture {
        0 => (RECORDED_RESULT, data),
        1 | 5 => (SYNTHETIC_RESULT, data),
        2..=4 => {
            // Payload starts at unaligned byte 87.
            let (signature, payload) = data
                .split_at_checked(65)
                .ok_or(ProgramError::InvalidInstructionData)?;
            (
                DataResult {
                    result: payload,
                    ..RECORDED_RESULT
                },
                signature,
            )
        }
        6 | 9 => (MAINNET_DEFAULT_RESULT, data),
        7 | 8 => (MAINNET_SIMPLE_V1_AS_DEFAULT_RESULT, data),
        _ => return Err(ProgramError::InvalidInstructionData),
    };

    if matches!(fixture, 3 | 4 | 5 | 8 | 9) {
        let (result, organization_id) = match fixture {
            3 => (
                SimpleV1Result {
                    result: result.result,
                    ..SIMPLE_V1_RESULT
                },
                SIMPLE_ORGANIZATION_ID,
            ),
            4 => (
                SimpleV1Result {
                    result: result.result,
                    ..SIMPLE_V1_RESULT
                },
                OTHER_ORGANIZATION_ID,
            ),
            5 => (SIMPLE_V1_NONZERO_EXIT_RESULT, SIMPLE_ORGANIZATION_ID),
            8 => (MAINNET_SIMPLE_V1_RESULT, MAINNET_ORGANIZATION_ID),
            9 => (
                SimpleV1Result {
                    dr_id: MAINNET_DEFAULT_RESULT.dr_id,
                    block_timestamp: MAINNET_DEFAULT_RESULT.block_timestamp,
                    exit_code: MAINNET_DEFAULT_RESULT.exit_code,
                    result: MAINNET_DEFAULT_RESULT.result,
                },
                MAINNET_ORGANIZATION_ID,
            ),
            _ => unreachable!(),
        };
        match operation {
            b'd' => set_return_data(&derive_simple_v1_digest(&result, organization_id)),
            b'v' => verify_simple_v1(&result, organization_id, signature, expected_signer)
                .map_err(program_error)?,
            b'p' => set_return_data(
                verify_simple_v1_and_get_result(
                    &result,
                    organization_id,
                    signature,
                    expected_signer,
                )
                .map_err(program_error)?,
            ),
            _ => return Err(ProgramError::InvalidInstructionData),
        }
        return Ok(());
    }

    match operation {
        b'd' => set_return_data(&derive_result_id(&result)),
        b'r' => set_return_data(&recover_signer(&result, signature).map_err(program_error)?),
        b'v' => verify(&result, signature, expected_signer).map_err(program_error)?,
        b'p' => set_return_data(
            verify_and_get_result(&result, signature, expected_signer).map_err(program_error)?,
        ),
        _ => return Err(ProgramError::InvalidInstructionData),
    }
    Ok(())
}

fn program_error(error: VerificationError) -> ProgramError {
    ProgramError::Custom(match error {
        VerificationError::InvalidSignatureLength => 1,
        VerificationError::InvalidSignature => 2,
        VerificationError::InvalidSignatureS(_) => 3,
        VerificationError::SignerMismatch { .. } => 4,
    })
}
