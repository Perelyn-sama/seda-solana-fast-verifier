#![cfg_attr(target_os = "solana", no_std)]
#![cfg(target_os = "solana")]

use pinocchio::{cpi::set_return_data, error::ProgramError, AccountView, Address, ProgramResult};
use seda_solana_fast_verifier::{
    derive_result_id, recover_signer, verify, verify_and_get_result, DataResult, VerificationError,
};

#[path = "../../fixtures/mod.rs"]
pub mod fixtures;

use fixtures::{RECORDED_RESULT, SYNTHETIC_RESULT};

pinocchio::program_entrypoint!(process_instruction, 1);
pinocchio::nostd_panic_handler!();
pinocchio::no_allocator!();

fn process_instruction(_: &Address, _: &mut [AccountView], data: &[u8]) -> ProgramResult {
    // Operation, fixture selector, and signer precede the fixture data.
    let (&[operation, fixture], data) = data
        .split_first_chunk::<2>()
        .ok_or(ProgramError::InvalidInstructionData)?;
    let (expected_signer, data) = data
        .split_first_chunk::<20>()
        .ok_or(ProgramError::InvalidInstructionData)?;

    let (result, signature) = match fixture {
        0 => (RECORDED_RESULT, data),
        1 => (SYNTHETIC_RESULT, data),
        2 => {
            // The payload starts at byte 87, an unaligned offset in instruction data.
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
        _ => return Err(ProgramError::InvalidInstructionData),
    };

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
