# SEDA Fast verifier for Solana

This `no_std` Rust library verifies signed responses from the SEDA Fast API. A Solana program can embed it directly and verify a response without a cross-program invocation (CPI). The verifier derives the Result ID with Keccak, recovers the secp256k1 public key, and compares the derived Ethereum address with the configured signer. The Result ID and signature format follow the [Solidity FastVerifier reference](https://github.com/sedaprotocol/seda-evm-fast-verification/blob/bb22eb6c36c621339de3422eeca499835f344316/src/FastVerifier.sol).

## Use in a Solana program

Your off-chain client fetches the response and relays its signed fields and 65-byte signature to your program. Build a borrowed `DataResult` from those fields. Pass it to `verify` with the signature and your trusted 20-byte SEDA signer address. Use `verify_and_get_result` if you also want the payload as a borrowed slice.

Keep the API's unsigned `version` field in the transport layer. The verifier uses the fixed protocol version `0.0.1` when deriving the Result ID.

## Run locally

Run the host conformance tests from the repository root.

```sh
cargo test --locked
```

Install the Solana build tool and run the sBPF suite.

```sh
cargo install cargo-build-sbf --version 4.3.0 --locked
scripts/test-sbf.sh
```

The script builds the [test program](tests/sbf/README.md) with platform-tools v1.57 and runs it in Mollusk. This exercises the native Solana Keccak and secp256k1 recovery syscalls, including verification of a recorded SEDA signature. The [CI workflow](.github/workflows/test.yml) uses Rust 1.99.1 and runs both suites.

## Security guidelines

- **Use a trusted signer.** Load the expected address from a program constant or a canonical program-owned configuration PDA. If you use a PDA, check its address, owner, and layout, and authorize initialization and updates. If you call `recover_signer` directly, compare the recovered address to your trusted signer before accepting the result.
- **Match the request.** Check that the signed `dr_id` matches the request or feed your program expects.
- **Check execution status.** If your program expects a successful execution, require `consensus == true` and `exit_code == 0` before interpreting the payload. A valid signature can authenticate a failed execution.
- **Check freshness.** Compare `block_timestamp`, in Unix milliseconds, to a trusted clock using matching units. Set limits for age and future skew. Require monotonic updates where your program needs them.
- **Prevent duplicate effects.** For a one-time action, check and record consumption of the Result ID or a signed application nonce in the same state transition as the action. A freshness window still permits reuse within that window.
- **Bind results to a domain when required.** A SEDA signature can verify across chains and programs using the same trusted signer. If an action is specific to a chain or program, require the relevant identity to be bound to a signed field and check it before acting.
