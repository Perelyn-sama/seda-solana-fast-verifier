# SEDA Fast verifier for Solana

This `no_std` Rust library verifies default and `simple-v1` signatures from the SEDA Fast API. A Solana program can embed it directly and verify a response without a cross-program invocation (CPI). The library derives the signed digest with Keccak, recovers the secp256k1 public key, and compares the derived Ethereum address with the configured signer.

## Use in a Solana program

Your off-chain client fetches the response and relays its signed fields and 65-byte signature to your program. Configure the expected scheme and the trusted 20-byte Ethereum address of the SEDA Fast key published by `GET /info`.

| Scheme | Rust API | Authenticated inputs |
|---|---|---|
| Default | `DataResult`, `derive_result_id`, `verify` | Protocol version `0.0.1`, `drId`, `blockTimestamp`, `exitCode`, `dataResult.result`, `consensus`, `blockHeight`, `gasUsed`, `paybackAddress`, `sedaPayload` |
| `simple-v1` | `SimpleV1Result`, `derive_simple_v1_digest`, `verify_simple_v1` | Configured organization ID, `drId`, `blockTimestamp`, `exitCode`, `dataResult.result` |

Both `verify` functions return an error on a signer mismatch. To also borrow the authenticated payload, use `verify_and_get_result` or `verify_simple_v1_and_get_result`.

SEDA Fast hashes `dataResult.version` into the default Result ID, so the signature authenticates the protocol version, currently fixed at `0.0.1`. To match the [default Solidity verifier](https://github.com/sedaprotocol/seda-evm-fast-verification/blob/bb22eb6c36c621339de3422eeca499835f344316/src/FastVerifier.sol), this crate uses the precomputed Keccak-256 hash of `0.0.1`. It does not read or compare the version string in the response. If your application uses that string, check that it equals `0.0.1`.

Request `signatureType=simple-v1` and separately configure the canonical organization UUID from the authenticated `GET /verify` endpoint. Pass its lowercase, hyphenated UTF-8 text as `expected_organization_id`. The verifier hashes those bytes as supplied. Decode the nested `dataResult.result` from hex and pass the bytes directly. The top-level `result` may have a different encoding. [Simple-v1 specification](https://docs.seda.xyz/home/developer/developer-tools/advanced-usage/simple-signature-verification)

The Simple-v1 digest is Keccak-256 over the 124-byte concatenation of the raw ASCII domain `SEDA_FAST_SIMPLE_V1`, Keccak-256 of the organization UUID text, the 32 raw request ID bytes, the big-endian `u64` timestamp, the one-byte exit code, and Keccak-256 of the result bytes. Both schemes recover from the digest directly.

The Simple-v1 Solidity example uses `ecrecover` with recovery IDs `0/1` and returns a boolean. This crate also accepts the equivalent `27/28` encodings, rejects high-S and invalid scalars, and returns typed errors on failure. The off-chain example checks the compact signature against a public key. This crate validates the recovery byte and authenticates the recovered address.

## Target and sBPF support

On Solana targets, the crate calls `sol_keccak256` and `sol_secp256k1_recover` via `solana-nostd-keccak` and `solana-nostd-secp256k1-recover` with `features = ["static-syscalls"]` enabled.

- **Supported sBPF versions:** sBPFv3 and newer targets with SIMD-0178 static syscalls (verified on `sbpfv3-solana-solana` via `cargo-build-sbf --arch v3` with platform-tools v1.57 and Mollusk).
- **Unsupported sBPF versions:** sBPFv0 through sBPFv2 (including `sbf-solana-solana` without static syscalls) are not supported while `static-syscalls` is enabled unconditionally, because Blueshift `0.2.0` selects static murmur3 syscall dispatch from the Cargo feature rather than `target_feature = "static-syscalls"`.
- **Host targets:** Ignore `static-syscalls` and use pure-Rust `sha3` and `k256` for off-chain tests and tooling.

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

The script builds the [test program](tests/sbf/README.md) with platform-tools v1.57 and runs it in Mollusk. Both schemes exercise the native Solana Keccak and secp256k1 recovery syscalls against live recorded SEDA Fast mainnet responses as well as synthetic boundary vectors. The [CI workflow](.github/workflows/test.yml) uses Rust 1.99.1 and runs both suites.

## Security guidelines

- **Use trusted configuration.** Load the signer, allowed scheme, and Simple-v1 organization ID from a program constant or a canonical program-owned configuration PDA. If you use a PDA, check its address, owner, and layout, and authorize initialization and updates. Select the verification function from trusted configuration. If you call `recover_signer` directly, compare the recovered address to your trusted signer before accepting the result.
- **Match the request.** Check that the signed `dr_id` matches the request or feed your program expects.
- **Check execution status.** Require `exit_code == 0` when your program expects a successful execution. If your program relies on `consensus` or another field exclusive to the default scheme, require default verification before using that field.
- **Check freshness.** Compare `block_timestamp`, in Unix milliseconds, to a trusted clock using matching units. Set limits for age and future skew. Require monotonic updates where your program needs them.
- **Prevent duplicate effects.** For a one-time action, check and record consumption of the signed digest or a signed application nonce in the same state transition as the action. Do not key replay protection on raw 65-byte signature bytes: each valid `(r, s)` signature verifies under both compact (`0`/`1`) and Ethereum (`27`/`28`) recovery byte encodings, giving two distinct valid 65-byte signatures for the same digest. Use an application nonce or equivalent request identity if the same action can arrive under both schemes.
- **Bind results to the application when required.** Both schemes can verify on multiple chains and programs that share trusted configuration. The Simple-v1 domain identifies the scheme and the digest binds the organization. When an action is specific to a chain or program, require its identity to be bound to a signed field and check it before acting.
