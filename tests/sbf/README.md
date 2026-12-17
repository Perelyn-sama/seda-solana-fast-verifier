# sBPF conformance tests

Run from the verifier repository root.

```sh
cargo install cargo-build-sbf --version 4.3.0 --locked
scripts/test-sbf.sh
```

The script builds a test-only sBPFv3 program with platform-tools v1.57 and loads the resulting ELF in Mollusk. It exercises native Keccak and secp256k1 recovery for both schemes, including organization binding and signature rejection across schemes. The root `cargo test --locked` command runs the host suite. The GitHub Actions workflow runs both suites.
