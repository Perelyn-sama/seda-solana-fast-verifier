#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
target_dir="${CARGO_TARGET_DIR:-$repo_root/target}"
[[ "$target_dir" = /* ]] || target_dir="$PWD/$target_dir"
cd "$repo_root"

export NO_DNA=1
export CARGO_TARGET_DIR="$target_dir"
sbf_out="$CARGO_TARGET_DIR/sbf-tests"

cargo build-sbf --manifest-path tests/sbf/Cargo.toml --arch v3 --tools-version "${SBF_TOOLS_VERSION:-v1.57}" \
  --sbf-out-dir "$sbf_out" -- --locked
RUST_LOG="${RUST_LOG:-warn}" SEDA_FAST_TEST_ELF="$sbf_out/seda_fast_sbf_harness.so" \
  cargo test --manifest-path tests/sbf/Cargo.toml --locked
