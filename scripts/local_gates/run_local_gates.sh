#!/usr/bin/env bash
# Canonical Rust workspace & trust-boundary local gate.
# Mirrors `.github/workflows/ci.yml` `rust` job exactly.
# Safe for CI and local runs: offline, no live tenant, no network.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT"

export PATH="$HOME/.cargo/bin:$PATH"

python3 tests/ci/test_workflow_security_harness.py
python3 scripts/test_rust_boundary_gate.py
python3 scripts/rust_boundary_gate.py --root .
cargo +1.93 clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo check -p km-provider --no-default-features
