# Installation

This edition of Keeper Manifest (`v0.2.0`, pure-Rust / KPR) is built from source with `cargo`. It produces two standalone binaries with no Python or Commander runtime dependency:

- `keeper-manifest` (`crates/km-cli`) — declarative CLI (`validate`, `plan`, `diff`, `apply`, `discover`, `report`, `drift-watch`, `ci-check`, `mcp`, `doctor`)
- `keeper-manifest-mcp` (`crates/km-mcp`) — standalone offline/mock-only JSON-RPC MCP server

Once verified, continue with the [Quick Start](QUICK_START.md).

## Requirements

- **Rust toolchain (`cargo` / `rustc`)**: `Cargo.toml` sets `edition = "2021"` and does not declare a `rust-version` MSRV. Lab verification uses Rust `1.93.1` (`rustc 1.93.1`, `cargo 1.93.1`).
- **`protoc`** (Protocol Buffers compiler) for compiling upstream `kpr` protobuf definitions (lab-verified with `libprotoc 29.3`). Set `PROTOC=/path/to/protoc` if it is not on `PATH`.
- **Network access** on the first build to fetch crates pinned in `Cargo.lock` (including `Keeper-Security/kpr` at the pinned revision in `Cargo.toml`), or a pre-populated Cargo vendor directory with `--offline` / `CARGO_NET_OFFLINE=true`.

`keeper-sdk` is configured with `default-features = false`, so `Cargo.lock` excludes `keeper-tunnel` and `keeper-pam-webrtc-rs`; no private repository credentials are required.

---

## Build from source

From a clone of this repository:

```bash
git clone -b feat/rust-kpr https://github.com/Keeper-Security/keeper-manifest.git
cd keeper-manifest
cargo build --release --locked
```

Compiled binaries are written to `target/release/keeper-manifest` and `target/release/keeper-manifest-mcp`.

For offline builds against a vendored cache:

```bash
CARGO_NET_OFFLINE=true cargo build --release --locked
```

---

## Install into `~/.cargo/bin`

Install both binaries from the workspace checkout with `--locked`:

```bash
cargo install --path crates/km-cli --locked
cargo install --path crates/km-mcp --locked
```

Ensure `~/.cargo/bin` is on your `PATH`.

---

## Verify the install

```bash
keeper-manifest --version
keeper-manifest-mcp --version
keeper-manifest doctor
```

Expected version output starts with `keeper-manifest 0.2.0` / `keeper-manifest-mcp 0.2.0`. Run the offline workspace test suite to verify the full 7-crate workspace (`km-schema`, `km-core`, `km-mock`, `km-proto-ext`, `km-provider`, `km-mcp`, `km-cli`):

```bash
RUSTFLAGS="-D warnings" cargo test --locked --workspace
```

---

## Python CLI cross-reference (`1.1.3`)

If you need the Python / Commander implementation of Keeper Manifest (`1.1.3`), it is distributed separately and installed with `uv` (requires Python `>=3.11` and `keepercommander` as pinned in the Python package):

```bash
uv tool install keeper-manifest
# Or into an existing environment:
uv pip install keeper-manifest
```

See the Python release documentation for optional extras (`[hcl]`, `[ksm]`, `[full]`) and sibling distributions (`keeper-manifest-mcp-server`, `keeper-manifest-drift-watch`). The Python `1.1.3` and Rust `0.2.0` editions share the 58 manifest families across 63 JSON schema files (including shared fragment and meta schemas).

---

## Documentation site

Maintainers building the MkDocs Material site can use the Python dev environment (`uv`):

```bash
uv sync --extra dev
uv run mkdocs serve
```

Strict build:

```bash
uv run mkdocs build --strict
```
