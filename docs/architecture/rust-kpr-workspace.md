# Pure-Rust Workspace Architecture (`kpr` Provider)

Alongside the Python package in `src/`, this repository includes a standalone, pure-Rust Cargo workspace implementing both the `keeper-manifest` CLI and the `keeper-manifest-mcp` stdio server directly on [`Keeper-Security/kpr`](https://github.com/Keeper-Security/kpr) (`keeper-sdk` `0.1.0-rc.22` with `CacheMode::Memory`), with zero runtime dependency on Python or `keepercommander`.

```mermaid
flowchart LR
    operator[Operator / CI pipeline]
    agent[AI agent / MCP host]
    cli["km-cli (keeper-manifest)"]
    mcp["km-mcp (keeper-manifest-mcp)"]
    core["km-core (58-family planner, DAG, governance)"]
    schema["km-schema (embedded JSON Schemas, locks)"]
    provider["km-provider (KprProvider, MockProvider, KSM client)"]
    proto["km-proto-ext (automator, pedm, ssocloud)"]
    kpr["Keeper-Security/kpr (keeper-sdk 0.1.0-rc.22)"]
    ksm[Keeper Secrets Manager API]
    cloud[Keeper Cloud / Router]

    operator -->|validate / plan / apply / report| cli
    agent -->|NDJSON JSON-RPC 2.0 read/propose| mcp
    cli --> core
    cli --> provider
    mcp --> core
    mcp --> provider
    core --> schema
    provider --> core
    provider --> proto
    provider --> kpr
    provider -->|ECDSA P-256 + AES-256-GCM| ksm
    kpr --> cloud
    proto --> cloud
```

## Workspace Crates

The Cargo workspace at the repository root (`Cargo.toml` and `Cargo.lock`) defines six member crates under `crates/` plus one isolated build-time stub under `vendor-stubs/`:

| Path | Crate | Responsibility |
| --- | --- | --- |
| `crates/km-schema` | `km-schema` | Embeds all 58 canonical JSON Schemas plus common/lock fragments, exposes `FAMILY_DESCRIPTORS` capability metadata, enforces safe YAML/JSON loading (depth/alias/size caps), and validates `lock:` fragments. |
| `crates/km-proto-ext` | `km-proto-ext` | Pure-Rust `prost` protobuf extensions for Keeper surfaces beyond core `keeper-sdk` (`automator`, `pedm`, `ssocloud`), AES-256-GCM Router transmission-key framing, and 2-step P-256 ECIES Automator key exchange. |
| `crates/km-core` | `km-core` | Deterministic diff and plan engines across all 58 manifest families, topological DAG ordering, UUIDv5 `stable_uid` derivation, ownership markers, secret redaction, SCITT SHA-256 receipts, Ed25519/Minisign bundle verification, and migration/generator converters. |
| `crates/km-provider` | `km-provider` | Live `KprProvider` backed by `Keeper-Security/kpr` (Vault, Keeper Drive `nsf`, Enterprise, MSP `target_mc` switching, PAM, Automator, PEDM/EPM, Cloud JIT, SaaS rotation), stateful 58-family `MockProvider`, `0600` session persistence, and a pure-Rust KSM `/api/rest/sm/v1/get_secret` client. |
| `crates/km-mcp` | `km-mcp` | `keeper-manifest-mcp` NDJSON JSON-RPC 2.0 stdio server exposing all 17 canonical `keeper-manifest.*` read and propose-only tools with mutation-name refusal guards, path-traversal protection, output redaction, and SCITT receipts. |
| `crates/km-cli` | `km-cli` | `keeper-manifest` binary implementing `validate`, `plan`, `diff`, `apply` (including multi-context `keeper-manifest-apply-envelope.v1` and `--rehearse-convergence`), `drift-watch` (`--once` and `--push` WebSocket mode), and 42 operational, governance, discovery, and reporting subcommands. |
| `vendor-stubs/keeper-pam-webrtc-rs` | `keeper-pam-webrtc-rs` | Workspace `[patch]` stub overriding the transitive WebRTC crate from `keeper-tunnel` so builds remain self-contained without native C/WebRTC toolchains; interactive WebRTC tunnel calls fail closed at runtime with an explicit error. |

## Build and Verification Commands

Always build and test with `--locked` so Cargo enforces the committed `Cargo.lock` dependency graph:

```bash
# Run the full release test suite with warnings denied
RUSTFLAGS="-D warnings" cargo test --release --locked

# Build release binaries (target/release/keeper-manifest and target/release/keeper-manifest-mcp)
RUSTFLAGS="-D warnings" cargo build --release --locked
```

### Differential Test Environment Variables

Integration tests resolve canonical manifests from the repository `examples/` tree automatically. Optional environment variables customize test discovery when running side-by-side differential checks against a Python environment:

- `KEEPER_MANIFEST_EXAMPLES_DIR`: Override path to the `examples/` directory.
- `KEEPER_MANIFEST_PYTHON_BIN`: Optional path to a `keeper-manifest` console binary or Python interpreter for live subprocess parity comparisons (falls back to `.venv/bin/keeper-manifest` when present, or runs standalone against committed ground-truth snapshots in Rust-only CI).

## Live Authentication Modes (`--provider kpr`)

1. **Pure-Rust KSM Credential Bootstrap (`--ksm-creds-record-uid`)**:
   Fetches `login`, `password`, and `oneTimeCode` directly from KSM `/api/rest/sm/v1/get_secret` in pure Rust using `--ksm-config ./ksm-config.json` and `--ksm-creds-record-uid <KSM_CREDS_RECORD_UID>`, persisting an isolated `0600` KPR session when `--config ./kpr-session.json` is supplied.
2. **Native KPR Session Config (`0600` JSON)**:
   Loads and atomically refreshes a native KPR session file via `--config ./kpr-session.json` (or `KEEPER_CONFIG`).
3. **Commander JSON Config Interop**:
   Reads inline device/session credentials via `--commander-config ./commander-config.json` (or `KEEPER_COMMANDER_CONFIG`) under an advisory lock; externalized `config_storage: "os-keychain://..."` stubs fail closed with a clear diagnostic.
4. **Headless Environment / TOTP Bootstrap**:
   Authenticates from `KEEPER_EMAIL` (or `KEEPER_USERNAME`), `KEEPER_PASSWORD`, optional `KEEPER_TOTP_SECRET`, and optional `KEEPER_DEVICE_SEED_CONFIG`.

```bash
# Validate a manifest online via KSM bootstrap
./target/release/keeper-manifest \
  --provider kpr \
  --ksm-config ./ksm-config.json \
  --ksm-creds-record-uid <KSM_CREDS_RECORD_UID> \
  --config ./kpr-session.json \
  --folder-uid <SHARED_FOLDER_UID> \
  validate examples/ksm/acme-ksm-apps.yaml --online --json

# Run the read/propose-only MCP server over stdio
./target/release/keeper-manifest-mcp --provider mock --manifest examples/ksm/acme-ksm-apps.yaml
```

## Safety Contracts

- **Fail-Closed Capability Boundaries**: The 9 schema families without live backend endpoints (`!live_plan_apply_supported`, including `jit-access.v1`) fail closed with `EXIT_CAPABILITY` (`5`) before reading credentials or opening network sockets.
- **Scoped Deletion Protection**: On shared or brownfield domains (`keeper-vault.v1`, `keeper-drive.v1`, `keeper-enterprise.v1`, `msp-environment.v1`), `--allow-delete` strictly scopes deletions to resources carrying a matching `keeper_declarative_manager` ownership marker and never deletes tenant root nodes, built-in system roles, or the authenticated administrator.
- **Zero Plaintext Leakage**: Secret fields, OTS `#fragment` keys, and environment-injected credentials are redacted (`***redacted***`) across `plan`, `diff`, `--dry-run`, and MCP responses; `seal` writes output manifests with `0600` permissions, and partial `apply` failures write `0600` `.keeper-manifest-checkpoint` sidecars for idempotent resume.
- **Read/Propose-Only MCP Surface**: `keeper-manifest-mcp` rejects any tool call matching mutation verbs (`apply`, `delete`, `create`, `update`, `exec`, `rotate_now`) at protocol dispatch before touching provider state.

## See Also

- [Architecture Overview](overview.md)
- [Data Flow](data-flow.md)
- [Audit Chain](audit-chain.md)
