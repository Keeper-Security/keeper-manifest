![Keeper Manifest](https://762006384-files.gitbook.io/~/files/v0/b/gitbook-x-prod.appspot.com/o/spaces%2F-MJXOXEifAmpyvNVL1to%2Fuploads%2FbgcXiplubBk3XVAkuM9Q%2Fkeeper-manifest-banner.png?alt=media&token=3ac47b3f-1356-45c8-95b7-0b53e63725ec)

### About Keeper Manifest (Rust / KPR Edition)

Keeper Manifest (`feat/rust-kpr`) is the **pure-Rust** implementation of Keeper's declarative, zero-knowledge `validate` / `plan` / `diff` / `apply` control plane, built directly on the native Rust [`Keeper-Security/kpr`](https://github.com/Keeper-Security/kpr) SDK (`v0.1.0-rc.55`) with **zero Python or Commander runtime dependency**. Use reviewable YAML manifests — with **58** embedded manifest families backed by **63** JSON schema files (including shared fragment and meta schemas) matching Python `main` — to manage **Enterprise Password Manager & Vault** (nodes, roles, enforcements, teams, users, SSO/SCIM, Vault records, Shared Folders, BreachWatch, and Audit/SIEM), **Keeper Secrets Manager (KSM)**, **KeeperPAM**, **Endpoint Privilege Management (KEPM)**, and **MSP** tenants, with Vault-backed ownership markers (`no marker, no edit`), live drift detection, and a native read-only / propose-only MCP server (`keeper-manifest-mcp`). It complements Keeper's official Terraform Providers (`Keeper-Security/keeper`, `Keeper-Security/commander`, and `Keeper-Security/secretsmanager`) rather than replacing Terraform ([Terraform & OpenTofu](https://docs.keeper.io/keeperpam/keeper-manifest/ci-cd-integration/terraform-and-opentofu)).

### Installation (Building from source)

Requires a Rust toolchain (`cargo`). `Cargo.toml` sets `edition = "2021"` and does not declare a `rust-version` MSRV; verification uses Rust `1.93.1` (`clippy 0.1.93`). Clone the `feat/rust-kpr` branch and build the standalone binaries with `--locked`:

```bash
git clone -b feat/rust-kpr https://github.com/Keeper-Security/keeper-manifest.git
cd keeper-manifest
cargo build --release --locked

# Optional: install both binaries into ~/.cargo/bin
cargo install --path crates/km-cli --locked
cargo install --path crates/km-mcp --locked
```

Verify the install:

```bash
keeper-manifest --version
keeper-manifest doctor
```

> **Note:** `keeper-sdk` is configured with `default-features = false`, so `Cargo.lock` excludes `keeper-tunnel` and `keeper-pam-webrtc-rs`; `--locked` builds and `cargo test --locked --workspace` succeed without private repository credentials. Upstream `kpr` protobuf compilation requires `protoc` (lab-verified with `libprotoc 29.3`).

### Workspace crates

The Cargo workspace contains 7 crates:

| Crate | Binary / Role |
|---|---|
| `crates/km-cli` | `keeper-manifest` CLI (`validate`, `plan`, `diff`, `apply`, `discover`, `report`, `drift-watch`, `ci-check`, `mcp`, `doctor`) |
| `crates/km-mcp` | Standalone `keeper-manifest-mcp` JSON-RPC MCP server (**offline/mock-only**; discovery broker removed) |
| `crates/km-provider` | Live `kpr` SDK provider (`--provider kpr`), offline `--provider mock` integration, and `keeper-terraform.v1` HCL engine |
| `crates/km-mock` | Pure offline in-memory mock provider decoupled from `km-provider`, Keeper SDK, crypto, and networking crates (used by `km-mcp` and `km-provider`) |
| `crates/km-core` | Typed manifest models, DAG ordering, diff engine, ownership markers, redaction, and audit bundles |
| `crates/km-schema` | Embedded catalog of 58 manifest families across 63 JSON schema files (including fragment/meta schemas) |
| `crates/km-proto-ext` | Protobuf extensions for Keeper PAM / Enterprise / KSM payloads |

### Getting started

Run the offline mock-provider loop without touching a live Keeper tenant:

```bash
# Password Manager / Vault example:
keeper-manifest --provider mock validate examples/use-cases/vault-records-admin/acme-vault-records.yaml
keeper-manifest --provider mock plan     examples/use-cases/vault-records-admin/acme-vault-records.yaml --json
keeper-manifest --provider mock apply    examples/use-cases/vault-records-admin/acme-vault-records.yaml --dry-run

# KeeperPAM example:
keeper-manifest --provider mock validate examples/use-cases/pam-administrator/acme-pam-baseline.yaml
keeper-manifest doctor
```

Switch `--provider mock` to `--provider kpr` (pointing `KEEPER_CONFIG` or `--config` at a `kpr` config JSON, or using `kpr` MSP `--mc` / `target_mc` scoping) to reconcile against a live Keeper tenant.

> **Breaking change:** Non-interactive live applies (`--provider kpr apply --auto-approve` without `--dry-run`) now require a reviewed saved plan artifact produced by `plan --out plan.json` together with its external digest:
>
> ```bash
> keeper-manifest --provider kpr plan env.yaml --out plan.json
> keeper-manifest --provider kpr apply env.yaml --plan plan.json --expected-plan-sha256 <64-hex> --auto-approve
> ```
>
> Offline `--provider mock` and `--dry-run` flows continue to work without `--plan`. Saved-plan approval hashes the canonicalized pre-credential document (so accepted aliases like `hostname`→`host`, `gateway_uid`→`gateway_uid_ref`, and `pam_config_uid_ref`→`pam_configuration_uid_ref` round-trip cleanly) and binds the pre-credential semantic plan plus `password_ksm_ref` identity while rejecting tampered or mismatched saved plans before resolving KSM secrets (zero secret bytes are written to saved plans or logs).
>
> **Safety & lifecycle guards:**
> - `--max-deletes <N>` fails closed (`exit 4`) when planned deletes exceed `N`.
> - Empty manifests with `--allow-delete` refuse to delete 100% of owned resources without explicit `--allow-empty-delete` (`exit 4`).
> - Live `keeper-vault.v1` planning checks Keeper Trash and fails closed (`exit 4`) with a `trash restore <uid>` hint instead of silently recreating a trashed record; if Keeper Trash cannot be observed before a planned `CREATE`, planning fails closed (`exit 4`).
> - Unnamed `keeper-vault-sharing.v1` manifests isolate by file stem (or explicit `name:`) instead of sharing a global `"vault-sharing"` namespace.
> - Conflicting `KEEPER_*` auth environment variables fail closed at connect time; set `KEEPER_MANIFEST_ALLOW_CONFIG_AUTODISCOVERY=0` to disable implicit `~/.config/keeper/ksm-config.json` and `~/.keeper/ksm-config.json` probing.
>
> **Verification status:** Verified offline on Rust `1.93.1` with `cargo clippy --locked --workspace --all-targets -- -D warnings` (zero warnings) and `cargo test --offline --locked --workspace`. Live Keeper, Kubernetes, and Terraform applies have not yet been executed against this Rust build. Kubernetes `ExternalSecret` forged-label checks are enforced at precheck time only (cluster RBAC and admission policies are required for full TOCTOU race closure), and non-Unix Windows DACL executable trust checks remain pending Windows Server validation.

Run the offline workspace test suite:

```bash
RUSTFLAGS="-D warnings" cargo test --locked --workspace
```

### Documentation

- [Keeper Manifest Documentation Home](https://docs.keeper.io/keeperpam/keeper-manifest/overview)
- [Installation & Setup](https://docs.keeper.io/keeperpam/keeper-manifest/installation-and-setup)
- [Quick Start](https://docs.keeper.io/keeperpam/keeper-manifest/quick-start)
- [Core Concepts & Provider Modes](https://docs.keeper.io/keeperpam/keeper-manifest/core-concepts)
- [Manifest Families & Maturity](https://docs.keeper.io/keeperpam/keeper-manifest/manifest-families)
- [Command Reference](https://docs.keeper.io/keeperpam/keeper-manifest/command-reference)
- [Terraform & OpenTofu (Terraform Providers vs. Keeper Manifest)](https://docs.keeper.io/keeperpam/keeper-manifest/ci-cd-integration/terraform-and-opentofu)
- [AI Assistant (MCP Server)](https://docs.keeper.io/keeperpam/keeper-manifest/ci-cd-integration/ai-assistant)
- [Credential Handling & Security](https://docs.keeper.io/keeperpam/keeper-manifest/security/credential-handling)
- [All Keeper Documentation](https://docs.keeper.io/)

Community & governance: [Contributing](https://github.com/Keeper-Security/keeper-manifest/blob/main/CONTRIBUTING.md) · [Security](https://github.com/Keeper-Security/keeper-manifest/blob/main/SECURITY.md) · [Support](https://github.com/Keeper-Security/keeper-manifest/blob/main/SUPPORT.md) · [Maintainers](https://github.com/Keeper-Security/keeper-manifest/blob/main/MAINTAINERS.md) · [MIT License](https://github.com/Keeper-Security/keeper-manifest/blob/main/LICENSE)

### About Keeper Security

Keeper Security delivers a zero-trust, zero-knowledge cybersecurity platform protecting passwords, passkeys, secrets, privileged access, and endpoints across Enterprise Password Manager, Keeper Secrets Manager, KeeperPAM, and Endpoint Privilege Management.

- [Keeper Security Homepage](https://www.keepersecurity.com/)
- [Enterprise Password Manager](https://www.keepersecurity.com/enterprise.html)
- [Keeper Secrets Manager](https://www.keepersecurity.com/secrets-manager.html)
- [Privileged Access Management (KeeperPAM)](https://www.keepersecurity.com/privileged-access-management/)
- [Endpoint Privilege Management](https://www.keepersecurity.com/endpoint-privilege-management/)
- [Encryption and Security Model](https://docs.keeper.io/enterprise-guide/keeper-encryption-model)
- [Downloads](https://www.keepersecurity.com/download.html?t=d)
