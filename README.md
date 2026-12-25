![Keeper Manifest](https://762006384-files.gitbook.io/~/files/v0/b/gitbook-x-prod.appspot.com/o/spaces%2F-MJXOXEifAmpyvNVL1to%2Fuploads%2FbgcXiplubBk3XVAkuM9Q%2Fkeeper-manifest-banner.png?alt=media&token=3ac47b3f-1356-45c8-95b7-0b53e63725ec)

### About Keeper Manifest (Rust / KPR Edition)

Keeper Manifest (`feat/rust-kpr`) is the **pure-Rust** implementation of Keeper's declarative, zero-knowledge `validate` / `plan` / `diff` / `apply` control plane, built directly on the native Rust [`Keeper-Security/kpr`](https://github.com/Keeper-Security/kpr) SDK with **zero Python or Commander runtime dependency**. Use reviewable YAML manifests — using the same schemas as the Python CLI on `main` — to manage **Enterprise Password Manager & Vault** (nodes, roles, enforcements, teams, users, SSO/SCIM, Vault records, Shared Folders, BreachWatch, and Audit/SIEM), **Keeper Secrets Manager (KSM)**, **KeeperPAM**, **Endpoint Privilege Management (KEPM)**, and **MSP** tenants, with Vault-backed ownership markers (`no marker, no edit`), live drift detection, and a native read-only / propose-only MCP server (`keeper-manifest-mcp`). It complements Keeper's official Terraform Providers (`Keeper-Security/keeper`, `Keeper-Security/commander`, and `Keeper-Security/secretsmanager`) rather than replacing Terraform ([Terraform & OpenTofu](https://docs.keeper.io/keeperpam/keeper-manifest/ci-cd-integration/terraform-and-opentofu)).

### Installation (Building from source)

Requires Rust 1.95 or later (`cargo`) and read access to the `Keeper-Security/kpr` repository, which Cargo fetches. Clone the `feat/rust-kpr` branch and build the standalone binaries with `--locked`:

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

> **Note:** `Cargo.toml` includes a self-contained compile-time stub (`vendor-stubs/keeper-pam-webrtc-rs`) for the private `keeper-pam-connections` dependency so builds do not need access to that repository.

### Workspace crates

| Crate | Binary / Role |
|---|---|
| `crates/km-cli` | `keeper-manifest` CLI (`validate`, `plan`, `diff`, `apply`, `export`, `import`, `discover`, `report`, `drift-watch`, `ci-check`, `mcp`, `doctor`) |
| `crates/km-mcp` | Standalone `keeper-manifest-mcp` JSON-RPC MCP server (read-only + propose-only) |
| `crates/km-provider` | Live `kpr` SDK provider (`--provider kpr`), offline `--provider mock`, and `keeper-terraform.v1` HCL engine |
| `crates/km-core` | Typed manifest models, DAG ordering, diff engine, ownership markers, redaction, and audit bundles |
| `crates/km-schema` | The JSON Schemas and family list, generated from the Python package |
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

### Adopt an existing tenant

Export the whole tenant to manifests, review them, then record ownership. Export only reads, and it writes no secret value. Import changes nothing except the ownership notes.

```bash
keeper-manifest --provider kpr --config ./kpr-session.json export --tenant --output tenant/
keeper-manifest --provider kpr --config ./kpr-session.json import tenant/ --folder-uid <PRIVATE_FOLDER_UID> --dry-run
keeper-manifest --provider kpr --config ./kpr-session.json import tenant/ --folder-uid <PRIVATE_FOLDER_UID> --auto-approve
```

The folder holds the ownership notes for managed companies and shares, so use a private one. `tenant/export-index.yaml` lists what was left out and why. See [the Rust workspace](docs/architecture/rust-kpr-workspace.md) for how this differs from the Python CLI.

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
