![Keeper Manifest](https://raw.githubusercontent.com/Keeper-Security/keeper-manifest/main/docs/assets/keeper-manifest-banner.png)

# Keeper Manifest

Declarative, Zero-Knowledge Infrastructure-as-Code (`validate` / `plan` / `diff` / `apply`) for governing the full Keeper platform from version-controlled YAML, backed by Keeper Commander.

## What it manages

Keeper Manifest models your entire Keeper tenant in one reviewable GitOps workflow:

- **Enterprise Password Manager & Vault (core):** Organization nodes, teams, users, role assignments, granular role enforcements (MFA, master password rules, clipboard/session controls, account transfer, IP allowlists), SSO/SCIM provisioning, Vault records, custom record types, Shared Folders, nested folder permissions, admin inheritance, BreachWatch, and Audit/SIEM compliance reporting.
- **Keeper Secrets Manager (KSM):** Applications, client devices, shared-folder access grants, one-time shares, and secret rotation.
- **KeeperPAM:** Gateways, PAM configurations, machines, databases, directories, Remote Browser Isolation (RBI), connections, tunnels, discovery, rotation, and JIT access.
- **Endpoint Privilege Management (KEPM):** Elevated `sudo` and UAC privilege policies.
- **Multi-Tenant MSP:** Automated Managed Company provisioning, add-on allocation, and target-admin bootstrapping.
- **Zero-Knowledge state & AI safety:** Uses encrypted Keeper Vault state and per-object ownership markers (`no marker, no edit`) instead of plaintext state files, detects live tenant drift ([Drift Watch](https://docs.keeper.io/keeperpam/keeper-manifest/command-reference/drift-watch)), blocks hardcoded secrets on commit, and ships a read-only / propose-only MCP server ([AI Assistant (MCP Server)](https://docs.keeper.io/keeperpam/keeper-manifest/ci-cd-integration/ai-assistant)) for AI assistants.

## How it fits with Keeper Terraform Providers

Keeper Manifest complements Keeper's official Terraform Providers (`Keeper-Security/keeper` and `Keeper-Security/secretsmanager`) rather than replacing Terraform:

- Use **Terraform / OpenTofu** to provision cloud infrastructure (VPCs, clusters, databases, PAM Gateway VMs, DNS, IAM) and inject secrets into HCL workflows.
- Use **Keeper Manifest** to govern Keeper tenant configuration across Enterprise Password Manager, Vault, KSM, PAM, EPM, and MSP with Zero-Knowledge Vault state, ownership markers, and no plaintext `.tfstate` exposure.
- Coordinate both cleanly with single-writer boundaries and `keeper-terraform.v1` mappings.

See [Terraform & OpenTofu (Terraform Providers vs. Keeper Manifest)](https://docs.keeper.io/keeperpam/keeper-manifest/ci-cd-integration/terraform-and-opentofu).

## Installation

Install the published packages from PyPI with `pip`, or use `uv tool` for an isolated CLI:

```bash
pip install keeper-manifest
# Or install an isolated CLI:
uv tool install keeper-manifest

# Optional companion packages:
pip install keeper-manifest-mcp-server keeper-manifest-drift-watch
```

Verify the install:

```bash
keeper-manifest --version
keeper-manifest doctor
```

## Running from source

From a clone of this repository:

```bash
cd keeper-manifest
uv sync --all-packages --extra dev
```

Use this path for contributor work and local validation.

## Getting started

Run the offline mock-provider loop against an Enterprise Vault / Password Manager manifest or a KeeperPAM manifest without touching a live tenant:

```bash
# Password Manager / Vault records example:
keeper-manifest --provider mock validate examples/use-cases/vault-records-admin/acme-vault-records.yaml
keeper-manifest --provider mock plan     examples/use-cases/vault-records-admin/acme-vault-records.yaml --json
keeper-manifest --provider mock apply    examples/use-cases/vault-records-admin/acme-vault-records.yaml --dry-run

# KeeperPAM environment example:
keeper-manifest --provider mock validate examples/use-cases/pam-administrator/acme-pam-baseline.yaml
keeper-manifest --provider mock plan     examples/use-cases/pam-administrator/acme-pam-baseline.yaml --json

# Check local environment and Commander wiring:
keeper-manifest doctor
```

Switch `--provider mock` to `--provider commander` once you are ready to reconcile against a live Keeper tenant.

## Documentation

- [Keeper Manifest Documentation Home](https://docs.keeper.io/keeperpam/keeper-manifest/overview)
- [Installation & Setup](https://docs.keeper.io/keeperpam/keeper-manifest/installation-and-setup)
- [Quick Start](https://docs.keeper.io/keeperpam/keeper-manifest/quick-start)
- [Core Concepts & Provider Modes](https://docs.keeper.io/keeperpam/keeper-manifest/core-concepts)
- [Manifest Families](https://docs.keeper.io/keeperpam/keeper-manifest/manifest-families)
- [Family Maturity](https://docs.keeper.io/keeperpam/keeper-manifest/core-concepts/family-maturity)
- [Command Reference](https://docs.keeper.io/keeperpam/keeper-manifest/command-reference)
- [Terraform & OpenTofu (Terraform Providers vs. Keeper Manifest)](https://docs.keeper.io/keeperpam/keeper-manifest/ci-cd-integration/terraform-and-opentofu)
- [AI Assistant (MCP Server)](https://docs.keeper.io/keeperpam/keeper-manifest/ci-cd-integration/ai-assistant)
- [Drift Watch](https://docs.keeper.io/keeperpam/keeper-manifest/command-reference/drift-watch)
- [Credential Handling & Security](https://docs.keeper.io/keeperpam/keeper-manifest/security/credential-handling)
- [Role Guides & Use Cases](https://docs.keeper.io/keeperpam/keeper-manifest/use-cases)
- [All Keeper Documentation](https://docs.keeper.io/)

Repository governance and community links:

- [Contributing](https://github.com/Keeper-Security/keeper-manifest/blob/main/CONTRIBUTING.md)
- [Security Policy](https://github.com/Keeper-Security/keeper-manifest/blob/main/SECURITY.md)
- [Support](https://github.com/Keeper-Security/keeper-manifest/blob/main/SUPPORT.md)
- [Maintainers](https://github.com/Keeper-Security/keeper-manifest/blob/main/MAINTAINERS.md)

## Security

Plaintext credentials do not belong in manifests. Use `generate: true`, KSM references (`*_ksm_ref`), environment references (`*_env_ref`), or one-time acknowledged imports (`sealed: true`). See [SECURITY.md](https://github.com/Keeper-Security/keeper-manifest/blob/main/SECURITY.md) and [Credential Handling](https://docs.keeper.io/keeperpam/keeper-manifest/security/credential-handling) for vulnerability disclosure and credential-safety patterns.

## License

Keeper Manifest is licensed under the [MIT License](https://github.com/Keeper-Security/keeper-manifest/blob/main/LICENSE).

## About Keeper Security

Keeper Security delivers a zero-trust, zero-knowledge cybersecurity platform protecting passwords, passkeys, secrets, privileged access, and endpoints across Enterprise Password Manager, Keeper Secrets Manager, KeeperPAM, Endpoint Privilege Management, and Keeper Connection Manager.

- [Keeper Security Homepage](https://www.keepersecurity.com/)
- [Enterprise Password Manager](https://www.keepersecurity.com/enterprise-password-management/)
- [Keeper Secrets Manager](https://www.keepersecurity.com/secrets-manager/)
- [Privileged Access Management (KeeperPAM)](https://www.keepersecurity.com/privileged-access-management/)
- [Endpoint Privilege Management](https://www.keepersecurity.com/endpoint-privilege-management/)
- [Encryption and Security Model](https://docs.keeper.io/enterprise-guide/keeper-encryption-model)
- [Downloads](https://www.keepersecurity.com/download.html?t=d)
