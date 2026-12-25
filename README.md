![Keeper Manifest](https://762006384-files.gitbook.io/~/files/v0/b/gitbook-x-prod.appspot.com/o/spaces%2F-MJXOXEifAmpyvNVL1to%2Fuploads%2FbgcXiplubBk3XVAkuM9Q%2Fkeeper-manifest-banner.png?alt=media&token=3ac47b3f-1356-45c8-95b7-0b53e63725ec)

### About Keeper Manifest

Keeper Manifest is a declarative, zero-knowledge `validate` / `plan` / `diff` / `apply` control plane for the full Keeper platform, backed by Keeper Commander. Use reviewable YAML manifests to manage **Enterprise Password Manager & Vault** (nodes, roles, enforcements, teams, users, SSO/SCIM, Vault records, Shared Folders, BreachWatch, and Audit/SIEM), **Keeper Secrets Manager (KSM)**, **KeeperPAM**, **Endpoint Privilege Management (KEPM)**, and **MSP** tenants, with Vault-backed ownership markers (`no marker, no edit`), live drift detection, and a read-only / propose-only MCP server. It complements Keeper's Terraform providers (`Keeper-Security/secretsmanager` and `Keeper-Security/commander`) rather than replacing Terraform.

**Is it the right tool?** Use Keeper Manifest when you want to manage the Keeper tenant itself from Git, with a plan to review before anything changes. For one-off changes use Commander or the Admin Console, for application secrets use Keeper Secrets Manager, and for cloud infrastructure use Terraform. See [Which Tool When](https://github.com/Keeper-Security/keeper-manifest/blob/main/docs/integrations/WHICH_TOOL_WHEN.md).

Support varies by manifest family. Check [Capability Status](https://github.com/Keeper-Security/keeper-manifest/blob/main/docs/capabilities/CAPABILITY_STATUS.md) before a live apply.

### Installation

Install from PyPI with `pip`, or use `uv tool` for an isolated CLI:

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

### Running from source

```bash
git clone https://github.com/Keeper-Security/keeper-manifest.git
cd keeper-manifest
uv sync --all-packages --extra dev
```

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

`plan` and `apply --dry-run` exit with code `2` when there are changes to make. That is expected here, because the mock tenant starts empty.

Switch `--provider mock` to `--provider commander` to reconcile against a live Keeper tenant. Without `--provider commander`, `apply` only changes the in-memory mock.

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
