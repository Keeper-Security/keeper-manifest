# Keeper Terraform Providers vs. Keeper Manifest

Keeper's official Terraform Providers and Keeper Manifest serve complementary layers in enterprise GitOps architectures rather than acting as mutually exclusive alternatives. Terraform excels at provisioning cloud infrastructure and injecting secrets into CI/CD or HCL-native workflows, while Keeper Manifest provides a declarative, Zero-Knowledge Infrastructure-as-Code engine for governing the entire Keeper platform, starting with Enterprise Password Manager and Vault governance, and extending across Secrets Manager, KeeperPAM, Endpoint Privilege Management, and MSP tenants.

## Architectural comparison

| Dimension | Keeper Terraform Providers (`keeper`, `secretsmanager`, & `commander`) | Keeper Manifest |
|---|---|---|
| **Primary domain** | Cloud infrastructure, compute, CI/CD secret injection, and HCL-managed enterprise objects | Full-platform declarative Keeper tenant governance across Password Manager, Vault, KSM, PAM, EPM, and MSP |
| **Execution engine** | Terraform / OpenTofu CLI reconciling against `.tfstate` (plus `ephemeral` resources in `secretsmanager` v1.4.0) | Declarative YAML engine (`validate` -> `plan` -> `diff` -> `apply`) backed by Keeper Commander, `kpr`, or Commander Service Mode |
| **State storage** | Standard Terraform state files (local or remote S3/GCS/Terraform Cloud backend); `ephemeral` resources omit secrets from `.tfstate` | Zero-Knowledge Vault-backed state and cryptographic record ownership markers (`no marker, no edit`) |
| **Drift detection** | `terraform plan` against `.tfstate` | Native `plan`, `diff`, and `drift-watch` reconciling directly against the live Keeper tenant |
| **Platform scope** | `Keeper-Security/secretsmanager` v1.4.0 (KSM secret injection, 25 `ephemeral` resources, vault/PAM record CRUD), `Keeper-Security/keeper` (enterprise nodes, roles, teams, privileges, enforcements), and `Keeper-Security/commander` v1.4.0 (Commander Service Mode `-q y`: 60 resources & 58 data sources incl. `commander_managed_company`) | Unified multi-family YAML across **Enterprise Password Manager** (Vault records, Shared Folders, nested permissions, roles, enforcements, nodes, teams, users, SSO/SCIM, BreachWatch, Audit/SIEM, Compliance), **KSM**, **KeeperPAM**, **Endpoint Privilege Management (KEPM)**, **MSP**, and **JIT** |
| **AI & automation** | Scripted CI/CD runs using service credentials | Read-only / propose-only MCP server (`keeper-manifest mcp serve`) for AI assistants, plus zero-`.env` runtime secret injection (`keeper-manifest run`) |

## Official Keeper Terraform Providers (2026)

### `Keeper-Security/commander` (`v1.4.0`)

The official `Keeper-Security/commander` provider fronts **Keeper Commander Service Mode** over HTTP(S) and exposes **60 resources and 58 data sources** (including `commander_managed_company`, `commander_secrets_manager`, enterprise roles/teams/nodes, shared folders, and PAM helpers).

- **Queue mode requirement (`-q y`)**: Commander Service Mode **must** be started with queue mode enabled (`keeper service-create -q y` / `-q y`) so concurrent Terraform plan/apply requests serialize cleanly instead of colliding on Commander session state.
- **Complementary fit**: Use `Keeper-Security/commander` when your team standardizes on HCL and already runs a managed Commander Service Mode daemon; use Keeper Manifest when you want local/CI Zero-Knowledge Vault-backed state, ownership markers (`no marker, no edit`), cross-family dependency ordering, and no `.tfstate` exposure.

### `Keeper-Security/secretsmanager` (`v1.4.0`) & `ephemeral` resources

Starting in `v1.4.0`, `Keeper-Security/secretsmanager` adds **25 `ephemeral` resources** (Terraform >= 1.10 / OpenTofu >= 1.10) so short-lived secret lookups (logins, database credentials, PAM machines, SSH keys, certificates) are resolved at plan/apply time **without persisting plaintext secret values in `.tfstate`**.

- **Write-managed resources still touch `.tfstate`**: Managed `resource "secretsmanager_*"` blocks (and `terraform import` of existing records) still store non-ephemeral attributes in Terraform state.
- **`terraform import` rotation caveat**: Importing an existing Keeper record into a `secretsmanager_*` resource (especially PAM or rotated records) can trigger unintended password regeneration or drift if `generate_password` / rotation blocks are declared on the resource—always inspect `terraform plan` after `terraform import` and keep rotated secrets governed by a single writer.

## Key technical distinctions

### 1. Zero-Knowledge provenance vs. `.tfstate` exposure

- **Terraform Providers**: Follow standard Terraform lifecycle semantics. Unless external state encryption is configured and tightly controlled, `.tfstate` stores plaintext representations of managed attributes, making it risky to manage broad password manager permissions, Vault folder hierarchies, and sensitive credential graphs inside shared infrastructure state files.
- **Keeper Manifest**: Avoids external plaintext state files. It tracks managed objects using encrypted Keeper Vault state and per-object ownership markers (`no marker, no edit`), verifying desired YAML directly against the live tenant while preserving end-to-end Zero-Knowledge isolation and leaving hand-made records untouched.

### 2. Full Keeper platform coverage (Password Manager first)

Terraform's official Keeper providers fit teams that already standardize on HCL for specific slices (`secretsmanager` for application secret injection and basic record CRUD; `commander` / `keeper` for core enterprise org primitives). Keeper Manifest models the entire Keeper tenant in one reviewable YAML workflow:

- **Enterprise Password Manager & Vault (core)**:
  - Organization nodes, teams, users, invitations, and role assignments (`keeper-enterprise.v1`).
  - Granular role enforcements, MFA, master password complexity, clipboard/session controls, account transfer, IP allowlists, IP Gold List, country restrictions, and AI Agent Access (`keeper-policy.v1`).
  - Identity lifecycle and directory sync (`keeper-scim.v1`, SSO Cloud governance).
  - Vault records, custom record types, password generation (`generate: true`), and zero-plaintext Git workflows (`keeper-vault.v1`).
  - Shared Folders, nested folder hierarchies, folder- and record-level permissions, user/team grants, and admin inheritance (`keeper-vault-sharing.v1`).
  - BreachWatch, Audit/SIEM forwarding, compliance snapshots, and reporting (`keeper-audit-siem.v1`, `keeper-compliance.v1`).
- **Keeper Secrets Manager (KSM)**: Applications, client devices, shared-folder access grants, one-time shares, and rotation (`keeper-ksm.v1`).
- **KeeperPAM**: Gateways, PAM configurations, machines, databases, directories, Remote Browser Isolation (RBI), connections, tunnels, discovery, rotation, and JIT access (`pam-environment.v1`, `keeper-jit.v1`).
- **Endpoint Privilege Management (KEPM)**: Elevated `sudo` and UAC privilege policies (`keeper-epm.v1`).
- **Multi-Tenant MSP**: Automated Managed Company provisioning, add-on/license allocation, and target-admin bootstrapping (`msp-environment.v1`).
- **Non-Human Identity & Governance**: Pre-commit secret blocking, hardcoded-secret migration pipelines, NHI audits, and read-only/propose-only AI planning via MCP.

### 3. Native coordination via `keeper-terraform.v1`

When Terraform and Keeper Manifest run side by side, `keeper-terraform.v1` documents directional authority and generates HCL (`keeper_pam_generated.tf`) without rewriting or corrupting Terraform state:

```yaml
schema: keeper-terraform.v1
resource_mappings:
  - keeper_manifest_family: keeper-vault.v1
    tf_resource_type: secretsmanager_login
    direction: keeper_manifest_source
  - keeper_manifest_family: keeper-enterprise.v1
    tf_resource_type: keeper_role
    direction: keeper_manifest_source
  - keeper_manifest_family: pam-environment.v1
    tf_resource_type: secretsmanager_pam_machine
    direction: tf_source
```

- **Intent-out HCL generation**: Keeper Manifest renders HCL (`keeper_pam_generated.tf`) for a target Terraform workspace and delegates execution to the `terraform` CLI; it never edits `.tfstate` directly.
- **Workspace review-scope binding (`--allow-terraform-execution`)**: During `TerraformProvider.plan`, Keeper Manifest records a SHA-256 digest of the workspace's `.tf`, `.tf.json`, `.tfvars`, `.tfvars.json`, `.terraform.lock.hcl` files recursively (skipping `.terraform` and `.git`, excluding top-level `keeper_pam_generated.tf`, and refusing symlinked input files or directories), plus `.terraform/environment` and the effective `TF_*`/cloud provider environment variables (hashed, never logged). `TerraformProvider.apply` fails closed if the digest is missing, if any input is symlinked, or if those files/environment changed after plan review, then saves the Terraform plan to a private `0700` temp directory (`terraform plan -out=<planfile>`), verifies it is a regular non-symlink file, and runs `terraform apply <planfile>` (never bare `-auto-approve`). Note that `--allow-terraform-execution` still trusts and executes the reviewed workspace's providers/data sources/modules at apply time; it does not sandbox Terraform providers.
- **Directional ownership**: Each mapping explicitly names authority (`tf_source`, `keeper_manifest_source`, or `bidirectional`) so teams agree on a single authoritative writer per resource class.
- **Overlapping ownership guard**: Managing the same Keeper record UID concurrently from both Terraform and Keeper Manifest is an operational defect, pick one writer per lifecycle domain.

## Recommended deployment pattern

1. **Provision cloud infrastructure with Terraform / OpenTofu**: Deploy VPCs, compute clusters, databases, PAM Gateway VMs, DNS records, and cloud IAM boundaries using standard HCL modules.
2. **Export non-secret identifiers**: Emit non-secret outputs (hostnames, database endpoints, gateway FQDNs, VPC IDs, environment tags) via `terraform output -json`.
3. **Declare the Keeper tenant in Keeper Manifest**: Consume those identifiers in YAML to govern Enterprise Password Manager foundations (nodes, roles, enforcements, teams, Shared Folders, Vault records) alongside KSM apps, PAM environments, rotation policies, KEPM policies, and MSP tenants.
4. **Enforce strict state separation**: When handing existing Keeper resources from Terraform to Keeper Manifest, run `terraform state rm` after stakeholder review, adopt them with `keeper-manifest import` to apply ownership markers, and keep raw Keeper record UIDs out of `.tfstate` going forward.

## See also

- [Which Tool When](../integrations/WHICH_TOOL_WHEN.md)
- [Terraform and OpenTofu Integration](../integrations/TERRAFORM_INTEGRATION.md)
- [GitOps Integration](../integrations/GITOPS_INTEGRATION.md)
- [Capability Matrix](../capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md)
