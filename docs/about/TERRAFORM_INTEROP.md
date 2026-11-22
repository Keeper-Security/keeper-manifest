# Keeper Terraform Providers vs. Keeper Manifest

Keeper's official Terraform Providers and Keeper Manifest serve complementary layers in enterprise GitOps architectures rather than acting as mutually exclusive alternatives. Terraform excels at provisioning cloud infrastructure and injecting secrets into CI/CD or HCL-native workflows, while Keeper Manifest provides a declarative, Zero-Knowledge Infrastructure-as-Code engine for governing the entire Keeper platform, starting with Enterprise Password Manager and Vault governance, and extending across Secrets Manager, KeeperPAM, Endpoint Privilege Management, and MSP tenants.

## Architectural comparison

| Dimension | Keeper Terraform Providers (`keeper` & `secretsmanager`) | Keeper Manifest |
|---|---|---|
| **Primary domain** | Cloud infrastructure, compute, CI/CD secret injection, and HCL-managed enterprise objects | Full-platform declarative Keeper tenant governance across Password Manager, Vault, KSM, PAM, EPM, and MSP |
| **Execution engine** | Terraform / OpenTofu CLI reconciling against `.tfstate` | Declarative YAML engine (`validate` -> `plan` -> `diff` -> `apply`) backed by Keeper Commander or Commander Service Mode |
| **State storage** | Standard Terraform state files (local or remote S3/GCS/Terraform Cloud backend) | Zero-Knowledge Vault-backed state and cryptographic record ownership markers (`no marker, no edit`) |
| **Drift detection** | `terraform plan` against `.tfstate` | Native `plan`, `diff`, and `drift-watch` reconciling directly against the live Keeper tenant |
| **Platform scope** | `Keeper-Security/secretsmanager` (KSM secret injection and basic vault/PAM record CRUD) and `Keeper-Security/keeper` (enterprise nodes, roles, teams, privileges, enforcements) | Unified multi-family YAML across **Enterprise Password Manager** (Vault records, Shared Folders, nested permissions, roles, enforcements, nodes, teams, users, SSO/SCIM, BreachWatch, Audit/SIEM, Compliance), **KSM**, **KeeperPAM**, **Endpoint Privilege Management (KEPM)**, **MSP**, and **JIT** |
| **AI & automation** | Scripted CI/CD runs using service credentials | Read-only / propose-only MCP server (`keeper-manifest mcp serve`) for AI assistants, plus zero-`.env` runtime secret injection (`keeper-manifest run`) |

## Key technical distinctions

### 1. Zero-Knowledge provenance vs. `.tfstate` exposure

- **Terraform Providers**: Follow standard Terraform lifecycle semantics. Unless external state encryption is configured and tightly controlled, `.tfstate` stores plaintext representations of managed attributes, making it risky to manage broad password manager permissions, Vault folder hierarchies, and sensitive credential graphs inside shared infrastructure state files.
- **Keeper Manifest**: Avoids external plaintext state files. It tracks managed objects using encrypted Keeper Vault state and per-object ownership markers (`no marker, no edit`), verifying desired YAML directly against the live tenant while preserving end-to-end Zero-Knowledge isolation and leaving hand-made records untouched.

### 2. Full Keeper platform coverage (Password Manager first)

Terraform's two official Keeper providers fit teams that already standardize on HCL for specific slices (`secretsmanager` for application secret injection and basic record CRUD; `keeper` for core enterprise org primitives). Keeper Manifest models the entire Keeper tenant in one reviewable YAML workflow:

- **Enterprise Password Manager & Vault (core)**:
  - Organization nodes, teams, users, invitations, and role assignments (`keeper-enterprise.v1`).
  - Granular role enforcements, MFA, master password complexity, clipboard/session controls, account transfer, and IP allowlists (`keeper-policy.v1`).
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

- **Intent-out HCL generation**: Keeper Manifest renders HCL for a target Terraform workspace and delegates execution to the `terraform` CLI; it never edits `.tfstate` directly.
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
