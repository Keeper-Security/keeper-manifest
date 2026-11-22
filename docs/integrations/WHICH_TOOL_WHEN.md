# Which Tool When

Keeper Manifest is one control surface in the Keeper toolchain. Choose the tool that owns the lifecycle you are changing.

| Need | Use | Why |
|---|---|---|
| Govern the full Keeper tenant from version-controlled YAML, **Enterprise Password Manager** (Vault records, Shared Folders, roles, enforcements, nodes, teams, users, SSO/SCIM, Audit/SIEM), **KSM**, **KeeperPAM**, **KEPM**, and **MSP** | Keeper Manifest | Produces deterministic `validate -> plan -> diff -> apply` artifacts, Zero-Knowledge Vault state, ownership markers (`no marker, no edit`), secret redaction, and multi-family ordering without plaintext `.tfstate`. |
| Provision cloud infrastructure in HCL, inject KSM secrets into Terraform runs, or manage HCL-native enterprise objects alongside existing Terraform stacks | Official Keeper Terraform Providers (`Keeper-Security/secretsmanager` & `Keeper-Security/keeper`) | Terraform owns cloud dependency graphs, provider lifecycle, and `.tfstate`. Pair with Keeper Manifest via clear single-writer boundaries ([Terraform vs. Keeper Manifest](../about/TERRAFORM_INTEROP.md)). |
| Perform one-off Keeper operations or emergency admin work | Commander CLI | Fastest path for imperative operator tasks, diagnostics, ad-hoc exports, and commands that do not need a committed desired-state artifact. |
| Reuse an already-running Commander daemon | Commander Service Mode with Keeper Manifest `--provider service` | Service Mode is a transport for Commander commands. It does not add write coverage, per-MC scoping, or a separate support contract. |
| Let AI agents inspect tenants or propose manifest changes safely | Keeper Manifest MCP Server (`keeper-manifest mcp serve`) | Keeps AI assistants behind read-only / propose-only validation, path boundaries, and blocked live apply instead of granting broad Keeper CLI access. |

## Overlap Families

`keeper-enterprise.v1`, `keeper-vault-sharing.v1`, `msp-environment.v1`, and `keeper-scim.v1` overlap with Commander, Terraform, and Keeper-native identity flows. Pick one authoritative writer per lifecycle domain:

| Family | Keeper Manifest owns | Prefer native UI / Commander / IdP when |
|---|---|---|
| `keeper-enterprise.v1` & `keeper-policy.v1` | Reviewable Enterprise Password Manager topology (nodes, roles, enforcements, teams, users) with drift checks and audit-ready plans. | A human admin needs an immediate console or CLI change without GitOps convergence. |
| `keeper-vault.v1` & `keeper-vault-sharing.v1` | Declarative Vault record structure, Shared Folder trees, team/user access grants, and ownership markers. | End users manage personal credentials or ad-hoc shares in the Keeper Web Vault. |
| `msp-environment.v1` | Managed Company topology as code, repeatable MSP rollout plans, and target-admin bootstrap manifests. | You are troubleshooting a single MC interactively or using a native MSP Console workflow. |
| `keeper-scim.v1` | Structured migration waves, controlled SCIM endpoint provisioning, and evidence around intended pushes. | The corporate IdP is the long-term source of truth for HR churn and ongoing user/group sync. |

## Boundary Rule

Do not let two writers mutate the same Keeper object lifecycle at the same time.
If Terraform (`Keeper-Security/keeper` or `Keeper-Security/secretsmanager`), Commander scripts, an IdP SCIM integration, and Keeper Manifest all touch a surface, name the authoritative writer first, then make every other tool read-only, import-only, or emergency-only for that surface.

See [Keeper Terraform Providers vs. Keeper Manifest](../about/TERRAFORM_INTEROP.md) for the full architectural comparison and handoff pattern.
