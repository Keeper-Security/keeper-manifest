# Which Tool When

Keeper Manifest is one control surface in a Keeper toolchain. Use the tool that
owns the lifecycle you are changing.

| Need | Use | Why |
|---|---|---|
| Review and converge Keeper tenant state from YAML | Keeper Manifest | Produces deterministic `validate -> plan -> apply` artifacts, ownership markers, redaction, and multi-family ordering. |
| Manage cloud or infrastructure state in HCL | Official Terraform provider / Terraform | Terraform owns state, drift, provider lifecycle, and cloud dependency graphs. Keep Keeper Manifest as the Keeper-side intent layer when YAML review and ownership markers matter. |
| Perform one-off Keeper operations or emergency admin work | Commander CLI | Fastest path for imperative operator tasks, diagnostics, exports, and commands that do not need a committed desired-state artifact. |
| Reuse an already-running Commander daemon | Commander Service Mode with Keeper Manifest `--provider service` | Service Mode is a transport for Commander commands. It does not add write coverage, per-MC scoping, or a separate support contract. |
| Let agents inspect or propose manifest operations | MCP server | Keeps AI tools behind manifest-aware validation, path boundaries, and apply blocking instead of granting broad Keeper CLI access. |

## Overlap Families

`keeper-enterprise.v1`, `msp-environment.v1`, and `keeper-scim.v1` overlap with
Commander and Keeper-native identity flows. Pick one writer per lifecycle domain:

| Family | Keeper Manifest owns | Prefer native/Commander when |
|---|---|---|
| `keeper-enterprise.v1` | Reviewable enterprise object changes, role/team/policy drift checks, and audit-ready plans. | A human admin needs an immediate console or CLI action without future convergence. |
| `msp-environment.v1` | Managed-company topology as code, repeatable MSP rollout plans, and target-admin bootstrap manifests. | You are troubleshooting one MC interactively or using a native MSP workflow. |
| `keeper-scim.v1` | Structured migration waves, controlled SCIM endpoint provisioning, and evidence around intended pushes. | The IdP is the long-term source of truth for HR churn and ongoing user/group sync. |

## Boundary Rule

Do not let two writers mutate the same Keeper object lifecycle at the same time.
If Terraform, Commander scripts, an IdP SCIM integration, and Keeper Manifest all
touch a surface, name the authoritative writer first, then make every other tool
read-only, import-only, or emergency-only for that surface.
