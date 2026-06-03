# Keeper Manifest — Policy-as-Code (OPA / Cedar)

Status: Preview design. OPA evaluation is wired through `opa eval`. Cedar is
roadmap-only: `validate_policy(..., engine=CEDAR)` returns `evaluated=false`
and must not be treated as a policy pass.

## What it enables

```bash
keeper-manifest validate manifest.yaml --policy policies/baseline.rego
# Validates: schema yes | references yes | policy: 2 violations no
#
# POLICY VIOLATION: pamMachine 'res.db-prod' has no rotation_settings — rotation required
# POLICY VIOLATION: pamConfiguration 'cfg.prod' missing required tag 'cost_center'
```

PAM access decisions become version-controlled, peer-reviewed policy code —
not clicked in a UI and forgotten.

## Competitive landscape

| Vendor | Policy-as-Code for PAM | OPA integration | Cedar support |
|---|---|---|---|
| **Keeper + Keeper Manifest** | yes | yes opa eval bridge | roadmap (`evaluated=false` stub only) |
| Idira (formerly CyberArk) | Partial (Conjur RBAC) | no | no |
| BeyondTrust | no | no | no |
| HashiCorp Vault | yes (Sentinel) | Partial | no |
| AWS | yes (IAM + Cedar) | N/A | yes native |

## The pitch

> "Your PAM access decisions are as important as your IAM policies.
> IAM has been policy-as-code for years (OPA, Cedar, Sentinel).
> PAM hasn't — until now. Keeper Manifest adds OPA validation to every `keeper-manifest validate`
> run, turning your PAM manifest CI pipeline into a compliance gate.
> No PAM vendor outside HashiCorp has available this."
