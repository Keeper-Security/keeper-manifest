# EPM policy - endpoint privilege rules as data

**Family schema:** `epm-policy.v1`  
**Support classification:** Supported for `epm-policy.v1` and policy rows in `keeper-epm.v1`; see [`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md). Commander plan and apply are wired through `PedmPolicyAddCommand` / `PedmPolicyDeleteCommand`; a PEDM-enabled tenant is required. Live add/list/delete smoke is proven for both families as of 2026-07-08.

## What this gives you

Model grouped allow/deny/elevate style policies and optional built-in Admin Console category selections as structured YAML. Both `epm-policy.v1` and the policy rows in `keeper-epm.v1` are supported on a tenant with endpoint privilege management enabled. Watchlist, approver, and audit settings in `keeper-epm.v1` are offline only.

## When you'd reach for it

Reach for this when endpoint teams already phrase controls as rule bundles and want those bundles in Git next to PAM and vault manifests.

Test on a non-production tenant first. Endpoint policies affect every device they target.

Because [`KEEPER_MANIFEST_CAPABILITY_MATRIX.md`](../capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md) lists `apply(commander)` as **yes** for `epm-policy.v1` (with `readback` marked **partial**, while broader `keeper-epm.v1` watchlists/approvers/audit_config remain offline-only), rehearsals can produce rich JSON for program managers separately from live PEDM-enabled tenant proofs.

## Shape

```yaml
schema: epm-policy.v1
version: "1"
name: acme-epm-policy
manager: keeper-manifest

policies:
  - uid_ref: acme.dev.elevation
    name: acme-dev-workstations
    policy_type: elevation
    status: enforce
    control:
      - justify
      - notify
    enable: "on"
    application_patterns:
      - "C:\\Dev\\**"
    target_users:
      - "*"
    collections:
      - "*"
```

## What's supported today

[`KEEPER_MANIFEST_CAPABILITY_MATRIX.md`](../capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md) lists `epm-policy.v1`: `validate` yes, `plan` yes, `apply(mock)` yes, `apply(commander)` yes. [`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md) names `epm-policy.v1` as Supported with `PedmPolicyAddCommand` / `PedmPolicyDeleteCommand` wiring and a PEDM-enabled tenant requirement, and the policy rows in `keeper-epm.v1` as Supported.

## What's still upstream

Watchlist, approver, and audit settings in `keeper-epm.v1` have no live apply yet.

## How it combines

- Composes with `identity-compliance` and **security-architect** walkthroughs as supported `epm-policy.v1` intent on PEDM-enabled tenants.
- Shares validation tooling with other policy families (`keeper-policy.v1`) only at the CLI "manifest loads" layer; enforcement stacks differ.
- Example scaffold: [`examples/epm/acme-epm-policies.yaml`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/epm/acme-epm-policies.yaml).

## Try it

```
keeper-manifest validate examples/epm/acme-epm-policies.yaml
keeper-manifest --provider mock plan examples/epm/acme-epm-policies.yaml --json
keeper-manifest --provider mock apply examples/epm/acme-epm-policies.yaml --dry-run
```

## Where to go next

- **Persona walkthrough:** [`docs/use-cases/identity-compliance.md`](../use-cases/identity-compliance.md) or [`docs/use-cases/security-architect.md`](../use-cases/security-architect.md)
- **Example folder:** [`examples/epm/`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/epm/)
- **Capability status:** [`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md#preview)

## Design notes

Each policy entry validates strictly against `epm-policy.v1.schema.json` (`additionalProperties: false`), supporting `policy_type` (`elevation`, `file_access`, `command`, `least_privilege`, `agentic_privilege_elevation`, `agentic_ai`, `agentic_access`, `keeper_update`), `status`, `control` (`allow`, `deny`, `audit`, `notify`, `mfa`, `justify`, `approval`, `operator_approval`, `record`), `enable` (`"on"` / `"off"`), and optional `application_patterns`, `target_users`, `target_groups`, and `collections` (plus optional top-level `target_mc` for MSP Managed Company targeting). Unknown keys fail JSON Schema validation - keep manifests aligned with the packaged schema. Newer KEPM `2.5.1.60` `policy_type` and `control` values route through Commander's direct `PedmPlugin` API when the CLI verb does not accept them yet.

When you add rules, start with the smallest set of users and devices, and read the plan before each apply.
