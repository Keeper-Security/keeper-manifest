# EPM policy - endpoint privilege rules as data

**Family schema:** `epm-policy.v1`  
**Support classification:** Supported for `epm-policy.v1` and policy rows in `keeper-epm.v1`; see [`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md). Commander plan and apply are wired through `PedmPolicyAddCommand` / `PedmPolicyDeleteCommand`; a PEDM-enabled tenant is required. Live add/list/delete smoke is proven for both families as of 2026-07-08.

## What this gives you

Model grouped allow/deny/elevate style policies and optional built-in Admin Console category selections as structured YAML. The direct `epm-policy.v1` surface is supported on a PEDM-enabled tenant; the broader `keeper-epm.v1` wrapper remains preview pending wrapper-level live proof.

## When you'd reach for it

Reach for this when endpoint teams already phrase controls as rule bundles and want those bundles in Git next to PAM and vault manifests, with clear labeling that live PEDM proof is still required before claiming support.

If you need production EPM enforcement today, keep policies in the Admin Console unless your tenant has been explicitly qualified for the preview Commander path.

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

[`KEEPER_MANIFEST_CAPABILITY_MATRIX.md`](../capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md) lists `epm-policy.v1`: `validate` yes, `plan` yes, `apply(mock)` yes, `apply(commander)` yes. [`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md) names `epm-policy.v1` as Supported with `PedmPolicyAddCommand` / `PedmPolicyDeleteCommand` wiring and a PEDM-enabled tenant requirement; `keeper-epm.v1` remains Preview until wrapper-level proof lands.

## What's still upstream

Wrapper-level live proof for `keeper-epm.v1` remains pending. Direct `epm-policy.v1` add/list/delete is supported on PEDM-enabled tenants; broader wrapper convergence stays Preview until its own proof lands.

## How it combines

- Composes with `identity-compliance` and **security-architect** walkthroughs as supported `epm-policy.v1` intent on PEDM-enabled tenants; keep broader `keeper-epm.v1` wrapper claims preview until wrapper proof lands.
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

When extending rules, keep blast-radius small: prefer additive allow lists in manifests that still validate offline, and rely on Admin Console enforcement unless the target tenant is approved for the preview Commander path. Cross-reference [`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md) before naming this family in RFP responses - customers rightfully treat EPM as sensitive.

`PedmPolicy*` command wiring and the direct `epm-policy.v1` live add/list/delete smoke exist, but broader wrapper claims remain preview until `keeper-epm.v1` proof is captured - treat any divergence between code comments and status as a docs bug to be fixed in status first.

Reserve [`examples/epm/`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/epm/) for customer-shareable shapes; never paste internal tenant IDs into those files during development.

When product reopens EPM apply, expect a flurry of schema tweaks - pin exact Commander argv in tests before updating customer-facing prose.

Until then, route production changes through Admin Console exports attached to tickets so auditors retain a non-declarative paper trail without pretending manifests applied.

Track Commander version explicitly in EPM tickets - policy verbs drift quickly across minors.

If customers must export policies for audits, prefer JSON from Admin Console over YAML in this repo until their tenant uses the preview apply path - evidence should match the enforcement path.
