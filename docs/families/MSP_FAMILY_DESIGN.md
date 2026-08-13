# MSP environment - managed companies under a parent tenant

**Family schema:** `msp-environment.v1`  
**Support classification:** fully supported for Commander apply when an MSP admin session has permits - see [`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md) (`msp-environment.v1`: discover (`validate --online`), plan/diff, add/update/remove managed companies when an MSP admin session has `msp_perms`; cites live proof matrix note). [`KEEPER_MANIFEST_CAPABILITY_MATRIX.md`](../capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md) row shows **`apply(commander)` yes**. When schema `x-keeper-live-proof.status` text lags evidence, follow [`PAM_PARITY_PROGRAM.md`](../capabilities/PAM_PARITY_PROGRAM.md) narratives for auditor-facing proof.

## What this gives you

Declare the MSP parent’s desired **managed companies**: human-readable names, commercial plan codes, seat caps, file-plan selection, and structured add-ons. Keeper Manifest diffs harness-shaped `msp-info` rows against YAML and applies **`msp-add` / `msp-update` / `msp-remove`** operations subject to the same delete guardrails as other families.

## When you'd reach for it

Reach for this when you operate a Keeper MSP tenant and want Git-reviewed onboarding for child enterprises instead of ad hoc CLI repetition - after you confirm the session has MCP permits and you are ready to treat manifests as authoritative desired state.

Before first live apply, rehearse with `--provider mock`, capture plan JSON for finance approval (addons seat counts), and only then attempt Commander apply in a disposable lab managed company. Deletes belong in separate change windows with explicit stakeholder sign-off - `msp-remove` is seldom reversible in the business sense even when technically successful.

## Shape

```yaml
schema: msp-environment.v1
version: "1"
name: acme-msp-topology
manager: keeper-manifest

managed_companies:
  - name: "Acme Corp Managed"
    plan: business
    seats: 25
    file_plan: enterprise
    addons:
      - name: connection_manager
        seats: 5
      - name: remote_browser_isolation
        seats: 5
```

## What's supported today

[`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md) **Supported** section paragraph on `msp-environment.v1` matches the matrix `yes` row across validate/plan/apply(import). Live proof references in status point to lab transcripts - use those when marketing or audit asks for “has anyone actually applied this?”

## What's still upstream

Narrow Commander gaps called out elsewhere still apply to MSP-adjacent features (for example EPM) but are **not** claims for this family in status. The schema metadata, [`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md), and matrix now agree that MSP managed-company CRUD is live-proven.

## How it combines

- Pair with `msp-target-admin-bootstrap.v1` in [`examples/use-cases/msp-administrator/acme-msp-admin-bootstrap.yaml`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/use-cases/msp-administrator/acme-msp-admin-bootstrap.yaml) to seed admins in managed companies.
- Topology example: [`acme-msp-topology.yaml`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/use-cases/msp-administrator/acme-msp-topology.yaml).
- Avoid conflating with `keeper-epm.v1`: policy rows are Commander-backed (live proof 2026-07-08); watchlist/approver/audit_config blocks remain offline-only. Direct `epm-policy.v1` is supported on a PEDM-enabled tenant per [`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md).

`managed_companies[].addons[]` must follow structured `{name, seats}` typing - string shorthands like `addon:5` fail schema validation on purpose so diffs stay comparable across mock and live providers.

When plan shows destructive deletes, require two-person review plus disposable MC proof references from [`docs/live-proof/`](../live-proof/README.md) before `--allow-delete` enters CI.

Maintain a naming convention table (`Acme Corp Managed`, `Acme PAM Child`) so finance, support, and automation all refer to the same managed company strings - manifest keys are case-insensitive but humans are not.

Version MSP docs with the same cadence as [`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md); drift between lab evidence and public claims should be measured in hours, not quarters.

When matrix schema metadata disagrees with live proof, file a reconciler ticket - customers should not need to read `x-keeper-live-proof` JSON comments to learn truth.

Keep MSP change windows short: long-running applies risk overlapping with license renewals executed in parallel via other tools.

When onboarding many MCs in one apply, chunk manifests for review - thousand-line diffs hide individual company risk.

## Try it

```
keeper-manifest validate examples/use-cases/msp-administrator/acme-msp-topology.yaml
keeper-manifest --provider mock plan examples/use-cases/msp-administrator/acme-msp-topology.yaml --json
keeper-manifest --provider mock apply examples/use-cases/msp-administrator/acme-msp-topology.yaml --dry-run
```

## Where to go next

- **Persona walkthrough:** [`docs/use-cases/msp-administrator.md`](../use-cases/msp-administrator.md)
- **Example folder:** [`examples/use-cases/msp-administrator/`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/use-cases/msp-administrator/)
- **Capability status:** [`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md#supported)

## Design notes

**Commander mapping:** create uses `MSPAddCommand` (`msp-add`); updates `MSPUpdateCommand`; deletes `MSPRemoveCommand` (non-interactive flows must pass force semantics equivalent to skipping prompts - provider guards mandate `--allow-delete` for destructive ops). **Diff identity:** primary merge key is managed company **name** with case-insensitive Commander matching; internal stable id after create is `mc_enterprise_id`. **Harness JSON** differs from non-verbose CLI tables (especially `addons` shape); tests treat verbose harness lists as canonical for fingerprinted envelopes. **Risk:** deleting a managed company is licence/data destructive - treat `msp-remove` like any other high-impact delete: disposable tenants first, sanitized transcripts, and explicit operator acknowledgement. **Import:** MSP `keeper-manifest import`/marker adoption is narrower than apply - consult provider errors for `next_action` instead of assuming parity with PAM import.
