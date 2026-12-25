# JIT policies (`jit-access.v1`) - governance layer on PAM `jit_settings`

**Family schema:** `jit-access.v1`  
**Support classification:** Supported for import-rendered settings only - see [`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md). `jit-access.v1` validates and plans, and limited `jit_settings` rendering exists through PAM import/extend paths, but full declarative JIT lifecycle ownership waits for Vendor PAM APIs.
**Recheck trigger:** Vendor PAM exposes JIT and cloud-JIT policy create/update/delete/readback, including request/approve/revoke state and release hooks.

## What this gives you

Declare high-level JIT policies: targeted `uid_ref` rows, approval modes, session windows, and auditing flags. Applicable settings can synthesize into Commander `jit_settings` JSON on PAM import/extend paths, but request/approve/revoke policy ownership is not a supported Commander lifecycle yet.

Policies can stay small and focused - ideal for break-glass rotation - while machines remain in a shared baseline file reviewers already trust.

## When you'd reach for it

Reach for this when operators already run `pam-environment.v1` baselines and need separate PR-owned policy files for break-glass SSH, database jump access, or other resource-level JIT - without copy/pasting raw import blobs.

Pair with **rotation-policy** manifests when you rehearse credential hygiene around the same resources.

## Shape

```yaml
schema: jit-access.v1
version: "1"
name: acme-bastion-jit
manager: keeper-manifest

policies:
  - name: acme-ssh-jit
    resources:
      - uid_ref: res.acme.bastion
        role: admin
        justification_required: true
    window:
      duration_minutes: 45
      max_extensions: 0
    approval:
      mode: single
      approvers:
        - "alice@acme.com"
    audit_log: true
    auto_revoke: true
```

## What's supported today

[`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md) lists `jit-access.v1` as Supported for import-rendered `jit_settings`, and `cloud-jit.v1` as Preview. [`KEEPER_MANIFEST_CAPABILITY_MATRIX.md`](../capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md) shows **`apply(commander)` partial** for `jit-access.v1`: import-rendered `jit_settings` are available, while declarative policy lifecycle, `rotation_on_release`, and readback remain blocked.

## What's still upstream

Full Vendor PAM policy lifecycle, live readback, and round-trip parity remain upstream gaps. Recheck when Vendor PAM exposes JIT and cloud-JIT policy create/update/delete/readback, including request/approve/revoke state and release hooks. Use workflow-gated temporary access plus explicit rotation as the supported operational workaround.

## How it combines

- `res.acme.bastion` references rows in [`examples/use-cases/pam-administrator/acme-pam-baseline.yaml`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/use-cases/pam-administrator/acme-pam-baseline.yaml).
- Optional pairing with `rotation-policy.v1` in [`acme-rotation-policy.yaml`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/use-cases/pam-administrator/acme-rotation-policy.yaml).
- `rotation_on_release` is a preview field. See [`jit-access-with-rotation-link.yaml`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/jit/jit-access-with-rotation-link.yaml).

## Try it

```
keeper-manifest validate examples/use-cases/pam-administrator/acme-jit-access.yaml
keeper-manifest --provider mock plan examples/use-cases/pam-administrator/acme-jit-access.yaml --json
keeper-manifest --provider mock apply examples/use-cases/pam-administrator/acme-jit-access.yaml --dry-run
```

## Where to go next

- **Persona walkthrough:** [`docs/use-cases/pam-administrator.md`](../use-cases/pam-administrator.md)
- **Example folder:** [`examples/use-cases/pam-administrator/`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/use-cases/pam-administrator/)
- **Capability status:** [`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md#jit-workarounds)

## Design notes

Import JSON nests `jit_settings` under each resource's `pam_settings.options`. `pam_directory_uid_ref` maps to Commander's `pam_directory_record` title form during import rendering. Remote-browser JIT remains semantically rejected where the schema/rules say so - do not assume the machine JIT matrix applies unchanged. Higher-level policy metadata (approvals, windows) participates in plan/review even when not all fields have 1:1 import keys; keep manifests honest about Commander coverage.

When mixing mock and Commander providers in CI, assert exit-code semantics from [`VALIDATION_STAGES.md`](../reference/VALIDATION_STAGES.md) - JIT manifests frequently exit **2** on `plan` when changes exist, which is informational instead of a schema failure.

Attach approver identities (`alice@acme.com`) consistently with enterprise directory case rules - case drift in approval metadata fouls audit exports even when YAML validates.

Document escalation when approvers are unavailable - some orgs encode fallback approvers in linked ticketing templates instead of manifest lists.

Tie `window.max_extensions` decisions to SOC staffing - automatic extensions without responders create false safety.
