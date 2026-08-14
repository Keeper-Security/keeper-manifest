# JIT settings on PAM resources - colocated `jit_settings` on import/extend

**Family schema:** `pam-environment.v1` (`pam_settings.options.jit_settings` on resources)  
**Support classification:** import/extend workaround, not full JIT lifecycle - see [`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md). JIT settings can ride `pam project import` / `pam project extend`; request/approve/revoke policy ownership and readback remain upstream gaps.

## What this gives you

Embed Just-In-Time configuration directly on machines, databases, directories, and other PAM resources that already participate in `pam-environment.v1`. Keeper Manifest renders supported `jit_settings` into the import/extend payload Commander expects. This is a workaround path, not full JIT policy lifecycle ownership.

## When you'd reach for it

Reach for colocated JIT when ops want one file for topology plus per-resource JIT options (ephemeral accounts, elevation metadata, directory links). Prefer standalone `jit-access.v1` policies when reviewers need separation of duties between base topology and access policy.

Keep ephemeral account types explicit (`linux`, `mac`, `windows`, `domain`) so import JSON matches Commander expectations - ambiguous combinations fail early in validation instead of at apply time.

## Shape

```yaml
schema: pam-environment.v1
version: "1"
name: acme-pam-with-jit

resources:
  - uid_ref: res.acme.bastion
    type: pamMachine
    title: "acme-bastion-01"
    pam_configuration_uid_ref: cfg.acme-prod
    shared_folder: resources
    host: 10.50.10.10
    pam_settings:
      options:
        connections: "on"
        jit_settings:
          create_ephemeral: true
          ephemeral_account_type: linux
```

## What's supported today

[`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md) describes JIT as workflow/workaround coverage until Vendor PAM lifecycle APIs land. Colocated `jit_settings:` uses the import/extend path for supported shapes; it is not a blanket supported claim for `jit-access.v1`.

[`KEEPER_MANIFEST_CAPABILITY_MATRIX.md`](../capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md) `pam-environment.v1` row shows full **`apply(commander)` yes** for the family overall, while `jit-access.v1` remains **partial** for the standalone policy family.

## What's still upstream

Full JIT request/approve/revoke lifecycle and live readback remain upstream gaps. `rotation_on_release` stays preview metadata until Commander exposes the Vendor PAM lifecycle hook.

## How it combines

- Works with `rotation-policy.v1` for credential lifecycle on the same `uid_ref` handles (see pam-administrator examples folder).
- Complements `jit-access.v1` when policy metadata must live outside the main topology file.
- Anchors to gateways/configs exactly like [`acme-pam-baseline.yaml`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/use-cases/pam-administrator/acme-pam-baseline.yaml).

## Try it

```
keeper-manifest validate examples/use-cases/pam-administrator/acme-pam-baseline.yaml
keeper-manifest --provider mock plan examples/use-cases/pam-administrator/acme-pam-baseline.yaml --json
keeper-manifest --provider mock apply examples/use-cases/pam-administrator/acme-pam-baseline.yaml --dry-run
```

## Where to go next

- **Persona walkthrough:** [`docs/use-cases/pam-administrator.md`](../use-cases/pam-administrator.md)
- **Example folder:** [`examples/use-cases/pam-administrator/`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/use-cases/pam-administrator/)
- **Capability status:** [`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md#jit-workarounds)

## Design notes

Commander **18.0.0** registers `pam project import` and `pam project extend` with the writers that persist JIT blocks. Keeper Manifest maps `pam_directory_uid_ref` to Commander’s expected directory title key. There is still no standalone `pam jit edit` writer in the pinned matrix - post-import JIT-only edits are out of scope until Commander adds one. Remote-browser JIT remains rejected by semantic rules where documented in code/tests.

Because read-back is explicitly **not planned** in [`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md), idle `plan` after manual console edits shows noisy drift. Treat JIT blocks as forward-looking intent and reconcile through re-import exports when disputes arise.

Log snapshots should include both manifest and export SHA256 when filing incidents - otherwise reviewers cannot tell whether drift came from YAML edits or console divergence.

For approvals-heavy policies, attach change ticket IDs in manifest comments (where allowed) so auditors can correlate JIT metadata with ServiceNow/Jira without scraping plan JSON.

Pair every colocated JIT block with monitoring that proves ephemeral teardown occurs - declarative YAML cannot replace session telemetry reviews.

If ephemeral accounts ever leak into CMDB, fix the importer - not the manifest - so infrastructure truth stays consistent with PAM.
