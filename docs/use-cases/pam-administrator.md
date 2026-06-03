# PAM Administrator — gateways, fleets, JIT, and rotation from code

**Who this is for:** Platform engineers and Keeper PAM admins who live in Keeper Commander and the Keeper Web Vault. They coordinate gateways (`gw.prod`), configurations (`cfg.prod`), production databases (`res.db-prod-mysql`), directories, RBI sessions, JIT windows, and rotation hooks across teams that already consume Keeper Password Manager alongside Keeper PAM.

## Current operating surface

`pam-environment.v1`, `rotation-policy.v1`, and `jit-access.v1` are Commander-backed applies in the pinned matrix. Treat **rotation** and **JIT** declarative payloads as authoritative for writes (`PAMCreateRecordRotationCommand` and `pam project import` / `extend`). **Deterministic Commander readback for rotation blocks** and **stable JIT JSON round-trip** remain **upstream-gap** items called out in [`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md). `keeper-workflow.v1` and `keeper-saas-rotation.v1` are supported PAM adjuncts. `slack-approval-gate.v1` validates and planners exercise **mock / offline** workflows; **`apply` with Keeper Commander remains upstream-gap** per the capability matrix, so use it as intent and policy scaffolding until the conversational hook ships.

Inline `rotation_settings` blocks colocated beneath individual resources mirror preview gating referenced in Capability Status (`KEEPER_MANIFEST_PREVIEW`). Keep manifests on GA paths (`pam_configurations.scripts`, nested `pamUser` plugins) unless your operator runbook deliberately opts into preview ergonomics documented in Capability Status.

## Snapshot your existing tenant

Copy [`examples/use-cases/pam-administrator/acme-pam-baseline.yaml`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/use-cases/pam-administrator/acme-pam-baseline.yaml) together with [`acme-jit-access.yaml`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/use-cases/pam-administrator/acme-jit-access.yaml) and [`acme-rotation-policy.yaml`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/use-cases/pam-administrator/acme-rotation-policy.yaml) when you want an offline-ready **ACME** slice (generic `acme.com` handles) before substituting your gateway and host fields.

`keeper-manifest discover` reads **already-exported** Commander-shaped PAM project JSON. It never opens a Commander session (`--provider commander` is intentionally rejected).

1. Materialise Commander-shaped PAM JSON for your project (`pam-project.json`). When native Commander export is unavailable, the Keeper Manifest toolchain relies on synthesized `ls` + `get` snapshots (see [`COMMANDER_COVERAGE.md`](../capabilities/COMMANDER_COVERAGE.md)).

```
keeper-manifest export pam-project.json -o current-pam.yaml
keeper-manifest discover --input pam-project.json -o stubs-unmanaged.yaml
```

`export` emits a typed `pam-environment.v1` document for tightening and Git review. `discover` keeps only unmanaged rows (markers absent) while labeling them `manager: discovered` ahead of adoption.

Use `keeper-manifest import` once you deliberately claim ownership markers after review:

```
keeper-manifest import current-pam.yaml --dry-run
```

When comparing **two** artefacts (exported whole project vs unmanaged-only skeleton), stash them on separate branches so CI gates `keeper-manifest validate`/`plan` parity before merges land on `main`.

## A first apply

Assume you copied [`examples/templates/minimal-lab.yaml`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/templates/minimal-lab.yaml) patterns and renamed gateways to production handles.

```
keeper-manifest validate pam-prod-edited.yaml
keeper-manifest --provider commander plan pam-prod-edited.yaml --json
keeper-manifest --provider commander apply pam-prod-edited.yaml --dry-run
keeper-manifest --provider commander apply pam-prod-edited.yaml --auto-approve
```

Plan exit code `2` means “planned changes”; `0` is idempotent reconciliation. Interpreter errors or capability skips surface exit `5`.

## Combining families

**PAM + SaaS credential rotation.** Keep machines and databases in `pam-environment.v1` and attach SaaS rotation payloads on nested `pamUser` entries under each resource (`saas_plugins` feeds `pam saas config / set / update` per matrix notes).

```
resources:
  - uid_ref: res.db-prod-mysql
    type: pamMachine
    title: prod-mysql-01
    users:
      - type: pamUser
        uid_ref: pamuser.ci.deploy
        title: ci-deploy
        saas_plugins:
          - plugin_name: github_pat
            config:
              scopes: repo
```

**PAM workflows + JIT.** Declare `workflow_settings:` next to JIT JSON so approvals land on the Commander workflow writer while JIT windows stay nested under `pam_settings`.

**Slack approvals (intent only).** If you mirror production policy in Git, stash `slack-approval-gate.v1` adjacent to manifests for validation + mock rehearsals until Commander ships a conversational hook.

See also [`examples/templates/database-rotation.yaml`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/templates/database-rotation.yaml) for scripted rotation choreography. Pair that template with JIT-specific samples under [`examples/jit/`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/jit/) when you rehearse JIT JSON without promising read-back fidelity yet.

Operational hygiene:

- Normalize gateway references with `gw.prod`-style handles even if Commander exports fuzzy titles (`examples/templates/minimal-lab.yaml` illustrates `mode: reference_existing`).
- Re-run discovery after adoption batches so orphaned `manager: discovered` rows disappear naturally.
- Keep Commander pinned to `18.0.x` consistent with Capability Status narratives to avoid drifting argv expectations.

## Where to go next

- [`../families/JIT_ACCESS.md`](../families/JIT_ACCESS.md)
- [`../families/ROTATION_POLICY.md`](../families/ROTATION_POLICY.md)
- [`../families/RBI_READBACK_DESIGN.md`](../families/RBI_READBACK_DESIGN.md)
- [`../capabilities/COMMANDER.md`](../capabilities/COMMANDER.md)
- [`../security/threat-model.md`](../security/threat-model.md)

## Verification status

Transcripts: [`examples/use-cases/pam-administrator/evidence/`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/use-cases/pam-administrator/evidence/) (`validate.txt`, `plan.json`, `apply-dry-run.txt`, plus per-manifest splits).
