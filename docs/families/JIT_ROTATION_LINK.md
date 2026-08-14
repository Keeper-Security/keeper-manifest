# JIT release → rotation linkage - optional cross-manifest join

**Family schema:** `jit-access.v1` (extension) + `rotation-policy.v1` (unchanged)  
**Support classification:** base families per [`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md): `jit-access.v1` plan + apply via import `jit_settings` (**read-back not planned**); `rotation-policy.v1` apply via `PAMCreateRecordRotationCommand` (**deterministic readback not planned**). The `rotation_on_release` join adds preview-gated apply behavior documented below - not its own row in capability status.

## What this gives you

Declare that when a JIT policy’s access window ends, a specific rotation policy should fire - so credentials touched during elevated access are rotated on release. Validation enforces that the rotation manifest participates in the **same plan invocation** as the JIT manifest.

## When you'd reach for it

Reach for this when break-glass access must always be paired with a documented rotation schedule, and you want reviewers to see the linkage in plan JSON before any apply.

Hold apply expectations against status: unless `KEEPER_MANIFEST_PREVIEW=1` is set, apply surfaces **CONFLICT** rows for the linkage until the runtime hook is productized (see Design notes).

## Shape

```yaml
schema: jit-access.v1
version: "1"
name: acme-jit-with-rotation
manager: keeper-manifest

policies:
  - name: db-prod-emergency
    resources:
      - uid_ref: res.db-prod-mysql
        role: admin
    rotation_on_release:
      policy_ref: "rotation-policy.v1/acme-jit-rotation-policy"
      deferred_seconds: 0
```

```yaml
schema: rotation-policy.v1
version: "1"
name: acme-jit-rotation-policy
manager: keeper-manifest

policies:
  - name: db-prod-on-jit-release
    applies_to:
      - res.db-prod-mysql
    schedule:
      type: manual
```

## What's supported today

- [`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md) `jit-access.v1` bullet (plan + apply via `pam project import` `jit_settings`; **live read-back parity not planned**).
- [`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md) `rotation-policy.v1` bullet (apply via `PAMCreateRecordRotationCommand`; **deterministic readback not planned**).

Those two sentences are the authoritative support story for the underlying families. `rotation_on_release` cross-plan validation ships offline; Commander apply semantics for the join remain preview-class per implementation (Design notes), not duplicated in status text.

## What's still upstream

[`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md) **Not planned (upstream gap)** lists **`rotation-policy.v1` and `jit-access.v1` live readback / round-trip** absent a stable export surface - quote that when customers ask for proof loops.

Preview apply for `rotation_on_release` requires `KEEPER_MANIFEST_PREVIEW=1` to suppress CONFLICT rows until the Commander hook is confirmed - behavior codified in `jit_access_diff.py` / `preview.py`, not in the status markdown.

## How it combines

Examples live in [`examples/jit/jit-access-with-rotation-link.yaml`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/jit/jit-access-with-rotation-link.yaml) and [`examples/rotation/rotation-policy-for-jit.yaml`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/rotation/rotation-policy-for-jit.yaml).

## Try it

```
keeper-manifest validate examples/jit/jit-access-with-rotation-link.yaml \
  examples/rotation/rotation-policy-for-jit.yaml
KEEPER_MANIFEST_PREVIEW=1 keeper-manifest plan examples/jit/jit-access-with-rotation-link.yaml \
  examples/rotation/rotation-policy-for-jit.yaml --provider mock --json
```

## Where to go next

- **Persona walkthrough:** [`docs/use-cases/pam-administrator.md`](../use-cases/pam-administrator.md)
- **JIT + rotation examples:** [`examples/jit/`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/jit/) and [`examples/rotation/`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/rotation/)
- **Capability status:** [`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md#supported)

## Design notes

`validate_jit_rotation_cross_refs` in `keeper_manifest/core/rules.py` requires the referenced `rotation-policy.v1` manifest name in the same argv list; missing partners raise `SchemaError`. Plan emits **CONFLICT** `jit_rotation_on_release` when preview is off because the Commander trigger is not confirmed on Commander ≤ **18.0.0**. With `KEEPER_MANIFEST_PREVIEW=1`, CONFLICT suppression allows mock rehearsal (and future Commander apply when wired). Files: `jit-access.v1.schema.json`, `models_jit.py`, `jit_access_diff.py`, `preview.py`, `tests/test_jit_rotation_link.py`.
