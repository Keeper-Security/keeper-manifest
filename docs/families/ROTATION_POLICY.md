# Rotation policy - scheduled credential rotation beside PAM topology

**Family schema:** `rotation-policy.v1`  
**Support classification:** fully supported for Commander `apply` with readback called out as not planned - see [`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md) (`rotation-policy.v1`: apply via `PAMCreateRecordRotationCommand`; **deterministic Commander readback for rotation blocks remains not planned (upstream gap)**).

## What this gives you

Declare rotation cadence, maintenance windows, notifications, and resource `uid_ref` targets independently from the main `pam-environment.v1` file. One policy can cover many resources; reviewers get rotation-only diffs.

## When you'd reach for it

Reach for this when credential lifecycle owners differ from PAM topology owners, or when you need cron-style maintenance schedules (`acme-bastion-rotation` pattern) without editing the gateway manifest.

Consider timezone and maintenance blackout communication early - rotation windows often cross regional boundaries, and notification blocks in YAML name concrete mailing lists (`pam-ops@acme.com`) instead of aliases that bypass on-call.

## Shape

```yaml
schema: rotation-policy.v1
version: "1"
name: acme-bastion-rotation
manager: keeper-manifest

policies:
  - name: acme-linux-bastion-rotation
    applies_to:
      - res.acme.bastion
    schedule:
      type: cron
      cron: "0 4 * * *"
      window_start: "03:00"
      window_end: "05:00"
    notification:
      mode: email
      target: "pam-ops@acme.com"
      on_success: true
      on_failure: true
```

## What's supported today

[`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md) **Supported** section bullet for `rotation-policy.v1` matches [`KEEPER_MANIFEST_CAPABILITY_MATRIX.md`](../capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md) **`apply(commander)` yes**.

## What's still upstream

[`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md) repeats under **Not planned (upstream gap)** that **`rotation-policy.v1` ... live readback / round-trip** from Commander JSON lacks a stable export - use that line verbatim when customers ask for idle replan proof on rotation blocks alone.

## How it combines

- [`examples/use-cases/pam-administrator/acme-rotation-policy.yaml`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/use-cases/pam-administrator/acme-rotation-policy.yaml) references `res.acme.bastion` from [`acme-pam-baseline.yaml`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/use-cases/pam-administrator/acme-pam-baseline.yaml).
- Optional link to JIT: see [`jit-access-with-rotation-link.yaml`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/jit/jit-access-with-rotation-link.yaml).

## Try it

```
keeper-manifest validate examples/use-cases/pam-administrator/acme-rotation-policy.yaml
keeper-manifest --provider mock plan examples/use-cases/pam-administrator/acme-rotation-policy.yaml --json
keeper-manifest --provider mock apply examples/use-cases/pam-administrator/acme-rotation-policy.yaml --dry-run
```

## Where to go next

- **Persona walkthrough:** [`docs/use-cases/pam-administrator.md`](../use-cases/pam-administrator.md)
- **Example folder:** [`examples/use-cases/pam-administrator/`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/use-cases/pam-administrator/)
- **Capability status:** [`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md#supported)

## Design notes

Schedule types (`interval`, `cron`, `on_use`, `manual`) must match schema enums; notifications vary by provider capability - keep mock rehearsal expectations separate from Commander proofs. Legacy memo language called the family preview-gated; `CAPABILITY_STATUS.md` now lists Commander `apply` as supported - treat status as overriding older heading text when they disagree.

Pausing on failure (`pause_on_failure`) changes operational runbooks - document who clears pauses and how idle replan interprets frozen schedules until readback exists.

Emit notification smoke tests in lower environments first: SES or Slack failures should not silently drop rotation evidence while manifests still claim success.

For cron schedules, document daylight-saving behavior per region - rotation planners interpret cron in UTC unless manifests specify otherwise; mismatch here is a common sev-2 source.

Keep `applies_to` lists sorted alphabetically by `uid_ref` - large unsorted lists create noisy diffs that hide real changes during review.

Document who receives pager alerts for failed automation rotations - `notification.target` should align with on-call bridges, not dormant mailing lists.

For manual schedules, require operators to log completion in the same system that triggered the rotation - otherwise compliance cannot reconstruct who acted.
