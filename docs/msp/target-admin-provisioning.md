# MSP Target-Admin Provisioning Runbook

Public operator runbook for `msp-target-admin-bootstrap.v1`.

Design rationale and Commander edge cases live in
`target-admin-design.md`. Capability status lives in
[`../capabilities/CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md).

## Status

**Supported (Commander-backed), create-once.** The family provisions active
enterprise admins inside a child Managed Company (MC), writes a stash record for
the generated credentials, and re-plans cleanly when the bootstrap already
exists. It does not update existing admins.

## When to use this

Use this runbook when:

- An MSP-level manifest needs a delegated admin inside a child MC.
- Later manifests should run as that child-MC admin, not through MSP context.
- You want repeatable bootstrap without an email invite-accept loop.

Do not use this family for mutable admin lifecycle management. For existing
admins, use the remediation pattern in
`target-admin-design.md`.

## Prerequisites

- Keeper Commander installed through the Keeper Manifest environment; see `pyproject.toml` for the pinned dependency.
- MSP admin credentials for `--provider commander`.
- A child MC that the MSP admin can see by `target_mc` name or enterprise id.
- A manifest using `schema: msp-target-admin-bootstrap.v1`.
- A non-production first run, or a reviewed production change window.

Before any live write, run:

```bash
keeper-manifest doctor
keeper-manifest --provider commander validate msp-target-admin-bootstrap.yaml --online
keeper-manifest --provider commander plan msp-target-admin-bootstrap.yaml --json
```

## Minimal Manifest

```yaml
schema: msp-target-admin-bootstrap.v1
metadata:
  namespace: example
  name: target-admin-bootstrap
target_mc: example-managed-company
admin_bootstraps:
  - uid_ref: mc-admin
    email: admin@example.com
    name: "Example Managed Company Admin"
    enrol_totp: true
    totp_issuer: "Example MSP"
```

`target_mc` may be the MC enterprise id, exact MC name, or the documented `msp`
literal where that envelope is intended. `admin_bootstraps[].uid_ref` is the
manifest-owned stable id.

## Apply Steps

1. Validate the manifest:

   ```bash
   keeper-manifest --provider commander validate msp-target-admin-bootstrap.yaml --online
   ```

2. Review the plan. A new admin should show as `create`; an already-provisioned
   admin should show as `noop`.

   ```bash
   keeper-manifest --provider commander plan msp-target-admin-bootstrap.yaml --json
   ```

3. Apply only after the plan matches the reviewed intent:

   ```bash
   keeper-manifest --provider commander plan --json --out plan.json msp-target-admin-bootstrap.yaml
   keeper-manifest --provider commander apply --plan plan.json --expected-plan-sha256 <plan_sha256> --auto-approve msp-target-admin-bootstrap.yaml
   ```

4. Capture the apply output. The result includes the stash record UID
   (`stashed_record_uid`) for each created admin.

5. Re-plan to verify idempotency:

   ```bash
   keeper-manifest --provider commander plan msp-target-admin-bootstrap.yaml --json
   ```

   Expected clean result: no actionable creates or updates for the same
   `admin_bootstraps[]` rows.

## TOTP And Stash Record

`enrol_totp` defaults to `true`. When enabled, Keeper Manifest generates a
fresh base32 TOTP seed and writes an `otpauth://` URI to the stash record.

Each successful create writes these typed fields to the stash record:

```text
login         = <new-admin email>
password      = <server-generated master password>
oneTimeCode   = otpauth://totp/<issuer>:<email>?secret=<base32>&issuer=<issuer>
```

This is the same record shape expected by
`keeper_manifest.auth.KsmLoginHelper`. Downstream automation can point
`KEEPER_MANIFEST_KSM_CREDS_RECORD_UID` at the stash record after the operator
has reviewed access and delivery controls.

## Verification

Use one or more of these checks after apply:

- Re-run `plan` and confirm the admin rows are `noop`.
- Confirm the stash record exists and contains `login`, `password`, and
  `oneTimeCode` typed fields.
- Authenticate as the target admin through the approved KSM or Commander config
  path for that child MC.
- Run a read-only child-MC command such as `keeper-manifest doctor` or a
  read-only `plan` with that target-admin credential path.

## Troubleshooting

| Symptom | Likely cause | Next action |
|---|---|---|
| `target_mc` not found | Name/id does not match a visible child MC | Run an MSP inventory command, then update `target_mc` to the exact name or enterprise id. |
| Plan shows `conflict` for an existing user | Bootstrap is create-once; the existing user is not owned by this manifest row | Use a new admin identity or follow the remediation pattern in the design note. |
| Stash record missing `oneTimeCode` | Existing bootstrap pre-dates TOTP-at-creation or `enrol_totp: false` was used | Remediate the stash record directly; do not expect an UPDATE plan. |
| First login asks for device approval | Target-admin credential path was not created through the supported bootstrap flow, or the config lost its device binding | Re-run with a fresh create-only admin or follow the subprocess verification pattern in the design note. |
| Re-plan emits a create after successful apply | Live readback could not match the manifest-owned row | Check `uid_ref`, target MC identity, and ownership markers; do not re-apply blindly until the mismatch is understood. |

## Example

See [`examples/06-msp-target-admin-bootstrap/`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/06-msp-target-admin-bootstrap/)
for a worked example and
[`examples/use-cases/msp-administrator/acme-msp-admin-bootstrap.yaml`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/use-cases/msp-administrator/acme-msp-admin-bootstrap.yaml)
for a minimal persona manifest.
