# MSP Target-Admin Provisioning

When a Keeper Manifest MSP workflow needs to provision an admin user on a child Managed
Company (MC) - for example, to enable subsequent automated migration or
declarative apply against that MC - the only known-working sequence is the
**bind + promote + subprocess** pattern.

This document explains the pattern, when to use it, and how to invoke it
from a Keeper Manifest manifest workflow.

## When you need this

- You're running an MSP-level Keeper Manifest manifest (`keeper-manifest apply msp.yaml`) that
  references operations against a child MC
- You want those child-MC operations to run as a **target-MC admin** (not
  via MSP context, which has different scoping)
- You don't want a human operator to click "Approve Device" in a browser
  every time a new admin is provisioned

## Why a simpler approach won't work

Three approaches that LOOK like they should work, but don't:

| Approach | Why it fails |
|---|---|
| `DeviceApproveCommand` (admin queue) | Commander's `devices_request_for_admin_approval` queue stays empty for password-created users in MSP-provisioned MCs. The `device-management` endpoint returns `invalid_path_or_method` in many tenants. |
| In-process `AutoUI(LoginUi)` smoke-login | Carries stale MSP session state; hits the device-approval gate even with all credentials captured. |
| Email invite flow | Requires human clicking a link in email - not automatable. |

## The working pattern

Three parts; all required, in sequence:

### Part 1 - Bind

`CreateEnterpriseUserCommand` (Commander
`keepercommander/commands/enterprise_create_user.py:116`) sets:

```python
user_rq.encryptedDeviceToken = LoginV3API.get_device_id(params)
```

The new user is bound at provision time to the MSP admin's
`encryptedDeviceToken`. Capture `params.device_token`
(base64-url-encoded string per `loginv3.py:850-885`) AND
`params.device_private_key` from the MSP session **before** invoking
`CreateEnterpriseUserCommand`. Emit both at the **top level** of the
target-admin Commander config JSON:

```json
{
  "user": "<new-admin-email>",
  "password": "<captured-master-password>",
  "server": "<msp-server>",
  "device_token": "<MSP session params.device_token VERBATIM>",
  "private_key": "<MSP session params.device_private_key VERBATIM>"
}
```

### Part 2 - Promote

After `CreateEnterpriseUserCommand`, in the same MSP session:

```python
from keepercommander.commands.enterprise import EnterpriseRoleCommand

EnterpriseRoleCommand().execute(
    msp_params,
    role=admin_role_id,
    add_user=[new_email],
    add_admin=[target_node_id],
)
```

(Defined at `keepercommander/commands/enterprise.py:58` and `:202`.)
Without this promotion, the new user has no managed-node access and
first-login fails on a non-device-related auth gate.

### Part 3 - Subprocess auth

Validate first login via a **true separate Commander process**, NOT
in-process AutoUI:

```python
import sys, subprocess

result = subprocess.run(
    [sys.executable, "-m", "keepercommander",
     "--config", str(target_admin_config_path),
     "--batch-mode", "whoami"],
    capture_output=True, text=True, timeout=60,
)
assert result.returncode == 0
assert "Device Approval Required" not in result.stdout + result.stderr
```

A fresh Python process loading the new config from disk does not
inherit the MSP session's stale auth state and skips the device-approval
gate.

## TOTP at creation

As of 2026-05-15 the `msp-target-admin-bootstrap.v1` provider enrols TOTP **by default** for every admin/user it creates. Two new optional keys on each `admin_bootstraps[]` row drive the wire:

| Key | Type | Default | Meaning |
|---|---|---|---|
| `enrol_totp` | bool | `true` | When true, generate a fresh base32 TOTP secret via `pyotp.random_base32()` and write an `otpauth://` URI into the stash record's `oneTimeCode` typed field. Opt out per row by setting `false`. |
| `totp_issuer` | string | `"Keeper Manifest"` | OTP issuer label shown in authenticator apps (Google Authenticator, Authy, 1Password, Keeper). Override for tenant-specific branding. |

`enrol_totp` defaults to `true`, so existing manifests that don't mention the field get TOTP enrolment automatically on the next CREATE — no manifest edit required.

### Stash record contract

After a successful CREATE the stash record (`stashed_record_uid` in the apply outcome) carries **three** typed fields:

```
login         = <new-admin email>
password      = <server-generated master password>
oneTimeCode   = otpauth://totp/<issuer>:<email>?secret=<base32>&issuer=<issuer>
```

This is the exact shape `keeper_manifest.auth.KsmLoginHelper` expects, so any downstream automation that authenticates as the bootstrapped admin works end-to-end via the KSM bus — no extra wiring needed beyond a `KEEPER_MANIFEST_KSM_CREDS_RECORD_UID` pointing at the stash record.

### Commander API gap

Commander does not expose an admin-on-behalf TOTP enrolment API today (verified 2026-05-15 against `keepercommander` 18.x): the only TOTP path is `authentication/2fa_add`, which requires the *current user* to validate a six-digit code. The provider's `_try_enrol_totp_admin_on_behalf` method carries an empty probe list and falls back to the seed-stash branch. When/if Commander ships an admin-set endpoint, the single probe-list point is where the wire lands.

Consequences today:

* `details.totp_enrolled_server_side` is **always `False`**.
* `details.totp_enrolment_required` is **always `True`** when `enrol_totp=True` — the user must enrol the seed at first login (or the operator delivers it via Keeper One-Time Share).
* `details.totp_requested` reflects the manifest intent (mirror of `enrol_totp`).

### Remediating users created before this patch

The diff engine for this family stays bootstrap-only (`CREATE`/`NOOP`/`CONFLICT`) — never `UPDATE`. A user that already exists on the tenant but lacks `oneTimeCode` on the stash record is **not** detected as an `UPDATE` — instead, run a one-shot remediation script that locates the stash record by UID and writes the field directly. See [ADR 0001](../../.internal/adr/0001-bootstrap-only-diff-engine.md) for the design rationale (why no `UPDATE`, and the conditions under which we'd revisit the decision), and `.internal/craig-review/scripts/remediate_demoview_totp.py` for the canonical one-shot remediation pattern (KSM bus auth, idempotency check before write, evidence emission). Re-runs are idempotent (NOOP when the field is already populated).

## Reference implementation

The pattern itself is documented in this file. A future Keeper-side migration tooling release may expose this as a helper API. Until then, Keeper Manifest MSP workflows that need this should either:

1. Shell out to the harness (if available locally)
2. Inline the three steps in a Keeper Manifest pre-apply hook (`pre_apply.py` in the
   manifest's working dir)
3. Wait for the helper to land in `keeper-tenant-migrate` (recommended
   for production)

See `examples/05-msp-target-admin-bootstrap/` for a worked example.
