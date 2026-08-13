# MSP Target-Admin Provisioning Design

Design rationale for `msp-target-admin-bootstrap.v1`.

Operator steps live in
[`target-admin-provisioning.md`](target-admin-provisioning.md). Capability
status lives in
[`../capabilities/CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md).

## Why This Exists

Some MSP workflows need a child Managed Company (MC) admin before later
manifests can run in that child tenant's own admin context. A normal email
invite flow is not automation-friendly, and an MSP admin session is not the same
auth context as a target-MC admin session.

Keeper Manifest uses a create-once bootstrap family for this boundary:

- The MSP admin creates the target admin.
- The provider promotes that user to the target MC admin role.
- The provider writes a credential stash record.
- Later automation authenticates as the target admin through the approved
  credential path.

## Why The Simpler Approaches Fail

| Approach | Why it fails |
|---|---|
| `DeviceApproveCommand` admin queue | Commander's `devices_request_for_admin_approval` queue stays empty for password-created users in MSP-provisioned MCs. Some tenants return `invalid_path_or_method` from the `device-management` endpoint. |
| In-process `AutoUI(LoginUi)` smoke login | The process carries stale MSP session state and can hit the device-approval gate even when credentials are captured. |
| Email invite flow | Requires a human to click an email link and is not a deterministic automation path. |

## Working Pattern

The supported sequence is **bind + promote + subprocess**.

### 1. Bind

`CreateEnterpriseUserCommand` sets `encryptedDeviceToken` from the current
Commander session:

```python
user_rq.encryptedDeviceToken = LoginV3API.get_device_id(params)
```

The target admin is therefore bound at creation time to the MSP admin session's
device material. The target-admin Commander config must carry the captured
`device_token` and `private_key` at top level:

```json
{
  "user": "<new-admin-email>",
  "password": "<generated-master-password>",
  "server": "<keeper-server>",
  "device_token": "<captured-device-token>",
  "private_key": "<captured-device-private-key>"
}
```

### 2. Promote

After `CreateEnterpriseUserCommand`, the same MSP session promotes the new user
to the target MC admin role:

```python
from keepercommander.commands.enterprise import EnterpriseRoleCommand

EnterpriseRoleCommand().execute(
    msp_params,
    role=admin_role_id,
    add_user=[new_email],
    add_admin=[target_node_id],
)
```

Without this promotion, the new user can exist but still fail first login
because it has no managed-node admin scope.

### 3. Verify In A Subprocess

The first-login proof must run in a true separate Commander process:

```python
import subprocess
import sys

result = subprocess.run(
    [
        sys.executable,
        "-m",
        "keepercommander",
        "--config",
        str(target_admin_config_path),
        "--batch-mode",
        "whoami",
    ],
    capture_output=True,
    text=True,
    timeout=60,
)
assert result.returncode == 0
assert "Device Approval Required" not in result.stdout + result.stderr
```

A fresh Python process loads the new config from disk and does not inherit the
MSP session's stale auth state.

## TOTP Boundary

As of 2026-05-15, `msp-target-admin-bootstrap.v1` enrols TOTP by default for
each created admin/user:

| Key | Type | Default | Meaning |
|---|---|---|---|
| `enrol_totp` | bool | `true` | Generate a fresh base32 TOTP seed and write an `otpauth://` URI to the stash record's `oneTimeCode` typed field. |
| `totp_issuer` | string | `"Keeper Manifest"` | Issuer label shown in authenticator apps. |

Commander does not expose an admin-on-behalf TOTP enrolment API today. The only
known TOTP path is `authentication/2fa_add`, which requires the current user to
validate a six-digit code. The provider therefore stashes the seed and reports
server-side enrolment honestly:

- `details.totp_enrolled_server_side` is `False`.
- `details.totp_enrolment_required` is `True` when `enrol_totp=True`.
- `details.totp_requested` mirrors the manifest's `enrol_totp` value.

## Why Bootstrap-Only

The diff engine for this family intentionally emits only `CREATE`, `NOOP`, or
`CONFLICT`. It never emits `UPDATE`.

The reason is ownership clarity. This family provisions a target-tenant admin
once so another auth context can take over. Mutable admin lifecycle work
belongs to the target tenant's normal enterprise manifests, not to the MSP
bootstrap row. Folding password or TOTP rotation into this family would blur the
create-once boundary and increase the chance of cross-context credential
surprises.

## Remediation Pattern

If a user already exists, or a stash record is missing `oneTimeCode`, do not
expect `msp-target-admin-bootstrap.v1` to fix it with an UPDATE plan.

Use a one-shot remediation script with these properties:

- Authenticate through the approved KSM bus or Commander config path.
- Locate the stash record by UID from the reviewed apply outcome.
- Check idempotently before writing.
- Write only the missing typed field.
- Emit evidence of the before/after state with secrets redacted.

Re-runs should be NOOP when the field is already populated.

## Reference Implementation

The example harness in
[`examples/05-msp-target-admin-bootstrap/`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/05-msp-target-admin-bootstrap/)
shows the bind + promote + subprocess shape. Production workflows should prefer
the manifest family and use the harness only as an implementation reference.
