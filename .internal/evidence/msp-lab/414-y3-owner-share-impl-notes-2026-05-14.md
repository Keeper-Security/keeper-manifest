# Y₃.3 — KSM App Owner Share — Implementation Notes

**Date**: 2026-05-14  
**Branch**: `chore/initial-drop`  
**Commit range**: Y₃.2 (895938d) → Y₃.3

---

## What `share_app` does

`KSMCommand.share_app(params, app_name_or_uid, email, is_admin, unshare)` is a Commander
in-process API that grants a Keeper user (identified by email) delegated access to a KSM
application. Parameters:

| Param | Type | Meaning |
|---|---|---|
| `params` | KeeperParams | Active session |
| `app_name_or_uid` | str | KSM app UID or name |
| `email` | str | Keeper account email to share to |
| `is_admin` | bool | Grant admin (True) or read-only (False) access |
| `unshare` | bool | If True, revoke the share instead of granting |

`is_admin=False, unshare=False` is the "delegated read access" grant used here — correct
for post-create ownership proxy where the declared owner gets access without MSP-admin
privileges.

---

## What cross-manifest resolution would need

`KsmApp.owner_user_uid_ref` holds a symbolic ref string like
`msp-target-admin-bootstrap:admin_bootstraps:corp-power-user`. To resolve it to an email:

1. The provider would need access to a sibling admin-bootstrap manifest (different family:
   `keeper-enterprise.v1` or `keeper-admin-bootstrap.v1`).
2. Look up the `admin_bootstraps[uid_ref=corp-power-user].email` field there.
3. Pass the resolved email to `share_app`.

This is a cross-manifest join that the provider layer does not currently support. The
current implementation uses a best-effort heuristic: if `owner_user_uid_ref` itself
contains `@`, it is treated as a bare email and passed directly. Otherwise, the call is
gracefully skipped with `status="skipped"` and a descriptive message.

---

## Gap-D closure status after Y₃.3

| Layer | Status |
|---|---|
| **Schema** (`ksm.v1.schema.json`) | CLOSED in Y₃.2 — `owner_user_uid_ref` accepted |
| **Model** (`KsmApp`) | CLOSED in Y₃.2 — field typed `str \| None` |
| **Provider wire** (`_apply_ksm_app_owner_share`) | PARTIAL-LIVE in Y₃.3 — `share_app` call wired; cross-manifest UID resolution pending |

Gap-D is considered **partial-live**: the wire exists and fires for email-shaped refs.
Full closure requires cross-manifest resolution (future task).

---

## Files changed in Y₃.3

- `keeper_manifest/providers/_commander_mixins/ksm.py` — post-create hook in
  `apply_ksm_plan`; new `_apply_ksm_app_owner_share` method
- `tests/test_keeper_ksm_owner_share_wire.py` — 6 TDD tests (all GREEN)
