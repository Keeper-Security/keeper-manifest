# Share-folder expiration — implemented

## Status

**Implemented** (CMP-107). Manifest field is `expires_at` (ISO-8601 UTC) on
`share_records[]`, `share_folders[]` grantee rows, and shared-folder record
member rows — aligned with the existing `keeper-vault-sharing.v1` schema.

## Manifest field

| Field | Type | Semantics |
|-------|------|-----------|
| `expires_at` | ISO-8601 datetime (UTC) | When the share or ACL grant expires |

Optional proposal fields `user_id` and `path` were **not** added; per-user
scope is already expressed by grantee identity (`user_email` / `team_uid_ref`)
and record member rows use `record_uid_ref`.

## Apply (Commander)

- `share-record --expire-at` — record-level user shares (existing; unchanged).
- `share-folder --expire-at` — grantee ACL rows (`kind: grantee`) and record
  member rows (`kind: record`) within a shared folder.

## Discover readback

When `KEEPER_MANIFEST_SHARING_DISCOVER_ACL=1`, synthesized `sharing_share_folder`
grantee rows lift Commander `users[].expiration` (epoch ms) into manifest
`expires_at` (normalized ISO UTC).

## Diff

`sharing_diff.py` compares `expires_at` with normalization so Commander epoch-ms
readback and manifest ISO strings do not false-positive as drift.

## Out of scope

- Path-scoped expiration (Commander 17.2.11+ `path` on share-folder records).
- Live tenant proof — use mock plan/apply tests and lab smoke when creds available.
