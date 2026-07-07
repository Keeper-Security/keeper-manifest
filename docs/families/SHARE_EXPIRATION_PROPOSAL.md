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

Commander 18.0.10 maps `--expire-at` through `get_share_expiration` in
`keepercommander/commands/register.py`:

- Literal `never` → `-1` (clears live ACL expiration).
- Omitting `--expire-at` leaves an existing expiration unchanged.
- Offset-aware ISO values (for example `2026-12-31T23:59:59+00:00`) parse as
  UTC; naive datetimes are interpreted as **local** time by
  `datetime.fromisoformat(...).timestamp()`.

Keeper Manifest behaviour:

- `share-record --expire-at` — record-level user shares.
- `share-folder --expire-at` — grantee ACL rows (`kind: grantee`) and record
  member rows (`kind: record`) within a shared folder.
- **UPDATE** rows whose desired state drops `expires_at` emit `--expire-at never`
  so the tenant converges with the manifest (CREATE rows omit the flag when
  unset).
- Manifest ISO UTC values are rewritten to `+00:00` on the wire (never naive
  `YYYY-MM-DD HH:MM:SS`).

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
