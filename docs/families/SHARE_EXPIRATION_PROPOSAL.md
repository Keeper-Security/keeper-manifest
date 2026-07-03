# Share-folder expiration — proposal (not implemented)

## Scope

Extend `keeper-vault-sharing.v1` (or adjacent vault-sharing diff) so manifests can declare share-folder expiration metadata that Commander 17.2.11+ exposes on `share folder` records.

## Manifest fields (proposed)

| Field | Type | Semantics |
|-------|------|-----------|
| `expiration` | ISO-8601 datetime or relative duration token | When the share link/folder access expires |
| `user_id` | string (optional) | Target user for per-user share expiration when distinct from folder default |
| `path` | string (optional) | Sub-path within shared folder when expiration is path-scoped |

## Diff semantics

- **CREATE**: emit expiration on initial `share folder` / `share update` when Commander argv supports it.
- **UPDATE**: compare normalized UTC expiration; drift when live readback differs from desired.
- **DELETE**: clear expiration only when manifest explicitly sets `expiration: null` (fail-closed otherwise).

## Commander argv (expected)

- Primary: `keeper share folder update` / enterprise share verbs with expiration flags (exact flag names to be confirmed against pinned Commander matrix at implementation time).
- Readback: `keeper get <share_folder_uid> --format json` plus enterprise share list payloads.

## Readback source

- Typed JSON from `get` on shared-folder records; merge in `sharing_diff.py` alongside existing permission ACL diff.

## Out of scope for this proposal

- Implementation, schema registration, and live proof — requires maintainer sign-off (CMP-107).
