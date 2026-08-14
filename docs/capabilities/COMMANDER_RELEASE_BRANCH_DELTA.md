# Commander `upstream/release` delta (post v18.0.13)

Date: 2026-07-25 (wiring pass). Base tag: `v18.0.13` (`040221b0`). Tip reviewed:
`upstream/release` @ `c24d47db` (2026-07-24). **Not** the published pin -
see [`ALIGNMENT_REGISTRY.md`](./ALIGNMENT_REGISTRY.md).

`git log v18.0.13..upstream/release` (8 commits).

## Summary

| Surface | Commander change | Keeper Manifest owner | Verdict | Action |
|---|---|---|---|---|
| Tree JSON + share permissions | `51e6a8f2` (#2240): `tree --format=json` + `--shares` / `--nsf-shares` | sharing discovery | **WIRED (probe)** | `supports_tree_format_json_shares()` + `tree_share_discovery.py` ACL index; falls back to `get` on pin |
| Owner-share reject | `9aed9bf7` (KC-1361) | sharing plan/diff | **WIRED** | CONFLICT via `owner_share_conflict_reason` |
| NSF pam action | `b9710159` | pam rotation/action | **FIXTURES** | NSF-shaped fixtures; no classic-only assumptions |
| NSF folder titles | `4d963ae2` | sharing normalize | **WIRED (helper)** | `prefer_team_uid_over_title` - prefer UID |
| nsf-get team names | `776338a4` (KC-1354) | sharing normalize | **WIRED (helper)** | `normalize_nsf_get_team_permissions` |
| Service JSON 429 | `b3d5e27e` | `service` provider | **WIRED** | Parse `error` / `result_code` → `next_action` + backoff |
| Azure optional secrets | `f5441313` | PAM Azure config | **WIRED** | `az_client_id` / `az_client_secret` optional; argv omitted when empty |
| KeePass key files | `c24d47db` (#2244) | migrate bridges | OUT_OF_SCOPE | Docs-only |

## Pin policy

- Default install remains `keepercommander==18.0.13`.
- Lab tip: install Commander from `upstream/release` (or set
  `KEEPER_MANIFEST_PREVIEW_TREE_JSON=1` after tip install) so
  `tree --help` detection enables the ACL fast-path.
- When the next tag ships, fold this table into `COMMANDER_<ver>_DELTA.md` and bump `.commander-pin`.

## Follow-ups

1. Live probe on lab tip (or next tag) for tree JSON ACL discovery end-to-end.
2. NSF Phase B sharing-domain split (MNT-302/308) - still open.
3. KeePass key-file import bridge - out of scope unless migrate asks for it.
