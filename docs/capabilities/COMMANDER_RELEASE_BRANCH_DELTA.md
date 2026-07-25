# Commander `upstream/release` delta (post v18.0.13)

Date: 2026-07-25. Base tag: `v18.0.13` (`040221b0`). Tip reviewed:
`upstream/release` @ `c24d47db` (2026-07-24). **Not** the published pin —
see [`ALIGNMENT_REGISTRY.md`](./ALIGNMENT_REGISTRY.md) dual-track policy.

`git log v18.0.13..upstream/release` (8 commits).

## Summary

| Surface | Commander change | Keeper Manifest owner | Verdict | Action |
|---|---|---|---|---|
| Tree JSON + share permissions | `51e6a8f2` (#2240): `tree --format=json` with classic/NSF share perms; enterprise user IDs verbose | sharing discovery / `keeper-vault-sharing.v1` | PREVIEW_PROBE | Probe + fast path when available; replace N× `get`/`nsf-get` |
| Owner-share reject | `9aed9bf7` (KC-1361): reject share cmds targeting record/folder owner | sharing plan/diff | WIRE_NOW (offline) | Emit CONFLICT when grant target is owner |
| NSF pam action | `b9710159` NSF on pam action commands | pam rotation/action paths | FIXTURES | NSF-shaped fixtures; no classic-only assumptions |
| NSF folder titles | `4d963ae2` team-shared NSF titles | sharing normalize | PARTIAL | Prefer UID; avoid title-only match |
| nsf-get team names | `776338a4` (KC-1354) team names in `team_permissions` JSON | sharing normalize | WIRE_WHEN_PRESENT | Prefer team UID+name from JSON |
| Service JSON 429 | `b3d5e27e` rate-limit JSON in service mode | `service` provider | WIRE_NOW | Parse 429 → backoff / `next_action` |
| Azure optional secrets | `f5441313` client id/secret optional | PAM Azure config | DOC/SCHEMA | Optional fields if schema exposes them |
| KeePass key files | `c24d47db` (#2244) export key files | migrate bridges | OUT_OF_SCOPE | Docs-only if mentioned |

## Pin policy

- Default install remains `keepercommander==18.0.13`.
- Lab may install Commander from `upstream/release` to develop probes.
- When the next tag ships, fold this table into `COMMANDER_<ver>_DELTA.md` and bump `.commander-pin`.

## Follow-ups

1. Characterization tests for KC-1361 CONFLICT (offline).
2. Probe helper `supports_tree_format_json_shares()` gated off on 18.0.13 until tip/tag.
3. Service-mode 429 handling + `COMMANDER_SERVICE_MODE.md` note.
