# Alignment registry - Keeper Manifest ↔ Keeper platform

Living scorecard for roadmap alignment. Update when Commander tags, FEAT specs,
or public providers move. Companion narrative:
maintainer review [`ROADMAP_ALIGNMENT_REVIEW_2026-07-25.md`](../ROADMAP_ALIGNMENT_REVIEW_2026-07-25.md) (not published to GitBook).
Release-branch delta:
[`COMMANDER_RELEASE_BRANCH_DELTA.md`](./COMMANDER_RELEASE_BRANCH_DELTA.md).

**Last verified:** 2026-07-25.

## Commander pin (dual-track)

| Track | Ref | Use |
|---|---|---|
| **Published (default / CI / PyPI)** | `keepercommander==18.0.13` · `.commander-pin` = `040221b0` (= tag `v18.0.13`) | Installs, gates, dogfood |
| **Lab preview (optional)** | `Keeper-Security/Commander` `upstream/release` tip (e.g. `c24d47db` as of 2026-07-24) | Probe tree JSON / KC-1361 **before** next tag - do **not** bump published pin without a tagged release + smoke |

## Axis table

| Axis | Upstream signal | Manifest artifact | Status | Next gate |
|---|---|---|---|---|
| Commander pin | PyPI + GitHub Latest `v18.0.13` | `pyproject.toml`, `.commander-pin`, `COMPATIBILITY.md` | synced | next tag (18.0.14+) |
| Release-branch ahead | `upstream/release` +8 vs tag | `COMMANDER_RELEASE_BRANCH_DELTA.md` | wired (probe) | next tag fold-in + live tip proof |
| NSF sharing | KC NSF wave; tree JSON on release | NSF fixtures, tree ACL fast-path, MNT-302/308 | partial | Phase B split + tagged tree JSON |
| MCP / AI Gov | AI-388 + FEAT MCP/AI Governance | `docs/about/MCP_POSITIONING.md`, ARAM stubs | open | Desktop MCP GA |
| Terraform | `terraform-provider-commander` v1.2 | `docs/about/TERRAFORM_INTEROP.md` | open | stakeholder ACK |
| Property File | AI-390 | `keeper-vault.v1` type | open | KSM/CLI public notes |
| gateway-ha | PG-249 closed | CAPABILITY_STATUS eval | open | live `max_instances` proof |
| keepersdk | PyPI 1.2.x | `docs/design/KEEPERSDK_PROVIDER_SPIKE.md` | open | spike verdict |
| Dogfood | SYS-3632 | pitch cite + `scripts/dogfood/` | open | DevOps attach |
| Slack approval unlock | KC-1327/1368 setup ≠ receipt API | `UPSTREAM_BLOCKERS.md` | still blocked | verifiable receipt lifecycle |

## Agent entry

1. Before claiming support for a Commander verb → check this table + `CAPABILITY_STATUS.md`.
2. Before bumping the pin → run smoke + update `COMMANDER_*_DELTA.md`.
3. Stakeholder asks (Terraform / SYS-3632) → durable docs here, not chat-only.
