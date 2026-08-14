# Compatibility Action Plan - Commander pin (living)

> **Status 2026-07-25 (authoritative):** Published pin is
> `keepercommander==18.0.13` (PyPI + GitHub Latest tag `v18.0.13`, SHA
> `040221b0`). Phases that targeted 18.0.9 → 18.0.10 or recommended a public
> pin of 18.0.8 are **obsolete** - do not execute them.
>
> Dual-track today: **tag 18.0.13** (default) vs **`upstream/release` tip**
> (lab preview for tree JSON / post-tag commits). See
> `docs/capabilities/ALIGNMENT_REGISTRY.md` and
> `docs/capabilities/COMMANDER_RELEASE_BRANCH_DELTA.md`.

Generated originally: 2026-07-03. Corrected: 2026-07-25.

## Facts (do not re-derive)

| Fact | Evidence |
|---|---|
| Repo pins `keepercommander==18.0.13` | `pyproject.toml`, `deploy/requirements-pinned.txt` |
| PyPI + GitHub Latest | `18.0.13` / `v18.0.13` (2026-07-17) |
| `.commander-pin` | `040221b06d900aa8274f8b9f94ed02a7ed356951` (= tag SHA) |
| KC-1342 Quartz CRON | **Done** upstream - keep CMP-103 normalization until live readback proves seconds survive |
| `pam cnapp` | Present on published 18.0.13; KM family still design/PARTIAL |
| Release tip ahead | `upstream/release` +8 vs tag - wired behind probes in KM |

## Open follow-ups (not pin downgrades)

| ID | Action | Notes |
|---|---|---|
| CMP-103 | Keep Quartz CRON normalization | Defensive until proven fixed in pin readback |
| CMP-NEXT-TAG | When 18.0.14+ tags | Bump pin + fold `COMMANDER_RELEASE_BRANCH_DELTA.md` into dated delta + smoke |
| CMP-LIVE | Refresh live smoke baseline on 18.0.13 | Spaced runs; teardown orphans first |

## Archived (do not run)

- ~~PHASE B bump 18.0.9 → 18.0.10~~ - superseded by 18.0.13 pin
- ~~Public pin 18.0.8 dual-track~~ - false; 18.0.13 is public
- ~~“PyPI max 18.0.8 / GitHub max 18.0.10”~~ - false as of 2026-07-25 recheck

Historical task text for CMP-001…CMP-102 lived in git history prior to this rewrite if needed for archaeology.
