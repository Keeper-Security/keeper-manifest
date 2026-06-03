# SCAFFOLD — `scripts/local_gates/`

This scaffold explains what this directory contains, how it is used, and where related work should land.

## Purpose

Local merge gate and handoff helpers used beside CI.

## Files

| File | Role |
|---|---|
| `README.md` | Local gate and bundle helper notes. |
| `bundle_unpushed_commits.sh` | Creates a git bundle for hosts that cannot push directly. |
| `run_local_gates.sh` | Local ruff/format/mypy/pytest gate runner. |

## Where new work lands

| Change | Land here |
|---|---|
| Local gate change | `run_local_gates.sh`; keep command set aligned with `AGENTS.md`. |
| Bundle handoff | `bundle_unpushed_commits.sh`; do not add push logic. |

## Sibling pointers

- Parent: [`../SCAFFOLD.md`](../SCAFFOLD.md)
- Adjacent: [`../smoke/SCAFFOLD.md`](../smoke/SCAFFOLD.md), the other `scripts/*/SCAFFOLD.md` peers
