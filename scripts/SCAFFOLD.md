# `scripts/` — live smoke + capability mirror

This scaffold explains what this directory contains, how it is used, and where related work should land.

| Path | Role | Local SCAFFOLD |
|---|---|---|
| `smoke/` | Live-smoke harness. Identity, sandbox, scenario, verify, destroy. Refactored into a high-readability modular package with a lightweight facade. | [`smoke/SCAFFOLD.md`](./smoke/SCAFFOLD.md) |
| `sync/` | Internal package implementing the modular capability-synchronizer. Extraction, formatting, baseline-checks, and snapshot comparisons. | -- |
| `sync_upstream.py` | Lightweight facade and entrypoint to the `sync/` package. Regenerates `.internal/capability-snapshot.json`. `--check` mode used by CI `drift-check`. | -- |
| `local_gates/` | In-repo `ruff`, `mypy`, `pytest` local merge gate (`run_local_gates.sh`). | [README](local_gates/README.md) |

## Hard rules

- All scripts are committed. Logs are NOT (`.smoke-runs/` gitignored).
- Live tenant mutation routes ONLY through `scripts/smoke/smoke.py`. No ad-hoc CLI sessions.

## Reconciliation

Local maintainer tooling outside this directory is not part of the public package.
