# SCAFFOLD — `keeper-manifest-drift-watch/keeper_manifest_drift_watch/`

## Purpose

Implementation package for the drift-detector daemon. Polls the live Keeper tenant, compares against git-tracked manifests, and opens GitHub PRs with fix proposals.

## Files

| File | Role |
|---|---|
| `__init__.py` | Package marker. |
| `drift_watch.py` | Daemon: poll loop, plan invocation, drift classification, git+gh PR opener. Hard timeouts on every subprocess. |

## Public surface

| Symbol | Notes |
|---|---|
| `DriftResult` (dataclass) | Per-cycle result with classification + PR URL. |
| Daemon entrypoint | Wired through `pyproject.toml` console script. |

## Where to land new work

| Change | Land here |
|---|---|
| New drift classifier | `drift_watch.py`; document in package `README.md`. |
| New remediation channel (e.g., GitLab) | extend the PR-opener block; gate via env. |
| New timeout / quota | matching `_*_TIMEOUT_SECONDS` constant; mirror in `docs/security/threat-model.md`. |

## Hard rules

| Rule | Status | Evidence |
|---|---|---|
| All subprocesses bounded by timeout | available | `_KEEPER_MANIFEST_PLAN_TIMEOUT_SECONDS` / `_GIT_STEP_TIMEOUT_SECONDS` / `_GH_PR_TIMEOUT_SECONDS`. |
| HTTP response size capped | available | `_MAX_HTTP_RESPONSE_BYTES`. |
| Preview-gated behind `KEEPER_MANIFEST_PREVIEW=drift-watch` | available | env check on startup. |
| No raw secrets in PR bodies | available | redaction tests in `../tests/`. |

## Sibling pointers

- Parent: [`../SCAFFOLD.md`](../SCAFFOLD.md)
- Tests: [`../tests/SCAFFOLD.md`](../tests/SCAFFOLD.md)
- Capability matrix: [`../../docs/capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md`](../../docs/capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md)

## Reasoning notes

Drift-watch is the only sibling package that *can* mutate state outside Keeper Manifest itself (it opens PRs). The mutation path is intentionally narrow: read-only against Keeper, write-only against the source repo, and every external call is timeout-bounded.
