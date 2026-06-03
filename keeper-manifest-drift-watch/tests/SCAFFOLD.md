# SCAFFOLD — `keeper-manifest-drift-watch/tests/`

## Purpose

Pytest suite for the drift-watch daemon. Runs without network: every external call (Keeper plan subprocess, `git`, `gh`) is mocked or stubbed.

## Files

| File | Role |
|---|---|
| `test_drift_watch.py` | Drift classifier behaviour and PR-opener logic. |
| `test_daemon_drift_watch.py` | Daemon poll-loop wiring and timeout handling. |

## Where to land new work

| Change | Land here |
|---|---|
| New classifier scenario | `test_drift_watch.py`; one test per classification path. |
| New daemon failure mode | `test_daemon_drift_watch.py`; assert correct exit + log shape. |

## Hard rules

| Rule | Status | Evidence |
|---|---|---|
| No network, no live Keeper, no real git | available | tests use subprocess stubs and `tmp_path` git repos. |
| PR-body redaction asserted | available | regex-based assertions in `test_drift_watch.py`. |

## Sibling pointers

- Parent: [`../SCAFFOLD.md`](../SCAFFOLD.md)
- Implementation: [`../keeper_manifest_drift_watch/SCAFFOLD.md`](../keeper_manifest_drift_watch/SCAFFOLD.md)

## Reasoning notes

Daemon tests favour deterministic poll cycles over wall-clock waits: the loop exposes injection seams for sleep/clock so the suite stays fast.
