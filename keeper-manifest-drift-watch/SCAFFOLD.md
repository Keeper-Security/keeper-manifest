# SCAFFOLD — `keeper-manifest-drift-watch/`

This scaffold explains what this directory contains, how it is used, and where related work should land.
## Purpose
Drift-detection daemon helpers and PR/Slack/ServiceNow remediation handoff.
Polls the live Keeper tenant, compares to git-tracked manifests, detects
drift, and opens GitHub PRs (or posts to Slack/ServiceNow) with fix
proposals.

## Files
| File | Role |
|---|---|
| `keeper_manifest_drift_watch/__init__.py` | Package marker. |
| `keeper_manifest_drift_watch/drift_watch.py` | Poll/plan/remediate loop helpers used by `keeper-manifest drift-watch` preview CLI. |
| `tests/test_drift_watch.py` | Unit tests for daemon helpers. |
| `tests/test_daemon_drift_watch.py` | Targeted unit tests for `_run_keeper_manifest_plan`. |

## Where new work lands
| Change | Land here |
|---|---|
| Drift loop behavior | `drift_watch.py`; preserve dry-run and preview-env guardrails. |
| New daemon helper | Add pure helper here, then expose via the parent's `keeper_manifest/cli/cmd_drift_watch.py`. |

## Preview gate
The CLI command is preview-gated. Set
`KEEPER_MANIFEST_PREVIEW=drift-watch` to enable.

## Install
```bash
pip install keeper-manifest-drift-watch
```

This installs the daemon module. The `keeper-manifest drift-watch` CLI
verb (provided by the main `keeper-manifest` distribution) auto-detects
the install and dispatches to it.

## Sibling pointers
- Parent: [`../README.md`](../README.md)
- Adjacent: [`../keeper-manifest-mcp-server/`](../keeper-manifest-mcp-server/), [`../keeper-manifest-webui/`](../keeper-manifest-webui/)
