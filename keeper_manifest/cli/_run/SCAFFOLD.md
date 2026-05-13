# SCAFFOLD — `keeper_manifest/cli/_run/`

This scaffold explains what this directory contains, how it is used, and where related work should land.
## Purpose
Implements `keeper-manifest run` — the agent identity broker command. Reads an `ai-token.v1` manifest,
acquires short-lived KSM credentials, writes a pre-exec audit record, injects credentials
as environment variables, then replaces the current process with the target command via
`os.execvpe`. No persistent subprocess; the broker process is replaced, not a parent.

## Files
| File | Role |
|------|------|
| `__init__.py` | Re-exports `run_cmd` for registration in `keeper_manifest/cli/main.py`. |
| `cmd.py` | Click command definition — all flags (`--manifest`, `--agent`, `--dry-run`, `--audit-sink`). |
| `acquire.py` | KSM credential acquisition. Exposes `_acquire_fn` seam for unit tests. |
| `inject.py` | Env-var injection following `EnvLoginHelper` convention. |
| `audit.py` | Writes pre-exec JSON audit record to stderr / file / HTTP sink. Token values are redacted. |
| `exec_child.py` | `os.execvpe` wrapper with PATH resolution. Exposes `_execvpe` seam for unit tests. |

## Where new work lands
| Change | Land here |
|--------|-----------|
| New credential source (e.g. OIDC, SPIFFE) | `acquire.py` — add source branch before KSM call |
| Post-exec audit (wrapper script pattern) | `exec_child.py` — add wrapper mode flag |
| New audit sink (e.g. SIEM) | `audit.py` — add sink handler |

## Sibling pointers
- Parent: [`../SCAFFOLD.md`](../SCAFFOLD.md)
- Core orchestrator: [`../../core/agent_broker.py`](../../core/agent_broker.py)
- Manifest type: [`../../core/models_ai_token.py`](../../core/models_ai_token.py) (`ai-token.v1`)
- Docs: [`../../../docs/families/KEEPER_MANIFEST_RUN.md`](../../../docs/families/KEEPER_MANIFEST_RUN.md)
