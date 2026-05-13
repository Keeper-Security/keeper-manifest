# SCAFFOLD — `examples/ai-coding-agents/`

This scaffold explains what this directory contains, how it is used, and where related work should land.
## Purpose
Example bucket for AI coding-agent policy. Keep manifests minimal, valid, and free of real tenant values.

## Files
| Pattern | Role |
|---|---|
| `*.yaml (3)` | AI coding-agent policy manifests: `agent-memory-policy.v1` x1, `agentic-skill-policy.v1` x1, `nhi-agent.v1` x1. |

## Where new work lands
| Change | Land here |
|---|---|
| New example | `*.yaml` in this bucket; follow existing file names: acme-agents.yaml, acme-memory-policy.yaml, acme-skill-policy.yaml. |
| New behavior coverage | Add or update the nearest `tests/test_<family>.py`; all examples also pass `tests/test_examples_validate.py`. |

## Sibling pointers
- Parent: [`../SCAFFOLD.md`](../SCAFFOLD.md)
- Model home: [`../../keeper_manifest/core/SCAFFOLD.md`](../../keeper_manifest/core/SCAFFOLD.md)
- Tests: [`../../tests/SCAFFOLD.md`](../../tests/SCAFFOLD.md)
