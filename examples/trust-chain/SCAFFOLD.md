# SCAFFOLD — `examples/trust-chain/`

This scaffold explains what this directory contains, how it is used, and where related work should land.
## Purpose
Example bucket for AI agent trust chain. Keep manifests minimal, valid, and free of real tenant values.

## Files
| Pattern | Role |
|---|---|
| `*.yaml (1)` | AI agent trust chain manifests: `ai-agent-trust-chain.v1` x1. |

## Where new work lands
| Change | Land here |
|---|---|
| New example | `*.yaml` in this bucket; follow existing file names: acme-trust-chain.yaml. |
| New behavior coverage | Add or update the nearest `tests/test_<family>.py`; all examples also pass `tests/test_examples_validate.py`. |

## Sibling pointers
- Parent: [`../SCAFFOLD.md`](../SCAFFOLD.md)
- Model home: [`../../keeper_manifest/core/SCAFFOLD.md`](../../keeper_manifest/core/SCAFFOLD.md)
- Tests: [`../../tests/SCAFFOLD.md`](../../tests/SCAFFOLD.md)
