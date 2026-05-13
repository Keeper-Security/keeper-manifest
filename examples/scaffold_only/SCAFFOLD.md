# SCAFFOLD — `examples/scaffold_only/`

This scaffold explains what this directory contains, how it is used, and where related work should land.
## Purpose
Example bucket for minimal scaffold-only packaged families. Keep manifests minimal, valid, and free of real tenant values.

## Files
| Pattern | Role |
|---|---|
| `*.yaml (3)` | minimal scaffold-only packaged families manifests: `keeper-vault-sharing.v1` x1, `keeper-vault.v1` x2. |

## Where new work lands
| Change | Land here |
|---|---|
| New example | `*.yaml` in this bucket; follow existing file names: vaultMinimal.yaml, vaultOneLogin.yaml, vaultSharingMinimal.yaml. |
| New behavior coverage | Add or update the nearest `tests/test_<family>.py`; all examples also pass `tests/test_examples_validate.py`. |

## Sibling pointers
- Parent: [`../SCAFFOLD.md`](../SCAFFOLD.md)
- Model home: [`../../keeper_manifest/core/SCAFFOLD.md`](../../keeper_manifest/core/SCAFFOLD.md)
- Tests: [`../../tests/SCAFFOLD.md`](../../tests/SCAFFOLD.md)
