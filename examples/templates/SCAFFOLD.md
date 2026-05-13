# SCAFFOLD — `examples/templates/`

This scaffold explains what this directory contains, how it is used, and where related work should land.
## Purpose
Example bucket for starter templates. Keep manifests minimal, valid, and free of real tenant values.

## Files
| Pattern | Role |
|---|---|
| `*.yaml (10)` | starter templates manifests: `keeper-ksm.v1` x1, `keeper-vault.v1` x1, `msp-environment.v1` x1, `nhi-agent.v1` x1, `pam-environment.v1` x6. |
| `README.md` | Bucket-local notes for this example family. |

## Where new work lands
| Change | Land here |
|---|---|
| New example | `*.yaml` in this bucket; follow existing file names: aws-production.yaml, azure-devops.yaml, database-rotation.yaml, enterprise-full.yaml, .... |
| New behavior coverage | Add or update the nearest `tests/test_<family>.py`; all examples also pass `tests/test_examples_validate.py`. |

## Sibling pointers
- Parent: [`../SCAFFOLD.md`](../SCAFFOLD.md)
- Model home: [`../../keeper_manifest/core/SCAFFOLD.md`](../../keeper_manifest/core/SCAFFOLD.md)
- Tests: [`../../tests/SCAFFOLD.md`](../../tests/SCAFFOLD.md)
