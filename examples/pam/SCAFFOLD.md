# SCAFFOLD — `examples/pam/`

This scaffold explains what this directory contains, how it is used, and where related work should land.
## Purpose
Example bucket for PAM and adjacent delivery families. Keep manifests minimal, valid, and free of real tenant values.

## Files
| Pattern | Role |
|---|---|
| `*.yaml (4)` | PAM and adjacent delivery families manifests: `keeper-k8s-eso.v1` x1, `keeper-pam-extended.v1` x1, `keeper-terraform.v1` x1, `pam-environment.v1 (implicit)` x1. |

## Where new work lands
| Change | Land here |
|---|---|
| New example | `*.yaml` in this bucket; follow existing file names: acme-k8s-eso.yaml, acme-pam-extended.yaml, acme-terraform-mappings.yaml, pam-environment.yaml. |
| New behavior coverage | Add or update the nearest `tests/test_<family>.py`; all examples also pass `tests/test_examples_validate.py`. |

## Sibling pointers
- Parent: [`../SCAFFOLD.md`](../SCAFFOLD.md)
- Model home: [`../../keeper_manifest/core/SCAFFOLD.md`](../../keeper_manifest/core/SCAFFOLD.md)
- Tests: [`../../tests/SCAFFOLD.md`](../../tests/SCAFFOLD.md)
