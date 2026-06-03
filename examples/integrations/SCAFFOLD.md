# SCAFFOLD — `examples/integrations/`

This scaffold explains what this directory contains, how it is used, and where related work should land.
## Purpose
Example bucket for integration identity/events/SIEM. Keep manifests minimal, valid, and free of real tenant values.

## Files
| Pattern | Role |
|---|---|
| `*.yaml (5)` | integration identity/events/SIEM manifests: `keeper-integrations-events.v1` x2, `keeper-integrations-identity.v1` x2, `keeper-siem.v1` x1. |

## Where new work lands
| Change | Land here |
|---|---|
| New example | `*.yaml` in this bucket; follow existing file names: acme-events.yaml, acme-event-routing.yaml, acme-identity.yaml, acme-identity-integration.yaml, acme-siem.yaml. |
| New behavior coverage | Add or update the nearest `tests/test_<family>.py`; all examples also pass `tests/test_examples_validate.py`. |

## Sibling pointers
- Parent: [`../SCAFFOLD.md`](../SCAFFOLD.md)
- Model home: [`../../keeper_manifest/core/SCAFFOLD.md`](../../keeper_manifest/core/SCAFFOLD.md)
- Tests: [`../../tests/SCAFFOLD.md`](../../tests/SCAFFOLD.md)
