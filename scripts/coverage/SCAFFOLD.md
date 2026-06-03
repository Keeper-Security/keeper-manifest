# SCAFFOLD — `scripts/coverage/`

This scaffold explains what this directory contains, how it is used, and where related work should land.
## Purpose
Coverage and Commander capability report helpers.

## Files
| File | Role |
|---|---|
| `README.md` | How to run coverage/capability collection helpers. |
| `commander_coverage.py` | Commander coverage matrix/report generator. |
| `capability_audit.py` | Schema-aware capability drift audit: registry counts, deprecated aliases, docs counts, and example `schema:` coverage. |

## Where new work lands
| Change | Land here |
|---|---|
| Coverage helper | `commander_coverage.py`; keep output machine-readable where possible. |
| Capability/support-count drift helper | `capability_audit.py`; keep report JSON stable enough for tests. |
| Usage notes | `README.md`. |

## Sibling pointers
- Parent: [`../SCAFFOLD.md`](../SCAFFOLD.md)
- Adjacent: [`../smoke/SCAFFOLD.md`](../smoke/SCAFFOLD.md), the other `scripts/*/SCAFFOLD.md` peers
