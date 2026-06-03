# SCAFFOLD — `tests/_fakes/`

## Purpose
Small fake Commander/KSM surfaces for unit tests that must not call live services.

## Files
| File | Role |
|---|---|
| `__init__.py` | Test fake package marker. |
| `commander.py` | Commander command/API fake helpers. |
| `ksm.py` | KSM fake client/config helpers. |

## Where new work lands
| Change | Land here |
|---|---|
| New fake surface | Add to the narrow fake module that matches the dependency. |
| Live-like behavior | Keep it deterministic and assert no real network calls are made. |

## Sibling pointers
- Parent: [`../SCAFFOLD.md`](../SCAFFOLD.md)
- Adjacent: [`../fixtures/SCAFFOLD.md`](../fixtures/SCAFFOLD.md), [`../live/SCAFFOLD.md`](../live/SCAFFOLD.md)

