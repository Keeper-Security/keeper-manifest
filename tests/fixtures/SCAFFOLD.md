# SCAFFOLD — `tests/fixtures/`

## Purpose
Offline fixture corpus for examples, renderer snapshots, profiles, DX tools, and focused manifest data.

## Files
| File | Role |
|---|---|
| `dx_tools/` | DX tool before/after and pager-plan YAML fixtures. |
| `examples/` | Vendored valid/invalid example manifests used by schema and CLI tests. |
| `profiles/` | Smoke profile JSON fixtures. |
| `renderer_snapshots/` | Expected Rich renderer output snapshots. |
| `teams_roles_manifest.yaml` | Enterprise teams/roles validate fixture. |

## Where new work lands
| Change | Land here |
|---|---|
| New schema fixture | `examples/` if it models a manifest corpus input. |
| New renderer expectation | `renderer_snapshots/`; update intentionally with matching test change. |
| New helper fixture | A focused subfolder named after the helper under test. |

## Sibling pointers
- Parent: [`../SCAFFOLD.md`](../SCAFFOLD.md)
- Adjacent: [`../_fakes/SCAFFOLD.md`](../_fakes/SCAFFOLD.md), [`../live/SCAFFOLD.md`](../live/SCAFFOLD.md), [`../../examples/SCAFFOLD.md`](../../examples/SCAFFOLD.md)

