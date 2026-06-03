# SCAFFOLD — `keeper_manifest/cli/_precommit/`

This scaffold explains what this directory contains, how it is used, and where related work should land.
## Purpose
Implements `keeper-manifest pre-commit` — a git pre-commit hook that scans staged diffs for secrets
and offers vault replacement. Three subcommands: `scan` (detect), `install` (wire the hook),
`emit-manifest` (generate a KSM manifest for detected secrets).

## Files
| File | Role |
|------|------|
| `__init__.py` | Re-exports `precommit_group` for registration in `keeper_manifest/cli/main.py`. |
| `scan.py` | Core scanner: reads `git diff --cached`, applies detection patterns, outputs file:line only (raw secret values are never echoed). |
| `install.py` | Installs/updates `.git/hooks/pre-commit` to call `keeper-manifest pre-commit scan`. |
| `emit_manifest.py` | Generates a `ksm-reference.v1` manifest fragment for each detected secret. |

## Where new work lands
| Change | Land here |
|--------|-----------|
| New secret detection pattern | `scan.py` — add to pattern registry |
| Support for other VCS (e.g. Mercurial) | `install.py` — add hook-path resolver |
| Richer manifest output (e.g. rotation-policy) | `emit_manifest.py` |

## Sibling pointers
- Parent: [`../SCAFFOLD.md`](../SCAFFOLD.md)
- Docs: [`../../../docs/integrations/PRE_COMMIT_INTERCEPT.md`](../../../docs/integrations/PRE_COMMIT_INTERCEPT.md)
- Example: [`../../../examples/precommit/`](../../../examples/precommit/)
