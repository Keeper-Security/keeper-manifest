# SCAFFOLD — `deploy/`

This scaffold explains what this directory contains, how it is used, and where related work should land.
## Purpose
Deployment packaging helpers for running Keeper Manifest with pinned Commander dependencies.

## Files
| File | Role |
|---|---|
| `Dockerfile` | Container build using pinned requirements and project install. |
| `README.md` | Deployment/install notes for the packaged runtime. |
| `install.sh` | Shell installer for local deployment setup. |
| `requirements-pinned.txt` | Pinned runtime dependencies, including Keeper Commander. |

## Where new work lands
| Change | Land here |
|---|---|
| Dependency pin | `requirements-pinned.txt`; keep Commander floor aligned with docs and provider checks. |
| Container runtime | `Dockerfile`; avoid copying local secrets into image layers. |
| Installer flow | `install.sh`; keep idempotent and shellcheck-friendly. |

## Sibling pointers
- Parent: [`../SCAFFOLD.md`](../SCAFFOLD.md)
- Adjacent: [`../scripts/SCAFFOLD.md`](../scripts/SCAFFOLD.md), [`../docs/reference/SCAFFOLD.md`](../docs/reference/SCAFFOLD.md)
