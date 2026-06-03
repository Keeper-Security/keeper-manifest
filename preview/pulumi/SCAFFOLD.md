# SCAFFOLD — `pulumi/`

This scaffold explains what this directory contains, how it is used, and where related work should land.
## Purpose
Pulumi dynamic-provider prototype for applying Keeper PAM resources through Keeper Manifest manifests.

## Files
| File | Role |
|---|---|
| `README.md` | Operator-facing Pulumi provider summary and versioning note. |
| `keeper_pam/` | Provider package; see `keeper_pam/SCAFFOLD.md`. |
| `examples/` | Pulumi example programs; see `examples/SCAFFOLD.md`. |

## Where new work lands
| Change | Land here |
|---|---|
| Provider implementation | `keeper_pam/`. |
| Runnable Pulumi sample | `examples/`, with placeholder-only manifest data. |

## Sibling pointers
- Parent: [`../SCAFFOLD.md`](../SCAFFOLD.md)
- Adjacent: [`../terraform/SCAFFOLD.md`](../terraform/SCAFFOLD.md), [`../crossplane/SCAFFOLD.md`](../crossplane/SCAFFOLD.md)
- Children: [`keeper_pam/SCAFFOLD.md`](./keeper_pam/SCAFFOLD.md), [`examples/SCAFFOLD.md`](./examples/SCAFFOLD.md)
