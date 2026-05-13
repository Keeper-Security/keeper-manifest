# SCAFFOLD — `terraform/`

This scaffold explains what this directory contains, how it is used, and where related work should land.

## Purpose

Terraform/OpenTofu wrapper surface around Keeper Manifest manifests and external-data bridge helpers.

## Files

| File | Role |
|---|---|
| `README.md` | Operator-facing Terraform integration notes. |
| `modules/` | Reusable module wrappers; see [`modules/SCAFFOLD.md`](./modules/SCAFFOLD.md). |
| `examples/` | Terraform example root modules; see [`examples/SCAFFOLD.md`](./examples/SCAFFOLD.md). |

## Where New Work Lands

| Change | Land here |
|---|---|
| Reusable module | `modules/`; keep bridge scripts version-tolerant. |
| Runnable example | `examples/`; use placeholder manifests only. |
| Format conversion | Main Python import/export code lives in [`../keeper_manifest/`](../keeper_manifest/). |

## Sibling Pointers

- Parent: [`../SCAFFOLD.md`](../SCAFFOLD.md)
- Adjacent: [`../pulumi/SCAFFOLD.md`](../pulumi/SCAFFOLD.md), [`../crossplane/SCAFFOLD.md`](../crossplane/SCAFFOLD.md)
- Children: [`modules/SCAFFOLD.md`](./modules/SCAFFOLD.md), [`examples/SCAFFOLD.md`](./examples/SCAFFOLD.md)
