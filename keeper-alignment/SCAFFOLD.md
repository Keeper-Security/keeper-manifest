# SCAFFOLD — `keeper-alignment/`

Notes on how Keeper Manifest fits beside Keeper-native products. Audience: Keeper PM, engineering, and external evaluators deciding where Keeper Manifest adds value vs duplicates an existing surface.

## Files

| File | Role |
|---|---|
| `README.md` | Entry point + reading order. |
| `index.md` | One-page answer to "what does Keeper Manifest add?" |
| `capability-matrix.md` | Manifest families mapped to Keeper-native equivalents. |
| `overlap-and-orthogonal.md` | Where the same noun (Slack, Jira, Terraform, Kubernetes) means different things in each surface. |
| `where-keeper-manifest-enhances-keeper.md` | Capability gaps Keeper Manifest fills. |
| `positioning-pitch.md` | External-facing positioning language. |
| `assumptions.md` | Maintainer assumptions Keeper review should validate. |

## Where new work lands

| Change | Land here |
|---|---|
| Manifest family graduates `schema-only` → `mock+commander` → `live` | Update the row in `capability-matrix.md` and the maturity tag in `where-keeper-manifest-enhances-keeper.md`. |
| Keeper ships a new native integration that overlaps a manifest family | Add a row to `capability-matrix.md` and an entry in `overlap-and-orthogonal.md`. |
| External pitch refresh | `positioning-pitch.md` only — keep marketing collateral out of the rest of the tree. |

## Sibling pointers

- Parent: [`../SCAFFOLD.md`](../SCAFFOLD.md)
- Adjacent: [`../docs/reference/SCAFFOLD.md`](../docs/reference/SCAFFOLD.md), [`../docs/architecture/intent-vs-reality.md`](../docs/architecture/intent-vs-reality.md)
