# keeper-alignment/

How Keeper Manifest fits beside Keeper-native products and integrations. Written for Keeper product, engineering, and external evaluator review.

## Reading order

| Reader | Start with | Why |
|---|---|---|
| Product / leadership | [`index.md`](./index.md), [`capability-matrix.md`](./capability-matrix.md) | Decide where Keeper Manifest adds value. |
| Engineering | [`overlap-and-orthogonal.md`](./overlap-and-orthogonal.md), [`where-keeper-manifest-enhances-keeper.md`](./where-keeper-manifest-enhances-keeper.md) | Understand ownership boundaries and maintenance impact. |
| External / partners | [`positioning-pitch.md`](./positioning-pitch.md) | External-facing positioning language. |

## Files

| File | Role |
|---|---|
| [`index.md`](./index.md) | One-page answer to what Keeper Manifest adds. |
| [`capability-matrix.md`](./capability-matrix.md) | Manifest families mapped to Keeper-native equivalents. |
| [`overlap-and-orthogonal.md`](./overlap-and-orthogonal.md) | Same-noun, different-verb pairings (Slack, Jira, Terraform, Kubernetes, SCIM). |
| [`where-keeper-manifest-enhances-keeper.md`](./where-keeper-manifest-enhances-keeper.md) | Capability gaps Keeper Manifest fills. |
| [`positioning-pitch.md`](./positioning-pitch.md) | External pitch language. |
| [`assumptions.md`](./assumptions.md) | Maintainer assumptions to validate during review. |

## Refresh triggers

Update these docs when:

- A manifest family changes maturity (`schema-only` → `mock+commander` → `live`).
- Keeper ships a new native integration that overlaps an existing family.
- Commander adds a verb that closes a gap listed in `where-keeper-manifest-enhances-keeper.md`.
