# SCAFFOLD — `docs/compliance/`

## Purpose

Compliance control mapping for Keeper Manifest. Cross-references SOC 2, ISO 27001, FedRAMP, and similar controls to the Keeper Manifest features, ADRs, and tests that implement them.

## Files

| File | Role |
|---|---|
| `control-mapping.md` | Control → implementation → evidence table; links each control row to ADRs, code, and tests. |

## Where new work lands

| Change | Land here |
|---|---|
| New control covered | append row to `control-mapping.md` with ADR + test pointer. |
| New compliance regime | new `<regime>-mapping.md` file; link from this scaffold. |
| Profile manifest example | `examples/<profile>/` then link evidence from `control-mapping.md`. |

## Sibling pointers

- Parent: [`../reference/SCAFFOLD.md`](../reference/SCAFFOLD.md)
- Decisions: [`../adr/SCAFFOLD.md`](../adr/SCAFFOLD.md)
- Compliance examples: [`../../examples/compliance/SCAFFOLD.md`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/compliance/SCAFFOLD.md), [`../../examples/cmmc/SCAFFOLD.md`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/cmmc/SCAFFOLD.md), [`../../examples/dora/SCAFFOLD.md`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/dora/SCAFFOLD.md)

## Reasoning notes

The control-mapping table is meant to be cited directly by external reviewers. Every row must link to (a) an ADR explaining intent and (b) at least one test or runnable artifact that proves the control is enforced. Rows without both are deferred, not asserted.
