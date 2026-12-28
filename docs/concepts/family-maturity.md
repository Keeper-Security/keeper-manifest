---
title: Family maturity
description: Supported, Preview, and Schema-only tiers for Keeper Manifest families.
---

# Family maturity

Every manifest file declares a `schema:` family (for example `pam-environment.v1`). **Family count is not the same as production readiness.** Always check the tier before you promise automation.

## The three tiers

| Tier | Badge | What it means for you |
| --- | --- | --- |
| **Supported** | ![Live](../assets/badges/badge-live-light.svg#only-light)![Live](../assets/badges/badge-live-dark.svg#only-dark) | A Commander apply path exists and is live-proven for the documented slice. Unsupported fields fail closed with a clear conflict. |
| **Preview** | ![Preview](../assets/badges/badge-preview-light.svg#only-light)![Preview](../assets/badges/badge-preview-dark.svg#only-dark) | Code and tests are wired; live proof or Commander readback may still be incomplete. Safe for pilots with eyes on the plan output. |
| **Schema-only** | ![Coming soon](../assets/badges/badge-coming-soon-light.svg#only-light)![Coming soon](../assets/badges/badge-coming-soon-dark.svg#only-dark) | YAML validates and mock-plan works. No Commander apply today, or delivery goes through REST/env/CLI shim only. |

Schema-only rows include **Roadmap** families (waiting on Keeper/Commander APIs) and **Gap / shim** families (for example `keeper-terraform.v1`, `keeper-k8s-eso.v1`).

## Counts (the current release line contract)

| Tier | Families |
| --- | ---: |
| Supported (`public_tier: supported`) | 36 |
| Preview (`public_tier: preview`) | 16 |
| Upstream gap (`public_tier: upstream-gap`) | 6 |
| **Registered schemas (canonical)** | **58** |

By execution lane (`family_lane_counts()` in `src/keeper_manifest/core/capabilities.py`): `44` commander, `4` partial, `2` rest_env, `2` shim, `6` upstream_gap (`discover_mode`: `13` yes, `32` partial, `13` no).

Deprecated duplicate schema paths are excluded from support counts. The authoritative row-by-row table is [`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md); the machine matrix is [`KEEPER_MANIFEST_CAPABILITY_MATRIX.md`](../capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md).

## How to read a family page

1. Find the family in **Capability status**.
2. Note the tier and any readback or delete limitations in the Notes column.
3. Run `keeper-manifest plan ... --provider mock` in CI even for Supported families - plans are cheap and catch schema drift early.
4. Use `--provider commander` only after the plan looks right and the family row is Supported or Preview with known limits.

## Do not say

- ~~"50+ fully supported families"~~ - use Supported / Preview / Schema-only language instead.
- ~~"Everything in the schema registry is GA"~~ - validation success does not imply live apply.

## See also

- [Capability tour](../capabilities/TOUR.md) - narrative grouped by job to be done
- [Gap analysis](../capabilities/CAPABILITY_STATUS.md) - engineering breakdown of partial vs gap rows
