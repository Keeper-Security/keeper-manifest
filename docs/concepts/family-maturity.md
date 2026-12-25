---
title: Family maturity
description: What Supported, Preview, and Roadmap mean for a manifest family.
---

# Family maturity

Every manifest declares a family in its `schema:` line, for example `pam-environment.v1`. Families are not all equally ready, so check the tier before you rely on one.

## The tiers

| Tier | Badge | What it means for you |
| --- | --- | --- |
| **Supported** | ![Live](../assets/badges/badge-live-light.svg#only-light)![Live](../assets/badges/badge-live-dark.svg#only-dark) | Live apply is available for the documented fields. Anything unsupported stops with a clear error. |
| **Preview** | ![Preview](../assets/badges/badge-preview-light.svg#only-light)![Preview](../assets/badges/badge-preview-dark.svg#only-dark) | It works, with known limits. Test it in a non-production tenant and read each plan closely. |
| **Roadmap** | ![Coming soon](../assets/badges/badge-coming-soon-light.svg#only-light)![Coming soon](../assets/badges/badge-coming-soon-dark.svg#only-dark) | It validates and plans offline. Live apply is refused until Keeper ships the API it needs. |

Some families are delivered another way. `keeper-terraform.v1` runs `terraform`, `keeper-k8s-eso.v1` runs `kubectl`, and the AI token and AI policy families call REST endpoints. Treat these as Preview.

Most families are Supported. [Capability status](../capabilities/CAPABILITY_STATUS.md) is the list to rely on: it shows each family's tier and limits.

## Supported does not mean every field

A Supported family can still have gaps. Two are common:

- **Readback.** Keeper accepts a setting but does not return it, so `plan` cannot confirm it.
- **Delete.** Create and update work, but removal is manual.

The Notes column in Capability status names them. Where a family has been tested against a live tenant, the notes give a date. If there is no date, assume it has only been tested offline.

## Before you rely on a family

1. Find it in [Capability status](../capabilities/CAPABILITY_STATUS.md) and read the Notes column.
2. Run `keeper-manifest --provider mock plan` in CI. It is quick and catches schema mistakes.
3. Run `keeper-manifest --provider commander plan` against a test tenant and read the result.
4. Apply to production only after that plan looks right.

## See also

- [Capability tour](../capabilities/TOUR.md): what you can manage, grouped by job
- [Capability status](../capabilities/CAPABILITY_STATUS.md): every family and its limits
