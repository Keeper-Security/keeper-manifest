# Keeper Manifest Next Work

This document lists practical follow-up work for maintainers after the initial Keeper Manifest review.

## Priority Queue

| Priority | Work item | Status |
|---|---|---|
| P0 | Assign Keeper owners for preview-gated families. | Needed before support claims expand. |
| P0 | Regenerate live tenant evidence against a Keeper-owned sandbox. | Needed before enabling live-proof tests. |
| P0 | Confirm PyPI namespace ownership for all four distributions. | Needed before release. |
| P1 | Decide WebUI distribution cadence; keep Backstage removed for v0.1.0. | Needed for packaging and support. |
| P1 | Confirm Commander hooks for JIT rotation-on-release and audit-policy writes. | Blocks support lift for those rows. |
| P1 | Add live-smoke CI secrets in the Keeper organization. | Enables ongoing regression evidence. |
| P2 | Harden Kubernetes operator prototype. | Needed before production deployment guidance. |
| P2 | Add Cedar policy-engine integration when a supported CLI/API is available. | Extends policy-as-code coverage. |

## Source Of Truth

Capability claims come from [`docs/capabilities/CAPABILITY_MATRIX.md`](./CAPABILITY_MATRIX.md) and [`docs/capabilities/CAPABILITY_STATUS.md`](CAPABILITY_STATUS.md). This file is a planning aid, not a support matrix.
