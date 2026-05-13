# MSP managed-company apply — status (catalog reconcile)

This document explains a Keeper Manifest capability, workflow, or maintenance boundary for first-time readers.
## Empirical verification

Managed-company **create**, **update**, and **remove** via `apply_msp_plan` are wired through the Commander MSP command classes. Commander path uses `MSPAddCommand` / `MSPUpdateCommand` / `MSPRemoveCommand` as documented in `docs/COMMANDER.md`.

## Catalog reclassification

For the capability matrix rows covering MSP managed companies (**94–98**, **100–101**, and related **155** where applicable): status moves from **preview-gated** to **supported**, consistent with live-proven behavior and automated tests.

## Test coverage

- **Lifecycle (MockProvider, planner + apply):** `tests/test_msp_apply_lifecycle.py` — three cases (create with Business plan, field-level update, delete gated by `allow_delete`).
- **Existing suite:** `tests/test_msp_*.py` (planner wiring, CLI, diff, mock provider, Commander stubs, etc.).

No substitute for MSP admin session + `msp_permits` when running Commander against a real tenant; mock tests lock planner/apply contracts without network.
