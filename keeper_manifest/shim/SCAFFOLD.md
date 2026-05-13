# SCAFFOLD - keeper_manifest/shim

This scaffold explains what this directory contains and where related work should land.

## Purpose

This folder exposes the Hybrid Option 3 shim API used by keeper-migrate and other embedders. It wraps Keeper Manifest CLI workflows in typed Python functions while preserving the standalone `keeper-manifest` executable as the source of truth.

## Key files

| File | Role |
|---|---|
| `__init__.py` | Public shim functions such as `adopt`, `plan`, `apply`, `diff`, `verify`, `audit_explain`, `bundle`, and `discover`. |
| `_descriptor.py` | Machine-readable shim descriptor returned by `keeper-manifest shim-info`. |
| `_types.py` | Public dataclasses returned by shim calls. |

## Relationships

**Imported by:** keeper-migrate integration paths, `keeper_manifest cli cmd_shim_info.py`, tests, and external embedders.

**Imports from:** `keeper_manifest.cli.*`, `keeper_manifest.core.planner.Plan`, and shim-local descriptor/type modules.

## Entry points for agents

When you need to expose a new embeddable workflow -> start at `__init__.py` and update `_descriptor.py`.

When you need to change return shapes -> start at `_types.py`, then update callers and tests.

When you need to inspect published capability -> run `keeper-manifest shim-info`.

## Do NOT touch without review

- Public function names and dataclass fields - keeper-migrate may depend on them.
- Deprecated alias behavior - removal needs the documented Keeper Manifest 1.0 path.
- Descriptor contract/version strings - external discovery uses them.
- CLI invocation semantics - shim should not invent behavior that CLI lacks.

## Design requirements check

| Requirement | Status | Notes |
|---|---|---|
| Embedding without merging into a host tool | PASS | Shim keeps Keeper Manifest standalone. |
| Discoverable capability surface | PASS | `shim-info` exposes descriptor data. |
| Typed return objects | PASS | `_types.py` centralizes result shapes. |
| Full workflow coverage | PARTIAL | Some operations remain CLI-wrapper style. |

## Reasoning notes

The shim exists to make integration cheap without merging Keeper Manifest into keeper-migrate. That means duplication should stay low: wrap stable CLI/core behavior, document it in the descriptor, and avoid adding a second implementation path.
