# SCAFFOLD - docs/msp

This scaffold explains what this directory contains and where related work should land.

## Purpose

This folder documents MSP-specific Keeper Manifest workflows, especially managed-company manifests and target-admin provisioning. It gives agents a smaller entry point than the full Commander and completion-plan docs.

## Key files

| File | Role |
|---|---|
| `README.md` | MSP documentation entry point and supported workflow summary. |
| `target-admin-provisioning.md` | Target managed-company admin provisioning pattern and caveats. |

## Relationships

**Imported by:** operators, Keeper Manifest/keeperCMD integration agents, and live-run planning notes.

**Imports from:** `keeper_manifest/core/models_msp.py`, `keeper_manifest/providers/commander_service.py`, Commander MSP behavior, and test-harness evidence.

## Entry points for agents

When you need MSP support status -> start at `README.md`.

When you need target-admin setup details -> start at `target-admin-provisioning.md`.

When you need code behavior -> check `keeper_manifest/core/models_msp.py`, `keeper_manifest/core/msp_diff.py`, and provider MSP modules.

## Do NOT touch without review

- Claims about live MSP apply support - must match provider tests and lab evidence.
- Target-admin credential handling instructions - secrets must stay out of docs.
- Commander command names - operators copy these during live work.

## Design requirements check

| Requirement | Status | Notes |
|---|---|---|
| MSP docs isolated from general docs | PASS | This folder is focused and small. |
| Target-admin path documented | PASS | Dedicated provisioning doc exists. |
| Import/adoption caveats clear | PARTIAL | Re-check against completion plan before editing. |

## Reasoning notes

MSP behavior crosses Keeper Manifest, Commander, keeperCMD, and the lab harness. Keeping a focused docs folder reduces accidental overclaiming in the main docs while still giving agents a direct place to verify support boundaries.
