# SCAFFOLD - docs/api

This scaffold explains what this directory contains and where related work should land.

## Purpose

This folder documents public API stability commitments for importable Python surfaces and machine-readable contracts. It is the place to clarify what agents can rely on across releases.

## Key files

| File | Role |
|---|---|
| `stability.md` | API tiering and compatibility expectations. |

## Relationships

**Imported by:** contributors, downstream embedders, release reviewers, and agents choosing between CLI vs Python APIs.

**Imports from:** package exports in `keeper_manifest/core/__init__.py`, shim APIs, CLI JSON contracts, and release policy.

## Entry points for agents

When you need to expose a new public Python symbol -> start at `stability.md` and the owning package `__init__.py`.

When you need to deprecate a surface -> document tier impact here before changing code.

## Do NOT touch without review

- Stability tier definitions - they affect downstream compatibility promises.
- Deprecation timelines - coordinate with release notes and changelog.
- Public API examples - stale examples mislead agents more than missing examples.

## Design requirements check

| Requirement | Status | Notes |
|---|---|---|
| API contract has a home | PASS | `stability.md` exists. |
| Tiers guide public exports | PASS | Use it before adding `__init__` exports. |
| Full generated API reference | PARTIAL | This folder is policy, not generated docs. |

## Reasoning notes

Keeper Manifest has both CLI and Python consumers. This folder prevents every importable helper from becoming accidental public API by forcing agents to classify stability before expanding exports.
