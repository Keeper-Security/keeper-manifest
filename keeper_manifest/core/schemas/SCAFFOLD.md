# SCAFFOLD - keeper_manifest/core/schemas

This scaffold explains what this directory contains and where related work should land.

## Purpose

This folder packages JSON Schema contracts for Keeper Manifest manifest families. The loader uses these files for offline validation before semantic rules, graph checks, provider binding checks, or live apply paths run.

## Key files

| File | Role |
|---|---|
| `pam-environment.v1.schema.json` | Backward-compatible top-level PAM schema path. |
| `pam-environment/` | Canonical PAM family schema directory. |
| `keeper-vault/`, `keeper-vault-sharing/` | Vault and sharing family schemas. |
| `msp-environment/` | MSP managed-company manifest schema. |
| `keeper-*`, `ai-*`, `workflow*`, `rotation-policy/` | Packaged family schema directories. |
| `_meta/x-keeper-live-proof.schema.json` | Shared live-proof metadata extension schema. |
| `CONVENTIONS.md` | Schema authoring and metadata conventions. |
| `__init__.py` | Package marker for importlib resources. |

## Relationships

**Imported by:** `keeper_manifest/core/schema.py`, CLI validation, tests, examples validation, and public docs.

**Imports from:** no Python code at runtime beyond package resource loading.

## Entry points for agents

When you need to add a schema family -> create a family directory, add a `*.v1.schema.json`, and wire `schema.py`.

When you need to change a required field -> update schema, Pydantic model, examples, and tests in one pass.

When you need live-proof metadata -> start at `_meta/x-keeper-live-proof.schema.json`.

## Do NOT touch without review

- `$id`, `schema`, and version strings - external manifests can depend on them.
- Required fields - changes can invalidate existing manifests.
- PAM/vault schema paths - both legacy and canonical locations may be referenced.
- `_meta/` extension shape - docs and live-proof checks rely on it.

## Design requirements check

| Requirement | Status | Notes |
|---|---|---|
| Offline structural validation | PASS | Schemas are packaged with the wheel. |
| Multi-family discoverability | PASS | Families are grouped by directory. |
| Model/schema parity | PARTIAL | Parity depends on paired tests for each family. |
| Stable versioning | PASS | v1 filenames make compatibility explicit. |

## Reasoning notes

Schemas catch shape errors before provider logic sees a manifest. Keep them boring and explicit: schema changes should move with models, examples, tests, and capability docs so agents do not infer support from a schema alone.
