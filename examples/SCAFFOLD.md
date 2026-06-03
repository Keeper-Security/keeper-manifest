# SCAFFOLD - examples

This scaffold explains what this directory contains and where related work should land.

## Purpose

This folder contains copyable manifests and scenario folders that demonstrate supported Keeper Manifest schema families. Examples should be safe, secret-free, and validate without preview flags unless a subfolder explicitly says otherwise.

## Key files

| File | Role |
|---|---|
| `pamMachine.yaml`, `pamDatabase.yaml`, `pamDirectory.yaml` | Minimal PAM resource examples. |
| `pamRemoteBrowser.yaml` | Remote browser example with supported connection settings. |
| `vault-records.yaml` | Vault record examples across supported record types. |
| `vault-record-types.yaml` | Custom record-type declaration sample. |
| `sharing.example.yaml` | Keeper vault sharing family sample. |
| `msp/` | MSP managed-company examples. |
| `scaffold_only/` | Tiny packaged-family starter manifests. |
| `0*-*/` | Workflow examples for verify, import, rehearse, audit, MCP, and MSP bootstrap. |
| family subdirs | Focused examples for AI, compliance, KSM, Kubernetes, Terraform, and other packaged families. |

## Relationships

**Imported by:** docs, tests, CI example validation, and agents looking for starting manifests.

**Imports from:** schema families under `keeper_manifest/core/schemas/` and CLI validation semantics.

## Entry points for agents

When you need a new manifest sample -> start from the closest root `*.yaml` or family subdir.

When you need CI-safe examples -> run `python -m keeper_manifest.cli validate <example>`.

When you need invalid fixtures -> use `tests/fixtures/`, not this folder.

## Do NOT touch without review

- Real tenant UIDs, secrets, tokens, TOTP seeds, or controlled hostnames - examples are public-safe inputs.
- Preview-only features in root examples - they should validate clean by default.
- legacy migration workflow folders - they double as documentation of integration contracts.
- `scaffold_only/` filenames - external agents may reference them.

## Design requirements check

| Requirement | Status | Notes |
|---|---|---|
| Validate-clean examples | PASS | Root examples are covered by tests/CI. |
| Broad family coverage | PASS | Many packaged families have subdir examples. |
| Public-safe data | PASS | Placeholders are expected; real secrets are forbidden. |
| Mock-plan coverage everywhere | PARTIAL | Some examples are schema-only by design. |

## Reasoning notes

Examples are meant to be boring and dependable. Full edge coverage belongs in tests; examples should help an agent or operator start a manifest without accidentally adopting unsupported live behavior or leaking environment-specific data.
