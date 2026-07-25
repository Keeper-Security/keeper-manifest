# SCAFFOLD - keeper_manifest/providers

This scaffold explains what this directory contains and where related work should land.

## Purpose

This folder contains backend implementations that satisfy `keeper_manifest.core.interfaces.Provider`: offline mocks, Commander CLI/library/service paths, and family-specific adapters. Providers are where pure plans become live or simulated outcomes.

## Key files

| File | Role |
|---|---|
| `mock.py` | Offline provider used by examples, tests, and dry semantic checks. |
| `mock_family_apply.py` | Reusable MockProvider family-apply outcome helpers. |
| `mock_record_apply.py` | Generic MockProvider record apply helpers for PAM, vault, and sharing rows. |
| `mock_ksm.py` | In-memory `keeper-ksm.v1` mock provider and marker state. |
| `commander_cli.py` | Main live Commander provider and dispatch hub. |
| `_commander_cli_helpers.py` | Pure parsing/normalization helpers extracted from the live provider. |
| `_commander/` | Family-specific Commander operations mixed back into the live provider. |
| `_commander_mixins/` | Transport and domain mixins for vault, MSP, sharing, rotation, KSM, and PAM. |
| `commander_library_provider.py` | Library-provider native Commander library provider behind `KEEPER_MANIFEST_LIBRARY_PROVIDER_LIVE=1`. |
| `commander_service.py` / `service_client.py` | Commander Service Mode HTTP provider and client. |
| `terraform_provider.py`, `k8s_eso_provider.py`, `siem_provider.py` | Non-PAM family providers. |
| `keeper_manifest_spec_provider.py` | Standalone provider for `keeper-manifest-spec.v1` (in-memory backend for tests + mock, Commander-wired backend for live use; does not couple to `_VaultMixin`). |
| `tree_share_discovery.py` | Parse `tree --format=json` share ACLs (release tip / next tag). |
| `commander_version.py` | Package-level Commander capability probes and mismatch diagnostics. |

## Relationships

**Imported by:** `keeper_manifest/cli/main.py`, tests, and selected integrations.

**Imports from:** `keeper_manifest.core.*`, Commander packages, subprocess, REST clients, and provider-local mixins/helpers.

## Entry points for agents

When you need offline behavior -> start at `mock.py:MockProvider`.

When you need live Commander behavior -> start at `commander_cli.py:CommanderCliProvider`, then follow the mixin/helper import.

When you need Commander capability checks -> start at `commander_version.py`.

When you need service mode -> start at `commander_service.py:CommanderServiceProvider`.

## Do NOT touch without review

- Live delete/update paths - they must remain marker-scoped and redacted.
- `_commander_mixins/transport*.py` - authentication and subprocess/service boundaries are fragile.
- `CommanderLibraryProvider` gate - do not promote without explicit operator approval.
- Capability conflict strings - operators use them as copy-paste next actions.
- Any test that mocks `_run_cmd` - never let unit tests invoke real Commander.

## Design requirements check

| Requirement | Status | Notes |
|---|---|---|
| Provider protocol implemented | PASS | Mock and Commander paths expose required methods. |
| Offline tests avoid live Commander | PASS | Tests mock subprocess and Commander surfaces. |
| Capability gaps surfaced as conflicts | PASS | Unsupported surfaces become plan/apply conflicts. |
| Native library cut-over ready | PARTIAL | Implemented behind Library-provider gate only. |

## Reasoning notes

Providers are deliberately explicit because live Keeper mutations need readable blast radius. Mock provider breadth keeps core and CLI testable without credentials, while Commander-specific details remain quarantined here rather than leaking into models or planners.
