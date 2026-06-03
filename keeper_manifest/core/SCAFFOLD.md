# SCAFFOLD - keeper_manifest/core

This scaffold explains what this directory contains and where related work should land.

## Purpose

This folder holds Keeper Manifest's pure domain logic: manifest models, schema loading, graph ordering, diffing, planning, ownership metadata, redaction, and resource limits. It should stay importable without Keeper Commander, subprocesses, or network access.

## Key files

| File | Role |
|---|---|
| `manifest.py` | Loads YAML/JSON documents and routes PAM vs multi-family manifests. |
| `models.py` | Pydantic PAM manifest surface and resource objects. |
| `diff.py` | PAM desired-vs-live change classification and conflict rules. |
| `planner.py` | Converts changes into ordered plan summaries. |
| `interfaces.py` | Provider protocols and shared data contracts. |
| `outcome_helpers.py` | Shared constructors for provider `ApplyOutcome` rows. |
| `metadata.py` | Ownership marker encode/decode and marker constants. |
| `vault_models.py` / `vault_diff.py` | Keeper vault manifest model and scalar diff behavior. |
| `models_keeper_manifest_spec.py` | Typed model + diff function for `keeper-manifest-spec.v1` (store YAML manifests as vault records; family-independent, no coupling to `keeper-vault.v1`). |
| `models_*.py` / `*_diff.py` | Packaged family models and offline diff helpers. |
| `resource_limits.py` | Bounded file/JSON/YAML loading primitives used by CLI and integrations. |
| `jit_access_diff.py` | Computes diff for `jit-access.v1` manifests; contains `rotation_on_release` CONFLICT gate (preview-gated). |
| `personal_shared_analyzer.py` | Pure scoring logic for personal-to-shared promotion detection. `Candidate` dataclass + 4 signals. |
| `agent_broker.py` | Orchestrator for `keeper-manifest run`: manifest→validate→acquire→audit→inject→exec pipeline (Capability 2). |
| `credential_refs.py` | **Tier-2 credential references.** `parse_ref()` parses `password_ksm_ref` / `value_ksm_ref` / `*_env_ref` notation (`UID`, `UID:field`, `UID:field:label`, `env:VAR`). `CredentialResolver.resolve_ref()` reads the live value from KSM (or env) at apply time. `scan_manifest_credential_fields()` walks a manifest doc reporting every credential field's current pattern. `inject_ref_into_manifest()` rewrites a manifest doc in-memory to add a ref. Whitelist constants drive redaction (`CREDENTIAL_REF_KEYS`). |
| `sealed.py` | Sealed-manifest detection + credential leakage scanner. `detect_sealed(path, doc)` returns whether a file must be applied with `--ack-sealed`. `scan_for_leaks(doc)` returns plain-text credential paths while recognising ref keys (`*_ksm_ref` / `*_env_ref`) as safe. |

## Relationships

**Imported by:** `keeper_manifest/cli/`, `keeper_manifest/providers/`, `keeper-manifest-mcp-server/`, `keeper_manifest/shim/`, tests, selected scripts.

**Imports from:** standard library, Pydantic, PyYAML/jsonschema helpers, and packaged schema files under `keeper_manifest/core/schemas/`.

## Entry points for agents

When you need to change manifest loading -> start at `manifest.py:load_declarative_manifest`.

When you need to change planning semantics -> start at `diff.py:compute_diff` and `planner.py:build_plan`.

When you need to add a family -> copy the nearest `models_*.py` + `*_diff.py` pair and register schema loading in `schema.py`.

When you need to change vault behavior -> start at `vault_models.py`, `vault_diff.py`, and `vault_graph.py`.

## Do NOT touch without review

- `metadata.py` marker names and payload keys - changing them breaks ownership detection.
- `models.py` `extra` behavior - this is a compatibility contract for manifests.
- `diff.py` conflict/adoption rules - these decide whether Keeper Manifest may touch live records.
- `redact.py` patterns - regression can leak secrets into CLI, reports, or MCP.
- `resource_limits.py` defaults - these are security controls, not tuning knobs.

## Design requirements check

| Requirement | Status | Notes |
|---|---|---|
| Pure logic, no provider I/O | PASS | Keep Commander and subprocess calls out of this folder. |
| Deterministic plan inputs | PASS | Models, graph, and diff code are test-heavy and offline. |
| Multi-family expansion | PARTIAL | Many families exist; support depth differs by provider. |
| Secret-safe rendering inputs | PASS | Redaction is centralized but must be applied by callers. |
| Small-file maintainability | PARTIAL | Some diff/model files are large; split only with tests. |

## Reasoning notes

- No imports from `keeper_manifest.providers.*` or `keeper_manifest.cli.*`.
- No subprocess, no `requests`, no Commander.
- Pydantic models: do not change `extra="allow"` policy.
- Marker constants (`MANAGER_NAME`, label) must match DOR `METADATA_OWNERSHIP.md` byte-for-byte.

## Reconciliation vs DOR

| DOR doc | Status | Evidence |
|---|---|---|
| `SCHEMA_CONTRACT.md` resource shapes | matched | `models.py`, `schemas/pam-environment/pam-environment.v1.schema.json` |
| `METADATA_OWNERSHIP.md` marker payload (`manifest`, `resource_type`, `parent_uid_ref`, `first_applied_at`, `last_applied_at`, `applied_by`) | matched | `metadata.py` (W1 reconciliation) |
| `DELIVERY_PLAN.md` exit codes | matched | `cli/main.py` + `errors.py`; documented in `docs/VALIDATION_STAGES.md` |
| Stage-5 `validate --online` bindings | matched | `interfaces.Provider.check_tenant_bindings()` + `tests/test_stage_5_bindings.py` |

## Recent changes
- `jit_access_diff.py` added — Capability 4: `jit-access.v1` diff with `rotation_on_release` cross-link CONFLICT gate (preview-gated).
- `personal_shared_analyzer.py` added — Capability 6: pure scoring logic for personal-to-shared promotion detection.
- `agent_broker.py` added — Capability 2: orchestrator for `keeper-manifest run` agent identity broker pipeline.
- `credential_refs.py` + `sealed.py` added — Tier-2 credential references and sealed-manifest detection. Closes the gap previously labelled "Tier 2 — External reference (future)". See `docs/security/credential-handling.md`.

## Known gaps (per [`docs/capabilities/CAPABILITY_STATUS.md`](../../docs/capabilities/CAPABILITY_STATUS.md))

- Top-level `pamUser` standalone shape — schema/model open, planner unsupported (preview-gated → v1.1).
- Nested `pamUser.rotation_settings` — **supported on Commander 18.0.0+** for `resources[].users[]`: `pam rotation edit` apply plus `pam rotation list --record-uid --format json` readback. Top-level users, resource-level rotation, and `default_rotation_schedule` remain blocked.
- RBI `pam_settings.options` — P3 RESOLVED: `_enrich_pam_remote_browser_dag_options` in `providers/commander_cli.py` merges TunnelDAG `allowedSettings` → `pam_settings.options`; E2E smoke passed; P3.1 bucket table in `docs/COMMANDER.md`.
- `keeper-vault.v1` shared-folder rows — `VaultSharedFolder` / `diff_shared_folder` are modeled offline, and `SharingSharedFolder` is modeled in `keeper-vault-sharing.v1`; Commander write primitives for create/update/memberships/permissions are wired, while full lifecycle support remains preview-gated pending second-account live proof.
Core is intentionally broad but pure. The CLI and providers can move quickly because the hard semantic decisions live here and are covered offline. The tradeoff is that adding a new family requires touching several explicit registration points; that is preferred over hidden dynamic loading because agents need predictable blast radius.
