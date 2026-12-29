# Agent runbook - Keeper Manifest

Onboarding and safe defaults for autonomous agents and new contributors.

## 1. Quick orientation (~3 minutes)

### What this repo is

**Keeper Manifest** (package `keeper-manifest`) is a Python SDK and CLI that turns YAML/JSON **manifests** into a deterministic lifecycle for Keeper tenants: declarative description of PAM environments, vault records, sharing, MSP companies, KSM apps, enterprise snapshots, and many additional **schema families** (policy, workflow, compliance-oriented manifests). It ships a **mock** provider for offline work and a **commander** provider that drives the `keepercommander` / `keeper` CLI surfaces against a live tenant.

### Mental model

```text
manifest  →  validate  →  plan  →  apply
                 │           │
                 │           └── diff (same plan, field-level view)
                 └── import / export where supported
```

- The manifest is the **source of truth** for resources the SDK **owns** (ownership markers).
- **plan** compares manifest to discovered live state; **apply** executes the plan via the selected provider.

### File tree (key paths)

| Path | Role |
|------|------|
| `src/keeper_manifest/core/` | Manifest schema registry, models, graph, diff, planner, preview gates, redact |
| `src/keeper_manifest/providers/` | `MockProvider`, `CommanderCliProvider`, `CommanderServiceProvider` (live MSP managed-company apply - `commander_service_provider.py`), `CommanderLibraryProvider` (Library-provider scaffold only; not production-wired) |
| `src/keeper_manifest/cli/` | `keeper-manifest` Click entrypoint, Rich rendering, report/live helpers |
| `tests/` | Unit and integration tests (use `KEEPER_MANIFEST_PREVIEW=1` when preview families are involved) |
| `examples/` | Example manifests |
| `docs/` | User and agent docs, capability status, validation stages |
| `scripts/smoke/` | Committed live-smoke harness - preferred path for tenant mutation proof |

### Exit codes (binding)

Same contract as [`AGENTS.md`](https://github.com/Keeper-Security/keeper-manifest/blob/main/AGENTS.md):

| Code | Meaning | Action |
|------|---------|--------|
| 0 | success / clean plan | continue |
| 1 | unexpected error | inspect stderr; retry once, then report |
| 2 | schema invalid (`validate`) **or** changes present (`plan` / `diff`) | disambiguate by subcommand |
| 3 | unresolved `uid_ref` / cycle | fix manifest links |
| 4 | plan has conflicts | `plan --json` → inspect `changes[*].reason` |
| 5 | provider / capability error | stderr carries `next_action` |

Exit **2** is **intentionally overloaded** - see [`VALIDATION_STAGES.md`](../reference/VALIDATION_STAGES.md).

---

## 2. Boot checklist (start of session)

1. Read the repo-root contributor scaffold locally when authoring changes; it is not part of the public documentation site.
2. **Run product smoke** (from repo root):
   ```bash
   keeper-manifest doctor && keeper-manifest validate examples/pam-environment/minimal.yaml
   ```
   Confirm green before large edits; contributor quality gates live in [`../operations/testing.md`](../operations/testing.md).
3. **`git status` and `git log --oneline -5`** - know your branch and recent commits.
4. **Read [`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md)** - each capability: supported / preview-gated / upstream-gap.
5. **Read [`CAPABILITY_MATRIX.md`](../capabilities/CAPABILITY_MATRIX.md)** - per-family Commander command inventory (generated; do not hand-edit).

---

## 3. Development workflow

### Adding a new manifest family

1. **Model** - Add or extend a typed model under `src/keeper_manifest/core/models_*.py` (or `vault_models.py` / `msp_models.py` as appropriate); follow neighbouring patterns.
2. **Schema** - Add the family schema under `src/keeper_manifest/core/schemas/` (or project convention).
3. **Registration** - Add the family key to `SCHEMA_RESOURCE_BY_FAMILY` in `src/keeper_manifest/core/schema.py`; if controlled/preview-only, add to `PRIVATE_FAMILIES` and wire `_private_families` if needed.
4. **Loader** - Extend `load_declarative_manifest` / `_load_private_manifest` in `src/keeper_manifest/core/manifest.py` when the family returns a typed object for planning.
5. **Tests** - Offline round-trips, schema validation, and planner tests mirroring similar families.
6. **Examples** - One minimal manifest under `examples/` if useful to humans/agents.
7. **Docs** - Update [`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md) classification; regenerate CAPABILITY_MATRIX when Commander inventory changes (`scripts/sync_upstream.py` per that file's header).

### Adding Commander apply support

1. **Discover API** - Confirm Commander verb exists; use [`COMMANDER.md`](../capabilities/COMMANDER.md) and [`CAPABILITY_MATRIX.md`](../capabilities/CAPABILITY_MATRIX.md).
2. **Provider** - Implement discovery/apply in `src/keeper_manifest/providers/commander_cli.py` (or specialised module it calls); keep mutations behind `apply_plan` / family-specific hooks.
3. **Tests** - Mock subprocess / provider unit tests; optional `src/tests/live/` per [`LIVE_TEST_RUNBOOK.md`](../operations/testing.md).
4. **Capability docs** - Update [`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md) and regenerate [`CAPABILITY_MATRIX.md`](../capabilities/CAPABILITY_MATRIX.md) when upstream tracking changes.

### Fixing a `CapabilityError`

1. Read `reason` and `next_action` on stderr (exit 5).
2. If `next_action` names a missing Commander hook → classify **upstream-gap** in CAPABILITY_STATUS.md; do not "paper over" with silent retries.
3. If the hook exists but provider code is missing → implement in `commander_cli.py` and tests.
4. If preview-gated manifest keys are involved → `KEEPER_MANIFEST_PREVIEW=1` in test env; see [`VALIDATION_STAGES.md`](../reference/VALIDATION_STAGES.md) / preview module.

### Running live smoke

- **When** - After changes that touch commander provider, discovery, or apply paths; before claiming live proof.
- **How** - Use committed `scripts/smoke/smoke.py` (and `keeper-manifest live-smoke` only via the supported runbook); see [`scripts/smoke/README.md`](https://github.com/Keeper-Security/keeper-manifest/blob/main/scripts/smoke/README.md) and [`LIVE_TEST_RUNBOOK.md`](../operations/testing.md).
- **Env** - KSM-backed or Commander session per runbook; **never** print secrets, `KEEPER_*` passwords, TOTP seeds, or tokens in logs.
- **Interpret** - Non-zero exit + stderr `next_action`; smoke transcripts must pass leak checks.

---

## 4. Common agent pitfalls

- **Mock enterprise IDs** - Never treat **MockProvider**'s stable `mc_id` (hash-derived) as a real Commander enterprise / managed-company ID for live calls.
- **Subprocess tests + env** - Always call `strip_keeper_env(monkeypatch)` (or equivalent) in tests that mock Commander; real `KEEPER_*` vars on the host otherwise leak into fake Commander sessions.
- **`validate --online` + provider** - Online tenant checks require `--provider commander` where documented; with `mock`, discovery is in-memory - not a live tenant (see `keeper-manifest validate` behaviour for vault/enterprise).
- **Git remotes** - **Maintainer reference** work often uses `origin` (`keeper-manifest.git`); the **public** mirror commonly uses `public` (`keeper-manifest.git`). Push **controlled** work to `origin` unless release process says otherwise.
- **Preview families** - Set `KEEPER_MANIFEST_PREVIEW=1` for tests/examples that use preview-gated manifest keys (see `keeper_manifest.core.preview`).

---

## 5. Provider quick reference

| Provider | What it does | When to use | Env / config |
|----------|--------------|-------------|----------------|
| **mock** | In-memory state; deterministic; stable fake IDs | CI, offline development, unit tests | None required |
| **commander** | Live tenant via `keepercommander` / session | `plan` / `apply` / `validate --online` against real tenant | `KEEPER_EMAIL`, `KEEPER_PASSWORD`, `KEEPER_TOTP_SECRET` (optional pattern), `KEEPER_CONFIG`, `KEEPER_DECLARATIVE_FOLDER` (vault/sharing scope), etc. - see [`LOGIN.md`](LOGIN.md) |
| **service** | HTTP service mode | Future / integrations | `KEEPER_SERVICE_URL`, `KEEPER_SERVICE_API_KEY` |

---

## 6. Manifest family index

All families registered in `src/keeper_manifest/core/schema.py` `SCHEMA_RESOURCE_BY_FAMILY` (includes controlled-hook extensions such as `keeper-drive.v1` when present). `PRIVATE_FAMILIES` is the preview/controlled subset documented in schema.

**Columns:** *Apply* is a coarse snapshot - always prefer **[`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md)** for GA/support truth.

| Schema name | Model / module | Apply (coarse) | Notes |
|-------------|----------------|----------------|-------|
| `ai-act-profile.v1` | `models_ai_act.py` | validate / controlled | Profile / compliance-oriented |
| `ai-agent-trust-chain.v1` | `models_trust_chain.py` | validate / controlled | Trust-chain policies |
| `ai-agent.v1` | `models_ai_agent.py` | typed load; plan varies | Public builds control this family through packaging policy |
| `ai-token.v1` | `models_ai_token.py` | validate / controlled | Short-lived AI capability bundles |
| `cloud-jit.v1` | `models_cloud_jit.py` | validate / controlled | Multi-cloud JIT |
| `cmmc-profile.v1` | `models_cmmc.py` | validate / controlled | CMMC profile |
| `compliance-bundle.v1` | `models_compliance.py` | validate / controlled | Compliance bundles |
| `continuous-evidence-stream.v1` | `models_evidence_stream.py` | validate / controlled | Evidence streaming |
| `cspm-remediation.v1` | `models_cspm.py` | validate / controlled | CSPM bridge |
| `db-access-policy.v1` | `models_db_access.py` | validate / controlled | DB access policy |
| `dora-profile.v1` | `models_dora.py` | validate / controlled | DORA profile |
| `epm-policy.v1` | schema (+ controlled hook if any) | validate | Semi-public policy family |
| `gateway-ha.v1` | `models_gateway_ha.py` | validate / controlled | Gateway HA |
| `itsm-approval-gate.v1` | `models_itsm_gate.py` | validate / controlled | ITSM gate |
| `jit-access.v1` | `models_jit.py` | validate / controlled | JIT / ephemeral |
| `keeper-ai-policy.v1` | `models_ai_policy.py` | validate / controlled | AI session governance |
| `keeper-drive.v1` | `models_keeper_drive.py` | validate / controlled | When packaged via controlled hook |
| `keeper-enterprise.v1` | `models_enterprise.py` | validate; import mock-only | Commander import marker writes track the provider import roadmap |
| `keeper-epm.v1` | `models_epm.py` | plan upstream-gap | Offline diff; see CAPABILITY_STATUS.md |
| `keeper-integrations-events.v1` | `models_integrations_events.py` | plan upstream-gap | Automator/events |
| `keeper-integrations-identity.v1` | `models_integrations_identity.py` | plan upstream-gap | SCIM/automator |
| `keeper-k8s-eso.v1` | `models_k8s_eso.py` | delivery provider | K8s/ESO YAML + kubectl boundary |
| `keeper-ksm.v1` | `models_ksm.py` | commander+mock | KSM app lifecycle (provider-gated) |
| `keeper-pam-extended.v1` | `models_pam_extended.py` | plan conflict / stripped public | Extended PAM |
| `keeper-privileged-access.v1` | `models_privileged_access.py` | typed load | Plan/apply per CAPABILITY_STATUS.md |
| `keeper-saas-rotation.v1` | `models_saas_rotation.py` | typed load | Plan/apply per CAPABILITY_STATUS.md |
| `keeper-scim.v1` | `models_scim.py` | validate / controlled | SCIM manifest |
| `keeper-siem.v1` | `models_siem.py` | plan upstream-gap | SIEM integration |
| `keeper-terraform.v1` | `models_terraform.py` | delivery provider | Terraform generated HCL boundary |
| `keeper-tunnel.v1` | `models_tunnel.py` | typed load | Plan/apply per CAPABILITY_STATUS.md |
| `keeper-vault-sharing.v1` | `models_vault_sharing.py` | commander+mock | Sharing graph |
| `keeper-vault.v1` | `vault_models.py` | commander+mock | Vault L1 |
| `keeper-workflow.v1` | `models_workflow.py` | typed load | Plan/apply per CAPABILITY_STATUS.md |
| `mcp-secrets-binding.v1` | `models_mcp.py` | validate / controlled | MCP secrets governance |
| `msp-environment.v1` | `msp_models.py` | mock apply; commander discover | Commander apply/import limitations - CAPABILITY_STATUS.md / COMMANDER.md |
| `nhi-agent.v1` | `models_nhi.py` | validate / controlled | NHI governance |
| `pam-connection-profile.v1` | `models_connection_profile.py` | typed load | Connection profiles |
| `pam-environment.v1` | `models.py` (`Manifest`) | commander+mock | Core PAM |
| `pipeline-ephemeral-environment.v1` | `models_pipeline_env.py` | validate / controlled | CI ephemeral PAM |
| `pqc-policy.v1` | `models_pqc.py` | validate / controlled | PQC migration |
| `rotation-policy.v1` | `models_rotation.py` | typed load | Rotation policy |
| `secret-scanner-bridge.v1` | `models_secret_scanner.py` | validate / controlled | Secret-scan bridge |
| `slack-approval-gate.v1` | `models_slack_gate.py` | validate / controlled | Slack gate |
| `spiffe-binding.v1` | `models_spiffe.py` | validate / controlled | SPIFFE binding |
| `workflow-gate.v1` | `models_workflow_gate.py` | validate / controlled | PAM approval chains |

*Family count and `keeper-drive` / controlled registrations reflect the active `schema.py` + `_private_families` hook in your checkout - run `python3 -c "from keeper_manifest.core.schema import SCHEMA_RESOURCE_BY_FAMILY; print(len(SCHEMA_RESOURCE_BY_FAMILY), sorted(SCHEMA_RESOURCE_BY_FAMILY))"` to list exactly.*

---

## 7. Adopt what already exists

Lift manually created vault records / PAM rows under Keeper Manifest ownership:

1. **PAM JSON on disk** - For a Commander-shaped `project.json`, run `keeper-manifest export project.json -o env.yaml` to produce a full manifest, then `keeper-manifest validate` / `keeper-manifest plan` before `keeper-manifest import` (adopt + markers) or `keeper-manifest apply`.
2. **Discover unmanaged rows only** - When you have (or mock) export JSON and want a *starter* manifest listing only resources **without** Keeper Manifest ownership markers, run:

   ```bash
   keeper-manifest --provider mock discover --input project.json -o discovered.yaml
   ```

   Each emitted resource includes `manager: discovered` so ownership stays outside the SDK until adoption. The **commander** provider is not supported for this command: export JSON first (`keeper pam project export --output project.json`), then use mock mode on that file or run `keeper-manifest export` as above.

---

## See also

- [`AGENTS.md`](https://github.com/Keeper-Security/keeper-manifest/blob/main/AGENTS.md) - command table, JSON contracts, guardrails
- [`VALIDATION_STAGES.md`](../reference/VALIDATION_STAGES.md) - what `validate` stages mean
- `keeper-manifest orient` - compact CLI orientation
- `keeper-manifest doctor` - environment and dependency sanity checks
