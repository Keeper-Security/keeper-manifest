# DSK source inventory (lookup table for Wave 2 dispatches)

**Author:** subagent BB
**Date:** 2026-05-14
**Companion to:** [`dsk-to-keeper-manifest-2026-05-14.md`](./dsk-to-keeper-manifest-2026-05-14.md)

## How to use this document

This is a **lookup table**, not a narrative. Each Wave 2 subagent (CC, DD, EE,
FF) opens this doc to find:

- Where DSK's source lives (path, LOC, key symbols).
- The corresponding keeper-manifest path (when ported) and the diff-status.
- Which sub-package owns which concern.

The narrative — why we are migrating, what shape Wave 2 takes — lives in the
companion plan doc.

---

## 1 — Repository state at survey time

### `declarative-sdk-for-k/`

- **HEAD:** `29d997a` (`docs(keeper-alignment): add REVIEW_BRIEF.md for internal Keeper review`)
- **Branch:** `feat/cap-sprint-2026-05-12`
- **PyPI version:** `2.21.0`
- **Recent commits:**

  ```
  29d997a docs(keeper-alignment): add REVIEW_BRIEF.md for internal Keeper review
  0a09fbf docs: T0 round-4 verdict (5/5, 0 CRITICAL/HIGH/MEDIUM) + cap-sprint summary
  a6fedc4 fix(security): close T0 round-1-rerun MEDIUMs — audit-sink fail-closed, report size guard, drift-watch IntRange
  8b20dcc fix(security): close T0 round-3 HIGHs — dsk run fail-closed + live-smoke cleanup-always
  2a0030f refactor(cli): extract _serialise_first_manifest from _make_provider; CHANGELOG security log
  ```

- **Top-level layout:**
  - Source: `dsk/` (the canonical Python package; PyPI distribution).
  - Source: `keeper_sdk/` (deprecated re-export shim).
  - Source: `declarative_sdk_k/` (older deprecated alias; deprecated in favour of `dsk/`).
  - Tests: `tests/` (244 .py files across `_fakes/`, `security/`, `integration/`, `properties/`, `perf/`, `live/`).
  - Docs: `docs/` (126 files).
  - Examples: `examples/` (66 entries).
  - Adjacent integrations: `backstage-plugin-dsk/`, `backstage-plugin-dsk-backend/`, `crossplane/`, `kubernetes/`, `pulumi/`, `deploy/`.
  - Keeper handoff: `keeper-alignment/`, `HANDOVER.md`.
  - `pyproject.toml`, `mkdocs.yml`, `Makefile`, `LICENSE`, `NOTICE`, `SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `CHANGELOG.md`.

### `dsk-mcp-server/` (separate repo, sibling of declarative-sdk-for-k)

- 16 .py files: 9 in `dsk_mcp_server/` (server + safety + redact + receipt + mock_provider + 4 tools) + 4 in `tests/`.
- ~935 LOC total.
- Hatch-built; ships its own `dsk-mcp-server` console-script.
- Mirrors the offline read+propose contract.

### `dsk demo/` (sibling demo repo, dormant since 2026-05-08)

> NOTE: the parent dispatch refers to `dsk-demo/` but the actual on-disk path
> is `dsk demo/` (with a space). Same repo, just a name discrepancy.

- HEAD branch unknown (left dormant; not surveyed for git state by BB to
  honour the read-only constraint).
- Top-level: `04-greenfield/`, `05-spiffe/`, `compose/`, `docs/`, `evidence/`,
  `manifests/`, `notes/`, `runbooks/`, `scripts/`, `AGENTS.md`, `PITCH.md`,
  `PLAYBOOK.md`, `README.md`, `RUNBOOK.md`.
- Pivots around the MSP lab tenant (`msawczyn+msplab@acme-demo.com`).
- **Imports `dsk` and references `../declarative-sdk-for-k/`** — will break
  post-migration; see Section I risk #10 in the plan doc.

### `keeper-manifest-staging/` (canonical, in-flight)

- **HEAD:** `e519a3b` (`demo/msp-lab: G4-retry-retry Phase B HALTED -- pending-invite delete wire mismatch`)
- **Branch:** `chore/initial-drop`
- **Source:** `keeper_manifest/` (246 .py files, 60,659 LOC).
- **Sibling distributions:**
  - `keeper-manifest-mcp-server/` (16 .py files, ~735 LOC; line-by-line port of `dsk-mcp-server/` with namespace renamed).
  - `keeper-manifest-webui/`.
  - `keeper-manifest-drift-watch/`.
- **Tests:** `tests/` (261 .py files; 15 net new vs DSK).
- **Docs:** `docs/` (111 files; 15 fewer than DSK — gap to triage in Wave 2F).
- **Examples:** `examples/` (66 entries; identical top-level to DSK).
- Working tree clean at survey time.

---

## 2 — DSK Python source: per-sub-package inventory

Total: **224 non-`__init__.py` modules** in `dsk/`, **58,446 LOC** across all
.py files (including __init__.py).

### 2.1 `dsk/` package root

| File | LOC | Purpose | Public symbols |
|---|---:|---|---|
| `__init__.py` | 46 | Package root + absorption API | `__version__`, `shim`, `KsmManifestV1`, `SharingManifestV1`, `VaultManifestV1`, `PolicyManifestV1` |

### 2.2 `dsk/cli/` (15 modules + 4 sub-packages)

The CLI is the single biggest concentration of code in DSK. `cli/main.py`
alone is 4951 LOC and contains every Click subcommand registration.

| File | LOC | Purpose |
|---|---:|---|
| `cli/main.py` | 4951 | Top-level Click group; ~80 subcommands; provider construction; plan-context loaders; per-family change builders |
| `cli/cmd_import_from_keepercmd.py` | 1214 | Adopt unmanaged matching records into a manifest; ownership marker writeback |
| `cli/_report/vault_health.py` | 714 | Vault-health report (Commander-backed, redacted) |
| `cli/_report/team_roles.py` | 327 | Team + role report |
| `cli/audit_chain.py` | 296 | Cryptographic audit chain append + verify |
| `cli/cmd_rehearse_report.py` | 267 | Rehearsal-vs-apply report |
| `cli/_live/runbook.py` | 271 | Live tenant runbook executor |
| `cli/_live/transcript.py` | 231 | Transcript renderer |
| `cli/cmd_bundle.py` | 227 | Composable manifest bundle helpers |
| `cli/discover.py` | 224 | Discover unmanaged PAM resources → skeleton YAML |
| `cli/_precommit/scan.py` | 218 | Pre-commit secret scanner |
| `cli/_report/personal_shared.py` | 224 | Personal-shared analyzer report |
| `cli/cmd_discover.py` | 216 | Discovery dispatch (delegates to `cli/discover.py`) |
| `cli/_report/compliance.py` | 185 | Compliance report runner |
| `cli/_run/audit.py` | 182 | `dsk run` audit chain |
| `cli/_report/role_report.py` | 179 | Role report |
| `cli/cmd_verify.py` | 174 | Cross-manifest reference + ownership audit |
| `cli/cmd_scan.py` | 166 | On-demand secret scan / scope analyser |
| `cli/cmd_drift_watch.py` | 165 | Long-running drift detector daemon (preview-gated) |
| `cli/_report/common.py` | 164 | Report common helpers |
| `cli/_report/runner.py` | 154 | Report dispatch runner |
| `cli/_run/acquire.py` | 151 | `dsk run` credential acquire |
| `cli/_report/team_report_cmd.py` | 140 | Team report Click command |
| `cli/_precommit/emit.py` | 130 | Pre-commit JSON emitter |
| `cli/_precommit/patterns.py` | 119 | Pre-commit pattern definitions |
| `cli/cmd_audit.py` | 121 | Append + verify the cryptographic audit chain |
| `cli/_precommit/install.py` | 105 | Install Git pre-commit hook |
| `cli/renderer.py` | 107 | Rich renderer for plan/diff/apply output |
| `cli/_run/cmd.py` | 97 | `dsk run` Click command |
| `cli/_run/exec_child.py` | 67 | `dsk run` child process exec |
| `cli/_report/security_audit.py` | 62 | Security audit report |
| `cli/_run/inject.py` | 53 | `dsk run` env-var injection |
| `cli/_report/password.py` | 52 | Password report |
| `cli/cmd_shim_info.py` | 29 | Show shim library wiring |
| `cli/_report/ksm_usage.py` | 259 | KSM usage report |

### 2.3 `dsk/core/` (125 modules — the engine)

This is where the **engine** the parent plan refers to actually lives. The
governance facade in Wave 2A re-exports from these modules.

#### Top 20 by LOC

| File | LOC | Purpose |
|---|---:|---|
| `core/sharing_diff.py` | 1313 | Sharing-graph diff + propose helpers |
| `core/diff.py` | 1016 | `Change`, `Plan`, blast-radius graph; **canonical home for `blast_radius` engine** |
| `core/manifest.py` | 1006 | Manifest loader; multi-doc YAML; schema dispatch |
| `core/vault_diff.py` | 876 | Vault-record diff + propose helpers |
| `core/models_policy.py` | 630 | Policy manifest pydantic models |
| `core/models.py` | 610 | Cross-cutting model helpers |
| `core/schema.py` | 552 | `SCHEMA_RESOURCE_BY_FAMILY` (51 families); validator dispatch |
| `core/__init__.py` | 549 | Engine-side public API surface |
| `core/vault_models.py` | 478 | Vault pydantic models |
| `core/lock.py` | 426 | Apply-lock implementation |
| `core/personal_shared_analyzer.py` | 412 | Shared-credential analyzer |
| `core/epm_diff.py` | 384 | EPM diff |
| `core/agent_broker.py` | 377 | Agent identity broker (`dsk run` ↔ ai-token.v1) |
| `core/normalize.py` | 372 | Manifest normalization |
| `core/spiffe_runtime.py` | 360 | SPIFFE runtime helpers |
| `core/msp_diff.py` | 316 | MSP diff |
| `core/enterprise_diff.py` | 313 | Enterprise diff |
| `core/refusal.py` | 310 | `RefusalRow`, `evaluate_refusal_pack`, baseline-2026 rules; **canonical home for `refusal_explain` engine** |
| `core/models_epm.py` | 292 | EPM pydantic models |

#### Categories within `core/`

- **Models (`core/models_*.py`, ~30 files):** per-family pydantic v2 models. Each family in `SCHEMA_RESOURCE_BY_FAMILY` has one.
- **Diffs (`core/*_diff.py`, ~40 files):** per-family diff and proposal generators. Each family that supports `apply` has one.
- **Graphs (`core/*_graph.py`, 3 files):** sharing, KSM, enterprise reachability graphs.
- **Engines (top-of-mind for Wave 2A governance facade):**
  - `core/refusal.py` — refusal-pack engine.
  - `core/diff.py` — change graph + blast-radius helpers.
  - `core/personal_shared_analyzer.py` — analyzer.
  - `core/agent_broker.py` — broker.
  - `core/governance.py` (DSK) — open question: in keeper-manifest, this name is **claimed by an unrelated module** (ownership-transfer model). Recommend Wave 2A renames the keeper-manifest module to `core/governance_transfer.py` and reserves `core/governance.py` for the new façade. **Open question for parent — see plan doc Section J (add J.6 if needed).**

### 2.4 `dsk/policy/` (1 module)

| File | LOC | Purpose |
|---|---:|---|
| `policy/engine.py` | 161 | OPA + Cedar policy-as-code engine; `validate_policy`, `validate_with_opa`, `validate_with_cedar`; subprocess shells out to `opa` / `cedar` binaries |

### 2.5 `dsk/providers/` (16 modules + 2 sub-packages)

Backend adapters. Mock + Commander-CLI + service-mode + per-family REST.

| File | LOC | Purpose |
|---|---:|---|
| `providers/mock.py` | 2784 | In-memory mock provider used by tests + offline plan |
| `providers/commander_cli.py` | 2006 | Commander CLI provider (subprocess + JSON parse) |
| `providers/_commander_cli_helpers.py` | 541 | Shared CLI helpers |
| `providers/commander_service.py` | 399 | Commander service-mode provider |
| `providers/commander_library_provider.py` | 384 | Commander library-mode provider |
| `providers/k8s_eso_provider.py` | 285 | Kubernetes ESO provider |
| `providers/rest_provider_base.py` | 265 | REST provider base class |
| `providers/terraform_provider.py` | 258 | Terraform-bridge provider |
| `providers/service_client.py` | 253 | Service-mode HTTP client |
| `providers/commander_version.py` | 242 | Commander version negotiation |
| `providers/_commander_mixins/*` (10 files) | varies | per-domain mixins (vault, sharing, ksm, msp, pam_core, transport, transport_service_mode, workflow_epm) |
| `providers/_commander/*` (8 files) | varies | per-domain Commander adapters (rotation, ksm, etc.) |

### 2.6 `dsk/integrations/` (6 modules + 1 sub-package)

| File | Purpose |
|---|---|
| `integrations/cspm_bridge.py` | CSPM bridge |
| `integrations/eso_bridge.py` | ESO bridge |
| `integrations/secret_scanner_bridge.py` | Secret-scanner bridge |
| `integrations/slack_gate.py` | Slack approval gate |
| `integrations/ticket_gate.py` | ITSM ticket gate |
| `integrations/langchain.py` | LangChain integration |
| `integrations/k8s/eso.py` | Kubernetes ESO helper |

### 2.7 Other `dsk/` sub-packages

| Sub-package | Modules | Purpose |
|---|---:|---|
| `auth/` | 1 | KSM login helper protocol (`KsmLoginHelper`) |
| `crossplane/` | 1 | Crossplane provider boundary |
| `secrets/` | 3 | KSM bootstrap (`bootstrap.py`), KSM client (`ksm.py`), message bus (`bus.py`) |
| `security/` | 2 | Minisign verification (`minisign.py`), Keeper public-key store (`keeper_pubkey.py`) |
| `shim/` | 12 | Stable shim layer for keeper-migrate consumption (`_adopt`, `_audit`, `_bundle`, `_commands`, `_descriptor`, `_discover`, `_drift_watch`, `_info`, `_plan_apply`, `_rehearse`, `_runtime`, `_types`) |
| `_obs/` | 0 (init only) | Structured logging + correlation IDs (lives in `__init__.py`) |
| `core/schemas/` | 0 .py | JSON schemas (data, not code) |
| `daemon/` | 0 .py | EXCLUDED from wheel; no source files at HEAD |
| `extras/` | 0 .py | EXCLUDED from wheel; no source files at HEAD |
| `formats/` | 0 .py | EXCLUDED from wheel; no source files at HEAD |
| `mcp/` | 0 .py | EXCLUDED from wheel; no source files at HEAD (the actual MCP server lives in the separate `dsk-mcp-server/` repo) |

### 2.8 DSK CLI surface (pyproject `[project.scripts]`)

| Console script | Entry point | Notes |
|---|---|---|
| `dsk` | `dsk.cli:main` | Primary CLI |
| `dsk-mcp` | `dsk.mcp:main` | Requires `dsk[mcp]`; module is empty in source — actual implementation lives in the separate `dsk-mcp-server` repo |
| `dsk-webui` | `webui.server:run` | Requires `dsk[webui]`; module not in `dsk/` namespace |
| `pamform` | `dsk.cli:main` | Deprecated alias |
| `keeper-sdk` | `dsk.cli:main` | Deprecated alias |

### 2.9 DSK pyproject summary

- **Build backend:** `setuptools.build_meta` (>=77.0).
- **Python:** `>=3.11`.
- **Runtime deps:** click, cryptography, pydantic, networkx, pyyaml, rich, jsonschema, keepercommander, protobuf, pyotp.
- **Optional-dep groups:** dev, ksm, mcp, hcl, spiffe, slack, langchain, service, webui, integrations, full.
- **Wheel includes:** `dsk*`, `keeper_sdk*`. **Excludes:** `tests*`, `dsk.integrations*`, `dsk.daemon*`, `dsk.mcp*`, `dsk.crossplane*`, `dsk.formats*`, `dsk.extras*`, `dsk.policy*`. (Note: `dsk.policy` is excluded from the wheel — engine-level OPA/Cedar bridge is **NOT shipped to PyPI** in DSK.)

### 2.10 DSK README narrative ("what is DSK")

The DSK README leads with:

1. **Disclaimer** — "Not an official Keeper Security product."
2. **What this is** — declarative substrate for Keeper, validate/plan/apply loop, K8s/GitOps/Terraform analogy.
3. **Why this matters** — declarative tooling is table stakes at scale; PAM hasn't had it; agent era forces convergence.
4. **Status** — beta; being prepared for absorption into Keeper Security tooling.
5. **The three commands** — `validate`, `plan`, `apply`.
6. **Why use it** — reviewable change, safe by default, mock provider for CI, live provider for production, typed exit codes, built for AI agents.

The keeper-manifest README **already inherits the same narrative** (validate/plan/apply, K8s/GitOps/Terraform analogy, exit codes, agent angle). Wave 2F adds the governance/MCP climax paragraph.

### 2.11 DSK examples coverage

DSK ships 66 example entries under `examples/`:

- 5 numbered tutorials: `01-verify-existing-rundir`, `02-import-from-keepercmd`, `03-rehearse-vs-apply`, `04-audit-log-forensics`, `05-mcp-server-local-dev` + `05-msp-target-admin-bootstrap`.
- 1 family-per-directory each for: `agent_kit`, `ai-coding-agents`, `ai-policy`, `ai-tokens`, `ai_act`, `ai_agent`, `cloud-jit`, `cmmc`, `compliance`, `connection-profiles`, `cspm`, `db_access`, `db_proxy`, `dora`, `enterprise`, `epm`, `evidence-stream`, `gateway-ha`, `integrations`, `itsm_gate`, `jit`, `keeper-drive`, `mcp`, `msp`, `nhi`, `pam`, `pipeline-envs`, `pqc`, `privileged-access`, `rotation`, `saas-rotation`, `scim`, `secret-scanner`, `siem`, `slack-gate`, `spiffe-binding`, `ticket-gate`, `tunnel`, `vault`, `workflow`, `workflow-gate`, etc.
- Plus raw YAML samples: `pam-database-cluster.yaml`, `pam-machine-multi.yaml`, `pamDatabase.yaml`, `pamDirectory.yaml`, `pamMachine.yaml`, `pamRemoteBrowser.yaml`.

These become migration test cases. **Status: already mirrored to keeper-manifest** with identical structure (66 entries, same names).

---

## 3 — DSK MCP server inventory (separate repo: `dsk-mcp-server/`)

Total: 16 .py files; ~935 LOC.

### 3.1 Source modules

| File | Public symbols | Purpose |
|---|---|---|
| `dsk_mcp_server/__init__.py` | `__version__` | Package root |
| `dsk_mcp_server/server.py` | `app`, `create_server`, `list_tool_metadata`, `main`, `SERVER_NAME`, `SERVER_DESCRIPTION`, `TOOL_SPECS`, `FastMCPStub` | FastMCP app entry-point; registers all 9 tools |
| `dsk_mcp_server/safety.py` | `assert_no_apply`, `tool_response` | Read-only invariant + tool-response wrapper |
| `dsk_mcp_server/redact.py` | `redact` | Recursive payload redactor |
| `dsk_mcp_server/receipt.py` | `build_receipt` | Unsigned receipt builder for `propose_*` tools |
| `dsk_mcp_server/mock_provider.py` | `MockProvider`, `plan_yaml` | Offline data backing for all tools |
| `dsk_mcp_server/tools/__init__.py` | n/a | Tools sub-package |
| `dsk_mcp_server/tools/manifest_inspect.py` | `list_records`, `inspect_record`, `list_principals` | 3 of 9 tools |
| `dsk_mcp_server/tools/blast_radius.py` | `blast_radius` | 1 of 9 tools |
| `dsk_mcp_server/tools/refusal_explain.py` | `refusal_explain`, `policy_check` | 2 of 9 tools |
| `dsk_mcp_server/tools/plan_propose.py` | `propose_rotation`, `propose_revoke`, `propose_offboard` | 3 of 9 tools |

### 3.2 Tests (`dsk-mcp-server/tests/`)

| File | Coverage |
|---|---|
| `tests/conftest.py` | Pytest fixtures |
| `tests/helpers.py` | Shared helpers |
| `tests/test_protocol_compliance.py` | MCP protocol regression |
| `tests/test_redaction.py` | Redactor regression |
| `tests/test_manifest_inspect.py` | manifest_inspect tools |

### 3.3 The 9 tools (consolidated reference)

| Tool name (DSK) | Tool name (keeper-manifest) | Backed by |
|---|---|---|
| `dsk.list_records` | `keeper-manifest.list_records` | `MockProvider.list_records` |
| `dsk.inspect_record` | `keeper-manifest.inspect_record` | `MockProvider.inspect_record` |
| `dsk.list_principals` | `keeper-manifest.list_principals` | `MockProvider.list_principals` |
| `dsk.blast_radius` | `keeper-manifest.blast_radius` | `MockProvider.blast_radius` |
| `dsk.refusal_explain` | `keeper-manifest.refusal_explain` | inline rules in `refusal_explain.py` |
| `dsk.policy_check` | `keeper-manifest.policy_check` | inline rules in `refusal_explain.py` |
| `dsk.propose_rotation` | `keeper-manifest.propose_rotation` | `MockProvider.propose_rotation` |
| `dsk.propose_revoke` | `keeper-manifest.propose_revoke` | `MockProvider.propose_revoke` |
| `dsk.propose_offboard` | `keeper-manifest.propose_offboard` | `MockProvider.propose_offboard` |

**The "MockProvider" is not the production wiring.** When the engine
modules in `keeper_manifest.core.*` are wired in (Wave 2B), each tool will
delegate to the engine instead of `MockProvider` for live use, while keeping
`MockProvider` available for offline tests.

---

## 4 — DSK tests inventory (`declarative-sdk-for-k/tests/`)

Total: 246 .py files. Sub-directories: `_fakes/`, `security/`, `integration/`,
`properties/`, `perf/`, `live/`.

### 4.1 By area (rough buckets via filename inspection)

| Area | Approx file count | Examples |
|---|---:|---|
| Engine (core/*) | ~40 | `test_diff.py`, `test_planner.py`, `test_manifest.py`, `test_schema.py`, `test_sharing_diff_folders.py`, `test_personal_shared_analyzer.py`, `test_agent_broker.py`, `test_validate_gate.py`, `test_field_names.py`, `test_metadata.py`, `test_ksm_apply_lifecycle.py`, `test_ksm_app_create.py`, `test_ksm_app_lifecycle.py`, `test_vault_models.py`, `test_vault_diff.py`, `test_vault_validate_semantic.py`, `test_v18_gates.py`, `test_resource_limits.py`, `test_apply_order_graphs.py`, `test_apply_lock.py`, `test_checkpoint.py` |
| CLI | ~25 | `test_cli.py`, `test_cli_main_dispatch.py`, `test_cli_main_extended.py`, `test_cli_main_msp_edges.py`, `test_cli_main_public_api.py`, `test_cli_root.py`, `test_cli_commands_extended.py`, `test_cli_feature_matrix.py`, `test_cmd_artifacts.py`, `test_cmd_import_from_keepercmd.py`, `test_run_cli.py`, `test_run_audit.py`, `test_dsk_run.py`, `test_verify_cmd.py`, `test_diff_command.py`, `test_examples_validate.py`, `test_plan_format_flag.py`, `test_doctor.py`, `test_orient_export.py`, `test_phase4a_smoke.py`, `test_smoke_args.py`, `test_smoke_profile_load.py`, `test_smoke_sharing_lifecycle.py`, `test_smoke_vault_scenarios.py`, `test_phase_harness_scripts.py` |
| Providers / Commander | ~25 | `test_providers.py`, `test_commander_cli.py`, `test_commander_cli_dispatch.py`, `test_commander_cli_pam_gateway.py`, `test_commander_cli_sharing.py`, `test_commander_cli_ksm_lifecycle.py`, `test_commander_cli_helpers.py`, `test_commander_cli_cov_a.py`, `test_commander_cli_cov_b.py`, `test_commander_cli_coverage_a.py`, `test_commander_capability_probes.py`, `test_commander_checkpoint_hash.py`, `test_commander_coverage_gap_patterns.py`, `test_commander_library_provider.py`, `test_commander_mixins_r9.py`, `test_commander_service_stub.py`, `test_commander_transport_service_mode.py`, `test_commander_vault_mixin_edges.py`, `test_commander_version.py`, `test_pulumi_provider.py`, `test_rest_provider_base.py`, `test_service_client.py`, `test_mock_provider_pam_bridge_dispatch.py`, `test_dsk_tf_bridge.py`, `test_msp_commander_row_map.py` |
| Schema / models | ~15 | `test_schema.py`, `test_schema_registry.py`, `test_keeper_pam_environment_schema.py`, `test_keeper_vault_sharing_schema.py`, `test_keeper_enterprise_schema.py`, `test_keeper_ksm_schema.py`, `test_pam_extended_schema.py`, `test_enterprise_schema.py`, `test_enterprise_models.py`, `test_vault_schema.py`, `test_ksm_schema.py`, `test_shared_folder_model.py`, `test_workflow_saas_models.py`, `test_sharing_models.py`, `test_manifest_schema_errors.py` |
| Reports | ~10 | `test_report_commands.py`, `test_report_personal_shared.py`, `test_report_vault_health.py`, `test_team_role_report.py`, `test_personal_shared_analyzer.py`, `test_vault_health.py`, `test_vault_health_report.py`, `test_vault_broader.py`, `test_vault_custom_fields.py`, `test_vault_l2_typed_records.py` |
| Pre-commit | 3 | `test_precommit_emit.py`, `test_precommit_install.py`, `test_precommit_scan.py` |
| Shim | ~7 | `test_shim_artifact_io.py`, `test_shim_descriptor_signatures.py`, `test_shim_info.py`, `test_shim_library.py`, `test_shim_redaction.py`, `test_compat_shim.py`, `test_dsk_hooks_coverage.py` |
| Security (`tests/security/`) | 8 | `test_adversarial_audit_crypto.py`, `test_adversarial_keepercmd_import.py`, `test_adversarial_manifest.py`, `test_keeper_pubkey.py`, `test_log_redaction.py`, `test_minisign_adversarial.py`, `test_minisign_verify.py`, `test_require_output_signature_cli.py` |
| Integration (`tests/integration/`) | 3 | `test_e2e_synthetic.py`, `test_path_b_d1_real_fixture.py`, `test_require_output_signature_e2e.py`, `test_shim_invocation.py` |
| Properties (`tests/properties/`) | 1 | `test_manifest_parsing.py` |
| Perf (`tests/perf/`) | 1 | `test_pipeline_throughput.py` |
| Live (`tests/live/`) | 1+ | `test_scim_apply_live.py` (gated on env vars) |
| T0 hardening | 1 | `test_t0_security_hardening.py` |
| Other (security audit, red team, public API, exit codes, hooks, etc.) | ~10 | `test_security_hardening.py`, `test_red_team_r23.py`, `test_public_api_exports.py`, `test_exit_codes_contract.py`, `test_dsk_hooks_coverage.py`, `test_audit_explain.py`, `test_two_writer.py`, `test_uid_ref_gate.py`, `test_jit_rotation_link.py`, `test_pam_db_proxy.py`, `test_pam_extended.py`, `test_pam_extended_apply.py`, `test_pam_extended_plan.py`, `test_pam_extended_schema.py`, `test_pam_rotation_readback.py`, `test_dor_scenarios.py`, `test_obs.py`, `test_msp_planner.py`, `test_msp_marker.py`, `test_msp_cli.py` |

(Buckets are approximate; some tests cross categories.)

### 4.2 Key fixture files

| File | Purpose |
|---|---|
| `tests/conftest.py` | Top-level fixtures (CLI runner, tmp manifest paths, mock provider) |
| `tests/_fakes/echo_env.py` | Echo-env fake for `dsk run` testing |
| `tests/fixtures/minisign-rehearsal/build_fixture.py` | Minisign fixture builder |

---

## 5 — keeper-manifest current state (delta vs DSK)

### 5.1 Source-tree parity

- 224 non-`__init__.py` modules in DSK `dsk/`.
- 226+ non-`__init__.py` modules in keeper-manifest `keeper_manifest/`.
- **4 keeper-manifest-only files** (no DSK equivalent):
  - `keeper_manifest/__main__.py`
  - `keeper_manifest/core/models_msp_target_admin_bootstrap.py`
  - `keeper_manifest/core/msp_target_admin_bootstrap_diff.py`
  - `keeper_manifest/providers/_commander_mixins/msp_target_admin_bootstrap.py`
- **0 DSK-only files** under `dsk/` (excluding the wheel-excluded empty
  `extras/`, `formats/`, `daemon/`, `mcp/` placeholder dirs).

### 5.2 Files known to drift (line-level diff confirmed by BB)

| File | Likely cause of drift |
|---|---|
| `cli/main.py` (DSK 4951 LOC) ↔ `keeper_manifest/cli/main.py` (~5012 LOC, +`mcp serve` subcommand) | keeper-manifest added the `mcp serve` Click command (line 4874); branding changes; possibly other small additions |
| `core/refusal.py` | Pending parity check; flagged for Wave 2A |
| `policy/engine.py` | Pending parity check; flagged for Wave 2A |
| `__init__.py` | Branding + `PolicyManifestV1` import (no fallback stub in keeper-manifest) |

### 5.3 keeper-manifest CLI entry-points (current)

| Console script | Entry point | Notes |
|---|---|---|
| `keeper-manifest` | `keeper_manifest.cli:main` | Primary CLI; `mcp serve`, `webui`, `drift-watch` subcommands delegate to siblings |

### 5.4 keeper-manifest sibling distributions

| Distribution | Path | Console-script | Status |
|---|---|---|---|
| MCP server | `keeper-manifest-mcp-server/` | `keeper-manifest-mcp-server` | Active; line-by-line port of `dsk-mcp-server` |
| WebUI | `keeper-manifest-webui/` | (not surveyed by BB) | Active |
| Drift watch | `keeper-manifest-drift-watch/` | (not surveyed by BB) | Active |

### 5.5 keeper-manifest docs/

111 files (vs DSK 126). 15-file gap to reconcile in Wave 2F.

### 5.6 Family count

`SCHEMA_RESOURCE_BY_FAMILY` has **52 entries** at survey time.

---

## 6 — Quick lookup index for Wave 2 subagents

### "I'm CC (governance facade port). Where do I look?"

- Engine entry points: `keeper_manifest/core/refusal.py`, `keeper_manifest/core/diff.py`, `keeper_manifest/policy/engine.py`, `keeper_manifest/core/*_diff.py`.
- Reconcile drift against DSK: `dsk/core/refusal.py`, `dsk/core/diff.py`, `dsk/policy/engine.py`.
- Create new: `keeper_manifest/governance/__init__.py` re-exporting the public engine API.
- Naming-collision risk: `keeper_manifest/core/governance.py` already exists as the ownership-transfer model module — see plan doc Section J.

### "I'm DD (MCP server). Where do I look?"

- Source of truth: `keeper-manifest-mcp-server/keeper_manifest_mcp_server/server.py` (already the live wiring).
- Tools: `keeper-manifest-mcp-server/keeper_manifest_mcp_server/tools/{blast_radius,manifest_inspect,plan_propose,refusal_explain}.py`.
- Wave 2B work: parity-sync against `dsk-mcp-server/dsk_mcp_server/`; replace `MockProvider` calls with engine calls (Section J option a or b); add the 5 keeper-manifest-native tools.
- CLI dispatch: `keeper_manifest/cli/main.py:4874` (the `mcp serve` subcommand).
- pyproject extra: target `[mcp]` block in `keeper-manifest-staging/pyproject.toml`.

### "I'm EE (CLI entry-points)?"

- Add `keeper-manifest govern` Click group in `keeper_manifest/cli/main.py`, near the existing `mcp_cli` group (line ~4874).
- Verbs: `blast-radius`, `policy-check`, `propose-rotation`, `propose-revoke`, `propose-offboard`, `refusal-explain`.
- Each verb is a thin wrapper around `keeper_manifest.governance.<func>` (Wave 2A facade).

### "I'm FF (pyproject + READMEs + DEMO_SCRIPT)?"

- pyproject: add `[mcp]` extra; resolve Section J on `dsk-compat` shim.
- README: add the governance/MCP climax paragraph (see plan doc Section G).
- LLM_SCAFFOLD: add the engine-map section.
- DEMO_SCRIPT: coordinate with subagent AA's MCP demo climax design (`.internal/docs/msp-internal/mcp-demo-climax-design-2026-05-14.md`).
- 15-doc reconciliation gap: triage per file (PORT, DROP, MERGE).

---

## End of inventory
