# Keeper Manifest — Project Journal

*Format: most recent session at top. Append new entries above older ones. This is the primary continuity file for autonomous agent sessions.*

---

## Session 9 — 2026-05-16 (Capability gaps + schema stubs + SEC-002, agent: Sonnet 4.6 + gpt-5.5 Codex x2)

**Status at session start:** 3710 tests, Session 8 committed, ruff clean.

**What we did:**

### Four parallel work streams

1. **Round 9a — Discovery rule UPDATE wiring** (Codex worker)
   - Added `rule_id: str | None` to `PamExtendedDiscoveryRule` model and JSON schema
   - UPDATE with `rule_id` → `PAMGatewayActionDiscoverRuleUpdateCommand` (Commander release)
   - UPDATE without `rule_id` → `CapabilityError` with guidance to run `pam action discover rule list`
   - 4 new tests added; all 72 pam_extended tests pass

2. **Round 9b — 26 upstream-gap schema stubs** (direct)
   - All 26 families registered in `SCHEMA_RESOURCE_BY_FAMILY` but missing schema files now have stubs
   - `x-keeper-live-proof.status = "upstream-gap"`, `additionalProperties: true`
   - `load_schema_for_family()` 0 failures (was 26 failures)
   - Families include: ai-agent, keeper-siem, keeper-tunnel, epm, keeper-epm, integrations/events+identity,
     compliance-bundle, cloud-jit, gateway-ha, spiffe-binding, + 16 more

3. **Round 9c — SEC-002 fix** (direct)
   - Credential temp file now written to `tempfile.gettempdir()` instead of `manifest_path.parent`
   - Secrets no longer land in the git working tree on credential-ref resolution
   - `_dispatch_apply_plan` gets `manifest_workdir` parameter; `TerraformProvider(workdir=)` always uses source manifest dir
   - `cmd_apply.py` preserves `manifest_workdir` before tmpfile rewrite

4. **Round 9d — Enterprise enforcement boolean normalization** (Codex worker)
   - `enterprise_diff.py` treats `None`/absent enforcement fields as equivalent to `False`
   - Eliminates perpetual UPDATE drift for boolean enforcements Commander returns as `False`
   - 4 new tests in `test_enterprise_role_enforcement_diff.py`

**Final state:** 3744 passed (+34 vs start of session), ruff clean, committed `a3d2e80`, pushed to `chore/initial-drop`

**Open items (post-v0.1.0):**
- EFF-001/002: Schema validator recompiled per-call, PAM discovery per-record round-trips
- MAINT-001/003/007: `_load_plan_context()` 606-line extraction, dual apply merge, pam_core split
- Discovery rule rotation_schedule: still upstream-gap (PAMCreateRecordRotationCommand is per-record only)
- Multi-user manifest auth split: MSP-admin + non-admin vault writes require two separate auth contexts

---

## Session 8 — 2026-05-16 (Multi-pass devil's advocate review, agent: Sonnet 4.6 + gpt-5.5 Codex x4)

**Status at session start:** 3765 tests passing. v0.1.0 pre-release polish complete from Session 7. Docs updated in Craig Lurey style.

**What we did:**

### Multi-pass review via 4 parallel Codex gpt-5.5 workers

1. Security & Efficiency (10 SEC + 6 EFF findings)
2. Maintainability & Readability (15 MAINT + 6 READ findings)
3. Upstream Gaps + Commander:release wiring (full enterprise-api-key.v1 plan)
4. Documentation devil's advocate (24 DOC findings, 31 failing examples identified)

**Commander:release branch new features analyzed:**
- Biometric Auth (FIDO2/WebAuthn) — not applicable for IaC headless auth
- Enterprise API Key Management — full `keeper-enterprise-api-key.v1` wiring plan created
- KSM App-Sharing Permission Hardening — affects outcome wording only, no schema change
- Enterprise Node Empty Name Validation — Commander-side, no Keeper Manifest change
- Enterprise User Report — read-only reporting surface, not declarative state

**Atlassian check:** No dedicated keeper-manifest Jira/Confluence project. Development tracked via git.

### Key findings

**Security (being fixed):**
- SEC-001: `_SECRET_TOKENS` missing `token`, `session_token`, `device_token`, `clone_code`, `refresh_token`, `access_token`, `bearer`, `client_key`, `client_id`
- SEC-002: Temp credential files written beside source manifest with `atexit`-only cleanup (crash leaves secrets)
- SEC-003: `CapabilityError` prints Commander stdout/stderr unsanitized (can leak UIDs, emails, tokens)
- SEC-007: `_with_mc_context` restore-failure masks original exception, leaves stale params

**Documentation (being fixed):**
- DOC-001: `pip install keeper-manifest` fails — not on PyPI
- DOC-002: `--provider` flag in wrong position across 50+ example commands
- DOC-003: Quick-start YAML fails schema validation
- DOC-004: Family count wrong (52 not 51); 26 missing packaged schemas
- DOC-007: 31 of 137 examples fail validation
- DOC-014: LLM_SCAFFOLD.md stale counts (main.py=5300, tests=3638, families=51)

**New capability:**
- `keeper-enterprise-api-key.v1` — complete wiring plan; being implemented
- Discovery rule UPDATE — closeable by adding optional `rule_id` field

**Maintainability (post-v0.1.0):**
- `_load_plan_context()` 606 lines — extract to `PlanFamilySpec` registry (post-release)
- Dual apply implementation (shim vs CLI) should merge (post-release)
- READ-001: Dead code in pam_core.py after return at ~1748 (being removed)

### Actions taken
1. Security fixes: SEC-001 redact expansion, SEC-003 CapabilityError sanitization, SEC-007 MC restore
2. Docs fixes: --provider positions, pip install, YAML examples, LLM_SCAFFOLD.md counts
3. Implementation: `keeper-enterprise-api-key.v1` (schema + models + diff + apply + tests)

**Review artifacts:** `.internal/review_*.md` files

---

## Session 7 — 2026-05-16 (v0.1.0 pre-release polish, agent: Sonnet 4.6 + Codex t0 x3)

**Status at session start:** 3659 passing. Pending tasks: approver wiring, main.py split, msp-bootstrap refactor, docs cleanup.

**What we did:**

### Capability wiring
1. **`keeper-privileged-access.v1`** — Added `pam_config_uid` field to `PrivilegedUser` + `PrivilegedAccessManifestV1` models. Updated `privileged_access_diff.py` to inject `_pam_config_uid`, `_resolved_principal`, `_resolved_group_name` into change payloads. Implemented `apply_privileged_access_plan` in `workflow_epm.py`. Added `tests/test_privileged_access_apply.py` (5 cases).

2. **`workflow-gate.v1` approver wiring** — Added `apply_policy_plan` in `workflow_epm.py` for `WorkflowAddApproversCommand` / `WorkflowDeleteApproversCommand`. Added `_outcome`, `_noop_outcome`, `_conflict_outcome`, `_skipped_kind_outcome` module-level helpers. Updated `workflow_diff.py` to inject `workflow_uid_ref` cross-reference. Added `tests/test_workflow_approver_apply.py`.

3. **`epm-policy.v1` example fix** — `examples/epm/acme-epm-policies.yaml`: `effect: allow` → `effect: audit` (schema only allows `audit/deny/elevate`).

### CLI refactoring (main.py 5308 → 2960 lines)
- Extracted `cmd_report.py` (10 report commands, ~1017 lines)
- Extracted `cmd_validate.py` (validate command, ~674 lines)
- Extracted `cmd_misc.py` (doctor, orient, webui, spiffe-verify, export, bootstrap-ksm, run)
- Extracted `cmd_plan.py` (plan, diff, import commands)
- Extracted `cmd_apply.py` (apply command thin wrapper)

### Mixin refactoring
- `workflow_epm.py`: Added `_run_commander_verb`, full `_outcome` helper family, section dividers. File 1777→1148 lines.
- `pam_core.py`: docstrings on all methods, `_apply_with_checkpoint` helper, section dividers
- `msp_target_admin_bootstrap.py`: 12 section headers, helper extraction
- `_shared.py`: NEW — consolidate `_ensure_keepercommander_version_for_apply` / `utc_timestamp` from 6 mixin files

### Documentation
- `CAPABILITY_MATRIX.md` + `CAPABILITY_STATUS.md`: stripped all `session X` / `BUG-XX` / `2026-05-16` refs for v0.1.0 release
- `README.md`: polished for release
- `LLM_SCAFFOLD.md`: full rewrite (in-progress by subagent)
- `LESSONS.md`: added L094-L098

### Git
- Squashed all session 3-7 commits into one: `feat(v0.1.0): keeper-manifest pre-release — sessions 3-7 consolidated`
- Force-pushed to `origin/chore/initial-drop`
- Final commit: `22ec05b` (docs cleanup)

**Test baseline at session end:** 3663 passed, 65 skipped, 1 xfailed. Ruff: clean.

**Remaining open items (carry to session 8):**
- LLM_SCAFFOLD.md rewrite — subagent running
- Live proofs for workflow-gate.v1, epm-policy.v1, keeper-privileged-access.v1 — require specific tenant configs
- `keeper-drive.v1` live readback — requires Commander list-folders API (upstream gap)
- Discovery rule UPDATE — requires rule_id live readback (upstream gap)
- `keeper-epm.v1` plan guard removal — depends on MC PEDM availability

**Key files modified this session:**
- `keeper_manifest/cli/main.py` (5308→2960 lines)
- `keeper_manifest/cli/cmd_report.py`, `cmd_validate.py`, `cmd_misc.py`, `cmd_plan.py`, `cmd_apply.py` (NEW)
- `keeper_manifest/providers/_commander_mixins/workflow_epm.py` (1777→1148 lines)
- `keeper_manifest/providers/_commander_mixins/_shared.py` (NEW)
- `keeper_manifest/core/models_privileged_access.py`
- `keeper_manifest/core/privileged_access_diff.py`
- `keeper_manifest/core/workflow_diff.py`
- `tests/test_workflow_approver_apply.py` (NEW)
- `docs/capabilities/CAPABILITY_MATRIX.md`, `CAPABILITY_STATUS.md`
- `.internal/LESSONS.md` (L094-L098 added)

---

## Session 6 — 2026-05-16 (refactoring pass, agent: Sonnet 4.6 + Codex t0 x2)

**Status at session start:** 3654 passing, 0 failing. User requested: "use t0 to refactor the code to be human readable, extendable and maintainable."

**What we did:**
1. **Ruff lint cleanup** (direct edits):
   - Ran `ruff check --fix` across `keeper_manifest/` — auto-fixed 52 issues (unused imports, blank lines, etc.).
   - Manual noqa annotations for 8 legitimate exceptions:
     - `T201` (print) in CLI output functions (`cmd_ksm_ref.py`, `cmd_migrate.py`) — intentional output
     - `E402` deferred import in `msp_target_admin_bootstrap.py` (avoids circular import)
     - `F821` forward reference in `migrate/transformers/_base.py`
     - `F841` unused `env_var` in `kubernetes.py` and `terraform.py` (available but unused in current transform logic)
   - Test suite confirmed at **3654 passing** after cleanup.

2. **`workflow_epm.py` structural refactoring** (Codex t0 worker):
   - Added module-level `_run_commander_verb` helper that encapsulates the ~30-line boilerplate repeated 20+ times (lazy import → CapabilityError guard → closure → session refresh → error wrap).
   - Added `_privileged_access_dry_run_outcome` module-level helper for dry-run ApplyOutcome construction.
   - Added section dividers (`# ── PLAN ──`, `# ── WORKFLOW GATE PLAN ──`, etc.) to all apply method groups.
   - Refactored all apply methods to use `_run_commander_verb`.
   - File reduced from **1777 lines to ~1200 lines** (target ≤1200).
   - Test suite must remain at 3654 passing (verified by Codex worker).

3. **`pam_core.py` + `commander_cli.py` organization** (Codex t0 worker):
   - Added section headers to `pam_core.py` (DISCOVERY, LIVE READBACK ENRICHMENT, APPLY: TOP-LEVEL DISPATCH, APPLY: PAM PROJECT SCAFFOLD, APPLY: REFERENCE RESOLUTION, GATEWAY LIFECYCLE).
   - Added `_apply_with_checkpoint` helper to `_PamCoreMixin` to eliminate the 4-line `if checkpoint: checkpoint.clear(); return applied` repeated pattern.
   - Added section headers to `commander_cli.py` module-level functions.
   - Replaced `# noqa: D103` with proper docstrings where appropriate.

**What's open after this session:**
- Same open items as session 5 (capability gaps, live-proof passes, etc.)
- `keep-epm.v1` live proof in MC context
- Workflow approver wiring design

**Key files modified this session:**
- `keeper_manifest/providers/_commander_mixins/workflow_epm.py` — structural refactoring
- `keeper_manifest/providers/_commander_mixins/pam_core.py` — section headers + `_apply_with_checkpoint`
- `keeper_manifest/providers/commander_cli.py` — section headers + docstrings
- `keeper_manifest/cli/cmd_ksm_ref.py`, `cmd_migrate.py` — noqa: T201
- `keeper_manifest/migrate/transformers/kubernetes.py`, `terraform.py`, `_base.py` — noqa fixes
- `keeper_manifest/providers/_commander_mixins/msp_target_admin_bootstrap.py` — noqa E402

---

## Session 5 — 2026-05-16 (autonomous loop, agent: Sonnet 4.6 + shell subagent)

**Status at session start:** 3649 passing, 0 failing. All session 4 capability gaps wired. User requested: "wire everything in commander:release branch and continue working autonomously on all items."

**What we did:**
1. **Commander release branch audit** (commit context):
   - Compared `git diff master...release --name-only` against installed Commander 18.0.0
   - Key finding: ALL new command surfaces from the `release` branch are ALREADY bundled in 18.0.0. The release branch has additional commits (biometric auth, pam-launch perf fixes, EPM bug fixes) but no net-new declarative wiring surfaces.
   - Confirmed: `PAMAccessUserProvisionCommand`/`PAMAccessUserDeprovisionCommand`/`PAMAccessGroupAddUserCommand`/`PAMAccessGroupRemoveUserCommand` at `keepercommander.commands.pam_cloud.pam_privileged_access` — already in 18.0.0.
   - Confirmed: `WorkflowStartCommand`/`WorkflowEndCommand`/`WorkflowRequestAccessCommand` — already in 18.0.0.
   - Confirmed: `WorkflowAddApproversCommand`/`WorkflowDeleteApproversCommand` — already in 18.0.0 (at `config_commands`).
   - Confirmed: `discover/` subpackage (`rule_update`, `rule_list`) re-exported via `discoveryrotation.py` — already forward-compatible.
   - Design gap: `PAMGatewayActionDiscoverRuleUpdateCommand` requires `--rule-id` (auto-generated random string at ADD time) — not wireable without live readback.
   - Lesson codified: L093.

2. **`keeper-privileged-access.v1` wiring** (shell subagent):
   - Added `pam_config_uid: str | None = None` to `PrivilegedUser` and `PrivilegedAccessManifestV1`.
   - Updated `privileged_access_diff.py` to:
     - Include `_pam_config_uid` in `privileged_user` change payloads.
     - Resolve `_resolved_principal` and `_resolved_group_name` in `privileged_group_membership` payloads via cross-reference lookup.
   - Replaced `apply_privileged_access_plan` raise with wiring:
     - `privileged_user` CREATE → `PAMAccessUserProvisionCommand`
     - `privileged_user` DELETE → `PAMAccessUserDeprovisionCommand`
     - `privileged_group_membership` CREATE → `PAMAccessGroupAddUserCommand`
     - `privileged_group_membership` DELETE → `PAMAccessGroupRemoveUserCommand`
     - `privileged_group` CREATE → noop (no Commander verb for empty group creation)
   - Bug fix: `pam-connection-profile.v1` was only dispatched in the dry-run/plan path, not the live-apply path. Fixed by adding `connection_profile_m` dispatch to the `provider_obj` apply chain in `main.py`.
   - New tests: `tests/test_privileged_access_apply.py` (5 cases, all pass).
   - Test suite: **3654 passing**, 0 failing.

3. **Documentation:**
   - `LESSONS.md` L093: Commander release branch all-in-18.0.0 finding.
   - `KEEPER_MANIFEST_CAPABILITY_MATRIX.md`: `keeper-privileged-access.v1` promoted to `partial`; partial count 7→8, planned count 26→25; priority list items 8-11 added.
   - `JOURNAL.md`: this entry.

**What's open after this session:**
- `keeper-epm.v1` plan guard: still blocked; needs PEDM lab proof on an MC context.
- `keeper-drive.v1` readback: upstream gap (L092).
- Live-proof passes: `epm-policy.v1`, `workflow-gate.v1`, `pam-connection-profile.v1`, `keeper-privileged-access.v1` — all wired but not live-tested.
- Discovery rule UPDATE: unachievable without live rule_id readback (L093).
- Workflow approver wiring: needs cross-ref design.

**Key files modified this session:**
- `.internal/LESSONS.md` — L093 added
- `.internal/JOURNAL.md` — this session entry
- `keeper_manifest/core/models_privileged_access.py` — `pam_config_uid` field
- `keeper_manifest/core/privileged_access_diff.py` — resolved payload context
- `keeper_manifest/providers/_commander_mixins/workflow_epm.py` — `apply_privileged_access_plan` wired
- `keeper_manifest/cli/main.py` — `connection_profile_m` live-apply dispatch fix
- `tests/test_privileged_access_apply.py` — new (5 tests)
- `docs/capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md` — matrix update

---

## Session 4 — 2026-05-16 (autonomous loop, agent: Sonnet 4.6 + Codex workers)

**Status at session start:** 4 pre-existing test failures, capability matrix partially stale, epm-policy.v1 wired-but-blocked, workflow-gate.v1 unstarted.

**What we did:**
1. **Boot sequence:** Read JOURNAL (this file was created this session), LESSONS L073-L090, capability matrix, CAPABILITY_STATUS.md. Established baseline: 3634 passing, 4 failing.
2. **Fixed 4 pre-existing test failures** (commit `77ce81a`):
   - `_FakeGatewayNew.get_parser()` was missing `--config-init {json,b64}` and `--token-expires-in-min` — added both; updated assertion.
   - `test_schema_load_schema_uses_env_override`: `SCHEMA_ID` is a nested path; added `schema_file.parent.mkdir(parents=True, exist_ok=True)`.
   - `test_pam_gateway_rows_parses_release_json_shape`: `_pam_gateway_rows()` was missing `app_title` field (mapped from `ksm_app_name`) — added it; updated test assertion to include `status` + `app_title`.
3. **Removed `epm-policy.v1` plan CapabilityError guard** in `main.py` (plan_command path). The apply path was already wired to `PedmPolicyAddCommand` — the plan was inconsistently blocked. Now plan/diff works for commander provider. Not yet live-proven.
4. **Updated capability matrix** (KEEPER_MANIFEST_CAPABILITY_MATRIX.md):
   - `epm-policy.v1`: `planned` → `partial`; plan guard removed; apply wired.
   - `keeper-epm.v1`: updated notes with `PedmPolicyAddCommand` availability.
   - Priority upgrade list updated.
5. **Discovered** Commander 18.0.0 available commands that were not yet wired:
   - `PedmPolicyAddCommand`, `PedmPolicyEditCommand`, `PedmPolicyDeleteCommand` → `keepercommander.commands.pedm.pedm_admin`
   - `WorkflowCreateCommand`, `WorkflowUpdateCommand`, `WorkflowDeleteCommand` → `keepercommander.commands.workflow.config_commands`
   - `PAMConnectionCommand`, `PAMConnectionEditCommand` → `keepercommander.commands.tunnel_and_connections`
6. **Launched Codex Worker A** to wire `workflow-gate.v1` → `WorkflowCreateCommand`/`WorkflowUpdateCommand`/`WorkflowDeleteCommand`; add `apply_workflow_gate_plan` to `_WorkflowEpmMixin`.
7. **Documentation update pass** (subagent):
   - CAPABILITY_STATUS.md, LLM_SCAFFOLD.md updates in progress.

**Session 4 additional work (later in session):**
- `workflow-gate.v1` wired (Codex Worker A): `apply_workflow_gate_plan` added to `_WorkflowEpmMixin` using `WorkflowCreateCommand`/`WorkflowUpdateCommand`/`WorkflowDeleteCommand`. Tests pass.
- Schema tripwires: `keeper-enterprise.v1` status advanced to `live-proven`; `keeper-drive.v1` to `partial-live`; new `test_keeper_drive_schema_tripwire.py`.
- Documentation: `JOURNAL.md` created, `LESSONS.md` L091-L092 added, `LLM_SCAFFOLD.md` items 13-16.
- `pam-connection-profile.v1` wiring: Codex Worker B in progress using `PAMConnectionEditCommand`.
- `keeper-drive.v1` readback: NOT achievable — `keeper_drive` module has no list-folders API; KeeperParams has no drive folder cache. Documented in L092.
- Commit: `91614bf`

**What's open after this session:**
- `keeper-epm.v1` plan guard: still blocked; needs PEDM lab proof on an MC context before removing.
- `keeper-drive.v1` readback: upstream gap — no Commander list-folders API (L092).
- `epm-policy.v1` live proof: apply wired, not live-proven.
- `workflow-gate.v1` live proof: apply wired, not live-proven.
- `pam-connection-profile.v1` wiring: Worker B in progress (check test_connection_profile_apply.py).
- Enforcement readback gap (`keeper-enterprise.v1`): known, documented.
- AI guardrail families: no Commander surface yet.

**Key files modified this session:**
- `tests/test_commander_cli_pam_gateway.py` — fake parser fix
- `tests/test_schema.py` — mkdir fix
- `tests/test_coverage_followups.py` — test assertion fix
- `keeper_manifest/providers/_commander_mixins/pam_core.py` — add `app_title` to `_pam_gateway_rows()`
- `keeper_manifest/cli/main.py` — remove epm-policy.v1 plan CapabilityError
- `docs/capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md` — matrix update

**Commits:**
- `77ce81a` — fix(tests): repair 4 pre-existing test failures

---

## Session 3b — 2026-05-16 (afternoon)

**What we did:**
- Wired `keeper-pam-extended.v1` `discovery_rules` → `PAMGatewayActionDiscoverRuleAddCommand` / `PAMGatewayActionDiscoverRuleRemoveCommand`.
- Added `gateway_uid_ref`, `config_uid_ref`, `rule_action`, `priority` fields to `PamExtendedDiscoveryRule` model.
- `rotation_schedules` remains upstream-gap (fail-fast CapabilityError).
- Rewrote `test_pam_extended_apply.py`; added `test_apply_pam_extended_rotation_schedule_raises_capability_error`.
- Updated capability matrix to `partial` for `keeper-pam-extended.v1`.
- Removed blanket `pam_extended` guard in `main.py`; added explicit routing.

**Commit:** `d239f54`

---

## Session 3 — 2026-05-16 (morning)

**What we did:**
- Live-proven `keeper-enterprise.v1` UPDATE (role enforcement, visible_below, user role-attach, node CREATE).
- Live-proven `keeper-drive.v1` folder CREATE (`create_folder_v3` via `_KeeperDriveMixin`).
- Fixed `node_uid_ref` normalization (`_build_node_ref_remap` in `enterprise_diff.py`).
- Fixed default-false boolean fields (`manage_nodes`, `visible_below`, `new_user_inherit`).
- Fixed role-name resolution in `enterprise.py` UPDATE path.
- Inlined `_apply_role_enforcements` to use `_active_params()` (MC context).
- Fixed `models_keeper_drive.py` validator (leaf-UID comparison for cross-references).
- Lessons L087-L090 added.

**Commit:** `5183314`

---

## Sessions 1-2 — 2026-05-14/15

Summary: MSP environment live proof (5 MCs), G4 teardown, TOTP-at-creation, BUG-34, BUG-36, BUG-37, full capability matrix pass. Lessons L073-L086.

---

## Key invariants (always check these)

1. **Test baseline:** `3638+ passing, 0 failing` after session 4 fixes. Any regressions block commit.
2. **Auth:** MSP admin session uses `_get_keeper_params()`; MC-scoped writes use `_active_params()` inside `_with_mc_context`.
3. **Write-only fields:** `pam_settings`, `ssl_verification`, `autofill_targets` — always skip in diff comparison.
4. **Enterprise readback:** `enforcements` are written but NOT returned by Commander's `/enterprise` API — perpetual diff is expected; document it, don't try to fix it in diff.
5. **Node UID normalization:** live numeric node UIDs must be remapped to manifest symbolic refs before `_field_delta`.
6. **epm-policy.v1:** apply_epm_policy_plan is callable; plan works for commander. NOT live-proven yet.
7. **workflow-gate.v1:** WorkflowCreateCommand exists in Commander 18.0.0; wiring done in session 4 (check test_workflow_gate_apply.py).

## Commander 18.0.0 command inventory (as of 2026-05-16)

| Family | Module | Commands |
|--------|--------|---------|
| PAM gateways | discoveryrotation | PAMCreateGatewayCommand, PAMEditGatewayCommand, PAMGatewayRemoveCommand |
| PAM discovery | discoveryrotation | PAMGatewayActionDiscoverRuleAddCommand, PAMGatewayActionDiscoverRuleRemoveCommand |
| PAM rotation | discoveryrotation | PAMCreateRecordRotationCommand |
| Workflow | workflow.config_commands | WorkflowCreateCommand, WorkflowUpdateCommand, WorkflowDeleteCommand |
| PEDM policy | pedm.pedm_admin | PedmPolicyAddCommand, PedmPolicyEditCommand, PedmPolicyDeleteCommand |
| PEDM approval | pedm.pedm_admin | PedmApprovalCommand, PedmApprovalListCommand, etc. |
| Connections | tunnel_and_connections | PAMConnectionCommand, PAMConnectionEditCommand, PAMRbiCommand, PAMTunnelCommand |
| Enterprise | enterprise | EnterpriseRoleCommand, CreateEnterpriseUserCommand, etc. |
| KSM | app | add_new_v5_app, remove_v5_app, update_app_share |
| Drive | keeper_drive | create_folder_v3, create_record_v3 |

---

## Session 7 — 2026-05-16

**Goal:** Live proof for 4 wired-but-unproven capabilities: pam-connection-profile.v1, workflow-gate.v1, epm-policy.v1, keeper-privileged-access.v1.

**Outcome:** All 4 plan cleanly; pam-connection-profile.v1 apply LIVE-PROVEN (exit 0, Commander); epm-policy.v1 apply blocked by PEDM tenant permissions ("Not an enterprise admin" — code OK).

### Blockers found and fixed (all four were unreachable before these fixes)

1. **Missing schema JSON files** — `pam-connection-profile.v1`, `workflow-gate.v1`, `epm-policy.v1` were registered in `SCHEMA_RESOURCE_BY_FAMILY` with paths that didn't exist on disk. Created all three.

2. **canonicalize() field-name mismatch** (Lesson L094) — `normalize.py::canonicalize()` renames `pam_config_uid_ref` → `pam_configuration_uid_ref` globally. `WorkflowTrigger` and `PrivilegedUser`/`PrivilegedAccessManifestV1` used the short-form names, causing Pydantic validation to fail after canonicalization. Fixed all model field names to canonical form; updated diff + mixin access patterns.

3. **PrivilegedAccessManifestV1 missing `name`** + wrong `extra="forbid"` — standard manifest fields absent from root model; fixed.

4. **PamConnectionProfile missing `uid_ref` / `record_uid_ref`** — Pydantic dropped these as extra fields; `_connection_profile_record` fell back to auto-generated uid. Added both fields; updated `_connection_profile_record` to check payload.

### Evidence
- `pam-connection-profile.v1` apply: `PAMConnectionEditCommand` exit 0, record `PpviosA86gFlOwQk3mSLlg`. Second apply also exit 0.
- `epm-policy.v1` apply: "Not an enterprise admin" — permission, not code.
- `workflow-gate.v1` plan: `+1 create (workflow_gate)` exit 2.
- `keeper-privileged-access.v1` plan: `+2 create (privileged_user + privileged_group)` exit 2.

### Capability status changes
- `pam-connection-profile.v1`: preview → **partial** (apply live-proven; live readback absent)
- Others: preview unchanged (plan proven; apply not yet run on suitable tenant)

### Lessons
- L094 (canonicalize): see `.internal/LESSONS.md`
- **Re-plan always shows CREATE for connection-profile** — consistent with drive.v1 folder CREATE; live readback would be needed to fix this.
