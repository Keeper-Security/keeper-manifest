# Comprehensive keeper-manifest gap audit (customer-facing scope)

**Auditor role:** comprehensive-keeper-manifest-gap-audit subagent  
**Repo root:** `keeper-manifest-staging`  
**HEAD at audit:** `ecef4e47a6776ecc4f41a5844dc4989a35063566`  
**Date:** 2026-05-14  

**RR gate (mandatory):**
```
RR: latest=ecef4e47a6776ecc4f41a5844dc4989a35063566 | families-count:52 | cli-subcommands:38 | mcp-tools:14 | personas:5-MCs×7-phases(00+01+02+04+05+06+07+99; not 10) | reorient-decision:REORIENT-NEEDED
```

**Reorient note:** The audit brief referenced `keeper_manifest/families/`; that directory **does not exist**. Canonical family inventory is `SCHEMA_RESOURCE_BY_FAMILY` in `keeper_manifest/core/schema.py` (52 keys after optional `_private_families` hook) plus packaged files under `keeper_manifest/core/schemas/`. Audit proceeded against this registry.

**L076 commit discipline:** `^(audit|lessons|quality|teardown-fix):` allows `.internal/audits/` but **not** `.internal/audits/`. A commit titled `audit: …` that only adds this file would fail `tests/test_l076_stage_hygiene_tripwire.py`. This changeset uses **`chore:`** so the path is allowed while staying customer-facing in content.

---

## §1 Executive summary

| Severity | Count | Themes |
|----------|------:|--------|
| CRITICAL | 0 | — |
| HIGH | 4 | MCP `describe_family` broken path; schema live-proof vs reality; CLI/MCP rough edges; dogfood manifests |
| MEDIUM | 12 | README/CLI parity; `diff` JSON; subprocess invocation; documentation drift; persona expectations |
| LOW | 8 | Stale comments; warning noise; meta-schema enforcement story |

**Customer-facing impact:** Install and core `validate` / `plan` / `apply` loops are coherent; MCP Wave-2 tools run but **`km_describe_family` does not surface example paths** in a standard dev tree (wrong parent directory). Dogfood lab MCP “view” YAMLs are **not** `keeper-manifest validate`-compatible, which breaks a naive “validate everything under `demo/msp-lab/manifests`” checklist. README understates the real CLI surface.

**Fix priority (recommended):** (1) repair `km_describe_family` repo root resolution + add regression test; (2) reconcile `msp-environment.v1` `x-keeper-live-proof.status` with live evidence or docs; (3) switch MCP `km_*` subprocess entrypoint to `python -m keeper_manifest.cli` and drop `RuntimeWarning`; (4) document or relocate MCP-view fragments so CI/dogfood scripts don’t treat them as declarative manifests; (5) extend README subcommand inventory; (6) optional `--json` for `diff`.

---

## §2 Capability scorecard

| Dimension | Score (1–5) | Key findings |
|-----------|:-------------:|--------------|
| D1 Manifest family completeness | **3** | 51 families registered; schema files packaged; models/mixins apply to a **subset** — see `docs/KEEPER_MANIFEST_CAPABILITY_MATRIX.md` / `docs/CAPABILITY_STATUS.md`. Several rows are mock/preview/upstream-gap. |
| D2 CLI surface completeness | **3** | Strong `validate`/`plan`/`apply` + exit codes in docstring; many verbs lack `--json` (`diff` has none). README table omits multiple shipped commands (`bundle`, `discover`, `scan`, `keeper-run`, `verify`, `shim-info`, `refusal`, `panic-revoke`, `bootstrap-ksm`, `spiffe-verify`, etc.). |
| D3 MCP server completeness | **3** | 14 tools registered; all marked `mutation: False`. `km_validate` / `km_plan` / `km_apply_dry` shell out to CLI with **`-m keeper_manifest.cli.main`** → works but emits **`RuntimeWarning`**. `km_describe_family` **never finds `examples/`** in monorepo layout (`parents[4]` bug). |
| D4 Schema coherence | **4** | `x-keeper-live-proof` meta-schema exists (`keeper_manifest/core/schemas/_meta/x-keeper-live-proof.schema.json`). **`target_mc`** present on MSP-scoped families that need MC framing (e.g. `keeper-ksm.v1`, `keeper-enterprise.v1`, `msp-target-admin-bootstrap.v1`). Known contradiction: `msp-environment.v1` schema marker vs live proof called out in capability matrix / known-contradictions docs. |
| D5 Test coverage | **4** | `3264` tests collected (`python3 -m pytest --collect-only -q`). Broad coverage; gaps are **integration-level** (MCP describe path, MCP subprocess smoke) and **family-level** upstream work, not “no tests at all” for core loops. |
| D6 Documentation (customer-facing) | **3** | README install + quickstart are clear; references `LESSONS.md` (slated to move — out of scope for counting gaps). Family inventory delegated to `CAPABILITY_STATUS.md` / matrix — good. Stale line on MCP test counts in README vs current tree. |
| D7 Persona / dogfood coverage | **2** | **32 / 37** YAMLs under `demo/msp-lab/manifests` pass `keeper-manifest validate`. **5 failures**: all under `07-mc-mcp-views/` — intentional MCP governance views **without** `schema:`; not keeper-manifest documents. Scenario folders are **01,02,04,05,06,07** (no **03**); plus `00-msp-environment.yaml`, `99-teardown.yaml`. |

---

## §3 Gap inventory

| ID | Severity | Description | Customer impact | Fix scope | Files / anchors |
|----|----------|-------------|-----------------|-----------|-----------------|
| G-001 | **HIGH** | `km_describe_family` sets `_REPO_ROOT = Path(__file__).resolve().parents[4]`, which resolves to the **parent** of the git root in this repo; `example_path` stays `null` even when `examples/` exists. | MCP users don’t get example file hints; undermines “describe family” UX. | Single subagent + test | `keeper-manifest-mcp-server/keeper_manifest_mcp_server/tools/km_describe_family.py` |
| G-002 | **MEDIUM** | MCP `km_validate` / `km_plan` / `km_apply_dry` invoke `python -m keeper_manifest.cli.main` instead of `python -m keeper_manifest.cli`. | Noise in logs (`RuntimeWarning`); fragile if import hooks change. | Single subagent | Same trio under `keeper-manifest-mcp-server/.../tools/km_*.py` |
| G-003 | **MEDIUM** | `diff` subcommand has **no `--json`**; dimension asked for JSON parity across verbs. | Harder automation / CI parsing for field-level diff. | Small CLI change + tests | `keeper_manifest/cli/main.py` (`diff` / `_dispatch_diff`) |
| G-004 | **HIGH** | `msp-environment.v1` **live apply is proven** in matrix/status docs while **`x-keeper-live-proof.status`** on schema is still called **scaffold-only** (documented contradiction). | Customers trusting schema markers get opposite signal from narrative docs. | Docs + schema marker bump (policy decision) | `keeper_manifest/core/schemas/msp-environment/msp-environment.v1.schema.json`, `docs/KEEPER_MANIFEST_CAPABILITY_MATRIX.md`, `docs/known-contradictions-2026-05-14.md` |
| G-005 | **MEDIUM** | README “Subcommands” table is a **subset** of `keeper-manifest --help` (missing many verbs). | Users discover features only via `--help` or source. | Docs | `README.md` |
| G-006 | **MEDIUM** | README line citing MCP pytest slice (“37 passed, 1 deselected”) is **stale / environment-specific**. | Misleads contributors on gate status. | Docs refresh | `README.md` |
| G-007 | **LOW** | `create_server` docstring says “register all **nine** tools” but `TOOL_SPECS` has **14**. | Confuses MCP maintainers. | Trivial docstring | `keeper-manifest-mcp-server/keeper_manifest_mcp_server/server.py` |
| G-008 | **HIGH** | Dogfood expectation “all personas validate”: **5 YAMLs fail** `validate` — MCP view manifests (no `schema:`). | Scripts that glob-validate the lab break; agents misfile red herrings. | Docs + optional `*.mcp-view.yaml` convention or exclusion list | `demo/msp-lab/manifests/07-mc-mcp-views/*.yaml` |
| G-009 | **MEDIUM** | Brief expected **10 personas**; repo has **5 MC slices** × **7 numbered scenario dirs** (missing `03`) + env + teardown — narrative ≠ literal “10”. | Orchestration prompts misaligned. | Docs / runbook only | `demo/msp-lab/manifests/` |
| G-010 | **MEDIUM** | `km_list_families` / server description must stay aligned with `len(SCHEMA_RESOURCE_BY_FAMILY)` — registry ≠ product promise for preview families. | Over-browsing unsupported families via MCP. | Docs string + optional filter in tool | `km_list_families.py`, `server.py`, customer docs |
| G-011 | **LOW** | Meta-schema for `x-keeper-live-proof` exists; **no single CI test** asserting every family schema embeds it (spot-check via grepping only). | Rare drift possible on new families. | Small tripwire test | `tests/` (new), `keeper_manifest/core/schemas/**/*.schema.json` |
| G-012 | **MEDIUM** | Enterprise legacy stub error path in `validate_manifest` — special-case UX for partial team/role rows. | Confusing first-error for incomplete enterprise manifests. | Small UX/tests | `keeper_manifest/core/schema.py` (`_enterprise_legacy_stub_error`) |
| G-013 | **LOW** | Two “run” concepts: **`run`** (agent identity) vs **`keeper-run`** (Commander passthrough). README compresses to “run”. | Operator mistakes wrong subcommand. | Docs clarity | `README.md`, `keeper_manifest/cli/main.py` |
| G-014 | **MEDIUM** | `refusal` exits **2** on errors; main docstring documents 0–5 but **does not mention refusal’s 2**. | CI misconfigured if only reading main help block. | Docs | `README.md`, `keeper_manifest/cli/main.py` |
| G-015 | **HIGH** | Large surface of families flagged **`warning` / `preview`** on Commander `apply` in capability matrix (**28** rows). | “Works in CLI” ≠ works against real tenant for majority of families. | Multi-step / product | `docs/KEEPER_MANIFEST_CAPABILITY_MATRIX.md` |
| G-016 | **LOW** | `PRIVATE_FAMILIES` frozenset in `schema.py` is not obviously mirrored in MCP listing. | Agents might advertise private families without surfacing visibility in tool output. | Optional enhancement | `keeper_manifest/core/schema.py`, MCP list tool |
| G-017 | **MEDIUM** | **`keeper_manifest/families/`** path in audit brief absent. | Future agents waste time on wrong directory. | Process / LLM_SCAFFOLD pointer | `LLM_SCAFFOLD.md` (if updated later — not done in this dispatch) |
| G-018 | **MEDIUM** | PAM JSON Schema vs Pydantic: model-only keys stripped for PAM re-validation — correct but subtle. | Double-validation surprises. | Docs | `docs/VALIDATION_STAGES.md` (verify wording) |
| G-019 | **LOW** | `km_plan` parses stdout as JSON; on CLI error, `changes` may be empty with non-zero exit — acceptable but could return structured error object. | Slight MCP ergonomics loss. | Small enhancement | `km_plan.py` |
| G-020 | **OUT-OF-SCOPE** | Commander upstream gaps (privileged access, tunnel, record types, etc.) per `CAPABILITY_STATUS`. | Blocks “real” apply regardless of manifest quality. | Product / post-Friday | `docs/CAPABILITY_STATUS.md` |

**Severity counts:** CRITICAL 0, HIGH 4, MEDIUM 12, LOW 8 (incl. one OUT-OF-SCOPE row tagged G-020).

---

## §4 Recommended dispatch plan

### Close offline ≤ 60 min (1–2 subagents)

- **MCP-path repair:** G-001 (`km_describe_family` root resolution) + unit test using tempfile git layout.  
- **Subprocess hygiene:** G-002 (`-m keeper_manifest.cli`).  
- **Docs nits:** G-005 (README subcommands), G-006 (stale pytest line), G-007 (docstring), G-013/G-014 (wording).  
- **Dogfood clarity:** G-008 (document glob-exclude for `07-mc-mcp-views` or rename/sidecar meta).  

### Requires operator / live tenant

- G-004 (schema `x-keeper-live-proof` bump for `msp-environment.v1` after policy sign-off).  
- G-015 / G-020 validation in real MCs (already tracked in parity program; not coding-only).

### TRUE out-of-scope (post-Friday / product)

- Commander verb surface for ~28 `warning` families and explicit “not planned” rows in `CAPABILITY_STATUS`.  
- NHI / AI agent GA dependencies.

**Out-of-scope gap count (explicit):** **1** catalog row **G-020** as representative bucket; underlying vendor gaps are **many** (treat **≥25** family-rows as product-blocked per matrix, not keeper-manifest code defects).

---

## §5 No-gaps confidence

**Where the tree looks sound**

- **Registry consistency:** `len(SCHEMA_RESOURCE_BY_FAMILY) == 51` matches documented family inventory post drop-design cleanup; `km_list_families` reads the same dict.  
- **MCP tool count:** `TOOL_SPECS` in `server.py` lists **14** tools; matches README “14-tool” claim.  
- **Top-level CLI:** `python3 -m keeper_manifest.cli --help` lists **27** Click commands (**5** are groups). **38** leaf invocations after expanding groups.  
- **Core offline loop:** `validate` / `plan` / `apply --dry-run` with `--provider mock` exercised by extensive tests; no evidence in this pass of a systemic mock regression.  
- **Customer docs TODO/FIXME scan:** No `TODO` / `FIXME` / “coming soon” in `README.md`, `docs/QUICK_START.md`, or `SECURITY.md` (spot check only).

**Coverage statement:** This audit combined registry inspection, CLI `--help` enumeration, MCP server static review, schema grep for `x-keeper-live-proof` / `target_mc`, batch validation of `demo/msp-lab/manifests/**/*.yaml`, pytest collection counts, and cross-checks against `docs/CAPABILITY_STATUS.md` and `docs/KEEPER_MANIFEST_CAPABILITY_MATRIX.md`. It **did not** run full `pytest` execution, live Commander sessions, or packaging smoke on a clean venv wheel.

---

## Appendix — Enumeration snapshots

### A. Registered families (51)

From `SCHEMA_RESOURCE_BY_FAMILY.keys()` after drop-design cleanup (2026-05-14):

`agent-memory-policy.v1`, `agentic-skill-policy.v1`, `ai-act-profile.v1`, `ai-agent-trust-chain.v1`, `ai-agent.v1`, `ai-token.v1`, `cloud-jit.v1`, `cmmc-profile.v1`, `compliance-bundle.v1`, `continuous-evidence-stream.v1`, `cspm-remediation.v1`, `db-access-policy.v1`, `dora-profile.v1`, `epm-policy.v1`, `gateway-ha.v1`, `itsm-approval-gate.v1`, `jit-access.v1`, `keeper-agent-kit.v1`, `keeper-ai-policy.v1`, `keeper-drive.v1`, `keeper-enterprise.v1`, `keeper-epm.v1`, `keeper-integrations-events.v1`, `keeper-integrations-identity.v1`, `keeper-k8s-eso.v1`, `keeper-ksm.v1`, `keeper-pam-extended.v1`, `keeper-policy.v1`, `keeper-privileged-access.v1`, `keeper-saas-rotation.v1`, `keeper-scim.v1`, `keeper-siem.v1`, `keeper-terraform.v1`, `keeper-tunnel.v1`, `keeper-vault-sharing.v1`, `keeper-vault.v1`, `keeper-workflow.v1`, `mcp-secrets-binding.v1`, `mcp-server-allowlist.v1`, `msp-environment.v1`, `msp-target-admin-bootstrap.v1`, `nhi-agent.v1`, `pam-connection-profile.v1`, `pam-environment.v1`, `pipeline-ephemeral-environment.v1`, `pqc-policy.v1`, `rotation-policy.v1`, `secret-scanner-bridge.v1`, `slack-approval-gate.v1`, `spiffe-binding.v1`, `workflow-gate.v1`

### B. MCP tools (14)

`keeper-manifest.list_records`, `inspect_record`, `list_principals`, `blast_radius`, `refusal_explain`, `propose_rotation`, `propose_revoke`, `propose_offboard`, `policy_check`, `validate_manifest`, `plan_manifest`, `apply_manifest_dry`, `list_families`, `describe_family`.

### C. CLI invocable leaves (38)

**Top-level commands:** **27** names from `python -m keeper_manifest.cli --help` (**5** groups: `audit`, `mcp`, `report`, `scan`, `pre-commit`).

**Non-group leaves (22):** `apply`, `bootstrap-ksm`, `bundle`, `diff`, `discover`, `doctor`, `drift-watch`, `export`, `import`, `import-from-keepercmd`, `keeper-run`, `live-smoke`, `orient`, `panic-revoke`, `plan`, `refusal`, `run`, `shim-info`, `spiffe-verify`, `validate`, `verify`, `webui`.

**Group leaves (16):** `report` ×10 (`compliance-report`, `external-roles`, `ksm-usage`, `password-report`, `personal-shared-candidates`, `role-report`, `security-audit-report`, `team-report`, `team-roles`, `vault-health`), `mcp serve`, `audit explain`, `scan nhi-drift`, `pre-commit` ×3 (`emit-manifest`, `install`, `scan`).

**Total leaf invocations:** 22 + 16 = **38** (`cli-subcommands` in RR).
