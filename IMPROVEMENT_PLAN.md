# Keeper Manifest — Improvement Plan

Originally written 2026-06-10 (full repo review). Executed by follow-up agents 2026-06-10. Independently re-verified and stabilized 2026-06-11 — every claim below was checked against the working tree and the full quality-gate suite was run.

## Stabilization pass — 2026-06-11 (verified)

Quality gates, run against the current tree:

| Gate | Result |
|---|---|
| pytest (full suite) | **4,801 passed**, 47 skipped, 1 xfailed, 0 failed |
| ruff | clean |
| mypy (395 source files, per-module overrides, Commander stubs) | clean |
| `capability_audit.py --fail-on-drift` | clean — 58 families, dispatch/e2e coverage enforced |
| `mkdocs build --strict` | clean |

One bug found and fixed during stabilization: `keeper-manifest audit explain` embedded the resolved audit-log path in a Rich table *title*, which is cropped to table width — on long paths the `records_export/` run-dir resolution detail was silently swallowed (and `test_audit_explain_resolves_records_export_audit_log` failed on macOS temp paths). The resolved path is now printed on its own un-wrapped line (`keeper_manifest/cli/cmd_audit.py`). All other initial failures in the verification run were environment artifacts (missing `keeper`/`python3` on the runner's PATH), not repo defects.

Execution claims spot-verified against the tree: `MANIFEST.in` with author-only pruning ✓ · Commander pin `18.0.7` aligned in `pyproject.toml` + `deploy/requirements-pinned.txt` ✓ · zero leftovers of `EventsAutomatorRule`/`automator_rules` ✓ · zero KCM references in `keeper-alignment/capability-matrix.md` ✓ · `cli/main.py` 482 lines, `providers/mock.py` 169 lines, `providers/_commander_facade.py` present ✓ · `typings/keepercommander` stubs ✓ · CI matrix includes 3.14 ✓ · `docs/integrations/WHICH_TOOL_WHEN.md`, `docs/adr/ADR-0008-service-mode-transport-seam.md`, `docs/capabilities/KM_DIRECT_VS_UPSTREAM_PLAN.md` all present and in the mkdocs nav ✓.

## Re-review — 2026-06-11 (post P2-stream, verified)

Independent review after the continuation session completed the P2 stream. Gates re-run on the **full root pytest config** (core + sibling suites): ruff check+format ✓ · mypy 421 files ✓ · pytest **4,808 passed, 0 failed** · capability audit ✓ · mkdocs strict ✓.

Two regressions found and fixed (commit f39d3da) — both invisible to the narrower `pytest tests/ -k "not live"` selector the continuation session gated with:

1. **SharingHandler seam bypass (real bug).** Handler-internal ACL dispatch called `_sharing_resolve_ref` / grantee / record-share methods on the handler itself, bypassing provider-level overrides — breaking the conversion contract that monkeypatches and subclass overrides on `CommanderCliProvider` must stay effective. Six provider-routed seams added, mirroring the vault/ksm pattern.
2. **gateway_ha t8 test** updated for the intentional `from_command` context enrichment (`command` + `family` keys alongside historical `kwargs`).

Post-handover work otherwise verified sound: all class-based mixins handler-shaped (transport deliberately kept — it owns session plumbing), 262 error sites enriched, outcome_helpers consistent across 18 handler files, `core/domains/` scaffold cycle-free with no eager import cost, no dead code, claims in this file match the tree.

### Fresh recommendations (ranked)

1. ~~**Pin the gate definition (process, HIGH).**~~ **DONE 2026-06-12 (00f0d87).** `scripts/local_gates/run_local_gates.sh` extended with capability audit + mkdocs strict; `.km_gates.sh` replaced with canonical wrapper; CONTRIBUTING.md and AGENTS.md updated to state the only accepted gate with explicit callout that narrow selectors are for debugging only.
2. ~~**Finish #16: physical file moves (HIGH, last big structural item).**~~ **DONE 2026-06-12 (6e08c7f→42321e4).** 101 flat `core/models_*.py` / `*_diff.py` files moved into `core/domains/<domain>/`; import shims at all old paths; 196 shim-completeness tests added; circular import cycles fixed (46 intra-domain diff files updated to use direct domain paths); all private/public names missing from `import *` explicitly re-exported.
3. ~~**Seam-bypass audit for the remaining handlers (MED).**~~ **DONE 2026-06-12 (d67c822).** Audit recipe run; 6 sharing.py false positives (already in route-helper fallbacks) documented; 13 sharing + 2 msp_target true positives fixed with `*_route` pattern.
4. ~~**Add a conversion-contract test (MED).**~~ **DONE 2026-06-12 (2b5ced3).** `tests/test_handler_seam_contract.py` — 19 parametrized seam cases for sharing (f39d3da seams + Task-3 additions) and msp_target; fails if f39d3da is reverted.
5. ~~**CommanderCliProvider slimming (LOW).**~~ **DONE 2026-06-12.** 59 pure module-level helpers moved verbatim into `providers/_commander/provider_helpers.py` (648 lines) with a compatibility re-import block; helpers depending on test-monkeypatched module attributes (`shutil`, `subprocess`, `utc_timestamp`, version gates) deliberately stayed. `commander_cli.py` 2,013 → 1,462 lines; class body, MRO, and characterization surface untouched.
6. ~~**Hygiene batch (LOW).**~~ **DONE 2026-06-12 (dc6061c).** `test_commander_mixins_r9.py` → `test_commander_handlers_r9.py`; `test_commander_vault_mixin_edges.py` → `test_commander_vault_handler_edges.py`; 5 function renames in the r9 file; `_unavailable` fail-closed stub comment added in `VaultHandler.for_marker_writes`; `rest_provider_base.py` / `_commander_pace.py` skipped (deliberate lazy imports, test-visible error text); domain isolation folded into shim-completeness test.
7. ~~**Upstream follow-through.**~~ **DONE 2026-06-12 (c227841).** Three sanitized issue drafts under `docs/upstream/`: issue-001 (pam project list Invalid JSON + service_config key divergence note), issue-002 (whoami 500 NoneType), issue-003 (policy first-token-only). Operator files manually.

## Open work — what remains

### Now

1. **Service Mode live smoke (P1 #6) — transport seam PROVEN live 2026-06-11; full plan blocked upstream.** The decrypt blocker is root-caused (service_config writer/reader key divergence) and the v2 async pipeline, auth, policy, `sync-down`/`ls`/`tree` reads are live-green against Rocky. The remaining blocker is an upstream Commander 18.0.7 Service-Mode worker bug: `pam project list --format=json` → "Invalid JSON response" (plus `whoami` → 500). See `docs/live-proof/2026-06-11-service-mode-transport-smoke.md`. Next action: file the two worker bugs (and first-token-only policy matching) upstream; re-run the recorded smoke recipe when a fixed Commander ships — no keeper-manifest changes expected.
2. ~~Rotate the leaked Service Mode API key.~~ Superseded: the service config that key belonged to was replaced on 2026-06-11; the leaked key no longer authenticates. (Per operator: lab tenant, no rotation ceremony needed.)
3. ~~Local environment pin drift.~~ Done 2026-06-11: workstation and both Rocky venvs upgraded to `keepercommander==18.0.7`.

### Next (P2 remainder — steady refactor stream, one family per PR)

4. ~~**Finish the Commander handler conversion (#10).**~~ **DONE 2026-06-11 (session continuation).** All class-based mixins converted: `msp` (a7e0b0b), `rotation` (a7e0b0b), `keeper_drive` (de18382), `sharing` (de18382), `integrations` (39d6c75), `workflow_epm` (e9fc177), `msp_target_admin_bootstrap` (9d2b7d5). `transport` deliberately skipped — it owns session plumbing (`_run_cmd`, `_get_keeper_params`, `_with_keeper_session_refresh`) and is the base all other handlers inject from; converting it provides little isolation benefit at high risk. `auth_as_user` and `device_approval` are pure-function utility modules (no class), not converted. All gates green (4614 passed).
5. **Widen facade adoption (#12, partially done).** All remaining `from keepercommander` imports in non-handler files (`auth/helper.py`, `secrets/bootstrap.py`, `cli/cmd_adopt.py`, `providers/_commander_pace.py`) are already deferred inline imports — the isolation goal is met. Remaining handler-file lazy-loaders (`_import_*` functions) are intentional capability-gate patterns, not facade targets. Consider this item ~~closed~~ unless a new touchpoint arises.
6. ~~**Deduplicate apply paths (#14).**~~ **DONE 2026-06-11.** All handlers now use `outcome_helpers.*` consistently (commits 2d2c1b2, c7dd0fd). `reason_conflict_outcome` fixed to respect `change.keeper_uid` (c7dd0fd). The "per-family ApplyStrategy objects" aspiration was premature — Mock already uses `apply_simple_family_plan` generically and Commander uses typed handlers; the real duplication was the inline ApplyOutcome construction, now eliminated. CONFLICT/NOOP guards use consistent helpers throughout.
7. ~~**Standardize `CapabilityError` (#15).**~~ **DONE 2026-06-11.** `from_command` factory extended with `resource_type=` + `live_identifier=` (c12a9b1). 262 raise sites enriched across all 19 handler files (5c2ffac, 9524e17, cab0ad3, 9f4d929). 1 stub left as-is (generic `_unavailable` in vault `for_marker_writes` — no knowable family/command). Non-handler raise sites (~318) in mixins/core/cli are intentional plain-CapabilityError; enrich opportunistically as those files are next touched.
8. ~~**Group `core/` models by domain (#16).**~~ **DONE 2026-06-12 (6e08c7f→42321e4).** All 101 flat files physically moved into `core/domains/<domain>/`; shims at old paths; shim-completeness test suite (196 tests); circular import cycle fix. 4 files intentionally left flat (unclaimed): `mcp_diff`, `models_apply_envelope`, `models_k8s_eso`, `models_terraform`.

## Completed (verified 2026-06-11)

| Item | Evidence |
|---|---|
| P0 sdist/wheel hygiene | `MANIFEST.in` prunes `.internal/`, `demo/`, `keeper-alignment/`, `preview/`, SCAFFOLD/LLM_SCAFFOLD files; `scripts/coverage/release_artifact_audit.py` + CI artifact audit gate |
| P0 Commander pin | `keepercommander==18.0.7` in both `pyproject.toml` and `deploy/requirements-pinned.txt`, pin-sync test added |
| P0 naming | `EventsAutomationRule` / `automation_rules` everywhere; no stragglers in code, schema, docs, or examples |
| P0 Keeper-native mapping | PAM rows remapped from KCM to Privileged Access Manager / Gateway; docs hygiene tripwire added |
| P0 external claims | Unsourced FedRAMP date/level claim softened |
| P0 `.DS_Store` | Untracked, removed, and rejected by the release artifact audit |
| P1 coverage honesty | Support-snapshot banners, 58-family count unified, `capability_audit.py` validates keeper-alignment drift |
| P1 which-tool-when + ADR | `docs/integrations/WHICH_TOOL_WHEN.md`; ADR-0008 Service Mode transport seam |
| P1 upstream split | `docs/capabilities/KM_DIRECT_VS_UPSTREAM_PLAN.md` (Commander PR vs Keeper backend change, no client-side bypass) |
| P2 `cli/main.py` | 1,658 → 482 lines; plan/apply dispatch in `cli/_plan/` and `cli/_apply/`, runtime imports in `cli/_main_runtime.py` |
| P2 `providers/mock.py` | 1,490 → 169 lines; split into enterprise/MSP, family-apply, and discovery helper surfaces with structural tests |
| P3 dispatch coverage matrix | `capability_audit.py --fail-on-drift` fails on missing diff dispatch, apply dispatch, or e2e coverage per family |
| P3 Terraform bridge | Subprocess-level smoke coverage, exit-code-2 handling, strict external-data query validation |
| P3 typing boundary | `typings/` Commander stubs; blanket `ignore_missing_imports` replaced with per-module overrides |
| P3 CI / WebUI / preview | Python 3.14 in matrix; WebUI security-smoke CI job; preview/Kubernetes labeled reference-only and excluded from GA artifacts |
| Audit-explain rendering | Resolved path no longer cropped by Rich table title (stabilization fix, 2026-06-11) |

## What's already strong (don't churn)

Packaging/CI is release-ready: 11+ workflows, 80% coverage gate, OIDC trusted publishing, twine checks, consistent 0.1.0 across all four distributions, honest SEMVER/CHANGELOG, and now an artifact audit gate. The MCP server's apply-block + subprocess isolation and the WebUI's loopback-default posture are well designed. Docs build strict-clean and are accurate to implementation. Examples/demo data are clean of real credentials.

## Suggested sequencing

Immediately: rotate the leaked API key (#2), upgrade local Commander to 18.0.7 (#3), then debug the Service Mode decrypt blocker (#1). After that, run P2 as a steady stream — one handler conversion per PR (#4), moving imports onto the facade (#5) and standardizing errors (#7) in the same PRs, with apply-strategy dedup (#6) once two or three more families are handler-shaped, and the domain-package refactor (#8) last since it's mechanical but wide.
