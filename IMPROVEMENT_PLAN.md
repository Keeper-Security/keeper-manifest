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

1. **Pin the gate definition (process, HIGH).** The 4,614-vs-4,808 selector drift hid two failures. Make the canonical local gate identical to CI: full root pytest config, ruff check **and** format, mypy, capability audit, mkdocs strict. Encode it in one committed script (e.g. `scripts/local_gates/run_all.sh`) and reference it from CONTRIBUTING; retire ad-hoc selectors.
2. **Finish #16: physical file moves (HIGH, last big structural item).** Move the 105 flat `core/models_*.py` / `*_diff.py` files into `core/domains/<domain>/` with import shims at the old paths (412 test modules import them). Mechanical; do it as one reviewed wave with a shim-completeness check (import every old path in a test).
3. **Seam-bypass audit for the remaining handlers (MED).** The sharing bug generalizes: grep each handler for `self._X(` where the wrapper also defines `_X` — candidates exist in `automator.py` (`_run_command`, 6 sites) and `msp_target_admin_bootstrap.py` (2 sites). Suite is green today (no test overrides those provider methods), but route them through provider seams opportunistically before someone's subclass override silently no-ops.
4. **Add a conversion-contract test (MED).** A parametrized test that, per handler family, overrides the provider-level seam methods and asserts the handler path honors them — would have caught the sharing bug at conversion time and guards future handlers.
5. **CommanderCliProvider slimming (LOW).** Still 2,013 lines / 19 mixin bases. With logic now in handlers, much of it is wiring; a follow-up can move construction into a small registry and shrink the class — low urgency, the size is no longer hiding logic.
6. **Hygiene batch (LOW).** Rename `*_mixin_*` test names to `*_handler_*`; document the `_unavailable` stub in `VaultHandler.for_marker_writes`; move the two remaining non-handler keepercommander touchpoints (`rest_provider_base.py`, `_commander_pace.py`) onto the facade; add a CI import-isolation check for the 14 domain packages.
7. **Upstream follow-through (unchanged from "Now").** File the three Commander Service-Mode issues (worker JSON path, `whoami` 500, first-token policy matching) and re-run the recorded Rocky smoke when a fixed Commander ships.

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
8. **Group `core/` models by domain (#16).** ~~Scaffold done 2026-06-11 (commit 885b7e0).~~ `keeper_manifest/core/domains/` exists with 14 domain packages (ai, automation, compliance, enterprise, integrations, jit, ksm, msp, pam, policy, spec, spiffe, vault, workflow). Each `__init__.py` re-exports all public symbols from constituent flat files — domain API is live, e.g. `from keeper_manifest.core.domains.pam import PamConnectionProfileManifestV1`. **Remaining:** physically move the 105 flat files into domain subdirectories and add shim files at old paths for the 412 test modules that import from `core/models_*.py` / `core/*_diff.py` directly.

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
