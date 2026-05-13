# LESSONS — Keeper Manifest

Codified lessons from session 2026-05-14. Drafts at `.internal/lessons-drafts-archive/` (preserved for source-of-truth reference).

## L073 — Onion-layer halts

**Context**: G4 teardown and follow-on recovery dispatches (evidence 49–70) each fixed one blocker and exposed the next—scope mismatch, then view sparseness—so three stacked “onion” layers burned hours on work first estimated in minutes. Recovery pressure rewarded single-layer patches without an explicit depth budget, so cumulative cost stayed invisible until rerun after each patch.

**Recommendation**: Cap onion depth at dispatch time (draft suggests **3**). Before structural fixes at depth ≥ 2, walk scope, command-class, and read/view axes in a short read-only investigation; at the cap, **halt**, produce an Option matrix, and escalate—pivot strategy (e.g. bypass via direct RPC) instead of improvising another layer.

**Audit method**: Recovery dispatch templates should carry an explicit onion-depth counter; at cap, require an Option matrix artifact. Regression helpers should mock **all** relevant axes in one fixture so partial fixes cannot pass in isolation.

**Status**: codified 2026-05-14 from `.internal/lessons-drafts-archive/L073-onion-layer-halts.md`

---

## L074 — Read-cross-scope vs write-owning-scope

**Context**: G4-retry-retry (evidence 70) showed Commander “not found” failures split across **scope** (MSP vs MC), **command class** (which command object runs), and **view** (cached `params.enterprise['users']` vs fresh `enterprise-info` JSON). Plan path saw orphans via View-A; `EnterpriseUserCommand --delete` used View-B and missed invited users—two scope-only patches failed because the real axis was the view.

**Recommendation**: On any “entity not found” wire failure, walk **scope → command-class → view** explicitly before recommending a patch. Document which identity-resolution view each write path uses; do not assume read visibility implies write resolution.

**Audit method**: For new Commander writes that resolve by email/name, add fixtures that seed the entity in the plan-path view but **not** in the write command’s view and assert a clear failure. For teardown, prefer paths that use View-A identifiers (e.g. RPC with ids from JSON) when commands are view-bound—see `teardown_orphans_rpc` pattern in draft.

**Status**: codified 2026-05-14 from `.internal/lessons-drafts-archive/L074-read-cross-scope-vs-write-owning-scope.md`

---

## L075 — Tripwire literals on doc-state fields

**Context**: `x-keeper-live-proof.status` in JSON Schemas encodes real evidence levels. Without tests, bumps look like any other diff. Sibling-T mirrored Y’s pattern: exact `assert proof.get("status") == "<literal>"` with a codifying comment so downgrades or accidental edits fail loudly.

**Recommendation**: Lock doc-state literals with **exact equality** tripwires, paired with an **on-assertion-line comment** naming agent, date, and reason. Same pattern applies to other deliberate strings (scaffold counts, capability tables) where silent drift is harmful.

**Audit method**: New schema families with `x-keeper-live-proof` must gain a matching tripwire in the **same** commit as intentional status changes (see L076). Optional follow-up: grep schemas vs test coverage for gaps.

**Status**: codified 2026-05-14 from `.internal/lessons-drafts-archive/L075-tripwire-literal-assertions.md`

---

## L076 — Multi-flight commit-race staging hygiene

**Context**: Parallel siblings and subagents share one index; `git add -A` / broad `git add docs/` stages foreign WIP—mixed-scope commits (`3751bd1`, `ddce3c9`, `cfc31b8`, status-doc sweeps). Session proved the failure mode is systematic under multi-flight pressure.

**Recommendation**: Each actor stages **only explicit paths** from its scope; never `git add -A` or `git add .` from repo root for scoped work. Before commit: `git diff --cached` / `--stat`; unstage extras. Status doc: edit owning section only; verify staged diff is limited to that intent. Prefer coordinated parent commits for cross-cutting schema + tripwire bumps.

**Audit method**: CI: `tests/test_l076_stage_hygiene_tripwire.py` (history audit from `de25bf8`; known violations exempted). Process: dispatch prompts list exact `git add` targets.

**Status**: codified 2026-05-14 from `.internal/lessons-drafts-archive/L076-multi-flight-commit-race-staging-hygiene.md`

---

## L077 — MCP as operator interface (not CLI wrapper)

**Context**: AA’s MCP demo (evidence 150–167) showed governance flows as composable tool calls—proposals, receipts, redaction—while DD expanded native `km_*` tools. Treating MCP as “CLI with JSON” misses propose-vs-apply semantics and LLM composition.

**Recommendation**: Design MCP tools as **governance verbs**: propose/receipt surfaces, no raw `secret_value`, mutation flags explicit. Name tools for governance (`propose_*`, `blast_radius`, `policy_check`). Document cross-tool composition in descriptions. Keep `km_apply_dry` dry-run only unless mutations are explicitly gated.

**Audit method**: For each MCP tool: tests/assertions that responses never carry secrets; proposal-shaped outputs where required; mutation defaults off without operator gate.

**Status**: codified 2026-05-14 from `.internal/lessons-drafts-archive/L077-mcp-as-operator-interface.md`

---

## L078 — Migration as source-tree absorption (mostly reconciliation)

**Context**: BB’s DSK inventory (`d42e740`) showed ~95% **conceptual overlap** with keeper-manifest vs literal code to copy. Naive absorption duplicates engines, collides names (`governance`), or loses Commander fidelity. AA’s live tool exercise defined semantics the port must preserve.

**Recommendation**: Before migrating, **inventory source and target**, map each concept to absorb / reconcile / discard, and write a **port spec** first. Reconcile naming collisions preferring docstring disambiguation when imports are already unambiguous (see L080).

**Audit method**: Pre-port checklist: overlap map + signed port spec. Governance tests must prove Commander-backed paths under `commander` provider, not in-memory stubs only.

**Status**: codified 2026-05-14 from `.internal/lessons-drafts-archive/L078-migration-as-source-tree-absorption.md`

---

## L079 — Hack vs proper fix

**Context**: ZZ re-email (`634753d`) unblocked demo quickly but left ghost rows; `teardown_orphans_rpc` is the longer proper cleanup. L063 chose bounded retry (proper fix) over blind sleeps—blast radius differed. Pressure biases toward undocumented hacks.

**Recommendation**: Choose using **time pressure × blast radius × reversibility × testability**. Hacks require prominent documentation (gap, owner, gate for proper fix). Proper fixes go through **TDD**. Undocumented hacks tend to become permanent.

**Audit method**: Hack commits must state NOTE/gap/proper-fix/owner/gated-on in message; proper-fix commits reference the hack SHA + evidence. Unit tests prove critical behavior (e.g. RPC bypass does not call the wrong command class).

**Status**: codified 2026-05-14 from `.internal/lessons-drafts-archive/L079-hack-vs-proper-fix.md`

---

## L080 — Namespace coexistence (human confusion vs import collision)

**Context**: New `keeper_manifest.governance` façade coexists with `keeper_manifest.core.governance` (ownership transfer). Parent kept both; Python paths differ—risk is **human** mis-read, not `ImportError`.

**Recommendation**: If imports are unambiguous, **prefer module docstrings** that state the distinction over broad renames (merge churn). Rename only for true import clashes or deep semantic misleading.

**Audit method**: Review `governance` package and `core.governance` docstrings for explicit cross-reference; keep LLM_SCAFFOLD in sync (L081). Loss of disambiguation should show in `git diff`.

**Status**: codified 2026-05-14 from `.internal/lessons-drafts-archive/L080-namespace-coexistence.md`

---

## L081 — Sibling distribution as architectural surface

**Context**: `keeper-manifest-mcp-server/` and other dirs are **separate pyprojects**; workspace MCP points at the sibling, not only the main wheel. DD added in-tree `keeper_manifest/mcp/`—two MCP surfaces can diverge without documentation.

**Recommendation**: Document sibling distributions in **LLM_SCAFFOLD.md** (table: directory, install, purpose). Agents must check siblings before proposing redundant in-tree packages; record transition state until Wave 3 picks a long-term primary.

**Audit method**: FF/parent review confirms a “Sibling distributions” section exists; future optional test parsing SCAFFOLD (draft suggests).

**Status**: codified 2026-05-14 from `.internal/lessons-drafts-archive/L081-sibling-distribution-as-architectural-surface.md`

---

## L082 — CLI vs in-process shim divergence

**Context**: ZZ Phase B halted when `msp-target-admin-bootstrap.v1` apply was wired in the in-process shim but **missing** as `elif bundle.admin_bootstrap` in `cli/main.py`—silent success, no provider call (evidence 228–230b). ZZ2 (`9df6024`) added parity + CLI regression tests.

**Recommendation**: For every new `apply_*_plan`, wire **CLI and shim in the same commit** and add at least one **CLI-level** test (`CliRunner` or subprocess) that proves dispatch reaches the provider mock—unit tests on the shim alone miss this class.

**Audit method**: New families: checklist includes CLI branch + CLI integration test; failure mode is “exit 0 but mock never called.”

**Status**: codified 2026-05-14 from `.internal/lessons-drafts-archive/L082-cli-vs-in-process-shim-divergence.md`

---

## L083 — Enterprise apply MC-framing parity (pass `manifest=`)

**Context**: ZZ2 Phase 2.4 (evidence 252): `apply_enterprise_plan` had mixin support for `target_mc` via `_with_mc_context`, but CLI called `apply_enterprise_plan(plan, dry_run=...)` **without** `manifest=bundle.enterprise`, so `target_mc` never activated—wrong scope, exit 0. Fix in `cfc31b8` (L076 incident #4: files swept with Y₃.1) mirrored D.4’s `manifest=bundle.ksm` pattern.

**Recommendation**: When `apply_*_plan` gains a `manifest` (or similar) kw for MC routing, update **every CLI and runner call site** in the **same** commit—do not rely on default `None` to hide a missing pass-through.

**Audit method**: Mock-based tests that record kwargs from CLI apply and assert `manifest` is forwarded; keep tripwire tests synchronized with schema proof bumps (L075 + L076).

**Status**: codified 2026-05-14 from `.internal/lessons-drafts-archive/L083-apply-plan-mc-framing-parity.md`

---

## L084 — Shell parser hygiene in watcher prompts (ANSI-C quoting + glob vs regex)

**Symptom**: Parent-watcher cycle 8 treated wake lines incorrectly after using `IFS='\t'` instead of `IFS=$'\t'` — literal single-quoted `'\t'` is a two-character sequence, not a tab, yielding bogus parses and false wakes. Sibling-T-watcher cycle 7 hit zsh `[[ $LINE =~ ^REAL\| ]]` empty-alternation / regexp-shape failure on the PIPE-adjacent pattern.

**Root cause**: Watcher prompts inline shell snippets without pinning shell dialect or quoting rules. Bash and zsh diverge on `=~` regexp edge cases (including empty-alternation traps); delimiter bytes require ANSI-C (`$'...'`) quoting, not literal backslash-letter pairs inside single quotes.

**Rule**: Watcher/orchestration shell snippets MUST assume a pinned shell — prefer **`bash` explicitly** (use `bash -lc '...'` or `bash -c "..."` when the host default is zsh). MUST use **`$'\t'` / `$'\n'`** for control characters — never **`'\t'`** as the field separator intent. Prefer **glob equality** (`[[ "$LINE" == REAL\|* ]]`) over **`=~`** when simple prefix/suffix checks suffice. Document **`Shell: bash` (or the chosen dialect)** in the watcher prompt header so agents do not paste zsh-idiomatic `[[ ]]` blindly into bash-first automation.

**Detected via**: `.internal/orchestration/co-orchestrator-watcher.log` — cycle-8 parent `CYCLE8-IFS-FIX` / `IFS-dollar-tab required not backslash-t` self-correction; cycle-7 sibling-T post-mortem line `impl:zsh-regexp-empty-alt-on-pattern-REAL-pipe-char`.

**Mitigation**: Cycle-9 and later watcher prompts carry an explicit shell-hygiene preamble (ANSI-C controls, pinned shell, glob-before-regex preference).

**Codified by**: Parent orchestrator from watcher post-mortem returns 2026-05-14.

---

## L085 — Path-with-spaces hygiene in helper-script invocations

**Symptom**: Sibling-D-watcher cycle 5 invoked `.internal/scripts/co-orchestrator-watcher/append-heartbeat.sh` without quoting the repo path (`.../Cursor tests/...`). The shell split on the space; the helper did not run as intended — wake logic treated this as **`log-append-failure`** and raised a **spurious WAKE**. Log recovery note: `cycle5-recover | note:fixed-quoted-helper-path | after-failed-iter-append`.

**Root cause**: Repository paths may contain spaces. Unquoted path variables or bare relative helper paths executed from a subshell with an uncertain `PWD` amplify word-splitting and `"command not found"` class failures unrelated to helper exit codes.

**Rule**: MUST call helpers with **quoted absolutes**, e.g. `bash "$REPO/.internal/scripts/co-orchestrator-watcher/append-heartbeat.sh" "LINE"` after `REPO="$(git rev-parse --show-toplevel)"` (`git`-resolved roots tolerate spaces correctly). NEVER rely on **`scripts/...` bare** across working-directory boundaries. **`log-append-failure` wakes** MUST key off the helper’s **non-zero exit status** captured after an actually-invoked binary — not on generic shell preprocessing failure (word-splitting, missing command) where `$?` may not reflect the helper contract.

**Detected via**: Sibling-D-watcher cycle-5 false alarm; `.internal/orchestration/co-orchestrator-watcher.log` heartbeat recovery annotation above.

**Mitigation**: Cycle-9+ watcher prompts include quote-path reminders; dispatch briefs use fully qualified paths for scripted appenders.

**Codified by**: Parent orchestrator from sibling-D-watcher cycle-5 return 2026-05-14.

---

## L086 — MC-scoped user enumeration for MSP teardown

**Context**: Track 3 RPC-bypass (evidence 520) assumed MSP-parent tooling could resolve `enterprise_user_id` like the plan-path. Invited orphan admins instead live under each **managed company**. MSP-parent `params.enterprise['users']` lists MSP-local users only. `EnterpriseInfoCommand` JSON capture via `redirect_stdout` was also unreliable: Commander writes to FDs/spinner output, yielding empty parses.

**Recommendation**: Whenever reads or deletes target users that belong to an MC tenant, enumerate with **SwitchToMcCommand → `mc_params_dict[mc_id]` → `query_enterprise(mc_p)`**, perform RPCs via `mc_p`, then restore with **SwitchToMspCommand**. Do not infer MC membership from MSP-parent enumeration alone.

**Audit method**: Teardown/unit tests stub `discover_enterprise_user_id_mc_scoped` rather than invoking real MSP switch commands; `delete_enterprise_user_rpc` regressions forbid `EnterpriseUserCommand` (L074).

**Status**: codified 2026-05-14 from `.internal/evidence/msp-lab/500-519/520-T-teardown-rpc-bypass-mc-scoped-2026-05-14.md`

---

## L087 — Enterprise diff: live identifiers must be normalized to manifest symbolic refs before comparison

**Context** (session 3, 2026-05-16): `keeper-enterprise.v1` role UPDATE was not idempotent because `node_uid_ref` in the live snapshot carried a numeric UID (e.g. `1234567`) while the manifest used a symbolic reference (e.g. `hc-root`). The `_field_delta` function saw these as different, emitting a perpetual UPDATE.

**Recommendation**: Whenever the live state uses a canonical identifier (numeric UID, full path, internal key) and the manifest uses a symbolic/friendly reference, apply a normalization step on the live snapshot *before* the field delta comparison—not inside the delta comparator. Build a remap from live → manifest coordinates using the same name-based lookup that the plan already does, and apply it to the snapshot payload. This keeps `_field_delta` pure and testable.

**Implementation**: `_build_node_ref_remap` + `_apply_node_ref_remap` in `enterprise_diff.py`; called from `compute_enterprise_diff` before `_field_delta`. Evidence: `.internal/audits/session3-live-proofs-2026-05-16.md`.

**Status**: codified 2026-05-16

---

## L088 — Commander default-false booleans cause perpetual diff if manifest omits the field

**Context** (session 3, 2026-05-16): Commander returns `manage_nodes: false`, `visible_below: false`, `new_user_inherit: false` for roles where these attributes have never been set. Manifests that do not declare these fields have `None` / absent for the equivalent path. `_field_delta` treated `False != None` → perpetual UPDATE.

**Recommendation**: Maintain an explicit set of `_ENTERPRISE_DEFAULT_FALSE_FIELDS` (or equivalent per-family default maps) and special-case `_field_delta` to treat `False` (live default) and `None`/absent (manifest omission) as equivalent. Do not make this generic — only apply it to fields where `false` is the server default and manifest omission is semantically identical to "leave at default."

**Status**: codified 2026-05-16

---

## L089 — Commander enforcement writes are not returned in enterprise readback

**Context** (session 3, 2026-05-16): `EnterpriseRoleCommand --enforcement key:value` applies enforcements and exits 0. But `params.enterprise['roles']` — the structure populated by Commander's `/enterprise` API sync — does not include per-role enforcement data. Re-planning after a successful enforcement apply therefore always shows a diff (`enforcements: {...}` vs `null` in live snapshot), preventing true idempotency.

**Recommendation**: For any Commander write whose result is not reflected in the standard enterprise cache, document the gap as a known readback limitation and ensure the error message or plan output states this explicitly. Do not attempt workarounds that try to fake readback from non-existent Commander output. Re-apply is the correct operator action (Commander enforcements are idempotent). Track as a Commander upstream issue to expose per-role enforcement in the `/enterprise` payload.

**Status**: codified 2026-05-16

---

## L090 — `apply(commander)` context must match the scope of the resource being written

**Context** (session 3, 2026-05-16): `_apply_role_enforcements` was called with MSP-parent `_get_keeper_params()` even when the target role belonged to a Managed Company. Commander's `EnterpriseRoleCommand` resolves role names against the active tenant context. Using the wrong context produced "Role not found" errors even though the role was plainly visible in the plan.

**Recommendation**: For any Commander write that operates on MC-scoped resources, the command *must* be issued via `_active_params()` (inside the MC context switch), not `_get_keeper_params()`. Add a `# MUST use _active_params() here` comment next to every write that is MC-scoped. When inlining helper functions, verify that parameter context is preserved — do not inline without also verifying context correctness.

**Status**: codified 2026-05-16

---

## L091 — Commander 18.0.0 has PEDM, Workflow, and Connection commands that were undiscovered

**Context** (session 4, 2026-05-16): Capability matrix listed `epm-policy.v1`, `workflow-gate.v1`, and `pam-connection-profile.v1` as "planned" with no immediate path. Inspection of installed Commander 18.0.0 revealed: `PedmPolicyAddCommand`/`PedmPolicyEditCommand` in `keepercommander.commands.pedm.pedm_admin`; `WorkflowCreateCommand`/`WorkflowUpdateCommand`/`WorkflowDeleteCommand` in `keepercommander.commands.workflow.config_commands`; `PAMConnectionEditCommand` in `keepercommander.commands.tunnel_and_connections`. All three families' apply paths were either already partially wired or wireable.

**Recommendation**: When planning capability gaps, always run a Commander module inspection pass before concluding a verb is unavailable. Use `get_parser().print_help()` to verify the parser schema. Maintain a Commander command inventory in JOURNAL.md and refresh it at each session start.

**Status**: codified 2026-05-16

---

## L093 — Commander release branch analysis: all new command surfaces already bundled in 18.0.0

**Context** (session 5, 2026-05-16): Audit of the `release` branch of the Commander source repo (`/Users/martin/Downloads/Cursor tests/Commander`) found that `pam_cloud/pam_privileged_access.py` (`PAMAccessUserProvisionCommand`, `PAMAccessUserDeprovisionCommand`, `PAMAccessGroupAddUserCommand`, `PAMAccessGroupRemoveUserCommand`), `workflow/requester_commands.py` (`WorkflowStartCommand`, `WorkflowEndCommand`, `WorkflowRequestAccessCommand`), `workflow/config_commands.py` (`WorkflowAddApproversCommand`, `WorkflowDeleteApproversCommand`), and the `discover/` subpackage (rule_update, rule_list) are ALL already present in the installed Commander **18.0.0** (`pip show keepercommander` = `18.0.0`). The `release` branch contains forward commits relative to `master` (biometric auth feature, pam-launch performance fixes) but no new declarative wiring surfaces beyond 18.0.0.

Key design-gap finding: `PAMGatewayActionDiscoverRuleUpdateCommand` requires `--rule-id`, which is auto-generated (`"RULE" + base64_random`) at ADD time and not stored in the manifest. UPDATE is therefore NOT wireable without live readback that retrieves the live `rule_id`.

**Recommendation**: Before planning wiring for a "release branch" of an upstream tool, always confirm the delta by comparing `git diff master...release --name-only` AND importing the target modules from the installed venv to verify they exist. Do not assume a release branch introduces net-new modules — cherry-picks and shared history often mean the installed version already has them.

**Status**: codified 2026-05-16

---

## L094 — Extract repeated boilerplate into a module-level verb-dispatch helper

**Context** (session 6, 2026-05-16): The `_run_commander_verb` extraction pattern from session 6. When an apply method repeats the same lazy-import → CapabilityError → session-refresh → error-wrap pattern more than 3 times, extract it into a module-level helper that takes `command_module`, `command_name`, `kwargs`, `change`, `cache`, `cache_key`, `failure_label`, `next_action`. This reduced `workflow_epm.py` from 1777 to 1036 lines.

**Recommendation**: When an apply method repeats the same lazy-import → CapabilityError → session-refresh → error-wrap pattern more than 3 times, extract it into a module-level helper that takes `command_module`, `command_name`, `kwargs`, `change`, `cache`, `cache_key`, `failure_label`, `next_action`. This reduced `workflow_epm.py` from 1777 to 1036 lines.

**Status**: codified 2026-05-16

---

## L095 — Capture command class in a variable before defining the _run closure

**Context** (session 6, 2026-05-16): The Python late-binding closure bug. `cls = cache[cache_key]; def _run(): return cls().execute(...)` — NOT `def _run(): return cache[cache_key]().execute(...)`. The latter has a late-binding bug where `cache_key` could be reassigned by the time the closure executes in a loop.

**Recommendation**: `cls = cache[cache_key]; def _run(): return cls().execute(...)` — NOT `def _run(): return cache[cache_key]().execute(...)`. The latter has a late-binding bug where `cache_key` could be reassigned by the time the closure executes in a loop.

**Status**: codified 2026-05-16

---

## L092 — KeeperDrive live readback requires a list-folders API that doesn't exist in Commander 18.0.0

**Context** (session 4, 2026-05-16): `keeper-drive.v1` diff always emits CREATE because `compute_keeper_drive_diff` has no live folder snapshot. Inspection of `keepercommander.keeper_drive` revealed no list-folders function; `KeeperParams` has no drive folder cache. `find_kd_folders_for_record(params, uid)` exists but requires a known UID — it does not enumerate top-level folders.

**Recommendation**: Accept that `keeper-drive.v1` diff will always emit CREATE until Commander exposes a Drive folder enumeration API. Document this in the manifest notes. Operator workaround: maintain a UID map file or use `keeper_uid:` field references to track existing folder UIDs.

**Status**: codified 2026-05-16

---

## L096 — workflow_approver changes need a cross-reference index to resolve the parent workflow UID

**Context**: `WorkflowAddApproversCommand` requires `record` = the workflow record UID. Since `workflow_approver` changes don't carry the parent workflow UID directly, build a `workflow_uid_by_ref` dict before the apply loop by iterating plan changes for `resource_type == "workflow_config"` and indexing `ch.uid_ref → ch.keeper_uid`.

**Recommendation**: Before the `workflow_approver` apply loop, build `workflow_uid_by_ref: dict[str, str]` by scanning all plan changes for `resource_type in _WORKFLOW_RESOURCE_TYPES` and indexing `ch.uid_ref → _ref_leaf(ch.keeper_uid, "keeper-vault:records:")`. Use this dict to resolve the parent workflow record UID for each approver change. Approver changes that cannot resolve the parent UID should raise `CapabilityError` with a clear `next_action` pointing the operator at the missing workflow reference.

**Status**: codified v0.1.0

---

## L097 — main.py CLI commands should each live in their own cmd_*.py module

**Context**: `main.py` is already ~5300 lines. Registering Click commands directly in `main.py` causes the file to keep growing and makes it harder for agents and contributors to find the relevant code for a single subcommand.

**Recommendation**: Registering Click commands with `main.add_command(cmd)` after importing them from `cli/cmd_*.py` keeps `main.py` as a thin assembler. Each command module imports only what it needs, and shared helpers live in `cli/_dispatch.py` or the command module itself. This prevents `main.py` from growing beyond a manageable size. When adding new top-level subcommands, always create a new `cli/cmd_<verb>.py` and register it via `main.add_command(cmd)` — do not add the command body directly to `main.py`.

**Status**: codified v0.1.0

---

## L098 — Public docs for v0.1.0 must not contain session numbers, BUG-XX tickets, or implementation dates

**Context**: `CAPABILITY_MATRIX.md` and `CAPABILITY_STATUS.md` are user-facing documents that operators and reviewers read. Embedding `"session 3"`, `"BUG-36"`, `"live-proven 2026-05-16"` conflates internal development history with the published support contract and makes the documents brittle as the codebase evolves.

**Recommendation**: The CAPABILITY_MATRIX.md and CAPABILITY_STATUS.md are user-facing. Replace all "session X", "BUG-XX", "live-proven 2026-05-16" with version-neutral language ("supported in v0.1.0", "wired", "upstream gap"). Internal notes go in `.internal/` only. When bumping a row's status, write `wired (v0.1.0)` or `supported` — not the date or session that produced the proof. Historical context belongs in `.internal/LESSONS.md` or agent session transcripts, not in public capability documentation.

**Status**: codified v0.1.0

---

---

## L099 — canonicalize() rewrites PAM config alias keys globally — new models must use canonical field names

**Context**: `keeper_manifest/core/normalize.py::canonicalize()` applies `_FIELD_ALIASES` to ALL manifest families before Pydantic validation. The aliases map `pam_config_uid_ref`, `pam_config_uid`, `pam_config`, `pam_configuration_uid` → `pam_configuration_uid_ref`. Any new family model that uses these short-form names as Pydantic field names will fail silently (fields dropped with `extra="ignore"`) or loudly (fields rejected with `extra="forbid"`) after canonicalization. Session 7 hit this in `WorkflowTrigger`, `PrivilegedUser`, and `PrivilegedAccessManifestV1`.

**Rule**: Every new Pydantic model field that accepts a PAM config UID reference **must** be named `pam_configuration_uid_ref` (the canonical destination key, not any alias). If you want to accept both the alias and canonical form in a manifest YAML, rely on `canonicalize()` — it already handles the rewrite. Do NOT use `pam_config_uid_ref` or `pam_config_uid` as Pydantic field names in any new model.

**Corollary**: Any model with `extra="forbid"` (via a base class like `_PrivilegedAccessModel`) is especially fragile — it will reject the canonicalized key as an extra field if the model field name uses a different alias. Audit new `extra="forbid"` models for PAM config UID fields before committing.

**Status**: discovered session 7, 2026-05-16

---

## L100 — Schema JSON files must be committed to schemas/ before any CLI command works for a new family

**Context**: Three families (`pam-connection-profile.v1`, `workflow-gate.v1`, `epm-policy.v1`) were fully wired (models, diff, apply, tests) but their JSON schema files were never created under `keeper_manifest/core/schemas/`. The `validate_manifest()` call raised `SchemaError: packaged schema not found` before the plan could run at all. The families appeared in `SCHEMA_RESOURCE_BY_FAMILY` with paths that had no files, making the error non-obvious.

**Rule**: The definition of "wired" for a new manifest family includes committing its JSON schema file at the path registered in `SCHEMA_RESOURCE_BY_FAMILY`. There is no partial wired state where the model and diff exist but the schema does not — the CLI is gated on schema validation. Schema files should be added in the same commit as the Pydantic models. If a family is in a preview-gated state, mark the schema with `"x-keeper-live-proof": {"status": "preview-gated"}` rather than leaving the file absent.

**Status**: discovered session 7, 2026-05-16
