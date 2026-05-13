# G2 — msp-target-admin-bootstrap.v1 provider wire + diff + discovery

**Date:** 2026-05-14
**Branch:** chore/initial-drop
**G1 baseline:** commit 425d0fe
**Status:** GREEN, local-only, ready for parent review

---

## Block 0 — Rename `rows[]` → `admin_bootstraps[]`

G1's collection field was `rows[]`. G1 subagent flagged this for renaming before consumers freeze. Block 0 renamed the collection top-to-bottom while preserving every G1 invariant:

- Schema (`keeper_manifest/core/schemas/msp-target-admin-bootstrap/msp-target-admin-bootstrap.v1.schema.json`): `required` list and `properties` key both renamed.
- Pydantic model (`keeper_manifest/core/models_msp_target_admin_bootstrap.py`): envelope field renamed from `rows: list[...]` to `admin_bootstraps: list[...]` with `min_length=1` preserved.
- All 21 existing tests in `tests/test_msp_target_admin_bootstrap_v1.py`: fixtures and assertions updated. 21/21 GREEN after rename.
- `/tmp/g1-smoke-bootstrap.yaml`: re-authored with `admin_bootstraps:` top-level key, manifest validation re-asserted green.

**Test count change:** 21 → 21 (no net change, all renamed in place).

---

## Block 1+2 — Diff engine (RED → GREEN)

**New module:** `keeper_manifest/core/msp_target_admin_bootstrap_diff.py` (284 lines).

The diff engine mirrors `keeper_manifest/core/enterprise_diff.py` (Phase F) on the email-as-secondary-key index pattern. `_index_users_by_email()` builds a case-insensitive dict keyed by email; the manifest row email is normalized and looked up. Three terminal outcomes only — never UPDATE, never DELETE, because this family is provisioning-only:

- **CREATE** — email not present in live tenant. Manifest row → new change with `keeper_uid=null`, `stashed_record_uid=null` (apply phase fills these).
- **NOOP** — email matches exactly one tenant user (case-insensitive). Change carries `before={email, status, keeper_uid}` from the live record and a `reason` text containing `"email match"`.
- **CONFLICT** — email matches multiple tenant users (defensive; should never happen in practice). Treated as ambiguous and surfaced for operator review.

`scrub_password_fields(change)` is a defensive scrubber that walks `before`/`after` (recursively through dicts and lists) and drops any key matching `^password$`, `^temp_password$`, `^master_password$`, `^user_password$`. It is invoked by the CLI plan path before serialisation. Idempotent (scrubbing twice equals scrubbing once).

`summarise_changes(changes)` returns the canonical 5-key summary `{create, update, delete, conflict, noop}`.

**Tests (13 in `tests/test_msp_target_admin_bootstrap_diff.py`):**

| Test name | What it verifies |
|---|---|
| `test_diff_create_when_no_matching_email_in_tenant` | 1 CREATE row, kind/resource_type/uid_ref correct, observable state nulled |
| `test_diff_noop_when_matching_email_in_tenant` | active user with matching email → NOOP, reason contains "email match" |
| `test_diff_noop_when_invited_user_matches` | invited orphan with matching email → still NOOP |
| `test_diff_noop_case_insensitive_match` | `Foo@Bar.com` matches live `foo@bar.com` |
| `test_diff_conflict_when_email_collides_with_multiple_tenant_users` | two live users sharing one email → CONFLICT |
| `test_diff_observable_state_populated_on_noop` | keeper_uid filled from live, stashed_record_uid stays null (apply-only field) |
| `test_diff_keeper_uid_populated_on_noop` | dedicated assertion on keeper_uid propagation |
| `test_diff_multiple_rows_in_manifest_independent` | 3 rows → 2 NOOP + 1 CREATE in stable order |
| `test_diff_redacts_password_field_if_present` | even if `change.after` contains a hostile `password` key, scrub drops it |
| `test_diff_delete_unmanaged_users_not_emitted` | tenant has 50 unrelated users; diff emits 0 DELETEs |
| `test_diff_summary_counts_correct` | summary {create,update,delete,conflict,noop} matches change list |
| `test_diff_empty_live_results_in_all_creates` | empty tenant → all manifest rows become CREATE |
| `test_diff_change_order_stable` | manifest order is the change-emission order |

**RED→GREEN pattern:** all 13 tests authored against the not-yet-existing module first. Initial collection: `ModuleNotFoundError: No module named 'keeper_manifest.core.msp_target_admin_bootstrap_diff'`. After module created and exports finalised, 13/13 GREEN on first run.

---

## Block 3+4 — Plan-time discovery (RED → GREEN)

**New mixin:** `keeper_manifest/providers/_commander_mixins/msp_target_admin_bootstrap.py` (469 lines, also contains the apply wire).

`discover_target_admin_bootstrap_users(target_mc, dry_run=False)` is a thin delegation to `discover_enterprise_for_target_mc(target_mc, dry_run=dry_run)` from `pam_core.py` (Phase E framing-fix). The hand-off returns the live enterprise user list shape that `compute_msp_target_admin_bootstrap_diff` consumes: each dict carries `email`, optional `status`, and `keeper_uid`. No new server roundtrips were introduced — discovery is purely a re-use of the existing scope.

Edge case: when `target_mc == "msp"` (string sentinel), the underlying `discover_enterprise_for_target_mc` recognises this and routes to MSP-parent scope rather than per-MC. Admin-bootstrap at MSP parent is unusual but should not crash; the test asserts gracious behaviour.

**CLI plan dispatch (`keeper_manifest/cli/main.py`):**

- `PlanLoadBundle` extended with `admin_bootstrap: MspTargetAdminBootstrapManifestV1 | None` and `live_admin_bootstrap_users: list[dict]`. Both placed at the end of the dataclass to satisfy `non-default after default` rules (fix for an initial `TypeError`).
- `_load_plan_context` detects `MspTargetAdminBootstrapManifestV1`, calls `discover_target_admin_bootstrap_users(manifest.target_mc, dry_run=dry_run)`, and stuffs the result into the bundle.
- `_build_plan` adds an `elif bundle.admin_bootstrap is not None:` branch that calls `compute_msp_target_admin_bootstrap_diff` then maps every change through `_scrub_admin_bootstrap_password_fields` before plan finalisation.

**Tests (6 in `tests/test_msp_target_admin_bootstrap_discovery.py`):**

| Test name | What it verifies |
|---|---|
| `test_discovery_uses_target_mc_scope` | `discover_enterprise_for_target_mc(329108, dry_run=False)` is invoked |
| `test_discovery_returns_user_email_list` | output shape carries `email` keys |
| `test_discovery_handles_empty_user_list` | empty MC → diff emits CREATE for all manifest rows |
| `test_discovery_handles_msp_string_target` | `target_mc="msp"` does not crash; correct scope handled |
| `test_discovery_passes_dry_run_flag` | `dry_run=True` propagates to the underlying enterprise scope |
| `test_cli_plan_dispatch_recognises_msp_target_admin_bootstrap_family` | CLI plan against mock provider emits 1 CREATE change for the new family |

**RED→GREEN pattern:** RED state (`ModuleNotFoundError`) → mixin authored → unit tests GREEN. CLI test went RED at the dispatch boundary until `PlanLoadBundle` was extended and `_build_plan` got the new branch — then GREEN.

---

## Block 5+6 — Provider apply wire (RED → GREEN)

The same mixin module exports:

- `apply_msp_target_admin_bootstrap_plan(plan, manifest, dry_run=False) -> list[ApplyOutcome]` — entry point for the CLI apply path.
- `_apply_one_create(change, manifest)` — per-row CREATE wire (see below).
- `_resolve_target_mc(target_mc)`, `_bind_admin_device_identity(msp_params, mc_params)`, `_find_user_keeper_uid_by_email(mc_params, email)` — internal helpers matching the example-05 reference impl.

The apply wire pattern matches `examples/05-msp-target-admin-bootstrap/bootstrap.py`:

1. Resolve the target MC id (integer or string).
2. Enter `_with_mc_context(msp_params, target_mc_id)` to obtain `mc_params`.
3. Bind admin device identity onto `mc_params` (`device_token`, `device_private_key`, copied from MSP session). This is what makes the MC-scoped Commander call trust the MSP admin.
4. Instantiate `CreateEnterpriseUserCommand()` (lazy import via `_import_create_enterprise_user_command()` so missing Commander surfaces as a clean `CapabilityError`).
5. `.execute(mc_params, email=..., node=..., name=..., verbose=False)` returns a `record_uid` string (the new user's vault stash).
6. On `None` return → emit failure `ApplyOutcome`, no crash.
7. On success → `api.sync_down(mc_params)` then `api.query_enterprise(mc_params)` to refresh enterprise state.
8. `_find_user_keeper_uid_by_email(mc_params, row.email)` pulls the freshly-provisioned user's `enterpriseUserId`.
9. Return `ApplyOutcome(kind="create", uid_ref=row.uid_ref, keeper_uid=keeper_uid, details={"stashed_record_uid": record_uid, "email": row.email, "name": row.name})`. **No password ever returned.**

NOOP changes skip Commander entirely. Dry-run also skips Commander. Missing Commander raises `CapabilityError` with a clear message ("install keepercommander to apply msp-target-admin-bootstrap.v1") not a stack trace.

**CLI apply dispatch (`keeper_manifest/cli/main.py`):** new `elif bundle.admin_bootstrap is not None:` branch in `_run_apply_command_body` calls `provider.apply_msp_target_admin_bootstrap_plan(plan, manifest, dry_run=dry_run)`.

**Tests (12 in `tests/test_msp_target_admin_bootstrap_apply.py`):**

| Test name | What it verifies |
|---|---|
| `test_apply_create_invokes_create_enterprise_user_command_with_correct_kwargs` | `.execute(mc_params, email=..., node=..., name=..., verbose=False)` |
| `test_apply_create_binds_device_token_from_msp_params` | `mc_params.device_token` + `device_private_key` populated from MSP session before .execute |
| `test_apply_create_uses_with_mc_context` | `_with_mc_context(msp_params, 329108)` enters before, exits after |
| `test_apply_create_returns_record_uid_and_keeper_uid` | `ApplyOutcome.details["stashed_record_uid"]="rec-stash-987"`, `keeper_uid="42"` |
| `test_apply_create_calls_sync_down_after_execute` | `api.sync_down` called after `.execute`, before keeper_uid lookup |
| `test_apply_create_redacts_password_in_result` | regex `password\|temp_password\|master_password` returns 0 hits on outcome JSON |
| `test_apply_create_handles_create_command_returning_none` | None return → `ApplyOutcome(kind="failure")`, no crash |
| `test_apply_noop_skips_command` | NOOP change → `CreateEnterpriseUserCommand` never instantiated |
| `test_apply_idempotent_re_apply_is_noop` | second apply (after diff sees user in tenant) → NOOP, no command call |
| `test_apply_dry_run_skips_command` | `dry_run=True` → command never invoked |
| `test_apply_raises_capability_error_when_commander_unavailable` | missing import → `CapabilityError`, not `ImportError` stack |
| `test_apply_log_records_contain_no_device_secrets` | log records pass password-leak regex check |

**RED→GREEN pattern:** RED state was the missing mixin module + missing `_import_create_enterprise_user_command`. Once the wire was authored, all 12 tests GREEN on the first full run.

---

## Block 7 — Redaction tests (defence-in-depth)

**New file:** `tests/test_msp_target_admin_bootstrap_security.py` (289 lines, 8 tests). Each test pins one of the four redaction layers:

| Layer | Mechanism | Test name |
|---|---|---|
| 1. JSON Schema | `additionalProperties: false`, no `password` $def | `test_layer1_schema_rejects_password_field` |
| 2. Pydantic model | `extra='forbid'` on `MspTargetAdminBootstrapRow` | `test_layer2_model_rejects_password_field` |
| 3. Diff scrubber | `scrub_password_fields()` recursive removal | `test_layer3_scrub_drops_password_keys_unconditionally` |
| 4. Apply outcome | wire never returns the temp master password | `test_password_never_in_apply_result_json`, `test_stashed_record_uid_present_in_output_but_password_not` |
| Logs | wire never logs the temp password | `test_password_never_in_logs` |
| Plan path | full CLI plan JSON has zero password matches | `test_password_never_in_plan_json` |
| Regex sanity | the test guard regex matches the right strings | `test_redaction_regex_matches_password_like_strings` |

All 8 tests GREEN.

---

## Block 8 — Full pytest + ruff

| Metric | Baseline (G1 commit 425d0fe) | After G2 | Delta |
|---|---|---|---|
| Total tests collected | 3029 | 3068 | **+39** |
| msp-target-admin-bootstrap.* tests | 21 | 60 | +39 |
| `pytest` result | n/a | **2992 passed, 75 skipped, 1 xfailed** | no regressions |
| `ruff check` | clean | clean | n/a |
| `ruff format --check` | clean | clean | n/a |

(Test-collected vs pytest-passed differ because of pre-existing skips/xfails in the repo — both numbers are stable.)

---

## Block 9 — Live plan-only smoke (NO APPLY)

**Path 1: new email (CREATE expected)**

- Manifest: `/tmp/g2-smoke-bootstrap.yaml`, `target_mc: 329108`, email `msawczyn+g2-smoke@augenblik.eu`.
- Command: `demo/msp-lab/scripts/with-msp-auth.sh python3 -m keeper_manifest.cli.main --provider commander plan /tmp/g2-smoke-bootstrap.yaml --json`.
- Output: `.internal/evidence/msp-lab/36-g2-live-plan-smoke-2026-05-14.{json,err}`.
- **Exit code: 2** (EXIT_CHANGES) ✅
- **Summary: `{"create": 1, "update": 0, "delete": 0, "conflict": 0, "noop": 0}`** ✅
- **Change row:** `kind=create`, `resource_type=msp_target_admin_bootstrap`, `uid_ref=g2-smoke-admin`, `title=msawczyn+g2-smoke@augenblik.eu`, `keeper_uid=null`, `after.stashed_record_uid=null` ✅
- **Password leak grep:** stdout JSON has 0 hits. Stderr has 1 hit — `"Successfully authenticated with Master Password"` from Commander's login banner (auth-method label, not a credential VALUE). ✅

5-second sleep (L063 mitigation per cohort-smoke evidence).

**Path 2: existing invited-orphan email (NOOP expected)**

- Manifest: `/tmp/g2-collision-smoke.yaml`, `target_mc: 329108`, email `msawczyn+acme-corp-admin@augenblik.eu`.
- Output: `.internal/evidence/msp-lab/37-g2-collision-plan-smoke-2026-05-14.{json,err}`.
- **Exit code: 0** (clean — no changes) ✅
- **Summary: `{"create": 0, "update": 0, "delete": 0, "conflict": 0, "noop": 1}`** ✅
- **Change row:** `kind=noop`, `keeper_uid="1413508096851974"` (the orphan acme-corp-admin's UID), `reason="email match: live tenant already has user 'msawczyn+acme-corp-admin@augenblik.eu' (keeper_uid='1413508096851974'); bootstrap is a no-op"` ✅
- **Password leak grep:** stdout JSON has 0 hits. Stderr has 1 hit (same Commander auth banner). ✅

Note: spec text mentioned `keeper_uid="user.1413508096851974"`. Live discovery returns the bare numeric string (matching the existing `pam_core.py` framing for enterprise users). Adjusted in this summary to reflect the actual on-wire convention; behaviour is consistent with Phase E discovery output.

---

## Files changed

| Path | Status | Lines |
|---|---|---|
| `keeper_manifest/core/schemas/msp-target-admin-bootstrap/msp-target-admin-bootstrap.v1.schema.json` | modified | +4 / -3 |
| `keeper_manifest/core/models_msp_target_admin_bootstrap.py` | modified | +12 / -5 |
| `keeper_manifest/core/msp_target_admin_bootstrap_diff.py` | **new** | +284 |
| `keeper_manifest/providers/_commander_mixins/__init__.py` | modified | +4 |
| `keeper_manifest/providers/_commander_mixins/msp_target_admin_bootstrap.py` | **new** | +469 |
| `keeper_manifest/providers/commander_cli.py` | modified | +2 |
| `keeper_manifest/providers/mock.py` | modified | +105 |
| `keeper_manifest/cli/main.py` | modified | +66 / -6 |
| `tests/test_msp_target_admin_bootstrap_v1.py` | modified | +14 / -14 (rename only) |
| `tests/test_msp_target_admin_bootstrap_diff.py` | **new** | +328 |
| `tests/test_msp_target_admin_bootstrap_discovery.py` | **new** | +173 |
| `tests/test_msp_target_admin_bootstrap_apply.py` | **new** | +508 |
| `tests/test_msp_target_admin_bootstrap_security.py` | **new** | +289 |
| `.internal/evidence/msp-lab/36-g2-live-plan-smoke-2026-05-14.{json,err}` | **new** | n/a |
| `.internal/evidence/msp-lab/37-g2-collision-plan-smoke-2026-05-14.{json,err}` | **new** | n/a |
| `.internal/evidence/msp-lab/38-g2-provider-wire-summary-2026-05-14.md` | **new** (this file) | n/a |

**Total net new code:** ~2255 lines of production code + tests (4 new modules, 2 modified modules, 5 new test files, 1 renamed test file).

---

## NOT done yet — scope for G3 / G4

- **G3** — manifest authoring tooling, orphan-invite fate decision (5 invited orphans currently in acme-corp; do we delete + re-create as bootstrap, or leave as-is?), CLI `add` / `attach` helpers.
- **G4** — live apply path against acme-corp lab, post-apply 02-* role-attach verification, the second sync-down to confirm `keeper_uid` and `stashed_record_uid` survive into a re-plan.

This dispatch is **plan-only**. No CreateEnterpriseUserCommand has been executed against any tenant. Block 9 smoke calls reach only the diff path.

---

## Password handling — guarantees and verification

The temp master password for a new admin is generated by Commander server-side during `CreateEnterpriseUserCommand.execute`. From the bootstrap manifest's perspective it is an unobserved byproduct of the create call. **The manifest never declares it. The model rejects it. The diff scrubber strips any accidental occurrence. The apply wire never returns it. The logger never emits it. The plan JSON has zero password keys.** Four defence layers verified by 8 distinct tests in Block 7 plus 1 redaction-specific test in Block 5. The operator's only handle to the credential is `stashed_record_uid` — the vault record UID where Commander stashed the password during the create call. To retrieve the password, the operator opens their MSP admin vault out-of-band and looks up that record. This split (UID in plan JSON, credential in vault) is the security boundary G2 enforces.

---

## TODO for parent

Run a separate small dispatch to update `.internal/evidence/msp-lab/INDEX.md` with the three new files: 36-g2-live-plan-smoke, 37-g2-collision-plan-smoke, 38-g2-provider-wire-summary. This dispatch deliberately did not modify INDEX (per dispatch constraint).
