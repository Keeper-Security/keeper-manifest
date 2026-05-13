# REFLECT-AND-REORIENT — fix-it-all + Rocky-runner subagent

**Subagent**: fix-it-all + Rocky-runner
**Started**: 2026-05-15T08:18:31Z (UK)
**Mandate**: Close the demoview-half-baked gap (TOTP not server-enrolled, no
admin role, login blocked) AND ship the zero-local-install Rocky runner path
for the Craig demo.

## Boot reads (5-surface RR gate)

| Surface | Observed |
|---|---|
| Latest commit (`git rev-parse HEAD`) | `4a2e62e5d159696c6b9edbb4001eed98fb0d37e0` ✓ matches mandate |
| Branch (`git branch --show-current`) | `chore/initial-drop` ✓ |
| Working tree (`git status`) | clean ✓ (191 commits ahead of origin) |
| Test baseline (mandate-supplied) | 3266 / 0 failures from `python3 -m pytest tests/ -q --ignore=tests/integration` |
| Recent prior subagents (last 3 commits) | `8d2a0f1` polish-redactor, `ce7059b` lab-cleanup-master, `4a2e62e` manifests-in-vault. ALL aligned with the dispatch's "do not touch" path list. |
| `~/.keeper/` config presence | `commander-config.json`, `msp-commander-config.json`, `msp-target-commander-config.json`, `ksm-config.json` all present → **Phase C live remediation potentially feasible**. Will gate on actual auth attempt during Phase C. |

## Hard "do not touch" path verification

Cross-checked against last-3-commit diffs:

- `keeper_manifest/core/redact.py` + `tests/test_redact.py` — owned by `8d2a0f1` (polish). NOT in scope.
- `keeper_manifest/core/schemas/keeper-manifest-spec/`, `core/models_keeper_manifest_spec.py`, `providers/keeper_manifest_spec_provider.py`, `cli/cmd_pull.py` — owned by `4a2e62e` (in-vault). NOT in scope.
- `demo/msp-lab/manifests/00-msp-lab-master.yaml` — owned by `ce7059b` (lab-cleanup). NOT in scope.
- `.internal/adr/0001-bootstrap-only-diff-engine.md` — owned by `8d2a0f1` (polish). NOT in scope.

I will edit ONLY the files explicitly within my mandate scope.

## Phase plan (A → B → C, with explicit STOP points)

### Phase A — Provider/schema closures (offline TDD)

Order chosen for risk minimisation: A.1 first (smallest, isolated module),
A.4 next (closest to existing bootstrap path), A.2 (depends on conceptual
device-approval work from A.1), A.3 (depends on A.2 to authenticate as user
before TOTP enrol). All four sub-phases land in one cohesive Phase A commit.

#### A.1 — `device_approval.py` (≥6 tests)

New module: `keeper_manifest/providers/_commander_mixins/device_approval.py`.
Public symbol: `approve_user_devices(mc_params, target_email, *, device_id=None) -> ApproveUserDevicesResponse`.

Tests (`tests/test_device_approval.py`):
1. `test_no_pending_devices_is_clean_noop` — log INFO, return empty list.
2. `test_single_pending_device_approved` — one pending device → one ApproveUserDeviceRequest.
3. `test_multiple_pending_devices_approved_in_one_call` — three pending → three approvals.
4. `test_explicit_device_id_filter` — only that device approved.
5. `test_api_error_raises_capability_error_with_next_action` — REST error → `CapabilityError` carries `next_action: "operator must run \`enterprise device-approve <email>\`..."`.
6. `test_missing_target_user_raises_capability_error` — user not found in `mc_params.enterprise.users` → CapabilityError.

#### A.2 — `auth_as_user.py` (≥8 tests)

New module: `keeper_manifest/providers/_commander_mixins/auth_as_user.py`.
Public symbol: `authenticate_as_bootstrapped_user(msp_params, *, email, one_time_password, target_mc) -> tuple[KeeperParams, str]`.

Tests (`tests/test_auth_as_user.py`):
1. `test_happy_path_with_forced_password_change` — login OK, server says "must change password", new permanent password set, sync_down OK, returns tuple.
2. `test_device_not_approved_then_succeeds_after_pre_approve_retry` — first login fails with device-not-approved, helper re-runs `approve_user_devices`, second login succeeds.
3. `test_device_not_approved_after_two_attempts_raises` — second attempt also fails → CapabilityError.
4. `test_invalid_password_raises_capability_with_operator_next_action` — login fails "invalid password" → `CapabilityError` carries `next_action: "operator must reset user via enterprise-user --enable --force-set-password..."`.
5. `test_existing_2fa_challenge_raises_cleanly` — login surfaces TOTP/SMS challenge → `CapabilityError`, no partial state.
6. `test_password_complexity_regenerates_until_compliant` — first generated password rejected by enterprise complexity policy; provider regenerates with stronger complexity; succeeds on retry.
7. `test_session_sync_failure_raises_capability_error` — login OK but `api.sync_down` raises → CapabilityError, `next_action` clear.
8. `test_idempotent_recall_after_permanent_password_set_raises_clear_error` — calling again with the now-stale OTP → clean refusal (same shape as #4).

#### A.3 — Server-side TOTP enrolment (≥8 tests)

Extend `_try_enrol_totp_admin_on_behalf` in `msp_target_admin_bootstrap.py`.
Replace empty `probes: list = []` with a real two-step TfaAdd flow built on
top of A.2's `authenticate_as_bootstrapped_user`. Add new outcome field
`totp_seed_source: "server-generated"` (default) | `"operator-vault"`
(legacy fallback).

Tests (`tests/test_msp_target_admin_bootstrap_server_totp.py`):
1. `test_happy_path_server_seed_replaces_local_seed_and_restash_succeeds` — server returns base32 seed; provider builds otpauth URI with server seed; computes 6-digit code; 2fa_add_validate succeeds; restash overwrites the locally-generated URI; outcome carries `totp_enrolled_server_side=True`, `totp_enrolment_required=False`, `totp_seed_source="server-generated"`.
2. `test_auth_as_user_failure_aborts_cleanly_no_partial_state` — A.2 helper raises → no `2fa_add` posted, no record mutation, outcome carries clean fallback flags.
3. `test_2fa_add_failure_aborts_cleanly` — first POST fails server-side → no validate posted, clean abort.
4. `test_validate_code_mismatch_retries_once_then_fails` — first validate code rejected → recompute `.now()`, retry, then fail; outcome marks `totp_enrolled_server_side=False`.
5. `test_restash_failure_logs_warn_keeps_server_enrolment_flag` — server enrol succeeded but restash raised → outcome carries `totp_enrolled_server_side=True` AND `restash_succeeded=False` (server side is authoritative).
6. `test_enrol_totp_false_skips_entire_auth_as_user_path` — opt-out per row → no auth-as-user, no 2fa_add.
7. `test_idempotent_re_apply_existing_user_with_2fa_already_enrolled_is_noop` — NOOP plan row → no auth, no 2fa_add. Already covered by existing test 7 in the TOTP provider suite; we add a defensive sibling that pins the new `totp_seed_source` field's absence on NOOP outcomes.
8. `test_pyotp_seed_format_validation` — server-returned seed is valid base32 (regex `^[A-Z2-7]+=*$`); helper rejects malformed seed early with a CapabilityError (no `pyotp.TOTP(...)` call attempted on a bad seed).

#### A.4 — Role attach wire (≥6 tests)

Replace placeholder block at `msp_target_admin_bootstrap.py:437-442` with a
real role-attach path using `EnterpriseUserCommand --add-role`.

Tests (`tests/test_msp_target_admin_bootstrap_role_attach.py`):
1. `test_admin_true_attaches_keeper_administrator` — happy path; outcome `details.role_attached == ["Keeper Administrator"]`.
2. `test_admin_false_skips_role_attach` — outcome `details.role_attached == []`, no EnterpriseUserCommand invocation.
3. `test_admin_true_role_does_not_exist_logs_warn_with_marker` — fallback finds no admin role; outcome carries `role_attach_skipped_no_admin_role=True`.
4. `test_role_attach_requires_mc_context` — calling without `_with_mc_context` wrapper raises a clean error (defensive).
5. `test_role_attach_api_failure_user_persists_outcome_carries_failure_marker` — user CREATE succeeded, role-attach raised; outcome carries `role_attach_failed=True` + `next_action`. Crucially: do NOT roll back the user.
6. `test_idempotent_on_re_apply_existing_user_role_already_attached` — NOOP plan row → no role attach attempt.

### Phase B — Manifest + operator-prep + README rewrite

B.1: extend `02-pam-environment.yaml` with `res.craig.demo-runner` +
`pamuser.craig.demo-runner-admin`. No other mutation.

B.2: new `.internal/craig-review/ROCKY-PROVISIONING.md` — operator runbook.

B.3: new `.internal/craig-review/rocky-runner/` folder with three
templates: `motd.template`, `bashrc.template`, `demo-readme.template`.

B.4: rewrite `.internal/craig-review/README.md` — surgical edits per
mandate (delete laptop CLI section, demote MCP, rewrite Try-the-broker /
Try-the-lock-guard preambles, update mermaid, correct TOTP narrative,
add "What to try on the Rocky terminal" section).

**Honesty hedge**: If Phase C does not run end-to-end against the live
tenant, the README's "TOTP enrolled server-side" statement gets the
explicit hedge per mandate ("for future bootstraps. Demoview's existing
record carries the legacy seed-stash-only state until the operator
runs the post-fix remediation").

### Phase C — Live demoview remediation (gated)

Sequential execution per mandate (steps 1-9). Evidence captures under
`.internal/craig-review/evidence/live-fixitall-*`. **Evidence-only
posture, no rollbacks**. If ANY step fails, abort cleanly, capture
failure point in `live-fixitall-FAILED.json`, and surface to operator.

## Hard STOP points

- **STOP after RR write** (this file). ✓
- **STOP after each Phase A sub-phase tests author**: must go RED before
  any production code lands.
- **STOP after Phase A green**: full focused suite must pass; commit
  Phase A as one cohesive commit.
- **STOP before Phase C**: re-read this RR; confirm Phase A & B are
  green and committed; verify Commander reachability with a *read-only*
  `enterprise-user --info demoview@augenblik.eu` before any mutation.
- **HARD ABORT**: any TfaAdd / role-attach / device-approve API failure
  during Phase C → no rollback attempted, capture state, return to
  operator.

## Live-remediation gate

Operator authorisation: ✓ confirmed by mandate ("the orchestrator
authorised live remediation as part of the consolidated brief").
Posture: ✓ "evidence only, no rollback" — captured in this RR.

## Hygiene reminders

- NO `git add -A` (L076 tripwire).
- NO destructive lab-cleanup apply (operator gate, separate path).
- TDD discipline: failing tests first, then code, then green.
- Commit cadence: A, B, C as separate commits. Acceptable to merge B
  with A if B is doc-only and small.
- Force-add evidence (`git add -f`) since `evidence/` is gitignored —
  same pattern as commit `2a03450`.

## Reorient decision

**PROCEED** — phase plan is concrete, test list pre-authored, hard
stops in place, "do not touch" paths verified clean, live-remediation
posture explicit. No drift detected.

## Update log

(To be appended at every phase transition.)

- **08:18:31Z** — RR written. Next: Phase A.1 (device_approval).
- **09:55Z — Phase A landed**: commit `e524248`. 31 new tests (7 device
  approval + 9 auth-as-user + 8 server-side TOTP + 7 role attach), all
  TDD. 3266 → 3297 passing, 0 failures, L076 hygiene tripwire green.
  Existing test `test_provider_attempts_admin_on_behalf_enrolment_then_falls_back`
  updated to record the new `_try_enrol_totp_via_auth_as_user` wire (legacy
  `_try_enrol_totp_admin_on_behalf` method retained but no longer called
  from the apply flow).
- **10:15Z — Phase B landed**: commit `039c8de`. Manifest 02 extended
  with `res.craig.demo-runner` (loopback host 127.0.0.1, port 22) +
  `pamuser.craig.demo-runner-admin`. `ROCKY-GATEWAY-EXTENSION.md` and
  `gateway-overlay/{motd,bashrc,demo-readme}.template` written.
  `README.md` rewritten per dispatch (laptop CLI removed, MCP demoted,
  Rocky main flow added, mermaid + TOTP narrative updated). Manifest
  validates clean (`ok: craig-review-pam (17 uid_refs)`).
- **10:30Z — Phase C aborted with evidence**: MSP admin Commander config
  at `~/.keeper/msp-target-commander-config.json` carries only
  `{server, device_token, private_key}` — username + clone_code live in
  the OS keychain. `LoginV3Flow.login(params)` raises "Username is
  required." before any pre-state read. **No mutation attempted; no
  partial rollback needed.** Evidence in
  `.internal/craig-review/evidence/live-fixitall-FAILED.json` carries
  the operator runbook (9 steps) to drive the remediation interactively.
  Phase A code is ready to back the runbook.

- **09:23Z — Operator redirect (Phase B only)**: Cannot provision new Rocky
  VM. Reuse the existing Rocky gateway box (the one `scripts/rocky/`
  already deploys self-heal onto). Phase A unaffected.
  - Manifest 02 entry will target `127.0.0.1:22` (Option 1 preferred —
    gateway tunnels to itself via loopback; simplest network surface).
    Document the reuse choice in the manifest header comment.
  - File rename: `ROCKY-PROVISIONING.md` → `ROCKY-GATEWAY-EXTENSION.md`.
    Reframe as overlay on existing gateway. Add explicit trade-off
    paragraph re: shared host + concurrent-demo contention. Add
    gateway-health verification (`scripts/rocky/rocky_gw_health.sh`)
    to the post-install checklist.
  - Folder rename: `rocky-runner/` → `gateway-overlay/`. Templates
    unchanged.
  - CAPSTONE entry to call out gateway-reuse decision + trade-off.
  - Operator also confirmed lab-cleanup destructive apply (`ce7059b`)
    stays deferred — no action from this subagent; will surface in
    final handoff.
  - Status when redirect arrived: Phase A.1 mid-flight, failing
    tests authored at `tests/test_device_approval.py`, no production
    code yet. **No rename or discard needed** — Phase B work hasn't
    started.
