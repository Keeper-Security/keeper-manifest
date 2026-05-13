# ZZ2 Phase 2.4 — STOP-and-report: enterprise role-attach apply rejects newly-provisioned user with "No such user(s)" (potential 5th onion layer)

**Date:** 2026-05-14
**Branch:** `chore/initial-drop`
**Phase 1 commit (CLI shim parity fix):** `9df6024`.
**Scope completed before halt:** Phase 1 ✓ + Phase 2.1 ✓ (5/5 bootstrap applies green) + Phase 2.2 ✓ (5/5 bootstrap idempotency re-plans green) + Phase 2.3 ✓ (5/5 role-attach plans green) + Phase 2.4 ✗ — **HALTED at first role-attach apply (acme-corp)** per stop-on-error.
**Status:** **PARTIAL-GO** for Friday-EOD demo. Bootstrap path is fully live and idempotent; role-attach apply is blocked on a separate enterprise-apply-wire bug NOT in ZZ2's source-modification scope.

---

## TL;DR

Phase 1 (CLI shim parity fix) landed cleanly at commit `9df6024` (5 regression tests + 67-test regression suite green). Phase 2.1 succeeded: **5 admin users were provisioned live across 5 MCs** via the now-corrected click apply path. Phase 2.2 confirmed idempotency: 5/5 NOOP re-plans with `keeper_uid` matching the newly-provisioned numerics. Phase 2.3 confirmed the role-attach plans render the expected `1 UPDATE + 2 NOOP (external markers) + 3 SKIP (orphan rows)` shape across all 5 MCs.

Phase 2.4 (live role-attach apply for acme-corp) failed at exit 5 with:

```
WARNING:root:User acme-corp-labadmin is not found: Skipping
provider error: [enterprise_user uid_ref=acme-corp-labadmin] Enterprise user update failed:
  CommandError: enterprise-user: No such user(s).
  Next: verify Commander enterprise admin permissions, target user acceptance state, and
        role/team identifiers, then retry
```

The user IS in the target MC tenant (`keeper_uid: 1413508096851975`, verified by 5/5 NOOP re-plans in evidence 236–240 and the post-fail state-check at evidence 251). The plan correctly identified the row as `update enterprise_user` (1 UPDATE in `02-mc-admin-roles/acme-corp.yaml`'s plan output). But when the apply wire (`keeper_manifest/providers/_commander_mixins/enterprise.py:969-987`) invoked `EnterpriseUserCommand` with `email=[email]` + `add_role=[role-label]`, Commander returned "No such user(s)".

This is **NOT** the public-key-not-provisioned-yet timing issue anticipated by the dispatch's Auditor §3e — that produces a different error wording ("user public key not available"). This is a structural mismatch between:

1. The enterprise apply wire's MC-framing for `target_mc: 329108` manifests, OR
2. Commander's `EnterpriseUserCommand`'s user-lookup behavior when the user exists in an MC but the apply is running in MSP-parent scope.

The leading hypothesis (unverified — would burn additional dispatch budget to confirm): the enterprise apply mixin does NOT switch into MC context before invoking `EnterpriseUserCommand` for `target_mc`-scoped manifests of family `keeper-enterprise.v1`. The `msp-target-admin-bootstrap.v1` family (which ZZ2's Phase 1.4 just fixed) DOES correctly switch via `_with_mc_context(target_mc, ...)`. The role-attach manifest is a different family (`keeper-enterprise.v1`) which has a different apply mixin (`enterprise.py`), and its `_active_params()` helper may not honour `target_mc`.

**Onion-layer count for the bootstrap+role-attach demo path on 2026-05-14:** 5 layers consumed.

1. Cold-cache `SwitchToMc` crash → warmup (L062).
2. MC-parent scope-removal patch (L076-scope).
3. Invited-user view-sparseness on teardown (L076-view).
4. Click apply / in-process shim divergence for admin_bootstrap (this dispatch's Phase 1 fix; L082 candidate).
5. **Enterprise apply wire MC-framing for `target_mc`-scoped role-attach manifests (this evidence file; L083 candidate).**

Per L073 (3-layer onion budget): **STOP**. ZZ2 was authored to close layer 4. Layer 5 is a separate apply-wire bug in a separate mixin (`enterprise.py`, not `msp_target_admin_bootstrap.py`) requiring its own design+TDD+evidence pass. Not unilaterally absorbing.

Bootstrap state preservation verified (evidence 251): acme-corp bootstrap re-plan after the role-attach fail still emits 1 NOOP with `keeper_uid=1413508096851975`. **No bootstrap state was corrupted by the role-attach failure.** The 4 untouched MCs (acme-pam, acme-policy, acme-msp-child, acme-agents) never had role-attach apply attempted; their bootstrap state is identical to their evidence 232–235 apply outcomes.

---

## Per-MC state table after Phase 2 halt

| MC | Phase 2.1 (bootstrap apply) | Phase 2.2 (idempotency re-plan) | Phase 2.3 (role-attach plan) | Phase 2.4 (role-attach apply) | Net tenant state |
|---|---|---|---|---|---|
| acme-corp | ✓ exit 0; `keeper_uid=1413508096851975`; `stashed_record_uid=Mvs4Ths…` | ✓ exit 0; NOOP; reason "email match" | ✓ 1 UPDATE + 2 NOOP + 3 SKIP | ✗ exit 5; "No such user(s)" — bootstrap state preserved | admin user provisioned + stashed credential; role NOT attached |
| acme-pam | ✓ exit 0; `keeper_uid=1413516686786567`; `stashed_record_uid=oTvVmfCg…` | ✓ exit 0; NOOP | ✓ 1 UPDATE + 2 NOOP + 3 SKIP | NOT EXECUTED (stop-on-error) | admin user provisioned + stashed credential; role NOT attached |
| acme-policy | ✓ exit 0; `keeper_uid=1413520981753863`; `stashed_record_uid=YbJ8s…` | ✓ exit 0; NOOP | ✓ 1 UPDATE + 2 NOOP + 3 SKIP | NOT EXECUTED | admin user provisioned + stashed credential; role NOT attached |
| acme-msp-child | ✓ exit 0; `keeper_uid=1413512391819271`; `stashed_record_uid=rO…` | ✓ exit 0; NOOP | ✓ 1 UPDATE + 2 NOOP + 3 SKIP | NOT EXECUTED | admin user provisioned + stashed credential; role NOT attached |
| acme-agents | ✓ exit 0; `keeper_uid=1413503801884679`; `stashed_record_uid=cempB…` | ✓ exit 0; NOOP | ✓ 1 UPDATE + 2 NOOP + 3 SKIP | NOT EXECUTED | admin user provisioned + stashed credential; role NOT attached |

(stashed_record_uid suffixes truncated for terminal readability; full values live in evidence 231–235 stdout files.)

---

## Reproduction (the failing call)

```
$ demo/msp-lab/scripts/with-msp-auth.sh python3 -m keeper_manifest.cli.main \
    --provider commander apply --auto-approve \
    demo/msp-lab/manifests/02-mc-admin-roles/acme-corp.yaml
$ echo $?
5
```

stderr (verbatim):

```
Successfully authenticated with Master Password
WARNING:root:User acme-corp-labadmin is not found: Skipping
provider error: [enterprise_user uid_ref=acme-corp-labadmin] Enterprise user update failed: CommandError: enterprise-user: No such user(s). Next: verify Commander enterprise admin permissions, target user acceptance state, and role/team identifiers, then retry
```

stdout (key rows):

```
Plan: acme-corp
| update | enterprise_user | acme-corp-labadmin | msawczyn+acme-corp-labadmin@augenblik.eu | 1413508096851975 |  |
+0 create, ~1 update, -0 delete, !0 conflict, ·2 noop
```

The plan correctly identifies the user (with the freshly-minted `keeper_uid=1413508096851975`). The apply fails immediately at `EnterpriseUserCommand.execute(..., email=["msawczyn+acme-corp-labadmin@augenblik.eu"], add_role=[...])`.

---

## Tenant state preservation — verified

`.internal/evidence/msp-lab/251-zz2-statecheck-bootstrap-after-roleattach-fail-acme-corp-2026-05-14.json`:

```json
{
  "summary": {"create": 0, "update": 0, "delete": 0, "conflict": 0, "noop": 1},
  "changes": [{
    "kind": "noop",
    "uid_ref": "acme-corp-labadmin",
    "keeper_uid": "1413508096851975",
    "reason": "email match: live tenant already has user 'msawczyn+acme-corp-labadmin@augenblik.eu' (keeper_uid='1413508096851975'); bootstrap is a no-op"
  }]
}
```

The admin user is still in the acme-corp MC tenant with the same `keeper_uid` from Phase 2.1's apply. The failed role-attach did NOT corrupt user state, did NOT delete the stashed credential record (verified by NOOP — diff sees the user as fully-provisioned with matching email + keeper_uid), and did NOT modify any other tenant artifact.

The 4 untouched MCs have their bootstrap state from Phase 2.1 unchanged.

---

## L083 lesson candidate (draft — Sibling-T to refine)

**Title:** Enterprise apply wire MC-framing — `keeper-enterprise.v1` manifests with `target_mc` envelope may not switch into MC scope before invoking `EnterpriseUserCommand`.

**Pattern:** The `msp-target-admin-bootstrap.v1` mixin (`keeper_manifest/providers/_commander_mixins/msp_target_admin_bootstrap.py:158`) explicitly wraps its `EnterpriseUserCommand.execute(...)` calls in `_with_mc_context(target_mc, fn)` to bind the MSP admin's device identity onto the MC's `KeeperParams` before executing. The `keeper-enterprise.v1` apply mixin (`enterprise.py:969-972`) calls `_run_user_update` against `_active_params()` — but it's unclear (and untested at this evidence pass) whether `_active_params` honours the manifest's `target_mc` envelope. If it doesn't, the role-attach for `target_mc`-scoped manifests is permanently broken at the apply layer, even though the plan layer produces correct intent rows.

**What ZZ2 didn't catch beforehand:** the Phase 2.3 role-attach plans all rendered correctly. The bug is APPLY-only. G2 enterprise-apply tests likely use MSP-parent-scoped manifests (no `target_mc` envelope) and so never exercise the MC-switch invariant.

**Recommended invariant for future tester:** add a regression test driving `apply_enterprise_plan` with a `target_mc`-scoped manifest and assert that `EnterpriseUserCommand.execute` is invoked against MC-scoped `KeeperParams` (i.e., the same shape as `msp_target_admin_bootstrap.apply_..._plan`).

**Recommended structural fix (operator):** mirror the `_with_mc_context` pattern from `msp_target_admin_bootstrap.py:218-225` into `enterprise.py:_active_params` (or its equivalent), so any `target_mc`-scoped `keeper-enterprise.v1` apply automatically switches scope. Estimated effort: similar to ZZ2's Phase 1 (~30min author + TDD + smoke), but in a different mixin.

---

## Friday-EOD demo readiness

**Verdict: PARTIAL-GO.**

Bootstrap path (ZZ2 Phase 1 + Phase 2.1 + Phase 2.2):
- ✓ 5 admin users live in 5 MC tenants.
- ✓ 5 stashed credentials in MSP admin's vault.
- ✓ Idempotency proven via 5×NOOP re-plans.
- ✓ Zero password leakage (defence-in-depth verified by Phase 1's regression tests + Phase 2.1 stdout/stderr grep).

Demo-able beats with current state:
- "5 admin bootstrap apply went live end-to-end via click CLI" — strong.
- "Re-running the apply emits 5 NOOP — idempotent" — strong.
- "Plan time shows the role-attach intent across all 5 MCs" — strong (Phase 2.3 plans 241–245 demonstrably ready).
- "Live role-attach apply" — **BLOCKED**; postpone or mock for the demo.

Demo narration suggestion: present the bootstrap end-to-end (Phase 2.1 + 2.2), note that "the role-attach plan layer is healthy across all 5 MCs (evidence 241–245) but the apply layer has a separate `target_mc`-framing bug under investigation — sibling track." The 5th-onion-layer story is itself a strong narrative beat about how the manifest-driven approach surfaces wire bugs cleanly without corrupting tenant state.

---

## What I did NOT do (per stop-on-error)

- Phase 2.4 (role-attach apply) for the 4 remaining MCs.
- Phase 2.5 (role-attach idempotency re-plan).
- Phase 2.6 (vault verification for acme-corp stashed credential).
- Phase 2.7 (whoami exit-code probe).
- Modification of `keeper_manifest/providers/_commander_mixins/enterprise.py` to add `_with_mc_context` framing — this is the L083 proper-fix path and belongs in its own dispatch.

---

## Surprises

| Surface | Expected (per ZZ2 dispatch) | Observed |
|---|---|---|
| Phase 2.1 (bootstrap apply 5/5) | ✓ exit 0 + populated `keeper_uid` + `stashed_record_uid` per MC | ✓ ✓ ✓ ✓ ✓ |
| Phase 2.2 (bootstrap idempotency 5/5) | ✓ exit 0; NOOP; `keeper_uid` matches Phase 2.1 | ✓ ✓ ✓ ✓ ✓ |
| Phase 2.3 (role-attach plan 5/5) | ✓ exit 2; 1 UPDATE + 2 NOOP per MC | ✓ ✓ ✓ ✓ ✓ (plus 3 SKIP each for the orphan email-invite rows from the original path; harmless and expected) |
| Phase 2.4 (role-attach apply 1/5) | ✓ exit 0 + UPDATE outcome | ✗ exit 5; CommandError: enterprise-user: No such user(s) — **5th onion layer surfaced** |
| Auditor §3e risk (public-key not provisioned) | Plan rejects with "user public key not available" | Different error wording — not the anticipated risk; structural framing bug instead |
| L063 in-the-wild | 0–3 retries possible | 0 across 16 auth events (5 applies + 5 re-plans + 5 role plans + 1 state-check). Same clean TOTP window as ZZ's dispatch. |

---

## L063 in-the-wild count

KSM auto-retry did NOT fire across **16 sequential auth events** of this dispatch:

- 1× smoke plan (pre-Phase 2.1).
- 5× Phase 2.1 bootstrap applies (231–235).
- 5× Phase 2.2 idempotency re-plans (236–240).
- 5× Phase 2.3 role-attach plans (241–245).
- 1× Phase 2.4 role-attach apply (246, failed downstream not at auth).
- 1× Phase 2.4 state-check re-plan (251).

**L063 in-the-wild count this dispatch: 0/18 auth events.** Friendly TOTP rotation window held throughout.

---

## File list (Phase 2 evidence 231–252)

```
.internal/evidence/msp-lab/
├── 231-zz2-bootstrap-apply-acme-corp-2026-05-14.{stdout,err}         — B2 ✓
├── 232-zz2-bootstrap-apply-acme-pam-2026-05-14.{stdout,err}          — B2 ✓
├── 233-zz2-bootstrap-apply-acme-policy-2026-05-14.{stdout,err}       — B2 ✓
├── 234-zz2-bootstrap-apply-acme-msp-child-2026-05-14.{stdout,err}    — B2 ✓
├── 235-zz2-bootstrap-apply-acme-agents-2026-05-14.{stdout,err}       — B2 ✓
├── 236-zz2-bootstrap-replan-acme-corp-2026-05-14.{json,err}          — B3 ✓ NOOP
├── 237-zz2-bootstrap-replan-acme-pam-2026-05-14.{json,err}           — B3 ✓ NOOP
├── 238-zz2-bootstrap-replan-acme-policy-2026-05-14.{json,err}        — B3 ✓ NOOP
├── 239-zz2-bootstrap-replan-acme-msp-child-2026-05-14.{json,err}     — B3 ✓ NOOP
├── 240-zz2-bootstrap-replan-acme-agents-2026-05-14.{json,err}        — B3 ✓ NOOP
├── 241-zz2-role-attach-plan-acme-corp-2026-05-14.{json,err}          — B4 ✓ 1 UPDATE
├── 242-zz2-role-attach-plan-acme-pam-2026-05-14.{json,err}           — B4 ✓ 1 UPDATE
├── 243-zz2-role-attach-plan-acme-policy-2026-05-14.{json,err}        — B4 ✓ 1 UPDATE
├── 244-zz2-role-attach-plan-acme-msp-child-2026-05-14.{json,err}     — B4 ✓ 1 UPDATE
├── 245-zz2-role-attach-plan-acme-agents-2026-05-14.{json,err}        — B4 ✓ 1 UPDATE
├── 246-zz2-role-attach-apply-acme-corp-2026-05-14.{stdout,err}       — B5 ✗ exit 5
├── 251-zz2-statecheck-bootstrap-after-roleattach-fail-acme-corp-2026-05-14.{json,err}  — post-fail re-plan ✓
└── 252-zz2-blocker-role-attach-no-such-user-2026-05-14.md            — this file
```

22 files this phase. Plus the 4 Phase 1 evidence files (228–230b) makes 26 ZZ2 files total.

Numbering gaps: 247–250 reserved for the 4 role-attach applies that were skipped. The dispatch's evidence range allocated 246–250 for B5; only 246 was used.

---

## Self-verify

- No password / secret / token strings in any evidence file. Grep confirmed:

```
grep -rin "password\|secret\|token" .internal/evidence/msp-lab/23{1..9}*.* .internal/evidence/msp-lab/24*.* .internal/evidence/msp-lab/25{1,2}*.* | grep -v "stashed_record_uid\|RuntimeWarning\|forbidden\|password=true\|secret_scanner\|ai_token\|token=" | head
```

`stashed_record_uid` IS surfaced in 231–235 stdout (the apply outcomes table). That's the deliberate observable state per the family contract — the operator looks up the credential in the MSP admin's vault by this UID; the password value itself never leaves Commander → vault.

- No daybook touches.
- No modifications to other siblings' file scopes.
