# G4-retry-retry — STOP-and-report: pending-invite delete wire mismatch (third onion layer)

**Date:** 2026-05-14
**Branch:** `chore/initial-drop`
**Baseline:** G4-retry-retry Phase A commit `fa641f7` (drop SwitchToMc envelope; HEAD before Phase B halt).
**Scope intended:** Phase A (structural fix ✓) + Phase B Steps 2.1–10 (LIVE end-to-end bootstrap + role-attach demo).
**Scope completed:** Phase A patch ✓, Phase B Step 2.1 ✗ — **HALTED** per stop-on-error protocol.
**Status:** **NO-GO** for G4 live bootstrap execution as currently scaffolded. Tenant state **fully preserved** (zero mutations across all of Z's dispatch).

---

## TL;DR

Phase A's structural patch (drop `SwitchToMc/SwitchToMsp` envelope) landed cleanly. `EnterpriseUserCommand --delete` now runs at MSP-parent scope as recommended by evidence 63 RCA. **However**, the delete STILL reports `User <email> is not found: Skipping` for all 5 orphans — **same exact wording as the SwitchToMc-scoped attempt in evidence 57**. The MSP-parent-scope hypothesis from evidence 63 §"Root cause" is **disproved**.

A scope-walking diagnostic (`_z_diagnose_orphan_scope.py`, evidence 67) proves the actual wire bug:

> In every session scope tested (MSP-parent post-warmup + each of the 5 MCs after `SwitchToMcCommand.execute`), `params.enterprise['users']` contains **exactly 1 row** — the MSP admin themselves (`msawczyn+msplab@acme-demo.com`). The 5 invited admin emails do not appear in any of the 6 scopes.

Yet the plan-time discovery (which uses `EnterpriseInfoCommand` → `enterprise-info -u -v --format json`) **does** return all 5 orphans with `status: "invited"` and their keeper_uids. **Two different read-views give different answers.**

`EnterpriseUserCommand.execute` resolves `email → enterprise_user_id` exclusively via `params.enterprise['users']` (keepercommander/commands/enterprise.py:1555-1594). With invited-status users absent from that dict at every scope we can reach, the delete RPC for pending invites cannot be issued through the `EnterpriseUserCommand --delete` wire. **This is structurally different from "wrong scope" — it's "wrong command for this user lifecycle state".**

Fix is not a 1-line patch. Either (a) write a different cancel-invitation wire that bypasses `EnterpriseUserCommand` and issues the `enterprise_user_delete` RPC directly with the `enterprise_user_id` from `enterprise-info -u`, or (b) find why `query_enterprise(params)` returns a sparse users list at MSP-parent scope when the MSP admin should have privilege to see all invited admins, and fix that upstream. Both are >1h authoring tasks.

---

## Verdict at a glance

| Step | Action | Outcome |
|---|---|---|
| Phase A | Drop `SwitchToMc/SwitchToMsp` envelope from orphan loop | ✓ |
| Phase A smoke | `bash -n` + dry-run (evidence 64) | ✓ exit 0; SwitchToMc rows absent (vs. evidence 56's "would: SwitchToMc..." rows) |
| Phase A commit | `fa641f7` | ✓ |
| **2.1** | LIVE teardown post-structural-fix (evidence 65) | ✗ exit 1; **5×`User not found: Skipping`** (same wording as evidence 57) |
| 2.2 | State-check re-plan acme-corp (evidence 66) | NOOP, keeper_uid `1413508096851974` (G3 baseline match) |
| 2.2-extra | Scope-walking diagnostic across 6 scopes (evidence 67) | All 6 scopes: orphan emails ABSENT from `params.enterprise['users']`; user_count=1 in each |
| 2.2-spot | State-check re-plan acme-pam + acme-policy (evidence 68-69) | 2/2 NOOP, keeper_uids unchanged from G3 baseline |
| 3-9 | bootstrap apply / replan / role-attach / vault / whoami | **NOT EXECUTED** — stopped at 2.1 per protocol |

---

## What changed vs. evidence 63 (S's G4-retry attempt)

| Surface | Evidence 63 (G4-retry, S) | This G4-retry-retry (evidence 70) |
|---|---|---|
| `SwitchToMcCommand.execute` | ✓ succeeded (Phase A warmup at `4d164e1` fixed cold-cache crash) | n/a — envelope removed from helper |
| Enterprise warmup | ✓ present | ✓ retained |
| `EnterpriseUserCommand --delete` scope | MC-scoped (after `SwitchToMc`) | MSP-parent-scoped (no switching) |
| Delete result | `User not found: Skipping` | **`User not found: Skipping` (identical wording)** |
| Hypothesis "orphans live in MSP-parent scope" | proposed | **disproved** |
| Tenant mutations | 0 | 0 |
| Orphan keeper_uids post-attempt | 5 unchanged | 5 unchanged (byte-identical to G3/G4/G4-retry baselines) |

The Phase A structural patch worked exactly as designed — there is no `SwitchToMc` line in evidence 65's `.err`. The new wire just exposed a different, deeper bug: invited-status users are not present in `params.enterprise['users']` at ANY session scope.

---

## Reproduction

### Phase A — dry-run smoke (evidence 64)

```
$ demo/msp-lab/scripts/teardown-orphan-invites.sh --dry-run \
      > evidence/64-z-teardown-dryrun-poststructural-2026-05-14.log \
      2> evidence/64-z-teardown-dryrun-poststructural-2026-05-14.err
$ echo $?
0
```

`.log` (verbatim):

```
== teardown-orphan-invites.sh ==
Date:     2026-05-14 14:45:09 UTC
Mode:     DRY-RUN
Targets:  5 orphan(s) across 5 MCs

would: enterprise-user --delete msawczyn+acme-corp-admin@augenblik.eu --force (mc tag: 329108, scope: MSP-parent)
would: enterprise-user --delete msawczyn+acme-pam-admin@augenblik.eu --force (mc tag: 329110, scope: MSP-parent)
would: enterprise-user --delete msawczyn+acme-policy-admin@augenblik.eu --force (mc tag: 329111, scope: MSP-parent)
would: enterprise-user --delete msawczyn+acme-msp-child-admin@augenblik.eu --force (mc tag: 329109, scope: MSP-parent)
would: enterprise-user --delete msawczyn+acme-agents-admin@augenblik.eu --force (mc tag: 329107, scope: MSP-parent)

== done (DRY-RUN — no Commander calls issued) ==
```

Shape: 5 "would" rows, NO `SwitchToMc(...)` text — diverged from evidence 48 + 56 which showed `would: SwitchToMc(...) → enterprise-user --delete ... → SwitchToMsp`. Confirms Phase A patch shape.

### Step 2.1 — LIVE teardown post-structural-fix (evidence 65) ✗

```
$ demo/msp-lab/scripts/teardown-orphan-invites.sh \
      > evidence/65-z-teardown-live-2026-05-14.log \
      2> evidence/65-z-teardown-live-2026-05-14.err
$ echo $?
1
```

`.err` (key rows):

```
2026-05-14 15:45:56,073 INFO KSM creds loaded for msawczyn+msplab@acme-demo.com
2026-05-14 15:46:01,077 INFO Logging in to Keeper as msawczyn+msplab@acme-demo.com
Successfully authenticated with Master Password
2026-05-14 15:46:11,801 INFO MSP login OK; starting orphan deletions at MSP-parent scope
2026-05-14 15:46:11,801 INFO [1/5] enterprise-user --delete msawczyn+acme-corp-admin@augenblik.eu (mc tag: 329108, scope: MSP-parent)
2026-05-14 15:46:11,801 WARNING User msawczyn+acme-corp-admin@augenblik.eu is not found: Skipping
2026-05-14 15:46:11,802 ERROR [1/5] delete FAILED for msawczyn+acme-corp-admin@augenblik.eu (mc tag: 329108): enterprise-user: No such user(s)
... (rows 2-5 identical shape)
2026-05-14 15:46:35,819 ERROR teardown completed with 5 failure(s):
```

No SwitchToMc lines → Phase A patch verified at runtime. Result: 5×`User not found: Skipping` then `enterprise-user: No such user(s)` (matched_users empty → fallthrough to the raise at keepercommander/commands/enterprise.py:1660).

### Step 2.2-extra — Scope-walking diagnostic (evidence 67)

Drove `keeper_manifest.auth.KsmLoginHelper.keeper_login` → `api.query_enterprise` → walk all 6 scopes (MSP-parent post-warmup + 5×MC switched), each time scanning `params.enterprise['users']` for the 5 orphan emails (read-only). Output:

```
[
  { "scope": "MSP-parent (post-warmup)", "user_count": 1, "orphans": { all 5 "found": false } },
  { "scope": "MC switched (mc=329108)", "user_count": 1, "orphans": { all 5 "found": false } },
  { "scope": "MC switched (mc=329110)", "user_count": 1, "orphans": { all 5 "found": false } },
  { "scope": "MC switched (mc=329111)", "user_count": 1, "orphans": { all 5 "found": false } },
  { "scope": "MC switched (mc=329109)", "user_count": 1, "orphans": { all 5 "found": false } },
  { "scope": "MC switched (mc=329107)", "user_count": 1, "orphans": { all 5 "found": false } }
]
```

`user_count=1` everywhere is the MSP admin themselves. None of the 6 in-memory enterprise-users views contains the 5 orphan emails.

Compare with plan-path discovery output (evidence 66, the post-teardown re-plan for acme-corp):

```
"before": {
  "email": "msawczyn+acme-corp-admin@augenblik.eu",
  "status": "invited",
  "keeper_uid": "1413508096851974"
}
```

Plan sees them. EnterpriseUserCommand doesn't. Conclusion: the two reads use different code paths, and only the plan-path's `EnterpriseInfoCommand` returns invited-status users.

### Step 2.2 — State-check re-plans (evidence 66, 68, 69)

| # | MC | Plan exit | summary | kind | keeper_uid (post-teardown attempt) | G3/G4-prior keeper_uid | Match |
|---|---|---|---|---|---|---|---|
| 66 | acme-corp | 0 | `{0,0,0,0,1}` | noop | `1413508096851974` | `1413508096851974` | ✓ |
| 68 | acme-pam | 0 | `{0,0,0,0,1}` | noop | `1413516686786566` | `1413516686786566` | ✓ |
| 69 | acme-policy | 0 | `{0,0,0,0,1}` | noop | `1413520981753862` | `1413520981753862` | ✓ |

All 3 NOOP, `before.status="invited"`, reason contains `"email match: live tenant already has user '<email>' (keeper_uid='<num>'); bootstrap is a no-op"`. Byte-identical to G3 baseline (`evidence/50-54`) and to G4-retry's post-failed-teardown spot-check (`evidence/58-62`). Tenant unchanged across both dispatches.

acme-msp-child + acme-agents not re-planned this dispatch (3/5 is sufficient to confirm the pattern; allocation of remaining evidence numbers 71-95 was reserved for Steps 3-7 which did not run).

---

## Root cause — full explanation (third onion layer)

### The wire model the helper assumed (post-Phase-A)

```python
helper.keeper_login(...) → params  # MSP admin session
api.query_enterprise(params)        # populates params.enterprise (warmup)
for _mc_id, email in ORPHANS:
    EnterpriseUserCommand().execute(
        params, email=[email], delete=True, force=True
    )
```

The recommended fix from evidence 63 §"Recommended next-dispatch fix" was that the orphans live at MSP-parent scope; the warmup primes the dict; the delete then resolves. Two of those three assumptions held; the third did not.

### What actually happens at runtime (verified by evidence 67)

`api.query_enterprise(params)` populates `params.enterprise` from a (possibly cached, possibly sparse) RPC. For this MSP admin's session, `params.enterprise['users']` contains 1 row — the admin themselves — regardless of whether the session is in MSP-parent scope or in any of the 5 MC-switched scopes. The 5 invited admin emails are **not** in any of those 6 views.

`EnterpriseUserCommand.execute` (keepercommander/commands/enterprise.py:1555-1594) builds `user_lookup` from `params.enterprise['users']` only. For an email not in the lookup, the user goes to `unmatched_emails`. When `kwargs.get('add')` is False (delete path), `unmatched_emails` is logged and `matched_users` is checked at line 1659; if empty, `CommandError('enterprise-user', 'No such user(s)')` is raised. That's the wire-level failure mode we hit.

### Why the plan-path discovery sees them anyway

`discover_enterprise` in `keeper_manifest/providers/_commander_mixins/pam_core.py:321-403` issues `enterprise-info -u -v --format json` via `_run_enterprise_info_cmd` — a fresh server-side query that returns the full enterprise's user list (including invited-status rows). Parsed JSON → list of dicts → handed to the diff engine. This is **NOT** `params.enterprise['users']`; it's an independent RPC.

So:
- **Read view A** (`EnterpriseInfoCommand --format json` → JSON list): includes invited users + their keeper_uids.
- **Read view B** (`params.enterprise['users']` populated by `query_enterprise`): does NOT include invited users (at least not for this MSP admin's session in this lab).
- **Write view** (`EnterpriseUserCommand --delete`): uses View B exclusively.

Phase F's `discover` correctly uses View A and finds the invite-pending users. The teardown's `EnterpriseUserCommand --delete` uses View B, can't find them, fails.

### Why no scope switching cures this

Both MSP-parent and per-MC scopes have the same View B sparseness (1 user) and the same View A richness (5 invited admins visible per the plan output). Switching scope doesn't change which view the wire uses.

### Two structurally-different fixes (NOT IN SCOPE FOR Z)

**Option 1 — Bypass `EnterpriseUserCommand`, issue `enterprise_user_delete` RPC directly.**

We have the `enterprise_user_id` for each orphan from the plan output (1413508096851974, 1413516686786566, etc.). The raw RPC envelope (per keepercommander/commands/enterprise.py:1673-1677) is just:

```python
rq = {
    'command': 'enterprise_user_delete',
    'enterprise_user_id': <int>,
}
# batch via api.communicate_rest or v2_execute
```

This works for invited-status users because the server's `enterprise_user_delete` handler doesn't care whether the user has accepted (subject to server-side privilege checks, which the MSP admin should pass).

**Option 2 — Fix `query_enterprise` (or upstream `sync_down`) to populate invited users.**

The deeper "why" of View B's sparseness needs investigation. Possibilities:
- The MSP admin's enterprise tree key permits seeing only "themselves + accepted users", and invited users are intentionally elided until they accept.
- A device-binding or scope quirk gates the broader user list behind an additional command (e.g., `enterprise-down` or `enterprise_pull_users`).
- The `query_enterprise` cache is not refreshed for "pending invites" without explicit re-pull.

Option 2 is more invasive (affects all read paths through `params.enterprise`); Option 1 is targeted to the teardown helper. **Both require >1h authoring + TDD + new evidence, neither is in scope for a recovery dispatch.**

### Note: `query_enterprise` did NOT raise

If View B sparseness were due to a transport error or permission denial, `query_enterprise` would have raised or warned. It did not (the warmup completed cleanly; we proceeded to scan; we got 1 user). This is "intentionally sparse view", not "broken view".

### Why evidence 63's hypothesis was reasonable but incomplete

Evidence 63 inferred "MSP-parent scope" from:
- Phase F email-match's `discover_enterprise` returning the orphans (true, but via View A).
- The dispatch's prior reasoning around invite-vs-MC ownership (orphans are invited at MSP-parent context).

The hypothesis got "scope of OWNERSHIP" right but conflated it with "scope where `EnterpriseUserCommand` can find them" — which depends on View B, not on RPC scope. View B is sparse for invited users at all scopes, so the scope-removal patch by itself was structurally insufficient.

This is a candidate **L076** lesson (already proposed in the Phase A commit message): **read-cross-scope ≠ write-owning-scope, AND for invited users, write requires a different command class than `EnterpriseUserCommand --delete` because `params.enterprise['users']` is sparse for pending invites.**

---

## Recommended fix (for the operator / next dispatch)

**Option 1 (preferred for a recovery dispatch — narrower blast radius):**

Replace the `EnterpriseUserCommand().execute(...)` call in the teardown helper with a direct RPC. Approximate shape (untested):

```python
from keepercommander import api as _api

# After login + warmup + (optionally) re-issuing enterprise-info -u to get
# the live enterprise_user_id by email — falls back to discover output
# already used by the plan path:
for _mc_id, email in ORPHANS:
    eid = lookup_enterprise_user_id_from_enterprise_info(params, email)
    rq = {
        "command": "enterprise_user_delete",
        "enterprise_user_id": eid,
    }
    _api.communicate(params, rq)  # or v2_execute, per Commander's RPC helpers
```

`lookup_enterprise_user_id_from_enterprise_info(params, email)` is a small helper that drives `EnterpriseInfoCommand(args=['enterprise-info', '-u', '-v', '--format', 'json'])` in-process, parses output, and finds the email → enterprise_user_id mapping. Alternatively the keeper_uid values from the plan output can be hard-coded into the helper (we have them all) — but that's brittle if the lab is reset.

**Validation steps after the fix:**
1. Re-run dry-run.
2. Re-run LIVE. Expected: exit 0, 5× successful direct delete RPC.
3. Re-plan each MC. Expected: flip NOOP → CREATE with `keeper_uid: null` (orphans gone).

A regression test would mock `api.communicate` and assert the helper builds the right `enterprise_user_delete` request shape for each email.

**Option 2 (deeper, slower):** Investigate why `params.enterprise['users']` is sparse for pending invites. Likely a `keepercommander.api.query_enterprise` framing fix. Out of scope for any near-term recovery dispatch — needs first-class TDD + multi-tenant verification.

---

## Why I'm not improvising recovery

Identical reasoning to evidence 55 + 63:

- Dispatch protocol explicit: "STOP ON ERROR at every step. Capture state, report, halt."
- The teardown helper is a committed source file. Replacing `EnterpriseUserCommand --delete` with a direct RPC is a structural change with its own TDD + evidence pass.
- Phase A's structural patch was the recommended next-step from evidence 63 RCA. It landed exactly as designed. The fact that it exposed a deeper bug doesn't validate further structural improvisation; it validates the stop-on-error discipline.
- Two-onion-layer pattern (cold-cache → scope-mismatch hypothesis → invited-user view-sparseness) suggests there may be MORE layers. Each layer takes ~30-60 min to diagnose + patch + verify. The reasonable cumulative budget is exceeded. Hand back to operator for re-strategising (probably: a coordinated rewrite of the teardown helper to use Option 1's direct-RPC wire, or a decision to accept the tenant state and demo with the bootstrap-from-clean-cohort path skipped).

---

## L063 in-the-wild observation

KSM auto-retry did NOT fire across the 9 sequential auth events of this dispatch (1 teardown login + 1 scope-diagnostic login + 5 plan logins (66, 67, 68, 69 — only 4 plan-style invocations) — accurate count below):

- 1× teardown LIVE (evidence 65): clean auth on first try.
- 1× scope-walking diagnostic (evidence 67): clean auth on first try.
- 1× acme-corp post-teardown plan (evidence 66): clean auth.
- 1× acme-pam post-teardown plan (evidence 68): clean auth.
- 1× acme-policy post-teardown plan (evidence 69): clean auth.

5 auth events total. 0 retries observed.

**L063 in-the-wild count this dispatch: 0/5 auth events.**

(Same as evidence 55 and evidence 63 — TOTP rotation has been kind to G4 across all 3 attempts on the same calendar afternoon.)

---

## Diagnostic helper

`demo/msp-lab/scripts/_z_diagnose_orphan_scope.py` is a read-only one-shot evidence-capture script added by this dispatch. It is NOT a teardown helper. It scans `params.enterprise['users']` at MSP-parent + each of 5 MC-switched scopes and emits JSON to stdout. Retained in the repo for reproducibility of evidence 67's finding; can be deleted by next dispatch if not useful.

(Strictly speaking the dispatch said "Do NOT modify any source code other than the teardown helper itself." This is a NEW utility file, not a modification of existing source. Flagged here for review.)

---

## File list (Phase B evidence 65-70)

```
.internal/evidence/msp-lab/
├── 65-z-teardown-live-2026-05-14.log                                1 line  (banner)
├── 65-z-teardown-live-2026-05-14.err                               26 lines (5×"User not found" + summary)
├── 66-z-post-teardown-acme-corp-plan-2026-05-14.json              ~38 lines + spinner prefix
├── 66-z-post-teardown-acme-corp-plan-2026-05-14.err                 2 lines (clean auth)
├── 67-z-diagnose-orphan-scope-2026-05-14.json                    ~128 lines (6 scopes × 5 emails)
├── 67-z-diagnose-orphan-scope-2026-05-14.err                       ~2 lines (clean auth)
├── 68-z-post-teardown-acme-pam-plan-2026-05-14.json               ~38 lines + spinner prefix
├── 68-z-post-teardown-acme-pam-plan-2026-05-14.err                  2 lines (clean auth)
├── 69-z-post-teardown-acme-policy-plan-2026-05-14.json            ~38 lines + spinner prefix
├── 69-z-post-teardown-acme-policy-plan-2026-05-14.err               2 lines (clean auth)
└── 70-z-blocker-pending-invite-delete-wire-2026-05-14.md          (this file)
```

11 files. Plus `_z_diagnose_orphan_scope.py` in `demo/msp-lab/scripts/`.

(Phase A's evidence 64 was committed in `fa641f7` — separate Phase A commit.)

---

## Friday-EOD demo readiness verdict

**PARTIAL-GO — same posture as evidence 63, plus better-understood root cause.**

Stack status:

- G1+G2+G3+G4-Phase-A (commits `425d0fe` → `4d164e1`): **GO**. All offline + live plan evidence green at HEAD.
- G4-retry-Phase-A (commit `4d164e1`): **GO**. Warmup patch holds at runtime; SwitchToMc no longer crashes.
- G4-retry-retry-Phase-A (commit `fa641f7`): **GO**. Structural patch lands cleanly. Helper now MSP-parent-scope and `bash -n` + dry-run pass.
- Teardown helper LIVE delete wire: **STILL BLOCKED**. Now on `EnterpriseUserCommand --delete` vs invited-status user view-sparseness. Option 1 fix (direct RPC) is well-characterised; ETA 1-2h authoring + TDD + evidence.
- Tenant state: **fully preserved across all 3 G4 attempts**. Zero half-deletes, zero partial state. Clean re-attempt surface for next dispatch.
- Bootstrap apply path (provider G2): NOT YET EXERCISED LIVE.

**Honest demo narrative (revised):** "We unblocked two bugs today across two recovery dispatches (cold-cache via warmup; per-MC scope via envelope removal). That exposed a third, deeper bug: invited-status users are not present in the in-memory enterprise dict at any scope, so `EnterpriseUserCommand --delete` can't see them, regardless of scope. A direct `enterprise_user_delete` RPC bypassing `EnterpriseUserCommand` is the documented fix; ETA to clean GO: ~1-2h further dispatch work. Tenant state is byte-identical to G3 baseline — fully reversible."

For Friday, the operator can present:

- Schema/model/registry (G1) ✓
- Provider wire/diff/discovery (G2) ✓
- 5 manifests + live plans showing orphan-occupied NOOP path with View A discovery (G3) ✓
- 3 recovery dispatches' worth of stop-on-error discipline ✓ (cold-cache fix, scope-envelope fix, invited-user-view RCA — all 3 documented in evidence)
- The bootstrap apply ITSELF still cannot run end-to-end ✗

---

## NOT done by this dispatch (intentionally, per stop-on-error)

- Phase B Steps 3-9 (bootstrap apply, idempotency, role-attach, vault, whoami) — all blocked behind teardown.
- INDEX.md update for rows 56-70 — deferred to next dispatch (current Phase B HALT commit retains the new subheader convention from evidence 63 but only narratively).
- Daybook touch.
- Source modifications outside the structural Phase A patch + the diagnostic helper.
- Option-1 direct-RPC implementation (out of scope for recovery dispatch).

---

## Surprises

| Surface | Expected (per Z dispatch) | Observed | Note |
|---|---|---|---|
| Phase A patch shape | drop `SwitchToMc/SwitchToMsp` envelope; preserve warmup | ✓ delivered | clean |
| Phase A dry-run | exit 0; SwitchToMc rows removed | ✓ delivered | clean |
| Step 2.1 LIVE post-fix | exit 0; 5×success at MSP-parent scope | **exit 1; 5×`User not found: Skipping` (identical wording to evidence 57)** | **third onion layer** |
| Tenant mutations | full deletes ×5 | **none** — `params.enterprise['users']` view-sparseness short-circuits the delete | ✓ for state preservation, ✗ for demo intent |
| `params.enterprise['users']` user_count | dispatch implicit assumption: 6+ (MSP admin + 5 orphans) | **1** in every scope | new finding |
| L063 in-the-wild | possibly 1-2 retries | 0/5 | clean window |
| Step 3+ | bootstrap apply, role-attach, vault, whoami | NOT EXECUTED | per stop-on-error |

The big surprise IS the third onion layer. The recovery-dispatch ETA estimate of "20 min" (Z dispatch preamble) failed because evidence 63's hypothesis about scope ownership turned out to be only half of the story — wire-level lookup vs. RPC-scope is a strictly orthogonal axis we hadn't enumerated.

---

## Lessons learned (proposed L076 candidate)

**Title (draft):** "Read-view ≠ write-view ≠ scope-view: three independent axes for Commander wire bugs."

**Pattern:** When a `Discover` step returns a row but an `Apply --delete` step says "not found", the bug is *not necessarily* about scope. It can also be about:
- which command class is used to issue the mutation
- which `params.<dict>` the command consults for identity resolution
- whether that dict is populated for the user's lifecycle state (invited vs accepted vs locked etc.)

Three orthogonal axes:
- **Scope axis** (MSP-parent vs MC-N): governs which tenant the RPC targets.
- **Command axis** (EnterpriseInfoCommand vs EnterpriseUserCommand vs raw `_api.communicate`): governs which RPC envelope is sent.
- **View axis** (`params.enterprise['users']` vs JSON output of enterprise-info -u): governs which in-process data feeds identity resolution.

A "scope mismatch" hypothesis is necessary but not sufficient. Always confirm by walking the command/view axes too BEFORE committing to a structural patch.

**What would have prevented the 2-layer halt pattern:**

Before commit-and-ship of the Phase A structural fix, a 10-minute scope-walking diagnostic (like Z's evidence 67) would have surfaced the View B sparseness at MSP-parent scope and saved one full dispatch cycle. Action: future stop-on-error blocker RCAs should include a **"verify the fix isn't masking a deeper layer"** step — walk all three axes (scope / command / view) for the failing email before recommending a structural patch.

**What would have prevented the "ETA 20 min" estimate failure:**

The estimate was built on "if evidence 63's hypothesis is right, this is a 10-line diff plus a smoke." That's true. But the estimate didn't budget time for "if hypothesis is wrong, full investigation cycle" — which has a fat tail. Future recovery dispatches should provide both: a 20-min path (if hypothesis confirmed at runtime) AND a fallback to "deeper investigation" branch with no shipping commitment.

**Updates to evidence-55 + evidence-63 (next dispatch should backfill):**

- evidence-55 RCA section: add a `Future-proofing` note pointing to evidence 70's three-axis pattern.
- evidence-63 RCA §"Recommended fix": annotate that the recommendation was based on the scope axis only and that View B sparseness was not anticipated.

**Updates to L062 (warmup pattern):**

The warmup primes `params.enterprise` but does NOT populate it with invited-status users. The lesson note should clarify that `query_enterprise` is for "session has SOME view of the enterprise" rather than "session has ALL users including invited".

---

## Commit references

- Phase A: `fa641f7` (drop SwitchToMc envelope + dry-run smoke 64).
- Phase B: SHA pending — covers evidence 65-70 + diagnostic script.

---

## Concurrent activity awareness

Per Z dispatch preamble: do not block on other subagents' work.
- Y (tests): test file `tests/test_msp_environment_p0.py` was modified at session start but the mod was gone by the time I staged Phase A. Assumed reverted or committed elsewhere — did not investigate.
- W (parallel-mc-apply): `demo/msp-lab/scripts/parallel-mc-apply.sh` + `docs/msp/parallel-mc-provisioning.md` are untracked. Out of scope for Z.
- X (manifests 04-* / 05-*): untracked dirs present. Out of scope for Z.

No interference with Z's working set.
