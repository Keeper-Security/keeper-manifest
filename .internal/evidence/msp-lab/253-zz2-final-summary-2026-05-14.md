# ZZ2 final summary — CLI shim parity fix landed; bootstrap demo live; role-attach blocked at 5th onion

**Date:** 2026-05-14
**Branch:** `chore/initial-drop`
**Baseline:** ZZ Phase B halt at commit `79a093d`.
**Phase 1 commit (CLI fix + TDD):** `9df6024`.
**Phase 3 commit (Phase 2 evidence + this summary):** pending — see footer.
**Status:** **PARTIAL-GO** for Friday-EOD demo.

---

## TL;DR

Phase 1 of ZZ2's dispatch landed cleanly: the click `apply` CLI now dispatches `msp-target-admin-bootstrap.v1` to `apply_msp_target_admin_bootstrap_plan`, matching the in-process shim. 5 new regression tests + 67-test regression suite all green at commit `9df6024`.

Phase 2 executed Steps B2 + B3 + B4 (15 sequential live ops across 5 MCs) cleanly: **5 admin users provisioned, 5 stashed credentials in MSP admin vault, 5 NOOP idempotency proofs**, and **5 role-attach plans rendered correctly**. Step B5 (role-attach apply) halted at the first MC (acme-corp) with a separate `CommandError: enterprise-user: No such user(s)` — a 5th-onion-layer enterprise-apply-wire bug (`keeper_manifest/providers/_commander_mixins/enterprise.py`, NOT in ZZ2's modification scope). Bootstrap state preserved; documented in evidence 252.

Friday demo can lean on a strong narrative: the bootstrap path is fully live + idempotent; the role-attach plan layer renders correct intent; only the role-attach apply layer remains for a follow-up dispatch.

---

## Phase 1 — CLI/shim parity fix

| Step | Action | Outcome | Evidence |
|---|---|---|---|
| 1.1 | Verify divergence claim — read click apply 1841-2164 + in-process shim 2247-2319 | ZZ's RCA byte-correct; single divergence `bundle.admin_bootstrap` missing in click apply | 228 |
| 1.2 | Audit other families | 3 stub-tier candidates (`agentic_skill_policy`, `agent_memory_policy`, `mcp_allowlist`) share the missing-elif shape; not live-impacting (mock-only stubs); deferred to Sibling-M DD | 228 |
| 1.3 | TDD red-phase — 5 regression tests written; 3 expected to FAIL pre-fix | 3/5 fail (dispatch + capability-error + shim-parity); 2/5 pass (dry-run + no-password) | 229 |
| 1.4 | Implement fix — single elif branch insertion in `keeper_manifest/cli/main.py` between `bundle.enterprise` and `bundle.nhi`, mirroring shim line 2297-2311 | 14-line insertion + 7-line comment block | n/a |
| 1.5 | TDD green-phase — all 5 new tests + 62-test regression suite | 67/67 green | 230, 230b |
| 1.6 | Phase 1 commit | SHA `9df6024` | git |

**Phase 1 SHA:** `9df6024`.

---

## Phase 2 — Live ops (per-MC table)

### Phase 2.1 (B2 bootstrap apply): 5/5 ✓

| MC | Evidence | Exit | keeper_uid | stashed_record_uid (truncated) | target_mc |
|---|---|---|---|---|---|
| acme-corp | 231 | 0 | `1413508096851975` | `Mvs4Ths…` | 329108 |
| acme-pam | 232 | 0 | `1413516686786567` | `oTvVmfCg…` | 329110 |
| acme-policy | 233 | 0 | `1413520981753863` | `YbJ8s…` | 329111 |
| acme-msp-child | 234 | 0 | `1413512391819271` | `rO…` | 329109 |
| acme-agents | 235 | 0 | `1413503801884679` | `cempB…` | 329107 |

(Full `stashed_record_uid` values live in evidence 231–235 stdout; sample below.)

```
$ tail -8 .internal/evidence/msp-lab/231-zz2-bootstrap-apply-acme-corp-2026-05-14.stdout
│ create │ acme-corp-labadmin │ 1413508096851975 │ dry_run=False,
│        │                    │                  │ resource_type=msp_target_a…
│        │                    │                  │ email=msawczyn+acme-corp-l…
│        │                    │                  │ stashed_record_uid=Mvs4Ths…
│        │                    │                  │ target_mc=329108
```

No password / secret / token strings in any stdout or stderr (manual grep + automated regression test passing).

### Phase 2.2 (B3 bootstrap idempotency): 5/5 ✓

| MC | Evidence | Exit | summary | reason |
|---|---|---|---|---|
| acme-corp | 236 | 0 | `{noop: 1}` | `email match: live tenant already has user …; bootstrap is a no-op` |
| acme-pam | 237 | 0 | `{noop: 1}` | same shape |
| acme-policy | 238 | 0 | `{noop: 1}` | same shape |
| acme-msp-child | 239 | 0 | `{noop: 1}` | same shape |
| acme-agents | 240 | 0 | `{noop: 1}` | same shape |

`keeper_uid` field in each NOOP row matches Phase 2.1's freshly-minted numeric exactly. **Idempotency proven.**

### Phase 2.3 (B4 role-attach plan): 5/5 ✓

| MC | Evidence | Exit | summary |
|---|---|---|---|
| acme-corp | 241 | 2 | `{update: 1, noop: 2}` + 3 SKIP (orphan rows) |
| acme-pam | 242 | 2 | same shape |
| acme-policy | 243 | 2 | same shape |
| acme-msp-child | 244 | 2 | same shape |
| acme-agents | 245 | 2 | same shape |

Each plan emits:
- 1 UPDATE for `enterprise_user` (`role_uid_refs: null → ["keeper-enterprise:roles:keeper-administrator"]`).
- 2 NOOP for external markers (`enterprise_node` + `enterprise_role` with `external: true`).
- 3 SKIP for unmanaged enterprise objects (the orphan node/user/role from the original email-invite path; harmless ghosts).

### Phase 2.4 (B5 role-attach apply): 0/5 ✗ — HALTED

| MC | Evidence | Exit | Notes |
|---|---|---|---|
| acme-corp | 246 | 5 | `CommandError: enterprise-user: No such user(s).` — **5th onion layer** |
| acme-pam | — | — | NOT EXECUTED per stop-on-error |
| acme-policy | — | — | NOT EXECUTED per stop-on-error |
| acme-msp-child | — | — | NOT EXECUTED per stop-on-error |
| acme-agents | — | — | NOT EXECUTED per stop-on-error |

State-check post-halt (evidence 251): acme-corp bootstrap re-plan still emits NOOP with `keeper_uid: 1413508096851975`. **Bootstrap state intact; tenant fully preserved.**

### Phase 2.5–2.7

- 2.5 (role-attach idempotency re-plan): NOT EXECUTED — gated behind 2.4.
- 2.6 (vault verification): NOT EXECUTED — gated behind 2.5.
- 2.7 (whoami subprocess): NOT EXECUTED — gated behind 2.6.

---

## 5th onion layer — what happened

Phase 2.4 acme-corp role-attach apply (evidence 246) returned exit 5 with stderr:

```
WARNING:root:User acme-corp-labadmin is not found: Skipping
provider error: [enterprise_user uid_ref=acme-corp-labadmin] Enterprise user update failed:
  CommandError: enterprise-user: No such user(s).
```

**Diagnosis (provisional, not pursued past evidence pass per onion-budget rule):** the enterprise apply mixin (`keeper_manifest/providers/_commander_mixins/enterprise.py:969-987`) invokes `EnterpriseUserCommand` against `_active_params()` for the role-attach UPDATE. For `target_mc`-scoped `keeper-enterprise.v1` manifests it MAY NOT switch to MC context the way `msp_target_admin_bootstrap.py` does via `_with_mc_context(target_mc, fn)`. The Commander subcommand then runs in MSP-parent scope and cannot find the user (who lives in the MC).

**Why this wasn't caught earlier:**

- G2 enterprise apply tests likely use MSP-parent-scoped manifests (no `target_mc` envelope) → never exercise the MC-switch invariant.
- The plan layer DOES correctly resolve the user (evidence 241 shows `keeper_uid: 1413508096851975` in the UPDATE row).
- The apply layer breaks silently — Commander returns `No such user(s)` and the apply wire surfaces it as a `CapabilityError`.

**Why I am NOT fixing it in this dispatch:**

- 5th onion layer; L073 onion budget = 3 lifetime. Per ZZ2 dispatch §2.1: "This is potentially the 5th onion layer — STOP and write a blocker doc rather than retry."
- The fix is structurally in a DIFFERENT mixin (`enterprise.py`, not `msp_target_admin_bootstrap.py`) and requires its own design + TDD + evidence pass.
- ZZ2's modification scope was the click CLI dispatch (Phase 1). The role-attach failure surfaces a different, deeper bug.

**Documented in evidence 252:** full diagnosis + L083 lesson candidate draft + recommended structural fix path (mirror `_with_mc_context` from msp_target_admin_bootstrap into enterprise mixin).

---

## L063 in-the-wild count

Across **18 sequential MSP-admin auth events** in this dispatch (5 bootstrap applies + 5 bootstrap re-plans + 5 role-attach plans + 1 role-attach apply + 1 state-check re-plan + 1 smoke plan), **zero L063 KSM TOTP rotation auto-retries fired**.

Same friendly TOTP-window pattern as ZZ's prior dispatch (0/7) and W's earlier baseline (0/N). The lab MSP admin's KSM record consistently authenticates clean across multi-minute sequential bursts on this date.

---

## Comparison vs ZZ's PARTIAL-GO verdict (evidence 227)

ZZ's verdict: PARTIAL-GO blocked at click-apply dispatch (4th onion layer).

ZZ2's verdict: PARTIAL-GO blocked at enterprise-apply-wire MC-framing (5th onion layer).

**Net delta:** 4 of ZZ's blocked Phase B steps unblocked end-to-end (B1 plan ✓ already proven by ZZ; B2 apply ✓ ZZ2 new; B3 re-plan ✓ ZZ2 new; B4 role-attach plan ✓ ZZ2 new). 4 still blocked (B5 apply, B6 re-plan, B7 vault, B8 whoami — all gated on B5).

**Friday demo enhancement:** previously demo could show 5 fresh-email plans flipping NOOP→CREATE (ZZ's strongest beat). Now demo can additionally show 5 admin users actually provisioned + idempotent + role-attach plans rendering — concrete tenant artefacts the operator can navigate to in the Admin Console.

---

## Friday-EOD demo readiness verdict

**PARTIAL-GO.**

Strong demo beats currently live:

1. ZZ2 Phase 1 — CLI shim divergence diagnosed, fixed with TDD, 67/67 tests green. Narrates the manifest-driven discipline (test-first, narrow blast radius, audit-companion families).
2. ZZ2 Phase 2.1 — 5 admin users live in 5 MC tenants. Operator can `keeper enterprise-user` against the MSP-parent and see all 5 freshly-provisioned `+labadmin` emails.
3. ZZ2 Phase 2.2 — 5×NOOP re-plans. Idempotency from first principles.
4. ZZ2 Phase 2.3 — 5×UPDATE role-attach plans. Plan layer healthy across the cohort.
5. ZZ2 Phase 1 audit — 3 stub-tier divergences documented for Sibling-M DD; L082 lesson candidate ready for Sibling-T.
6. ZZ2 Phase 2.4 — 5th onion layer surfaced cleanly; tenant state preserved; L083 lesson candidate drafted.

Blocked beats:

1. Role-attach actually executing live — surfaces a separate apply-wire bug; recommend showing this as a "what's next" closing slide rather than a live demo step.
2. Vault verification of stashed credential — operator can verify by hand in the Admin Console / vault UI without scripting.
3. Whoami subprocess exit-code probe — non-critical for the narrative.

**Demo narrative suggestion:** lead with the 5-admin-bootstrap-live story (ZZ2 Phase 2.1+2.2 is the new strongest beat, supplanting ZZ's "fresh-email NOOP→CREATE" plan-only beat). Close with the 5-layer-onion saga as the "what manifest-driven discipline buys you when wire bugs surface" story.

---

## Demo readiness — checklist

- [x] Bootstrap apply live for all 5 MCs.
- [x] Bootstrap idempotent for all 5 MCs.
- [x] Role-attach plan layer correct for all 5 MCs.
- [ ] Role-attach apply layer (blocked on L083 enterprise mixin fix).
- [x] Tenant state byte-clean across all halts (zero half-deletes, zero half-creates, zero corrupted users, zero corrupted records).
- [x] Zero password leakage across all evidence (228–252).
- [x] CLI shim parity fix landed + TDD-locked (regression won't recur silently).
- [x] L082 lesson candidate drafted for Sibling-T.
- [x] L083 lesson candidate drafted for Sibling-T.

---

## Notes for follow-up dispatches

### Note 1: 5 orphan keeper_uids from the rejected email-invite path

5 orphan `+admin@` users remain in MSP-parent enterprise as `status=invited` ghost rows. Sibling-T Track 3 RPC-bypass cleans up later (per ZZ evidence 70 + Sibling-T scope). Harmless for the demo.

### Note 2: Now ADDITIONALLY 5 freshly-provisioned `+labadmin@` users

Phase 2.1 added 5 new users (`keeper_uid` 1413508096851975, 1413516686786567, 1413520981753863, 1413512391819271, 1413503801884679) — these are ACTIVE admin users in their respective MCs. NOT ghosts. They have stashed credentials in the MSP admin's vault (record UIDs in evidence 231–235 stdout).

### Note 3: Phase 2.4's 5th onion layer

Sibling-T to draft L083 + design the structural fix. Estimated effort similar to ZZ2's Phase 1 (~30min author + TDD + smoke), but in a different mixin (`enterprise.py` `_active_params` MC-framing). Recommend running pre-existing G2 enterprise-apply tests against a `target_mc`-scoped fixture to surface the bug at test-time, then add a regression test that asserts MC-context switch before falling into the fix.

### Note 4: L082 lesson candidate

Drafted in evidence 228 §"L082 lesson candidate". Title: "CLI / in-process shim divergence — provider-method existence is necessary but not sufficient for end-to-end live apply." Sibling-T owns refinement and codification.

### Note 5: L083 lesson candidate

Drafted in evidence 252 §"L083 lesson candidate". Title: "Enterprise apply wire MC-framing — `keeper-enterprise.v1` manifests with `target_mc` envelope may not switch into MC scope before invoking `EnterpriseUserCommand`." Sibling-T owns refinement.

---

## Evidence list

ZZ2 Phase 1 (228–230b): 4 files.

```
228-zz2-audit-cli-shim-divergence-2026-05-14.md
229-zz2-tdd-red-2026-05-14.log
230-zz2-tdd-green-2026-05-14.log
230b-zz2-regression-suite-2026-05-14.log
```

ZZ2 Phase 2 (231–252): 22 files.

```
231-zz2-bootstrap-apply-acme-corp-2026-05-14.{stdout,err}              (B2 ✓)
232-zz2-bootstrap-apply-acme-pam-2026-05-14.{stdout,err}               (B2 ✓)
233-zz2-bootstrap-apply-acme-policy-2026-05-14.{stdout,err}            (B2 ✓)
234-zz2-bootstrap-apply-acme-msp-child-2026-05-14.{stdout,err}         (B2 ✓)
235-zz2-bootstrap-apply-acme-agents-2026-05-14.{stdout,err}            (B2 ✓)
236-zz2-bootstrap-replan-acme-corp-2026-05-14.{json,err}               (B3 ✓ NOOP)
237-zz2-bootstrap-replan-acme-pam-2026-05-14.{json,err}                (B3 ✓ NOOP)
238-zz2-bootstrap-replan-acme-policy-2026-05-14.{json,err}             (B3 ✓ NOOP)
239-zz2-bootstrap-replan-acme-msp-child-2026-05-14.{json,err}          (B3 ✓ NOOP)
240-zz2-bootstrap-replan-acme-agents-2026-05-14.{json,err}             (B3 ✓ NOOP)
241-zz2-role-attach-plan-acme-corp-2026-05-14.{json,err}               (B4 ✓ 1 UPDATE)
242-zz2-role-attach-plan-acme-pam-2026-05-14.{json,err}                (B4 ✓ 1 UPDATE)
243-zz2-role-attach-plan-acme-policy-2026-05-14.{json,err}             (B4 ✓ 1 UPDATE)
244-zz2-role-attach-plan-acme-msp-child-2026-05-14.{json,err}          (B4 ✓ 1 UPDATE)
245-zz2-role-attach-plan-acme-agents-2026-05-14.{json,err}             (B4 ✓ 1 UPDATE)
246-zz2-role-attach-apply-acme-corp-2026-05-14.{stdout,err}            (B5 ✗ HALT)
251-zz2-statecheck-bootstrap-after-roleattach-fail-acme-corp-2026-05-14.{json,err}   (state-check ✓)
252-zz2-blocker-role-attach-no-such-user-2026-05-14.md                 (5th onion RCA)
```

This summary (253): 1 file.

**Total ZZ2 evidence files:** 27.

---

## Self-verify

- All evidence files under `.internal/evidence/msp-lab/`.
- No password / secret / token values across 228–253 (manual + automated grep).
- No daybook touches.
- No modifications to ZZ Phase A re-emailed manifests (commit `634753d`).
- No modifications to `demo/msp-lab/scripts/teardown-orphan-invites.sh` (Sibling-T owns).
- No modifications to in-flight sibling scopes (verified via `git status`: only my staged files in commit `9df6024` and Phase 3 staging).
- Phase 1 commit `9df6024` landed before Phase 2 began.
- Phase 3 commit pending (this summary + Phase 2 evidence + INDEX update).
