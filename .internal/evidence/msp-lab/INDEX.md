# Evidence INDEX — `.internal/evidence/msp-lab/` — 2026-05-14

One row per numbered artifact (01-38, 120 files). Sorted by numeric prefix
and grouped under phase subheaders. The point: anyone re-entering the
project should be able to read this file and reconstruct the timeline
without spelunking.

Kind enum: `validate`, `plan` (mock or commander), `apply`, `replan`,
`summary` (parent-authored narrative), `note` (subagent-authored
narrative), `smoke` (focused single-shot reproduction), `log` (raw
command output), `diag` (diagnostic probe).

Exit-code column is per the keeper-manifest contract:
- `0` — success-no-diff (`EXIT_OK`)
- `2` — success-with-diff (`EXIT_CHANGES`)
- `5` — provider/capability error (`CapabilityError`)
- `—` — not applicable (markdown summary, validate-only, or paired stderr file)

The "Phase / dispatch" column references the phase letters used in
`SCAFFOLD.md` Phase status table; dispatch IDs reference the subagent
short-IDs recorded in `~/.cursor-daybook-sync/JOURNAL.md` for the
2026-05-14 session.

---

## Phase C1 — MSP environment provisioning lifecycle (01-08)

`00-msp-environment.yaml`: first-pass validate → mock-plan → live commander
plan → live apply → post-apply replan (revealed drift) → drift R2 patches
landed in source (not in this folder) → clean replan post-R2 (5×noop, true
idempotency).

| # | Artifact path | Phase / dispatch | Kind | Exit | 1-line narrative |
|---|---|---|---|---|---|
| 01 | `.internal/evidence/msp-lab/01-validate-2026-05-14.log` | C1 (msp-env) | validate | 0 | `00-msp-environment.yaml` passes schema + typed-loader; 5 managed_companies recognised. |
| 02 | `.internal/evidence/msp-lab/02-mock-plan-2026-05-14.json` | C1 (msp-env) | plan (mock) | 2 | Mock provider plan: 5 create operations, one per MC; plans/seats/addons round-trip clean. |
| 02 | `.internal/evidence/msp-lab/02-mock-plan-2026-05-14.err` | C1 (msp-env) | plan (mock) | — | Paired stderr for the mock-plan JSON; only the harmless `runpy` warning. |
| 03 | `.internal/evidence/msp-lab/03-commander-plan-2026-05-14.json` | C1 (msp-env) | plan (commander) | 2 | First live commander plan via with-msp-auth.sh; 5 MC creates queued. |
| 03 | `.internal/evidence/msp-lab/03-commander-plan-2026-05-14.err` | C1 (msp-env) | plan (commander) | — | Paired stderr; `Successfully authenticated with Master Password` confirms KSM helper path. |
| 03 | `.internal/evidence/msp-lab/03-commander-plan-2026-05-14.log` | C1 (msp-env) | log | — | Combined CLI log for the first live plan (kept for reproducibility). |
| 04 | `.internal/evidence/msp-lab/04-commander-apply-2026-05-14.stdout` | C1 (msp-env) | apply | 0 | LIVE APPLY: 5 MCs created in the MSP lab tenant 2026-05-14T10:13Z. |
| 04 | `.internal/evidence/msp-lab/04-commander-apply-2026-05-14.json` | C1 (msp-env) | apply | 0 | JSON outcome for the live apply; 5 create operations succeeded. |
| 04 | `.internal/evidence/msp-lab/04-commander-apply-2026-05-14.err` | C1 (msp-env) | apply | — | Paired stderr for the apply; clean auth + Commander invocation. |
| 04 | `.internal/evidence/msp-lab/04-commander-apply-2026-05-14.log` | C1 (msp-env) | log | — | Combined CLI log for the live apply (kept for reproducibility). |
| 05 | `.internal/evidence/msp-lab/05-commander-replan-2026-05-14.json` | C1 (drift surfaced) | replan | 2 | Idempotency drift evidence: 5×update (file_plan slug, plan-tier auto-bundles, mc_enterprise_id). |
| 05 | `.internal/evidence/msp-lab/05-commander-replan-2026-05-14.err` | C1 (drift surfaced) | replan | — | Paired stderr for the drift replan. |
| 06 | `.internal/evidence/msp-lab/06-commander-dryrun-2026-05-14.stdout` | C1 (drift surfaced) | apply (dry-run) | — | Dry-run confirming 5 updates would fire if a blind re-apply were attempted. |
| 06 | `.internal/evidence/msp-lab/06-commander-dryrun-2026-05-14.err` | C1 (drift surfaced) | apply (dry-run) | — | Paired stderr for the dry-run. |
| 07 | `.internal/evidence/msp-lab/07-commander-replan-after-r2-2026-05-14.json` | C1 (R2 partial) | replan | 2 | Replan after R2-partial patches; subset of the 3 drift sources closed. |
| 07 | `.internal/evidence/msp-lab/07-commander-replan-after-r2-2026-05-14.err` | C1 (R2 partial) | replan | — | Paired stderr for the R2-partial replan. |
| 08 | `.internal/evidence/msp-lab/08-commander-replan-clean-2026-05-14.json` | C1 (R2 complete) | replan | 0 | True idempotency: 5×noop replan post all 3 R2 drift patches; canonical proof for the C1 gate. |
| 08 | `.internal/evidence/msp-lab/08-commander-replan-clean-2026-05-14.err` | C1 (R2 complete) | replan | — | Paired stderr for the clean replan. |

## Phase D pre-fix — `01-mc-admin-users/` first-pass plan attempt (09-12)

5× per-MC invite manifest authored. Mock plans green. First live commander
plan failed for all 5 with `discover_enterprise` rc=1 (auth-routing gap:
`_run_enterprise_info_cmd` shelled out to system `keeper` binary;
`~/.keeper/commander-config.json` had `user: None`; KSM env vars never
reached the subprocess; subprocess prompted `User(Email):` interactively).
Auth-routing fix landed in source out-of-tree; new evidence in the 14-*
prefix.

| # | Artifact path | Phase / dispatch | Kind | Exit | 1-line narrative |
|---|---|---|---|---|---|
| 09 | `.internal/evidence/msp-lab/09-validate-mc-admin-users-2026-05-14.log` | D-pre | validate | 0 | All 5 `01-mc-admin-users/<mc>.yaml` pass validate. |
| 10 | `.internal/evidence/msp-lab/10-mock-plan-mc-admin-users-2026-05-14.json` | D-pre | plan (mock) | 2 | Mock-plan combined across the 5 invite manifests; each produces exactly 1 create. |
| 11 | `.internal/evidence/msp-lab/11-commander-plan-acme-agents-admin-2026-05-14.json` | D-pre | plan (commander) | 5 | Pre-fix: discover_enterprise rc=1 (auth-routing gap); no plan emitted. |
| 11 | `.internal/evidence/msp-lab/11-commander-plan-acme-agents-admin-2026-05-14.err` | D-pre | plan (commander) | — | Paired stderr; verbatim discover-failed error. |
| 11 | `.internal/evidence/msp-lab/11-commander-plan-acme-corp-admin-2026-05-14.json` | D-pre | plan (commander) | 5 | Pre-fix: same discover_enterprise failure as acme-agents. |
| 11 | `.internal/evidence/msp-lab/11-commander-plan-acme-corp-admin-2026-05-14.err` | D-pre | plan (commander) | — | Paired stderr; identical signature across all 5 MCs. |
| 11 | `.internal/evidence/msp-lab/11-commander-plan-acme-msp-child-admin-2026-05-14.json` | D-pre | plan (commander) | 5 | Pre-fix: same discover_enterprise failure. |
| 11 | `.internal/evidence/msp-lab/11-commander-plan-acme-msp-child-admin-2026-05-14.err` | D-pre | plan (commander) | — | Paired stderr. |
| 11 | `.internal/evidence/msp-lab/11-commander-plan-acme-pam-admin-2026-05-14.json` | D-pre | plan (commander) | 5 | Pre-fix: same discover_enterprise failure. |
| 11 | `.internal/evidence/msp-lab/11-commander-plan-acme-pam-admin-2026-05-14.err` | D-pre | plan (commander) | — | Paired stderr. |
| 11 | `.internal/evidence/msp-lab/11-commander-plan-acme-policy-admin-2026-05-14.json` | D-pre | plan (commander) | 5 | Pre-fix: same discover_enterprise failure. |
| 11 | `.internal/evidence/msp-lab/11-commander-plan-acme-policy-admin-2026-05-14.err` | D-pre | plan (commander) | — | Paired stderr. |
| 11 | `.internal/evidence/msp-lab/11-discover-enterprise-diag-2026-05-14.log` | D-pre | diag | — | Root-cause probe: surfaced the suppressed `User(Email):` subprocess prompt that pinned the auth-routing gap. |
| 12 | `.internal/evidence/msp-lab/12-phase-d-plan-summary-2026-05-14.md` | D-pre | summary | — | Phase D pre-fix NO-GO write-up: root cause, 5-MC results table, what would fix this (5-option matrix). |

## Phase D plan-only (post auth-routing fix) — 14-15

After the auth-routing fix landed (in-process `_run_enterprise_info_in_process`,
KSM env vars reach the helper), the 5 plans re-run cleanly. Each plan
returns exit 2 with the documented 1-CREATE + 8-skip shape; identical
structural shape across all 5 MCs.

| # | Artifact path | Phase / dispatch | Kind | Exit | 1-line narrative |
|---|---|---|---|---|---|
| 14 | `.internal/evidence/msp-lab/14-commander-plan-acme-agents-admin-postfix-2026-05-14.json` | D-plan | plan (commander) | 2 | Post-fix: 1 CREATE for `acme-agents-admin`; 8-row MSP-parent skip set (pre-Phase-E framing-gap signature). |
| 14 | `.internal/evidence/msp-lab/14-commander-plan-acme-agents-admin-postfix-2026-05-14.err` | D-plan | plan (commander) | — | Paired stderr; clean auth. |
| 14 | `.internal/evidence/msp-lab/14-commander-plan-acme-corp-admin-postfix-2026-05-14.json` | D-plan | plan (commander) | 2 | Post-fix: reference smoke (cold-session 20.4s); 1 CREATE for `acme-corp-admin`. |
| 14 | `.internal/evidence/msp-lab/14-commander-plan-acme-corp-admin-postfix-2026-05-14.err` | D-plan | plan (commander) | — | Paired stderr; clean auth. |
| 14 | `.internal/evidence/msp-lab/14-commander-plan-acme-msp-child-admin-postfix-2026-05-14.json` | D-plan | plan (commander) | 2 | Post-fix: 1 CREATE for `acme-msp-child-admin`. |
| 14 | `.internal/evidence/msp-lab/14-commander-plan-acme-msp-child-admin-postfix-2026-05-14.err` | D-plan | plan (commander) | — | Paired stderr. |
| 14 | `.internal/evidence/msp-lab/14-commander-plan-acme-pam-admin-postfix-2026-05-14.json` | D-plan | plan (commander) | 2 | Post-fix: 1 CREATE for `acme-pam-admin`. |
| 14 | `.internal/evidence/msp-lab/14-commander-plan-acme-pam-admin-postfix-2026-05-14.err` | D-plan | plan (commander) | — | Paired stderr. |
| 14 | `.internal/evidence/msp-lab/14-commander-plan-acme-policy-admin-postfix-2026-05-14.json` | D-plan | plan (commander) | 2 | Post-fix: 1 CREATE for `acme-policy-admin`. |
| 14 | `.internal/evidence/msp-lab/14-commander-plan-acme-policy-admin-postfix-2026-05-14.err` | D-plan | plan (commander) | — | Paired stderr. |
| 15 | `.internal/evidence/msp-lab/15-phase-d-replan-summary-2026-05-14.md` | D-plan | summary | — | Phase D re-plan GO summary: 5/5 green, byte-identical skip set, operator-gated apply commands listed. |

## Phase D apply — 5 invites issued (16-18)

5 live applies under `with-msp-auth.sh`. Initial dispatch: 4 of 5 succeeded
(acme-msp-child, acme-agents, acme-policy, acme-pam); acme-corp failed at
MSP-parent login with `two_factor_code_invalid` — the L063 KSM-TOTP
rotation race. Parent dispatched a 30s sleep + single retry; acme-corp
succeeded 2026-05-14T11:31Z. The acme-corp evidence files are the retry
captures (initial failure preserved only in the narrative summary).
Post-apply replans show the documented Phase E framing-gap signature
(plan-time `discover_enterprise()` MSP-parent scope) — closed in source by
Phase E 12:54Z; new evidence in 19-*.

| # | Artifact path | Phase / dispatch | Kind | Exit | 1-line narrative |
|---|---|---|---|---|---|
| 16 | `.internal/evidence/msp-lab/16-commander-apply-acme-agents-admin-2026-05-14.stdout` | D-apply | apply | 0 | Live invite emitted to `msawczyn+acme-agents-admin@augenblik.eu`; 11:24Z. |
| 16 | `.internal/evidence/msp-lab/16-commander-apply-acme-agents-admin-2026-05-14.err` | D-apply | apply | — | Paired stderr; clean auth + Commander invocation. |
| 16 | `.internal/evidence/msp-lab/16-commander-apply-acme-corp-admin-2026-05-14.stdout` | D-apply (retry) | apply | 0 | Live invite emitted to `msawczyn+acme-corp-admin@augenblik.eu`; 11:31Z (after L063 30s retry). |
| 16 | `.internal/evidence/msp-lab/16-commander-apply-acme-corp-admin-2026-05-14.err` | D-apply (retry) | apply | — | Paired stderr for the retry; clean. |
| 16 | `.internal/evidence/msp-lab/16-commander-apply-acme-msp-child-admin-2026-05-14.stdout` | D-apply | apply | 0 | Live invite emitted to `msawczyn+acme-msp-child-admin@augenblik.eu`; 11:23Z. |
| 16 | `.internal/evidence/msp-lab/16-commander-apply-acme-msp-child-admin-2026-05-14.err` | D-apply | apply | — | Paired stderr. |
| 16 | `.internal/evidence/msp-lab/16-commander-apply-acme-pam-admin-2026-05-14.stdout` | D-apply | apply | 0 | Live invite emitted to `msawczyn+acme-pam-admin@augenblik.eu`; 11:26Z. |
| 16 | `.internal/evidence/msp-lab/16-commander-apply-acme-pam-admin-2026-05-14.err` | D-apply | apply | — | Paired stderr. |
| 16 | `.internal/evidence/msp-lab/16-commander-apply-acme-policy-admin-2026-05-14.stdout` | D-apply | apply | 0 | Live invite emitted to `msawczyn+acme-policy-admin@augenblik.eu`; 11:25Z. |
| 16 | `.internal/evidence/msp-lab/16-commander-apply-acme-policy-admin-2026-05-14.err` | D-apply | apply | — | Paired stderr. |
| 17 | `.internal/evidence/msp-lab/17-phase-d-apply-summary-2026-05-14.md` | D-apply | summary | — | Full Phase D apply narrative: 4 + 1 retry; L063 TOTP race diagnosis; updated 5/5-sent invite-status list. |
| 18 | `.internal/evidence/msp-lab/18-commander-replan-acme-agents-admin-postapply-2026-05-14.json` | D-apply (replan) | replan | 2 | Post-apply replan: framing-gap signature (1 CREATE + 8 MSP-parent skips); NOT real drift, closed in source by Phase E. |
| 18 | `.internal/evidence/msp-lab/18-commander-replan-acme-agents-admin-postapply-2026-05-14.err` | D-apply (replan) | replan | — | Paired stderr. |
| 18 | `.internal/evidence/msp-lab/18-commander-replan-acme-corp-admin-postapply-2026-05-14.json` | D-apply (replan) | replan | 2 | Same framing-gap signature; captured during the acme-corp retry dispatch. |
| 18 | `.internal/evidence/msp-lab/18-commander-replan-acme-corp-admin-postapply-2026-05-14.err` | D-apply (replan) | replan | — | Paired stderr. |
| 18 | `.internal/evidence/msp-lab/18-commander-replan-acme-msp-child-admin-postapply-2026-05-14.json` | D-apply (replan) | replan | 2 | Same framing-gap signature. |
| 18 | `.internal/evidence/msp-lab/18-commander-replan-acme-msp-child-admin-postapply-2026-05-14.err` | D-apply (replan) | replan | — | Paired stderr. |
| 18 | `.internal/evidence/msp-lab/18-commander-replan-acme-pam-admin-postapply-2026-05-14.json` | D-apply (replan) | replan | 2 | Same framing-gap signature. |
| 18 | `.internal/evidence/msp-lab/18-commander-replan-acme-pam-admin-postapply-2026-05-14.err` | D-apply (replan) | replan | — | Paired stderr. |
| 18 | `.internal/evidence/msp-lab/18-commander-replan-acme-policy-admin-postapply-2026-05-14.json` | D-apply (replan) | replan | 2 | Same framing-gap signature. |
| 18 | `.internal/evidence/msp-lab/18-commander-replan-acme-policy-admin-postapply-2026-05-14.err` | D-apply (replan) | replan | — | Paired stderr. |

## Phase E framing-fix + Phase D-post authoring blocker (19)

Two parallel artifacts landed under the 19-* prefix on the same day:
the Phase E framing-fix evidence (proves the 8→0 MSP-parent skip-row
reduction post-source-fix), and the Phase D-post authoring blocker
(the dispatch's STOP-and-report on the schema-vs-dispatch shape
inconsistency that unblocked Option 3).

| # | Artifact path | Phase / dispatch | Kind | Exit | 1-line narrative |
|---|---|---|---|---|---|
| 19 | `.internal/evidence/msp-lab/19-commander-plan-acme-corp-admin-post-framing-fix-2026-05-14.json` | E-framing | plan (commander) | 2 | Live smoke acme-corp post-Phase-E: 8 MSP-parent skip rows → 0; 3 remaining are legitimate MC-scope unmanaged objects. |
| 19 | `.internal/evidence/msp-lab/19-commander-plan-acme-corp-admin-post-framing-fix-2026-05-14.err` | E-framing | plan (commander) | — | Paired stderr. |
| 19 | `.internal/evidence/msp-lab/19-framing-fix-note-2026-05-14.md` | E-framing | note | — | Subagent A note: design path (b) chosen; `_PamCoreMixin.discover_enterprise_for_target_mc` + `_with_mc_context` cold warmup; 4 new tests, 2904 passed. |
| 19 | `.internal/evidence/msp-lab/19-mc-admin-roles-authoring-blocker-2026-05-14.md` | D-post (blocked) | note | — | Authoring subagent STOP-and-report: 4-probe matrix + 5 reconciliation options for `role_uid_refs: "Keeper Administrator"` schema rejection. |

## Phase D-post `02-*` offline gates + `99-teardown` gates (20-22)

5× `02-mc-admin-roles/<mc>.yaml` authored using the Option 3 (`external: true`)
shape, plus the `99-teardown.yaml` validate + mock-plan gates.

| # | Artifact path | Phase / dispatch | Kind | Exit | 1-line narrative |
|---|---|---|---|---|---|
| 20 | `.internal/evidence/msp-lab/20-validate-mc-admin-roles-2026-05-14.log` | D-post-manifests | validate | 0 | All 5 `02-mc-admin-roles/<mc>.yaml` pass validate; 3 uid_refs each. |
| 21 | `.internal/evidence/msp-lab/21-mock-plan-mc-admin-roles-acme-agents-2026-05-14.json` | D-post-manifests | plan (mock) | 2 | Mock-plan: enterprise_user:create=1, enterprise_node:noop=1, enterprise_role:noop=1 (external adoption). |
| 21 | `.internal/evidence/msp-lab/21-mock-plan-mc-admin-roles-acme-agents-2026-05-14.err` | D-post-manifests | plan (mock) | — | Paired stderr. |
| 21 | `.internal/evidence/msp-lab/21-mock-plan-mc-admin-roles-acme-corp-2026-05-14.json` | D-post-manifests | plan (mock) | 2 | Same shape as acme-agents. |
| 21 | `.internal/evidence/msp-lab/21-mock-plan-mc-admin-roles-acme-corp-2026-05-14.err` | D-post-manifests | plan (mock) | — | Paired stderr. |
| 21 | `.internal/evidence/msp-lab/21-mock-plan-mc-admin-roles-acme-msp-child-2026-05-14.json` | D-post-manifests | plan (mock) | 2 | Same shape. |
| 21 | `.internal/evidence/msp-lab/21-mock-plan-mc-admin-roles-acme-msp-child-2026-05-14.err` | D-post-manifests | plan (mock) | — | Paired stderr. |
| 21 | `.internal/evidence/msp-lab/21-mock-plan-mc-admin-roles-acme-pam-2026-05-14.json` | D-post-manifests | plan (mock) | 2 | Same shape. |
| 21 | `.internal/evidence/msp-lab/21-mock-plan-mc-admin-roles-acme-pam-2026-05-14.err` | D-post-manifests | plan (mock) | — | Paired stderr. |
| 21 | `.internal/evidence/msp-lab/21-mock-plan-mc-admin-roles-acme-policy-2026-05-14.json` | D-post-manifests | plan (mock) | 2 | Same shape. |
| 21 | `.internal/evidence/msp-lab/21-mock-plan-mc-admin-roles-acme-policy-2026-05-14.err` | D-post-manifests | plan (mock) | — | Paired stderr. |
| 22 | `.internal/evidence/msp-lab/22-validate-teardown-2026-05-14.log` | E (teardown) | validate | 0 | `99-teardown.yaml` passes validate. |
| 22 | `.internal/evidence/msp-lab/22-mock-plan-teardown-2026-05-14.json` | E (teardown) | plan (mock) | 2 | Mock-plan: empty-state caveat — 5 DELETEs would be queued against the live tenant when `--allow-delete` is passed. |

## Option 3 — `external: true` adoption marker (23)

Schema + loader + closed-world graph + diff + apply landing for the
`external: true` marker on `keeper-enterprise.v1` roles and nodes. +13 tests,
suite 2917 passed. Single live MC-scope plan-only smoke confirms
0 CREATE for role/node + 2 NOOP rows with adoption reason.

| # | Artifact path | Phase / dispatch | Kind | Exit | 1-line narrative |
|---|---|---|---|---|---|
| 23 | `.internal/evidence/msp-lab/23-external-marker-smoke-2026-05-14.json` | Option-3 (3678b623) | smoke | 2 | Live smoke against acme-corp tenant: 1 user CREATE + 2 NOOP (external role + node) + 3 SKIP rows; canonical evidence for the marker semantics. |
| 23 | `.internal/evidence/msp-lab/23-external-marker-smoke-2026-05-14.err` | Option-3 (3678b623) | smoke | — | Paired stderr. |
| 23 | `.internal/evidence/msp-lab/23-external-marker-summary-2026-05-14.md` | Option-3 (3678b623) | summary | — | Subagent landing summary: design semantics, per-stack effects (schema/loader/graph/diff/apply), TDD per block, edge cases. |

## Phase D-post `02-*` live plan (24-25)

Five per-MC live commander plans of the role-attach manifests via
`with-msp-auth.sh`. Pre-Phase-F shape: 1 false-CREATE for the user row +
2 NOOP (external) + 3 SKIP (unmanaged tenant counterparts). The
false-CREATE is the identity-resolution gap Phase F later closes.

| # | Artifact path | Phase / dispatch | Kind | Exit | 1-line narrative |
|---|---|---|---|---|---|
| 24 | `.internal/evidence/msp-lab/24-commander-plan-acme-agents-roles-2026-05-14.json` | D-post (cbea1bd4) | plan (commander) | 2 | Live plan: 0 CREATE for role/node, 2 NOOP (external adoption), 1 false-CREATE on user (pre-Phase-F), 3 SKIP. Status observed: `invited`, keeper_uid `user.1413503801884678`. |
| 24 | `.internal/evidence/msp-lab/24-commander-plan-acme-agents-roles-2026-05-14.err` | D-post (cbea1bd4) | plan (commander) | — | Paired stderr. |
| 24 | `.internal/evidence/msp-lab/24-commander-plan-acme-corp-roles-2026-05-14.json` | D-post (cbea1bd4) | plan (commander) | 2 | Same shape; keeper_uid `user.1413508096851974`, status `invited`. |
| 24 | `.internal/evidence/msp-lab/24-commander-plan-acme-corp-roles-2026-05-14.err` | D-post (cbea1bd4) | plan (commander) | — | Paired stderr. |
| 24 | `.internal/evidence/msp-lab/24-commander-plan-acme-msp-child-roles-2026-05-14.json` | D-post (cbea1bd4) | plan (commander) | 2 | Same shape; keeper_uid `user.1413512391819270`, status `invited`. Recovered via 35s retry after a TOTP rotation race (pre-L063-source-fix). |
| 24 | `.internal/evidence/msp-lab/24-commander-plan-acme-msp-child-roles-2026-05-14.err` | D-post (cbea1bd4) | plan (commander) | — | Paired stderr. |
| 24 | `.internal/evidence/msp-lab/24-commander-plan-acme-pam-roles-2026-05-14.json` | D-post (cbea1bd4) | plan (commander) | 2 | Same shape; keeper_uid `user.1413516686786566`, status `invited`. |
| 24 | `.internal/evidence/msp-lab/24-commander-plan-acme-pam-roles-2026-05-14.err` | D-post (cbea1bd4) | plan (commander) | — | Paired stderr. |
| 24 | `.internal/evidence/msp-lab/24-commander-plan-acme-policy-roles-2026-05-14.json` | D-post (cbea1bd4) | plan (commander) | 2 | Same shape; keeper_uid `user.1413520981753862`, status `invited`. |
| 24 | `.internal/evidence/msp-lab/24-commander-plan-acme-policy-roles-2026-05-14.err` | D-post (cbea1bd4) | plan (commander) | — | Paired stderr. |
| 25 | `.internal/evidence/msp-lab/25-mc-admin-roles-authoring-summary-2026-05-14.md` | D-post (cbea1bd4) | summary | — | Authoring summary: 5 files × 40 lines; 4 evidence gates green; observed-status table for all 5 admin users (all `invited`). |

## Phase F — `enterprise_user` email-as-secondary-key match (26)

Diff engine refinement: primary `uid_ref` then secondary `email`
(case-insensitive); CONFLICT on identity ambiguity; consumed-tenant-row
tracking. +7 tests, suite 2932 passed. Single-MC post-Phase-F smoke
(acme-corp) confirms the false-CREATE → real UPDATE shape change.

| # | Artifact path | Phase / dispatch | Kind | Exit | 1-line narrative |
|---|---|---|---|---|---|
| 26 | `.internal/evidence/msp-lab/26-commander-plan-acme-corp-roles-post-phase-f-2026-05-14.json` | Phase-F (e680e281) | plan (commander) | 2 | Post-Phase-F live plan: user row flips from false-CREATE to real UPDATE keyed on `user.1413508096851974`; 2 NOOP (external) + 2 SKIP (tenant-side node + role unchanged). |
| 26 | `.internal/evidence/msp-lab/26-commander-plan-acme-corp-roles-post-phase-f-2026-05-14.err` | Phase-F (e680e281) | plan (commander) | — | Paired stderr. |
| 26 | `.internal/evidence/msp-lab/26-phase-f-identity-resolution-summary-2026-05-14.md` | Phase-F (e680e281) | summary | — | Phase F landing narrative: design (primary/secondary/ambiguity), code changes (+92/-2 in enterprise_diff.py), pre/post-fix shape table, edge cases handled + deferred. |

## L063 source codification — KSM TOTP auto-retry (27)

`KsmLoginHelper.keeper_login` wraps `_do_login` with a single bounded
retry on TOTP rotation errors. Walks `__cause__`/`__context__` for the
`CapabilityError` unwrap. +8 tests, full suite 2863 passed.

| # | Artifact path | Phase / dispatch | Kind | Exit | 1-line narrative |
|---|---|---|---|---|---|
| 27 | `.internal/evidence/msp-lab/27-ksm-helper-retry-smoke-2026-05-14.json` | L063-source (c875817d) | smoke | 2 | Live happy-path smoke acme-corp plan: `update=1` (existing user) — confirms the retry wrap does not break the no-flake codepath. |
| 27 | `.internal/evidence/msp-lab/27-ksm-helper-retry-smoke-2026-05-14.err` | L063-source (c875817d) | smoke | — | Paired stderr; `Successfully authenticated with Master Password` line proves the happy-path auth still works. |
| 27 | `.internal/evidence/msp-lab/27-ksm-totp-autoretry-summary-2026-05-14.md` | L063-source (c875817d) | summary | — | L063 codification landing: detector (`_is_totp_rotation_error`), sleep helper (`_totp_rotation_sleep_seconds`), edge-cases table, recommendation re EnvLoginHelper. |

## Phase F cohort smoke (28-31) + summary (32)

Mechanical re-plan of the 4 sibling MCs (`acme-agents`, `acme-msp-child`,
`acme-pam`, `acme-policy`) against the live MSP tenant, post-Phase-F.
All 4 produce the same shape as the `acme-corp` golden in `26-…`: exit
2, 1 UPDATE keyed by email-secondary-key match, 2 NOOP (external role +
node), 0 false CREATE, 0 CONFLICT, no orphan SKIP for the matched
`user.<keeper_uid>`. L063 KSM-TOTP auto-retry was armed but did not
fire on any of the 4 sequential plans (single rotation window,
friendly timing). Evidence + per-MC validator + cohort summary at 32-*.

| # | Artifact path | Phase / dispatch | Kind | Exit | 1-line narrative |
|---|---|---|---|---|---|
| 28 | `.internal/evidence/msp-lab/28-commander-plan-acme-agents-roles-post-phase-f-2026-05-14.json`    | Phase-F-cohort | plan (commander) | 2 | Post-Phase-F live plan: 1 UPDATE keyed on `user.1413503801884678` (status `invited`→`active`, role_uid_refs `null`→`[keeper-administrator]`), 2 NOOP external; 0 false CREATE; uniform with acme-corp golden. |
| 28 | `.internal/evidence/msp-lab/28-commander-plan-acme-agents-roles-post-phase-f-2026-05-14.err`     | Phase-F-cohort | plan (commander) | — | Paired stderr; only the harmless `runpy` warning; no L063 retry trigger. |
| 29 | `.internal/evidence/msp-lab/29-commander-plan-acme-msp-child-roles-post-phase-f-2026-05-14.json` | Phase-F-cohort | plan (commander) | 2 | Same shape; UPDATE keyed on `user.1413512391819270`. |
| 29 | `.internal/evidence/msp-lab/29-commander-plan-acme-msp-child-roles-post-phase-f-2026-05-14.err`  | Phase-F-cohort | plan (commander) | — | Paired stderr; no L063 retry trigger. |
| 30 | `.internal/evidence/msp-lab/30-commander-plan-acme-pam-roles-post-phase-f-2026-05-14.json`       | Phase-F-cohort | plan (commander) | 2 | Same shape; UPDATE keyed on `user.1413516686786566`. |
| 30 | `.internal/evidence/msp-lab/30-commander-plan-acme-pam-roles-post-phase-f-2026-05-14.err`        | Phase-F-cohort | plan (commander) | — | Paired stderr; no L063 retry trigger. |
| 31 | `.internal/evidence/msp-lab/31-commander-plan-acme-policy-roles-post-phase-f-2026-05-14.json`    | Phase-F-cohort | plan (commander) | 2 | Same shape; UPDATE keyed on `user.1413520981753862`. |
| 31 | `.internal/evidence/msp-lab/31-commander-plan-acme-policy-roles-post-phase-f-2026-05-14.err`     | Phase-F-cohort | plan (commander) | — | Paired stderr; no L063 retry trigger. |
| 32 | `.internal/evidence/msp-lab/32-phase-f-cohort-smoke-summary-2026-05-14.md`                       | Phase-F-cohort | summary | — | Cohort summary: 5-MC table (acme-corp + 4 cohort), reconciliation against expected per-MC outcome, structural-skeleton diff vs golden (4/4 byte-identical), L063 in-the-wild observation (0/4 fires), GO recommendation for parent. |

## Strategic pivot / investigation (33)

Operator-driven pivot away from email-invite provisioning toward
admin-bootstrapped `CreateEnterpriseUserCommand`. Consolidated readonly
investigation (subagents E + H).

| # | Artifact path | Phase / dispatch | Kind | Exit | 1-line narrative |
|---|---|---|---|---|---|
| 33 | `.internal/evidence/msp-lab/33-create-user-admin-bootstrap-investigation-2026-05-14.md` | Strategic pivot / E+H investigation | summary | — | Admin-bootstrap path identified; Option B locked; G1 dispatched in parallel. |

## G1 schema/model/registry (34-35)

| # | Artifact path | Phase / dispatch | Kind | Exit | 1-line narrative |
|---|---|---|---|---|---|
| 34 | `.internal/evidence/msp-lab/34-g1-validate-smoke-2026-05-14.log` | G1 / subagent efa767b6 | smoke | 0 | `python -m keeper_manifest.cli.main validate /tmp/g1-smoke-bootstrap.yaml` returns `ok: schema-valid (msp-target-admin-bootstrap.v1)` — confirms new family recognized end-to-end. |
| 34 | `.internal/evidence/msp-lab/34-g1-validate-smoke-2026-05-14.err` | G1 / subagent efa767b6 | smoke | — | Paired stderr for the validate smoke log. |
| 35 | `.internal/evidence/msp-lab/35-g1-schema-model-summary-2026-05-14.md` | G1 / subagent efa767b6 | summary | — | Schema + Pydantic model + family registry landed (commit 425d0fe); 21 new tests RED→GREEN; defence-in-depth on operator-supplied passwords. |

## G2 provider wire / diff / discovery (36-38)

| # | Artifact path | Phase / dispatch | Kind | Exit | 1-line narrative |
|---|---|---|---|---|---|
| 36 | `.internal/evidence/msp-lab/36-g2-live-plan-smoke-2026-05-14.json` | G2 / subagent c381b78e | live plan smoke (new email) | 2 | Plan against `msawczyn+g2-smoke@augenblik.eu` emits 1 CREATE row for new family; 0 password leakage in JSON. |
| 36 | `.internal/evidence/msp-lab/36-g2-live-plan-smoke-2026-05-14.err` | G2 / subagent c381b78e | live plan smoke (new email) | — | Paired stderr for the live plan smoke JSON. |
| 37 | `.internal/evidence/msp-lab/37-g2-collision-plan-smoke-2026-05-14.json` | G2 / subagent c381b78e | live plan smoke (colliding orphan email) | 0 | Plan against `msawczyn+acme-corp-admin@augenblik.eu` (existing invited orphan) emits 1 NOOP keyed by Phase F email-match against `user.1413508096851974`. Confirms new family diff reuses Phase F email-secondary-key semantics. |
| 37 | `.internal/evidence/msp-lab/37-g2-collision-plan-smoke-2026-05-14.err` | G2 / subagent c381b78e | live plan smoke (colliding orphan email) | — | Paired stderr for the collision plan smoke JSON. |
| 38 | `.internal/evidence/msp-lab/38-g2-provider-wire-summary-2026-05-14.md` | G2 / subagent c381b78e | summary | — | Provider apply wire + diff engine + plan-time discovery landed (commit ecadb52); rows→admin_bootstraps rename; 39 new tests (13 diff + 6 discovery + 12 apply + 8 security); 4 redaction layers verified. |

## G4 live end-to-end execution (47–55) — HALTED at Step 2.1

LIVE bootstrap demo dispatch (subagent-r-2026-05-14). Pre-flight ✓; live
teardown ✗ on a known-cause cold-cache crash inside
`SwitchToMcCommand.execute` when `params.enterprise` has not yet been
hydrated. Tenant state fully preserved (5 orphans intact at original
keeper_uids). No source/manifest changes. Steps 3–9 NOT executed; see
the blocker summary at row 55 for root cause + recommended one-line fix.

| # | Artifact path | Phase / dispatch | Kind | Exit | 1-line narrative |
|---|---|---|---|---|---|
| 47 | `.internal/evidence/msp-lab/47-g4-preflight-acme-corp-plan-2026-05-14.json` | G4 / subagent-r | plan (commander) | 0 | Pre-flight live plan acme-corp: 1 NOOP, `keeper_uid=1413508096851974`, reason="email match…"; matches G3 inventory exactly (no drift since `bb65f60`). |
| 47 | `.internal/evidence/msp-lab/47-g4-preflight-acme-corp-plan-2026-05-14.err` | G4 / subagent-r | plan (commander) | — | Paired stderr; clean `Successfully authenticated with Master Password`, no L063 retry. |
| 48 | `.internal/evidence/msp-lab/48-g4-teardown-dryrun-2026-05-14.log` | G4 / subagent-r | smoke (dry-run) | 0 | `teardown-orphan-invites.sh --dry-run`: 5 intended deletes listed against the correct (mc_id, email) pairs. |
| 48 | `.internal/evidence/msp-lab/48-g4-teardown-dryrun-2026-05-14.err` | G4 / subagent-r | smoke (dry-run) | — | Paired stderr; empty (dry-run short-circuits before login). |
| 49 | `.internal/evidence/msp-lab/49-g4-teardown-live-2026-05-14.log` | G4 / subagent-r | apply (LIVE — FAILED) | 1 | `teardown-orphan-invites.sh` LIVE: banner-only stdout; python heredoc wrote diagnostics to `.err`. |
| 49 | `.internal/evidence/msp-lab/49-g4-teardown-live-2026-05-14.err` | G4 / subagent-r | apply (LIVE — FAILED) | — | 5×`SwitchToMc(...)` failed with `TypeError: 'NoneType' object is not subscriptable` BEFORE any `EnterpriseUserCommand.execute` fired. Zero tenant mutations. Root cause: helper skips the `api.query_enterprise(params)` warmup that `_with_mc_context` does at `msp.py:121-129`. |
| 50 | `.internal/evidence/msp-lab/50-g4-state-check-after-failed-teardown-acme-corp-plan-2026-05-14.json` | G4 / subagent-r | state-check (replan) | 0 | Tenant state: acme-corp orphan still present at `keeper_uid=1413508096851974` (matches G3 inventory). |
| 50 | `.internal/evidence/msp-lab/50-g4-state-check-after-failed-teardown-acme-corp-plan-2026-05-14.err` | G4 / subagent-r | state-check (replan) | — | Paired stderr; clean auth. |
| 51 | `.internal/evidence/msp-lab/51-g4-state-check-after-failed-teardown-acme-pam-plan-2026-05-14.json` | G4 / subagent-r | state-check (replan) | 0 | Tenant state: acme-pam orphan still present at `keeper_uid=1413516686786566` (matches G3 inventory). |
| 51 | `.internal/evidence/msp-lab/51-g4-state-check-after-failed-teardown-acme-pam-plan-2026-05-14.err` | G4 / subagent-r | state-check (replan) | — | Paired stderr; clean auth. |
| 52 | `.internal/evidence/msp-lab/52-g4-state-check-after-failed-teardown-acme-policy-plan-2026-05-14.json` | G4 / subagent-r | state-check (replan) | 0 | Tenant state: acme-policy orphan still present at `keeper_uid=1413520981753862` (matches G3 inventory). |
| 52 | `.internal/evidence/msp-lab/52-g4-state-check-after-failed-teardown-acme-policy-plan-2026-05-14.err` | G4 / subagent-r | state-check (replan) | — | Paired stderr; clean auth. |
| 53 | `.internal/evidence/msp-lab/53-g4-state-check-after-failed-teardown-acme-msp-child-plan-2026-05-14.json` | G4 / subagent-r | state-check (replan) | 0 | Tenant state: acme-msp-child orphan still present at `keeper_uid=1413512391819270` (matches G3 inventory). |
| 53 | `.internal/evidence/msp-lab/53-g4-state-check-after-failed-teardown-acme-msp-child-plan-2026-05-14.err` | G4 / subagent-r | state-check (replan) | — | Paired stderr; clean auth. |
| 54 | `.internal/evidence/msp-lab/54-g4-state-check-after-failed-teardown-acme-agents-plan-2026-05-14.json` | G4 / subagent-r | state-check (replan) | 0 | Tenant state: acme-agents orphan still present at `keeper_uid=1413503801884678` (matches G3 inventory). |
| 54 | `.internal/evidence/msp-lab/54-g4-state-check-after-failed-teardown-acme-agents-plan-2026-05-14.err` | G4 / subagent-r | state-check (replan) | — | Paired stderr; clean auth. |
| 55 | `.internal/evidence/msp-lab/55-g4-blocker-teardown-enterprise-warmup-2026-05-14.md` | G4 / subagent-r | summary (blocker) | — | STOP-and-report: root cause + reproduction + tenant-state proof + recommended one-line fix to insert `api.query_enterprise(params)` warmup in `teardown-orphan-invites.sh` before the first `SwitchToMcCommand.execute`. PARTIAL-GO for Friday demo. |

NOTE — numeric-prefix collision: a separate workstream landed
`47-env-login-helper-totp-retry-summary-2026-05-14.md` (L063
EnvLoginHelper codification) at the same `47-*` prefix as the G4
pre-flight plan above. The two files coexist on disk because their
non-numeric infixes differ (`g4-preflight-` vs `env-login-helper-`),
but the prefix collision is intentional to flag here so future readers
of the timeline aren't confused. The L063 row is NOT in this G4 INDEX
update — it's a separate dispatch responsibility.

## G4-retry execution (56–63) — Phase A patch ✓ → Phase B HALTED at Step 2.1

Recovery dispatch (subagent-S-2026-05-14) following the evidence-55
blocker. **Phase A** landed the recommended `api.query_enterprise(params)`
warmup in `teardown-orphan-invites.sh` (commit `4d164e1`); dry-run smoke
identical to evidence 48. **Phase B** re-executed the LIVE teardown:
`SwitchToMcCommand` now succeeds cleanly for all 5 MCs (the prior
cold-cache crash is fixed), but a NEW structural blocker surfaced —
`EnterpriseUserCommand --delete` reports `User <email> is not found:
Skipping` for all 5, because the orphan invites live at MSP parent
enterprise scope (Phase D apply path), not at the per-MC enterprise
scope the helper switches into. Tenant state fully preserved (5 orphans
still at original keeper_uids, byte-identical to G4-prior 50-54). Steps
3–9 NOT executed; see the new blocker summary at row 63 for full RCA +
recommended structural fix (drop the `SwitchToMc/SwitchToMsp` envelope
from the orphan loop).

| # | Artifact path | Phase / dispatch | Kind | Exit | 1-line narrative |
|---|---|---|---|---|---|
| 56 | `.internal/evidence/msp-lab/56-g4retry-teardown-dryrun-postpatch-2026-05-14.log` | G4-retry / subagent-S Phase A | smoke (dry-run) | 0 | `teardown-orphan-invites.sh --dry-run` post-warmup-patch: 5 intended deletes; identical to evidence 48 (dry-run short-circuits before login). |
| 56 | `.internal/evidence/msp-lab/56-g4retry-teardown-dryrun-postpatch-2026-05-14.err` | G4-retry / subagent-S Phase A | smoke (dry-run) | — | Paired stderr; empty. |
| 57 | `.internal/evidence/msp-lab/57-g4retry-teardown-live-2026-05-14.log` | G4-retry / subagent-S Phase B | apply (LIVE — FAILED) | 1 | `teardown-orphan-invites.sh` LIVE: banner + Commander RPC `Syncing...` spinner output captured to stdout. |
| 57 | `.internal/evidence/msp-lab/57-g4retry-teardown-live-2026-05-14.err` | G4-retry / subagent-S Phase B | apply (LIVE — FAILED) | — | Phase A warmup patch validated: 5×`Switched to MC '<slug>'` log lines (cold-cache crash fixed). NEW blocker: 5×`User msawczyn+...@augenblik.eu is not found: Skipping` then `enterprise-user: No such user(s)`. Zero tenant mutations. Root cause: orphans live in MSP parent enterprise, helper switches into MC scope which doesn't list them. |
| 58 | `.internal/evidence/msp-lab/58-g4retry-post-teardown-acme-corp-plan-2026-05-14.json` | G4-retry / subagent-S Phase B | state-check (replan) | 0 | acme-corp orphan still present at `keeper_uid=1413508096851974` (matches G3 + G4-prior baseline). |
| 58 | `.internal/evidence/msp-lab/58-g4retry-post-teardown-acme-corp-plan-2026-05-14.err` | G4-retry / subagent-S Phase B | state-check (replan) | — | Paired stderr; clean auth, no L063. |
| 59 | `.internal/evidence/msp-lab/59-g4retry-post-teardown-acme-pam-plan-2026-05-14.json` | G4-retry / subagent-S Phase B | state-check (replan) | 0 | acme-pam orphan still present at `keeper_uid=1413516686786566`. |
| 59 | `.internal/evidence/msp-lab/59-g4retry-post-teardown-acme-pam-plan-2026-05-14.err` | G4-retry / subagent-S Phase B | state-check (replan) | — | Paired stderr; clean auth. |
| 60 | `.internal/evidence/msp-lab/60-g4retry-post-teardown-acme-policy-plan-2026-05-14.json` | G4-retry / subagent-S Phase B | state-check (replan) | 0 | acme-policy orphan still present at `keeper_uid=1413520981753862`. |
| 60 | `.internal/evidence/msp-lab/60-g4retry-post-teardown-acme-policy-plan-2026-05-14.err` | G4-retry / subagent-S Phase B | state-check (replan) | — | Paired stderr; clean auth. |
| 61 | `.internal/evidence/msp-lab/61-g4retry-post-teardown-acme-msp-child-plan-2026-05-14.json` | G4-retry / subagent-S Phase B | state-check (replan) | 0 | acme-msp-child orphan still present at `keeper_uid=1413512391819270`. |
| 61 | `.internal/evidence/msp-lab/61-g4retry-post-teardown-acme-msp-child-plan-2026-05-14.err` | G4-retry / subagent-S Phase B | state-check (replan) | — | Paired stderr; clean auth. |
| 62 | `.internal/evidence/msp-lab/62-g4retry-post-teardown-acme-agents-plan-2026-05-14.json` | G4-retry / subagent-S Phase B | state-check (replan) | 0 | acme-agents orphan still present at `keeper_uid=1413503801884678`. |
| 62 | `.internal/evidence/msp-lab/62-g4retry-post-teardown-acme-agents-plan-2026-05-14.err` | G4-retry / subagent-S Phase B | state-check (replan) | — | Paired stderr; clean auth. |
| 63 | `.internal/evidence/msp-lab/63-g4retry-blocker-teardown-mc-scope-mismatch-2026-05-14.md` | G4-retry / subagent-S Phase B | summary (blocker) | — | STOP-and-report: Phase A warmup patch validated (cold-cache crash fixed) + NEW structural blocker surfaced (MC vs MSP-parent enterprise scope mismatch). Tenant state preserved (5 orphans at original keeper_uids). Recommended structural fix: drop SwitchToMc/SwitchToMsp envelope from orphan loop. PARTIAL-GO for Friday demo. |

## G4-retry-retry execution (64-70) — Phase A structural fix ✓ → Phase B HALTED at Step 2.1 (third onion layer)

Recovery dispatch (subagent-Z-2026-05-14) following evidence-63 blocker.
**Phase A** dropped the `SwitchToMc/SwitchToMsp` envelope from
`teardown-orphan-invites.sh`'s orphan loop (commit `fa641f7`); dry-run
smoke confirms shape (5 deletes, no SwitchToMc rows). **Phase B**
re-executed LIVE teardown at MSP-parent scope: STILL exits 1 with
5×`User not found: Skipping` — identical wording to evidence 57.
Evidence-63's "orphans live at MSP-parent scope" hypothesis disproved.
Scope-walking diagnostic (evidence 67) confirms `params.enterprise['users']`
contains only the MSP admin themselves (user_count=1) at MSP-parent +
each of the 5 MC-switched scopes — invited-status users are absent from
the in-memory view at every scope, so `EnterpriseUserCommand --delete`
(which resolves email→enterprise_user_id from that dict) cannot see
them. Plan-path discovery uses `enterprise-info -u --format json`, a
different read view that DOES include invited users. **Three orthogonal
axes for Commander wire bugs**: scope (MSP vs MC), command class
(EnterpriseInfoCommand vs EnterpriseUserCommand), view
(`params.enterprise[users]` vs JSON RPC output). Tenant state byte-identical
to G3/G4/G4-retry baselines (5 orphans at original keeper_uids). Steps
3-9 NOT executed; see row 70 for full third-layer RCA + Option 1/2 fix
sketches. PARTIAL-GO unchanged.

| # | Artifact path | Phase / dispatch | Kind | Exit | 1-line narrative |
|---|---|---|---|---|---|
| 64 | `.internal/evidence/msp-lab/64-z-teardown-dryrun-poststructural-2026-05-14.log` | G4-retry-retry / subagent-Z Phase A | smoke (dry-run) | 0 | `teardown-orphan-invites.sh --dry-run` post-structural-fix: 5 deletes, NO SwitchToMc rows (diverged from evidence 48 + 56). Confirms Phase A patch shape. |
| 64 | `.internal/evidence/msp-lab/64-z-teardown-dryrun-poststructural-2026-05-14.err` | G4-retry-retry / subagent-Z Phase A | smoke (dry-run) | — | Paired stderr; empty. |
| 65 | `.internal/evidence/msp-lab/65-z-teardown-live-2026-05-14.log` | G4-retry-retry / subagent-Z Phase B | apply (LIVE — FAILED) | 1 | `teardown-orphan-invites.sh` LIVE post-structural-fix: banner only on stdout. |
| 65 | `.internal/evidence/msp-lab/65-z-teardown-live-2026-05-14.err` | G4-retry-retry / subagent-Z Phase B | apply (LIVE — FAILED) | — | 5×`User msawczyn+...@augenblik.eu is not found: Skipping` then `enterprise-user: No such user(s)`. NO SwitchToMc rows (Phase A patch verified at runtime). Zero tenant mutations. Same wire-level wording as evidence 57 ⇒ scope removal is structurally insufficient; the failure mode is view-sparseness for invited users in `params.enterprise[users]`, not scope mismatch. |
| 66 | `.internal/evidence/msp-lab/66-z-post-teardown-acme-corp-plan-2026-05-14.json` | G4-retry-retry / subagent-Z Phase B | state-check (replan) | 0 | acme-corp orphan still present at `keeper_uid=1413508096851974`; `before.status="invited"`. Byte-identical to evidence 58. |
| 66 | `.internal/evidence/msp-lab/66-z-post-teardown-acme-corp-plan-2026-05-14.err` | G4-retry-retry / subagent-Z Phase B | state-check (replan) | — | Paired stderr; clean auth, no L063. |
| 67 | `.internal/evidence/msp-lab/67-z-diagnose-orphan-scope-2026-05-14.json` | G4-retry-retry / subagent-Z Phase B | diag (scope-walk) | 0 | Read-only scope walk across MSP-parent + 5 MC-switched scopes. ALL 6 scopes report `user_count=1` (only the MSP admin) in `params.enterprise[users]` and `"found": false` for all 5 orphan emails. Proves view-sparseness for invited users — root cause of the Step 2.1 LIVE failure. |
| 67 | `.internal/evidence/msp-lab/67-z-diagnose-orphan-scope-2026-05-14.err` | G4-retry-retry / subagent-Z Phase B | diag (scope-walk) | — | Paired stderr; clean auth, 6 SwitchToMc/Msp cycles all succeeded. |
| 68 | `.internal/evidence/msp-lab/68-z-post-teardown-acme-pam-plan-2026-05-14.json` | G4-retry-retry / subagent-Z Phase B | state-check (replan) | 0 | acme-pam orphan still present at `keeper_uid=1413516686786566`; `before.status="invited"`. |
| 68 | `.internal/evidence/msp-lab/68-z-post-teardown-acme-pam-plan-2026-05-14.err` | G4-retry-retry / subagent-Z Phase B | state-check (replan) | — | Paired stderr; clean auth. |
| 69 | `.internal/evidence/msp-lab/69-z-post-teardown-acme-policy-plan-2026-05-14.json` | G4-retry-retry / subagent-Z Phase B | state-check (replan) | 0 | acme-policy orphan still present at `keeper_uid=1413520981753862`; `before.status="invited"`. |
| 69 | `.internal/evidence/msp-lab/69-z-post-teardown-acme-policy-plan-2026-05-14.err` | G4-retry-retry / subagent-Z Phase B | state-check (replan) | — | Paired stderr; clean auth. |
| 70 | `.internal/evidence/msp-lab/70-z-blocker-pending-invite-delete-wire-2026-05-14.md` | G4-retry-retry / subagent-Z Phase B | summary (blocker) | — | STOP-and-report: third onion layer documented. Evidence-63's MSP-parent-scope hypothesis disproved. Root cause: invited users absent from `params.enterprise[users]` at every scope; `EnterpriseUserCommand --delete` needs the dict but only the JSON RPC output of `enterprise-info -u` includes them. Two fix options sketched (Option 1: direct `enterprise_user_delete` RPC bypassing EnterpriseUserCommand; Option 2: upstream `query_enterprise` fix). Both >1h authoring. PARTIAL-GO for Friday demo unchanged. L076 candidate lesson: three orthogonal axes (scope / command / view) for Commander wire bugs. |

## W parallel MC provisioning pilot (100-109)

Phase 1 driver `demo/msp-lab/scripts/parallel-mc-apply.sh` ships in
this dispatch (subagent W, 2026-05-14). N parallel MSP-admin processes,
one per MC, each authenticating cold via `with-msp-auth.sh` KSM
injection. Two live PLAN pilots: 2-parallel (clean) + 5-parallel
(surfaced a Keeper-side concurrent-TOTP ceiling at N>=3 — three of
five processes failed with `KeeperApiError: two_factor_code_invalid`,
L063 retry envelope did not visibly fire). Phase 2 (per-MC local-admin
parallel processes — each with its own TOTP secret, no SwitchToMc)
is **designed only** in this dispatch; ships in a follow-up dispatch
once G4-retry's stashed local-admin records are available. Full design
+ diagrams + risk table at
[`docs/msp/parallel-mc-provisioning.md`](../../../docs/msp/parallel-mc-provisioning.md).

| # | Artifact path | Phase / dispatch | Kind | Exit | 1-line narrative |
|---|---|---|---|---|---|
| 100 | `.internal/evidence/msp-lab/100-w-pilot-dryrun-2026-05-14.log` | W parallel pilot | smoke (dry-run) | 0 | `parallel-mc-apply.sh --dry-run --verb plan acme-corp acme-pam`: prints intended commands + per-process evidence paths, no subprocesses spawned, no live tenant traffic. |
| 101 | `.internal/evidence/msp-lab/101-w-pilot-2parallel-summary-2026-05-14.log` | W parallel pilot (2-MC live) | summary | 0 | Live 2-parallel PLAN summary: elapsed 43s, both subprocesses exit 0 (NOOP — orphans match by Phase F email), L063 retry count 0, parallel speedup 1.39x vs serial-equivalent (sum of per-proc durations / elapsed). |
| 102 | `.internal/evidence/msp-lab/102-w-pilot-acme-corp-plan-2026-05-14.json` | W parallel pilot (2-MC live) | plan (commander) | 0 | acme-corp PLAN under 2-parallel: 1 NOOP keyed on `keeper_uid=1413508096851974` via Phase F email match. Subprocess duration 43s (cold MSP-admin login + Commander sync_down + MC discover). |
| 102 | `.internal/evidence/msp-lab/102-w-pilot-acme-corp-plan-2026-05-14.err` | W parallel pilot (2-MC live) | plan (commander) | — | Paired stderr; clean `Successfully authenticated with Master Password`, no L063 retry, no rotation race. |
| 103 | `.internal/evidence/msp-lab/103-w-pilot-acme-pam-plan-2026-05-14.json` | W parallel pilot (2-MC live) | plan (commander) | 0 | acme-pam PLAN under 2-parallel: 1 NOOP keyed on `keeper_uid=1413516686786566`. Subprocess duration 17s (warmer Commander cache path). |
| 103 | `.internal/evidence/msp-lab/103-w-pilot-acme-pam-plan-2026-05-14.err` | W parallel pilot (2-MC live) | plan (commander) | — | Paired stderr; clean auth, no retries. |
| 104 | `.internal/evidence/msp-lab/104-w-pilot-5parallel-summary-2026-05-14.log` | W parallel pilot (5-MC live) | summary | 1 | Live 5-parallel PLAN summary: elapsed 55s, **3 of 5 subprocesses failed** with `KeeperApiError: two_factor_code_invalid` (acme-pam, acme-policy, acme-msp-child); 2 succeeded (acme-corp, acme-agents). L063 retry count 0 across all .err files. Surfaces the parallel TOTP ceiling on shared MSP-admin auth. |
| 105 | `.internal/evidence/msp-lab/105-w-pilot-acme-corp-plan-2026-05-14.json` | W parallel pilot (5-MC live) | plan (commander) | 0 | acme-corp PLAN under 5-parallel: SUCCESS (1 NOOP); subprocess duration 27s. |
| 105 | `.internal/evidence/msp-lab/105-w-pilot-acme-corp-plan-2026-05-14.err` | W parallel pilot (5-MC live) | plan (commander) | — | Paired stderr; clean auth. |
| 106 | `.internal/evidence/msp-lab/106-w-pilot-acme-pam-plan-2026-05-14.json` | W parallel pilot (5-MC live) | plan (commander) | 5 | acme-pam PLAN under 5-parallel: FAILED at MSP-admin login with `two_factor_code_invalid`. Empty stdout (0 bytes). |
| 106 | `.internal/evidence/msp-lab/106-w-pilot-acme-pam-plan-2026-05-14.err` | W parallel pilot (5-MC live) | plan (commander) | — | Paired stderr: `discovery failed: Commander login failed: KeeperApiError: two_factor_code_invalid: The Two-Factor code provided is invalid or expired.` L063 retry envelope did NOT visibly fire (no "Retrying login after TOTP rotation race" log line). |
| 107 | `.internal/evidence/msp-lab/107-w-pilot-acme-policy-plan-2026-05-14.json` | W parallel pilot (5-MC live) | plan (commander) | 5 | acme-policy PLAN under 5-parallel: FAILED with same `two_factor_code_invalid` signature; 0 bytes stdout. |
| 107 | `.internal/evidence/msp-lab/107-w-pilot-acme-policy-plan-2026-05-14.err` | W parallel pilot (5-MC live) | plan (commander) | — | Paired stderr; identical failure signature to 106. |
| 108 | `.internal/evidence/msp-lab/108-w-pilot-acme-msp-child-plan-2026-05-14.json` | W parallel pilot (5-MC live) | plan (commander) | 5 | acme-msp-child PLAN under 5-parallel: FAILED with same signature; 0 bytes stdout. |
| 108 | `.internal/evidence/msp-lab/108-w-pilot-acme-msp-child-plan-2026-05-14.err` | W parallel pilot (5-MC live) | plan (commander) | — | Paired stderr; identical failure signature to 106 / 107. |
| 109 | `.internal/evidence/msp-lab/109-w-pilot-acme-agents-plan-2026-05-14.json` | W parallel pilot (5-MC live) | plan (commander) | 0 | acme-agents PLAN under 5-parallel: SUCCESS (1 NOOP keyed on `keeper_uid=1413503801884678`); subprocess duration 55s (slowest of the 5 — finished last). |
| 109 | `.internal/evidence/msp-lab/109-w-pilot-acme-agents-plan-2026-05-14.err` | W parallel pilot (5-MC live) | plan (commander) | — | Paired stderr; clean auth. |

## X dogfooding test matrix (120–149)

10-persona test matrix authored as declarative manifests across 5 MCs
× 3 tiers (subagent-X, 2026-05-14). 15 offline validations + 15 mock
plans, all from local-only commands; **no live tenant traffic, no
APPLY anywhere** (per S in-flight + W parallel-pilot constraints).
Tier 04 = `msp-target-admin-bootstrap.v1` (re-used for non-admin
personas — see gap-C); tier 05 = `keeper-enterprise.v1` with
`external: true` adoption markers + Phase F email-secondary-key;
tier 06 = `keeper-ksm.v1` (apps + tokens). Mock-plan aggregate
across the 15 manifests: **34 CREATE + 10 NOOP rows** dogfooding
3 DIRECT families' diff engines.

8 keeper-manifest gaps surfaced and catalogued in
[`docs/msp/keeper-manifest-dogfood-gap-audit-2026-05-14.md`](../../../docs/msp/keeper-manifest-dogfood-gap-audit-2026-05-14.md)
(2 CRITICAL: gap-A `keeper-ksm.v1` MC-scope envelope, gap-B OTAT live
apply). Friday-EOD posture: 10/10 personas authored, 0/10 applied;
follow-up dispatches Y₁/Y₂/Y₃ recommended in
[`docs/msp/dogfooding-test-matrix-design.md`](../../../docs/msp/dogfooding-test-matrix-design.md#recursive-flywheel-recommendation).

| # | Artifact path | Phase / dispatch | Kind | Exit | 1-line narrative |
|---|---|---|---|---|---|
| 120 | `.internal/evidence/msp-lab/120-x-validate-acme-corp-users-2026-05-14.log` | X dogfooding matrix tier 04 | validate (offline) | 0 | acme-corp tier-04 schema + semantic_rules pass for `msp-target-admin-bootstrap.v1` (2 admin_bootstraps[] rows: corp-power-user, corp-end-user). |
| 121 | `.internal/evidence/msp-lab/121-x-validate-acme-pam-users-2026-05-14.log` | X dogfooding matrix tier 04 | validate (offline) | 0 | acme-pam tier-04 (pam-operator, pam-rotator). |
| 122 | `.internal/evidence/msp-lab/122-x-validate-acme-policy-users-2026-05-14.log` | X dogfooding matrix tier 04 | validate (offline) | 0 | acme-policy tier-04 (policy-enforcer, policy-end-user). |
| 123 | `.internal/evidence/msp-lab/123-x-validate-acme-msp-child-users-2026-05-14.log` | X dogfooding matrix tier 04 | validate (offline) | 0 | acme-msp-child tier-04 (child-admin, child-user). |
| 124 | `.internal/evidence/msp-lab/124-x-validate-acme-agents-users-2026-05-14.log` | X dogfooding matrix tier 04 | validate (offline) | 0 | acme-agents tier-04 (agent-bot, agent-rotator). |
| 125 | `.internal/evidence/msp-lab/125-x-validate-acme-corp-roles-2026-05-14.log` | X dogfooding matrix tier 05 | validate (offline) | 0 | acme-corp tier-05 schema + semantic_rules + typed_model + uid_ref_graph (3 uid_refs: external node + role + corp-power-user with `role_uid_refs[]`). |
| 126 | `.internal/evidence/msp-lab/126-x-validate-acme-pam-roles-2026-05-14.log` | X dogfooding matrix tier 05 | validate (offline) | 0 | acme-pam tier-05 (pam-operator → Keeper Administrator placeholder; gap-F defers Privileged Manager). |
| 127 | `.internal/evidence/msp-lab/127-x-validate-acme-policy-roles-2026-05-14.log` | X dogfooding matrix tier 05 | validate (offline) | 0 | acme-policy tier-05 (policy-enforcer → Keeper Administrator placeholder; gap-F defers Compliance Officer). |
| 128 | `.internal/evidence/msp-lab/128-x-validate-acme-msp-child-roles-2026-05-14.log` | X dogfooding matrix tier 05 | validate (offline) | 0 | acme-msp-child tier-05 (child-admin → Keeper Administrator). |
| 129 | `.internal/evidence/msp-lab/129-x-validate-acme-agents-roles-2026-05-14.log` | X dogfooding matrix tier 05 | validate (offline) | 0 | acme-agents tier-05 (`users: []` — both personas non-admin; only external node + role declared so cross-tier graph still resolves; 2 uid_refs). |
| 130 | `.internal/evidence/msp-lab/130-x-validate-acme-corp-ksm-apps-2026-05-14.log` | X dogfooding matrix tier 06 | validate (offline) | 0 | acme-corp tier-06 schema + semantic_rules pass for `keeper-ksm.v1` (2 apps + 2 OTATs: corp-power, corp-end). |
| 131 | `.internal/evidence/msp-lab/131-x-validate-acme-pam-ksm-apps-2026-05-14.log` | X dogfooding matrix tier 06 | validate (offline) | 0 | acme-pam tier-06 (pam-operator + pam-rotator apps + OTATs). |
| 132 | `.internal/evidence/msp-lab/132-x-validate-acme-policy-ksm-apps-2026-05-14.log` | X dogfooding matrix tier 06 | validate (offline) | 0 | acme-policy tier-06 (policy-enforcer + policy-end-user apps + OTATs). |
| 133 | `.internal/evidence/msp-lab/133-x-validate-acme-msp-child-ksm-apps-2026-05-14.log` | X dogfooding matrix tier 06 | validate (offline) | 0 | acme-msp-child tier-06 (child-admin + child-user apps + OTATs). |
| 134 | `.internal/evidence/msp-lab/134-x-validate-acme-agents-ksm-apps-2026-05-14.log` | X dogfooding matrix tier 06 | validate (offline) | 0 | acme-agents tier-06 (agent-bot + agent-rotator apps + OTATs). |
| 135 | `.internal/evidence/msp-lab/135-x-mock-plan-acme-corp-users-2026-05-14.json` | X dogfooding matrix tier 04 | plan (mock) | 2 | acme-corp tier-04 mock plan: `{create:2,noop:0}` — corp-power-user + corp-end-user as `msp_target_admin_bootstrap` CREATEs. |
| 135 | `.internal/evidence/msp-lab/135-x-mock-plan-acme-corp-users-2026-05-14.err` | X dogfooding matrix tier 04 | plan (mock) | — | Paired stderr; runpy import warning only. |
| 136 | `.internal/evidence/msp-lab/136-x-mock-plan-acme-pam-users-2026-05-14.json` | X dogfooding matrix tier 04 | plan (mock) | 2 | acme-pam tier-04: `{create:2}`. |
| 136 | `.internal/evidence/msp-lab/136-x-mock-plan-acme-pam-users-2026-05-14.err` | X dogfooding matrix tier 04 | plan (mock) | — | Paired stderr. |
| 137 | `.internal/evidence/msp-lab/137-x-mock-plan-acme-policy-users-2026-05-14.json` | X dogfooding matrix tier 04 | plan (mock) | 2 | acme-policy tier-04: `{create:2}`. |
| 137 | `.internal/evidence/msp-lab/137-x-mock-plan-acme-policy-users-2026-05-14.err` | X dogfooding matrix tier 04 | plan (mock) | — | Paired stderr. |
| 138 | `.internal/evidence/msp-lab/138-x-mock-plan-acme-msp-child-users-2026-05-14.json` | X dogfooding matrix tier 04 | plan (mock) | 2 | acme-msp-child tier-04: `{create:2}`. |
| 138 | `.internal/evidence/msp-lab/138-x-mock-plan-acme-msp-child-users-2026-05-14.err` | X dogfooding matrix tier 04 | plan (mock) | — | Paired stderr. |
| 139 | `.internal/evidence/msp-lab/139-x-mock-plan-acme-agents-users-2026-05-14.json` | X dogfooding matrix tier 04 | plan (mock) | 2 | acme-agents tier-04: `{create:2}`. |
| 139 | `.internal/evidence/msp-lab/139-x-mock-plan-acme-agents-users-2026-05-14.err` | X dogfooding matrix tier 04 | plan (mock) | — | Paired stderr. |
| 140 | `.internal/evidence/msp-lab/140-x-mock-plan-acme-corp-roles-2026-05-14.json` | X dogfooding matrix tier 05 | plan (mock) | 2 | acme-corp tier-05 mock plan: `{create:1,noop:2}` — corp-power-user CREATE (`enterprise_user` with role_uid_refs); 2 NOOP from external markers (acme-corp-root node + keeper-administrator role). |
| 140 | `.internal/evidence/msp-lab/140-x-mock-plan-acme-corp-roles-2026-05-14.err` | X dogfooding matrix tier 05 | plan (mock) | — | Paired stderr. |
| 141 | `.internal/evidence/msp-lab/141-x-mock-plan-acme-pam-roles-2026-05-14.json` | X dogfooding matrix tier 05 | plan (mock) | 2 | acme-pam tier-05: `{create:1,noop:2}`. |
| 141 | `.internal/evidence/msp-lab/141-x-mock-plan-acme-pam-roles-2026-05-14.err` | X dogfooding matrix tier 05 | plan (mock) | — | Paired stderr. |
| 142 | `.internal/evidence/msp-lab/142-x-mock-plan-acme-policy-roles-2026-05-14.json` | X dogfooding matrix tier 05 | plan (mock) | 2 | acme-policy tier-05: `{create:1,noop:2}`. |
| 142 | `.internal/evidence/msp-lab/142-x-mock-plan-acme-policy-roles-2026-05-14.err` | X dogfooding matrix tier 05 | plan (mock) | — | Paired stderr. |
| 143 | `.internal/evidence/msp-lab/143-x-mock-plan-acme-msp-child-roles-2026-05-14.json` | X dogfooding matrix tier 05 | plan (mock) | 2 | acme-msp-child tier-05: `{create:1,noop:2}`. |
| 143 | `.internal/evidence/msp-lab/143-x-mock-plan-acme-msp-child-roles-2026-05-14.err` | X dogfooding matrix tier 05 | plan (mock) | — | Paired stderr. |
| 144 | `.internal/evidence/msp-lab/144-x-mock-plan-acme-agents-roles-2026-05-14.json` | X dogfooding matrix tier 05 | plan (mock) | 0 | acme-agents tier-05: `{create:0,noop:2}` — meaningful zero-CREATE outcome (both personas non-admin); only the 2 external markers emit NOOP. Exit 0 (clean plan, no changes) is the correct outcome here and dogfoods the external-marker NOOP path even when no user role attaches. Not a failure — call it out vs the other 14 mock plans which exit 2. |
| 144 | `.internal/evidence/msp-lab/144-x-mock-plan-acme-agents-roles-2026-05-14.err` | X dogfooding matrix tier 05 | plan (mock) | — | Paired stderr. |
| 145 | `.internal/evidence/msp-lab/145-x-mock-plan-acme-corp-ksm-apps-2026-05-14.json` | X dogfooding matrix tier 06 | plan (mock) | 2 | acme-corp tier-06 mock plan: `{create:4,noop:0}` — 2 `ksm_app` + 2 `ksm_token` CREATEs (corp-power-ksm + corp-power-otat + corp-end-ksm + corp-end-otat). Plan-only signal: gap-A blocks MC-scope envelope on apply. |
| 145 | `.internal/evidence/msp-lab/145-x-mock-plan-acme-corp-ksm-apps-2026-05-14.err` | X dogfooding matrix tier 06 | plan (mock) | — | Paired stderr. |
| 146 | `.internal/evidence/msp-lab/146-x-mock-plan-acme-pam-ksm-apps-2026-05-14.json` | X dogfooding matrix tier 06 | plan (mock) | 2 | acme-pam tier-06: `{create:4}`. |
| 146 | `.internal/evidence/msp-lab/146-x-mock-plan-acme-pam-ksm-apps-2026-05-14.err` | X dogfooding matrix tier 06 | plan (mock) | — | Paired stderr. |
| 147 | `.internal/evidence/msp-lab/147-x-mock-plan-acme-policy-ksm-apps-2026-05-14.json` | X dogfooding matrix tier 06 | plan (mock) | 2 | acme-policy tier-06: `{create:4}`. |
| 147 | `.internal/evidence/msp-lab/147-x-mock-plan-acme-policy-ksm-apps-2026-05-14.err` | X dogfooding matrix tier 06 | plan (mock) | — | Paired stderr. |
| 148 | `.internal/evidence/msp-lab/148-x-mock-plan-acme-msp-child-ksm-apps-2026-05-14.json` | X dogfooding matrix tier 06 | plan (mock) | 2 | acme-msp-child tier-06: `{create:4}`. |
| 148 | `.internal/evidence/msp-lab/148-x-mock-plan-acme-msp-child-ksm-apps-2026-05-14.err` | X dogfooding matrix tier 06 | plan (mock) | — | Paired stderr. |
| 149 | `.internal/evidence/msp-lab/149-x-mock-plan-acme-agents-ksm-apps-2026-05-14.json` | X dogfooding matrix tier 06 | plan (mock) | 2 | acme-agents tier-06: `{create:4}`. Tier-06 evidence range fully consumed (120-149 reservation closed). |
| 149 | `.internal/evidence/msp-lab/149-x-mock-plan-acme-agents-ksm-apps-2026-05-14.err` | X dogfooding matrix tier 06 | plan (mock) | — | Paired stderr. |

## AA MCP demo climax (150-167)

Subagent AA (2026-05-14) — survey + live exercise of the MCP layer of the
dogfood stack. 9 DSK MCP tools invoked via `CallMcpTool` against the
workspace `user-dsk-mcp` server (==`keeper-manifest-mcp-server`). 9/9 green
including a deliberate `REFUSE.SHARED_CREDENTIAL` trigger via a >3-principals
fixture (`fixtures-aa-150/over-shared-credential.yaml`). Design dossier at
[`docs/msp/mcp-demo-climax-design-2026-05-14.md`](../../../docs/msp/mcp-demo-climax-design-2026-05-14.md);
SCAFFOLD pointer in [`../SCAFFOLD.md`](../SCAFFOLD.md) "MCP demo climax"
section.

`mcp-secrets-binding.v1` family state probed empirically: typed validation
(Pydantic) + offline diff + mock-apply all green; **JSON Schema file is
missing** from `keeper_manifest/core/schemas/mcp-secrets-binding/` so the
`keeper-manifest validate` path raises `SchemaError: packaged schema not
found`. Same shape for `mcp-server-allowlist.v1`. Both families are
**partial — typed-only**. See gap M-1 / M-3 in the design dossier.

| # | Artifact path | Phase / dispatch | Kind | Exit | 1-line narrative |
|---|---|---|---|---|---|
| 150 | `.internal/evidence/msp-lab/150-aa-dsk-list_records-2026-05-14.json` | AA / MCP-climax | mcp-tool (read) | — | `dsk.list_records` returned 2 records from bundled `sample.yaml` with `redacted: true`; entry-point read for the agent enumerate loop. |
| 151 | `.internal/evidence/msp-lab/151-aa-dsk-list_records-2026-05-14.md` | AA / MCP-climax | note | — | Interpretation: redactor wired (no `secret_value` surfaces); MCP currently points at bundled fixture not per-MC manifest. |
| 152 | `.internal/evidence/msp-lab/152-aa-dsk-list_principals-2026-05-14.json` | AA / MCP-climax | mcp-tool (read) | — | `dsk.list_principals` returned 2 users + 1 team with `grants_count`; gives the LLM the principal⇄record adjacency view. |
| 153 | `.internal/evidence/msp-lab/153-aa-dsk-list_principals-2026-05-14.md` | AA / MCP-climax | note | — | Interpretation: `team.ops` shows `grants_count: 2` (granted on both records); swap MCP manifest to populate from X's 04-* personas. |
| 154 | `.internal/evidence/msp-lab/154-aa-dsk-inspect_record-2026-05-14.json` | AA / MCP-climax | mcp-tool (read) | — | `dsk.inspect_record rec.db.prod` returned title + principals + rotation_settings; `secret_value` correctly stripped by redactor. |
| 155 | `.internal/evidence/msp-lab/155-aa-dsk-inspect_record-2026-05-14.md` | AA / MCP-climax | note | — | Interpretation: confirms redactor strips ad-hoc value carriers; record is within rotation window so LLM should skip it. |
| 156 | `.internal/evidence/msp-lab/156-aa-dsk-blast_radius-2026-05-14.json` | AA / MCP-climax | mcp-tool (read) | — | `dsk.blast_radius rec.db.prod` returned the dependency graph + downstream records (`rec.api.deploy`) sharing `team.ops`. |
| 157 | `.internal/evidence/msp-lab/157-aa-dsk-blast_radius-2026-05-14.md` | AA / MCP-climax | note | — | Interpretation: blast_radius is the single most important governance tool — stops the agent from cascading a rotation that locks out adjacent records. |
| 158 | `.internal/evidence/msp-lab/158-aa-dsk-propose_rotation-2026-05-14.json` | AA / MCP-climax | mcp-tool (propose) | — | `dsk.propose_rotation rec.api.deploy` returned plan (YAML + plan_object) + unsigned SCITT-style receipt sha256 `8cee296d…`; `applied: false`. |
| 159 | `.internal/evidence/msp-lab/159-aa-dsk-propose_rotation-2026-05-14.md` | AA / MCP-climax | note | — | Interpretation: first propose tool; receipt envelope (sha256/timestamp/inputs/signed_by_server) is the audit anchor for the human-gated apply. |
| 160 | `.internal/evidence/msp-lab/160-aa-dsk-propose_revoke-2026-05-14.json` | AA / MCP-climax | mcp-tool (propose) | — | `dsk.propose_revoke p.bob` returned single revoke op on `rec.api.deploy/users`; receipt sha256 `a97c5da1…`. |
| 161 | `.internal/evidence/msp-lab/161-aa-dsk-propose_revoke-2026-05-14.md` | AA / MCP-climax | note | — | Interpretation: revoke removes grants only — does NOT disable the principal (that's the offboard tool's job). |
| 162 | `.internal/evidence/msp-lab/162-aa-dsk-propose_offboard-2026-05-14.json` | AA / MCP-climax | mcp-tool (propose) | — | `dsk.propose_offboard p.alice` returned cascading plan (1 revoke + 1 disable_principal); receipt sha256 `2799c849…`. |
| 163 | `.internal/evidence/msp-lab/163-aa-dsk-propose_offboard-2026-05-14.md` | AA / MCP-climax | note | — | Interpretation: NHI/leaver workflow in declarative form — SCIM deprovision equivalent emitted as a reviewable plan + receipt. |
| 164 | `.internal/evidence/msp-lab/164-aa-dsk-refusal_explain-2026-05-14.json` | AA / MCP-climax | mcp-tool (read) | — | `dsk.refusal_explain` exercised both paths: refusal fixture (`fixtures-aa-150/over-shared-credential.yaml`) emits `REFUSE.SHARED_CREDENTIAL`; default sample.yaml `refusals: []`. |
| 165 | `.internal/evidence/msp-lab/165-aa-dsk-refusal_explain-2026-05-14.md` | AA / MCP-climax | note | — | Interpretation: refusal codes are manifest-format-bound (plan-before-apply); pack `baseline-2026` currently thin — 1 rule live. See gap M-4 in design dossier. |
| 166 | `.internal/evidence/msp-lab/166-aa-dsk-policy_check-2026-05-14.json` | AA / MCP-climax | mcp-tool (read) | — | `dsk.policy_check` aggregator — failing fixture returns `status: refused`; default returns `status: ok`; `mutation: false` invariant present. |
| 167 | `.internal/evidence/msp-lab/167-aa-dsk-policy_check-2026-05-14.md` | AA / MCP-climax | note | — | Interpretation: the operator one-liner — single tool to gate CI apply on (`status == "refused"` ⇒ refuse to compose apply). 9/9 tools green. |

The refusal-triggering fixture `.internal/evidence/msp-lab/fixtures-aa-150/over-shared-credential.yaml`
is a non-secret YAML asset deliberately violating `REFUSE.SHARED_CREDENTIAL`
(5 principals on one credential) — it is consumed by row 164/166 only and
is intended to remain in the evidence tree as the canonical refusal-path
fixture for future regressions.

## ZZ G4 demo recovery via re-email (200-227) — Phase A ✓, Phase B HALTED at Step B2 (fourth onion layer)

Recovery dispatch (subagent-ZZ-2026-05-14) following the evidence-70
third-layer blocker. **Phase A** re-emailed all 5 admin bootstrap
manifests (`-admin` → `-labadmin` suffix) plus their paired role-attach
manifests, bypassing the invited-orphan limbo via fresh emails that no
longer collide with the MSP-parent ghost rows via Phase F email-match
(commit `634753d`). 10/10 offline validates + 10/10 mock plans green
at 200–219. **Phase B Step B1** confirmed the re-email hack works
end-to-end at plan time: 5/5 live plans flip from G3-baseline `1 NOOP
(keeper_uid=<orphan>)` to `1 CREATE (keeper_uid=null)` shape (220–224).
**Phase B Step B2** halted on the first live apply (acme-corp, 225):
exit 5 `CapabilityError: rotation apply failed after resource writes`.
Root cause: the click `apply` command at `keeper_manifest/cli/main.py:
1841-2164` has no `elif bundle.admin_bootstrap is not None:` branch
and falls through to `provider.apply_plan` (the generic PAM-project
import path), which then fails in `_apply_rotation_settings` because
the admin_bootstrap manifest has no `resources` collection. The
provider method `apply_msp_target_admin_bootstrap_plan` exists and is
correctly wired in the in-process shim (`_apply_manifest_with_context`
at line 2297), but the click CLI never reaches it. Tenant state fully
preserved (post-fail re-plan at 226 still emits CREATE+keeper_uid:null;
no admin user provisioned). Steps B3–B8 NOT executed; see row 227 for
the full fourth-layer RCA + Option 1 30-min fix sketch (add the missing
branch to click apply). PARTIAL-GO unchanged — but the re-email hack
itself is **demo-quality narrative**: 5/5 plans demonstrably flip
NOOP→CREATE when the orphan email-match no longer applies. 5 orphan
keeper_uids (`1413508096851974`, `1413516686786566`, `1413520981753862`,
`1413512391819270`, `1413503801884678`) remain as MSP-parent ghost
rows; deferred to a future RPC-bypass cycle per evidence 70 Option 1.

| # | Artifact path | Phase / dispatch | Kind | Exit | 1-line narrative |
|---|---|---|---|---|---|
| 200 | `.internal/evidence/msp-lab/200-zz-validate-01-bootstrap-acme-corp-2026-05-14.log` | ZZ / subagent-ZZ Phase A | validate | 0 | `01-mc-admin-bootstraps/acme-corp.yaml` post-re-email validate; `msp-target-admin-bootstrap.v1` schema-valid. |
| 200 | `.internal/evidence/msp-lab/200-zz-validate-01-bootstrap-acme-corp-2026-05-14.err` | ZZ / subagent-ZZ Phase A | validate | — | Paired stderr; runpy warning only. |
| 201 | `.internal/evidence/msp-lab/201-zz-validate-01-bootstrap-acme-pam-2026-05-14.log` | ZZ / subagent-ZZ Phase A | validate | 0 | Same shape for acme-pam. |
| 201 | `.internal/evidence/msp-lab/201-zz-validate-01-bootstrap-acme-pam-2026-05-14.err` | ZZ / subagent-ZZ Phase A | validate | — | Paired stderr. |
| 202 | `.internal/evidence/msp-lab/202-zz-validate-01-bootstrap-acme-policy-2026-05-14.log` | ZZ / subagent-ZZ Phase A | validate | 0 | Same shape for acme-policy. |
| 202 | `.internal/evidence/msp-lab/202-zz-validate-01-bootstrap-acme-policy-2026-05-14.err` | ZZ / subagent-ZZ Phase A | validate | — | Paired stderr. |
| 203 | `.internal/evidence/msp-lab/203-zz-validate-01-bootstrap-acme-msp-child-2026-05-14.log` | ZZ / subagent-ZZ Phase A | validate | 0 | Same shape for acme-msp-child. |
| 203 | `.internal/evidence/msp-lab/203-zz-validate-01-bootstrap-acme-msp-child-2026-05-14.err` | ZZ / subagent-ZZ Phase A | validate | — | Paired stderr. |
| 204 | `.internal/evidence/msp-lab/204-zz-validate-01-bootstrap-acme-agents-2026-05-14.log` | ZZ / subagent-ZZ Phase A | validate | 0 | Same shape for acme-agents. |
| 204 | `.internal/evidence/msp-lab/204-zz-validate-01-bootstrap-acme-agents-2026-05-14.err` | ZZ / subagent-ZZ Phase A | validate | — | Paired stderr. |
| 205 | `.internal/evidence/msp-lab/205-zz-validate-02-roles-acme-corp-2026-05-14.log` | ZZ / subagent-ZZ Phase A | validate | 0 | `02-mc-admin-roles/acme-corp.yaml` post-re-email validate; `keeper-enterprise.v1` schema-valid + 3 uid_refs (external node + role + acme-corp-labadmin). |
| 205 | `.internal/evidence/msp-lab/205-zz-validate-02-roles-acme-corp-2026-05-14.err` | ZZ / subagent-ZZ Phase A | validate | — | Paired stderr. |
| 206 | `.internal/evidence/msp-lab/206-zz-validate-02-roles-acme-pam-2026-05-14.log` | ZZ / subagent-ZZ Phase A | validate | 0 | Same shape for acme-pam-labadmin. |
| 206 | `.internal/evidence/msp-lab/206-zz-validate-02-roles-acme-pam-2026-05-14.err` | ZZ / subagent-ZZ Phase A | validate | — | Paired stderr. |
| 207 | `.internal/evidence/msp-lab/207-zz-validate-02-roles-acme-policy-2026-05-14.log` | ZZ / subagent-ZZ Phase A | validate | 0 | Same shape for acme-policy-labadmin. |
| 207 | `.internal/evidence/msp-lab/207-zz-validate-02-roles-acme-policy-2026-05-14.err` | ZZ / subagent-ZZ Phase A | validate | — | Paired stderr. |
| 208 | `.internal/evidence/msp-lab/208-zz-validate-02-roles-acme-msp-child-2026-05-14.log` | ZZ / subagent-ZZ Phase A | validate | 0 | Same shape for acme-msp-child-labadmin. |
| 208 | `.internal/evidence/msp-lab/208-zz-validate-02-roles-acme-msp-child-2026-05-14.err` | ZZ / subagent-ZZ Phase A | validate | — | Paired stderr. |
| 209 | `.internal/evidence/msp-lab/209-zz-validate-02-roles-acme-agents-2026-05-14.log` | ZZ / subagent-ZZ Phase A | validate | 0 | Same shape for acme-agents-labadmin. |
| 209 | `.internal/evidence/msp-lab/209-zz-validate-02-roles-acme-agents-2026-05-14.err` | ZZ / subagent-ZZ Phase A | validate | — | Paired stderr. |
| 210 | `.internal/evidence/msp-lab/210-zz-mock-plan-01-bootstrap-acme-corp-2026-05-14.json` | ZZ / subagent-ZZ Phase A | plan (mock) | 2 | 1 CREATE row for `acme-corp-labadmin`; fresh `+labadmin` email; `keeper_uid: null`. |
| 210 | `.internal/evidence/msp-lab/210-zz-mock-plan-01-bootstrap-acme-corp-2026-05-14.err` | ZZ / subagent-ZZ Phase A | plan (mock) | — | Paired stderr; runpy warning only. |
| 211 | `.internal/evidence/msp-lab/211-zz-mock-plan-01-bootstrap-acme-pam-2026-05-14.json` | ZZ / subagent-ZZ Phase A | plan (mock) | 2 | Same shape for acme-pam-labadmin. |
| 211 | `.internal/evidence/msp-lab/211-zz-mock-plan-01-bootstrap-acme-pam-2026-05-14.err` | ZZ / subagent-ZZ Phase A | plan (mock) | — | Paired stderr. |
| 212 | `.internal/evidence/msp-lab/212-zz-mock-plan-01-bootstrap-acme-policy-2026-05-14.json` | ZZ / subagent-ZZ Phase A | plan (mock) | 2 | Same shape for acme-policy-labadmin. |
| 212 | `.internal/evidence/msp-lab/212-zz-mock-plan-01-bootstrap-acme-policy-2026-05-14.err` | ZZ / subagent-ZZ Phase A | plan (mock) | — | Paired stderr. |
| 213 | `.internal/evidence/msp-lab/213-zz-mock-plan-01-bootstrap-acme-msp-child-2026-05-14.json` | ZZ / subagent-ZZ Phase A | plan (mock) | 2 | Same shape for acme-msp-child-labadmin. |
| 213 | `.internal/evidence/msp-lab/213-zz-mock-plan-01-bootstrap-acme-msp-child-2026-05-14.err` | ZZ / subagent-ZZ Phase A | plan (mock) | — | Paired stderr. |
| 214 | `.internal/evidence/msp-lab/214-zz-mock-plan-01-bootstrap-acme-agents-2026-05-14.json` | ZZ / subagent-ZZ Phase A | plan (mock) | 2 | Same shape for acme-agents-labadmin. |
| 214 | `.internal/evidence/msp-lab/214-zz-mock-plan-01-bootstrap-acme-agents-2026-05-14.err` | ZZ / subagent-ZZ Phase A | plan (mock) | — | Paired stderr. |
| 215 | `.internal/evidence/msp-lab/215-zz-mock-plan-02-roles-acme-corp-2026-05-14.json` | ZZ / subagent-ZZ Phase A | plan (mock) | 2 | 1 CREATE (user `acme-corp-labadmin`) + 2 NOOP (external node + role) for `keeper-enterprise.v1`. |
| 215 | `.internal/evidence/msp-lab/215-zz-mock-plan-02-roles-acme-corp-2026-05-14.err` | ZZ / subagent-ZZ Phase A | plan (mock) | — | Paired stderr. |
| 216 | `.internal/evidence/msp-lab/216-zz-mock-plan-02-roles-acme-pam-2026-05-14.json` | ZZ / subagent-ZZ Phase A | plan (mock) | 2 | Same shape for acme-pam-labadmin. |
| 216 | `.internal/evidence/msp-lab/216-zz-mock-plan-02-roles-acme-pam-2026-05-14.err` | ZZ / subagent-ZZ Phase A | plan (mock) | — | Paired stderr. |
| 217 | `.internal/evidence/msp-lab/217-zz-mock-plan-02-roles-acme-policy-2026-05-14.json` | ZZ / subagent-ZZ Phase A | plan (mock) | 2 | Same shape for acme-policy-labadmin. |
| 217 | `.internal/evidence/msp-lab/217-zz-mock-plan-02-roles-acme-policy-2026-05-14.err` | ZZ / subagent-ZZ Phase A | plan (mock) | — | Paired stderr. |
| 218 | `.internal/evidence/msp-lab/218-zz-mock-plan-02-roles-acme-msp-child-2026-05-14.json` | ZZ / subagent-ZZ Phase A | plan (mock) | 2 | Same shape for acme-msp-child-labadmin. |
| 218 | `.internal/evidence/msp-lab/218-zz-mock-plan-02-roles-acme-msp-child-2026-05-14.err` | ZZ / subagent-ZZ Phase A | plan (mock) | — | Paired stderr. |
| 219 | `.internal/evidence/msp-lab/219-zz-mock-plan-02-roles-acme-agents-2026-05-14.json` | ZZ / subagent-ZZ Phase A | plan (mock) | 2 | Same shape for acme-agents-labadmin. |
| 219 | `.internal/evidence/msp-lab/219-zz-mock-plan-02-roles-acme-agents-2026-05-14.err` | ZZ / subagent-ZZ Phase A | plan (mock) | — | Paired stderr. |
| 220 | `.internal/evidence/msp-lab/220-zz-preflight-bootstrap-acme-corp-plan-2026-05-14.json` | ZZ / subagent-ZZ Phase B Step B1 | plan (commander) | 2 | **Re-email hack proof:** acme-corp flips from G3-baseline `1 NOOP (keeper_uid=1413508096851974)` to `1 CREATE (keeper_uid=null)` because the fresh `+acme-corp-labadmin@…` email has no orphan match via Phase F. |
| 220 | `.internal/evidence/msp-lab/220-zz-preflight-bootstrap-acme-corp-plan-2026-05-14.err` | ZZ / subagent-ZZ Phase B Step B1 | plan (commander) | — | Paired stderr; clean auth, no L063. |
| 221 | `.internal/evidence/msp-lab/221-zz-preflight-bootstrap-acme-pam-plan-2026-05-14.json` | ZZ / subagent-ZZ Phase B Step B1 | plan (commander) | 2 | Same NOOP→CREATE flip for acme-pam-labadmin. |
| 221 | `.internal/evidence/msp-lab/221-zz-preflight-bootstrap-acme-pam-plan-2026-05-14.err` | ZZ / subagent-ZZ Phase B Step B1 | plan (commander) | — | Paired stderr; clean auth. |
| 222 | `.internal/evidence/msp-lab/222-zz-preflight-bootstrap-acme-policy-plan-2026-05-14.json` | ZZ / subagent-ZZ Phase B Step B1 | plan (commander) | 2 | Same NOOP→CREATE flip for acme-policy-labadmin. |
| 222 | `.internal/evidence/msp-lab/222-zz-preflight-bootstrap-acme-policy-plan-2026-05-14.err` | ZZ / subagent-ZZ Phase B Step B1 | plan (commander) | — | Paired stderr; clean auth. |
| 223 | `.internal/evidence/msp-lab/223-zz-preflight-bootstrap-acme-msp-child-plan-2026-05-14.json` | ZZ / subagent-ZZ Phase B Step B1 | plan (commander) | 2 | Same NOOP→CREATE flip for acme-msp-child-labadmin. |
| 223 | `.internal/evidence/msp-lab/223-zz-preflight-bootstrap-acme-msp-child-plan-2026-05-14.err` | ZZ / subagent-ZZ Phase B Step B1 | plan (commander) | — | Paired stderr; clean auth. |
| 224 | `.internal/evidence/msp-lab/224-zz-preflight-bootstrap-acme-agents-plan-2026-05-14.json` | ZZ / subagent-ZZ Phase B Step B1 | plan (commander) | 2 | Same NOOP→CREATE flip for acme-agents-labadmin. |
| 224 | `.internal/evidence/msp-lab/224-zz-preflight-bootstrap-acme-agents-plan-2026-05-14.err` | ZZ / subagent-ZZ Phase B Step B1 | plan (commander) | — | Paired stderr; clean auth. |
| 225 | `.internal/evidence/msp-lab/225-zz-bootstrap-apply-acme-corp-2026-05-14.stdout` | ZZ / subagent-ZZ Phase B Step B2 | apply (LIVE — FAILED) | 5 | Stdout: plan-table render only (1 CREATE for `msp_target_ad…`); apply-results table NEVER rendered because CapabilityError fired before `render_outcomes()`. Note: file extension is `.stdout` because click `apply` has no `--json` flag (dispatch CLI-shape mistake; mechanical adaptation to `--auto-approve`). |
| 225 | `.internal/evidence/msp-lab/225-zz-bootstrap-apply-acme-corp-2026-05-14.err` | ZZ / subagent-ZZ Phase B Step B2 | apply (LIVE — FAILED) | — | `provider error: rotation apply failed after resource writes: cannot apply resources[].users[].rotation_settings`. partial_outcomes: `ApplyOutcome(uid_ref='acme-corp-labadmin', keeper_uid='', action='create', details={'dry_run': False, 'marker_written': False, 'reason': 'record not found after apply'})`. Zero tenant mutations confirmed by 226. |
| 226 | `.internal/evidence/msp-lab/226-zz-statecheck-after-apply-fail-acme-corp-2026-05-14.json` | ZZ / subagent-ZZ Phase B Step B2 | state-check (replan) | 2 | acme-corp re-plan post-failed-apply: byte-identical to 220 — `1 CREATE (keeper_uid=null)`. No user provisioned. |
| 226 | `.internal/evidence/msp-lab/226-zz-statecheck-after-apply-fail-acme-corp-2026-05-14.err` | ZZ / subagent-ZZ Phase B Step B2 | state-check (replan) | — | Paired stderr; clean auth. |
| 227 | `.internal/evidence/msp-lab/227-zz-blocker-cli-apply-admin-bootstrap-gap-2026-05-14.md` | ZZ / subagent-ZZ Phase B Step B2 | summary (blocker) | — | STOP-and-report: fourth onion layer documented. Click `apply` at `keeper_manifest/cli/main.py:1841-2164` has no `elif bundle.admin_bootstrap is not None:` branch; falls through to `provider.apply_plan` (generic PAM-project path) → fails at `_apply_rotation_settings` because admin_bootstrap has no `resources`. Provider method `apply_msp_target_admin_bootstrap_plan` exists and is correctly wired in the in-process shim at line 2297 — just not invoked from click CLI. Option 1 30-min fix: add the missing branch to click apply mirroring the shim. Tenant state preserved (no user provisioned). L079 candidate lesson: "two parallel CLI dispatch tables drift apart silently" + "re-email vs RPC-bypass trade-off". |

---

## ZZ2 CLI shim parity fix + Phase B re-run (228-253)

Phase 1: 4th-onion CLI shim divergence fix landed at commit `9df6024` — TDD red→green with 5 new regression tests + 67-test regression suite. Phase 2: Steps B2 (5 admins provisioned live) + B3 (5×NOOP idempotency) + B4 (5×UPDATE role-attach plans) succeeded; Step B5 halted at first MC (acme-corp) with a separate 5th-onion enterprise-apply-wire bug ("No such user(s)") that lies outside ZZ2's modification scope. Bootstrap state byte-clean. Friday-EOD verdict: PARTIAL-GO — bootstrap demo is fully live + idempotent; role-attach apply queued for a follow-up dispatch with L083 lesson candidate drafted.

| # | Artifact path | Phase / dispatch | Kind | Exit | 1-line narrative |
|---|---|---|---|---|---|
| 228 | `.internal/evidence/msp-lab/228-zz2-audit-cli-shim-divergence-2026-05-14.md` | ZZ2 Phase 1 audit | summary (audit) | — | ZZ's RCA verified byte-for-byte; audit identifies 3 additional stub-tier families (agentic_skill_policy, agent_memory_policy, mcp_allowlist) with same shape but no Commander wire — deferred to Sibling-M DD. L082 lesson candidate drafted. |
| 229 | `.internal/evidence/msp-lab/229-zz2-tdd-red-2026-05-14.log` | ZZ2 Phase 1 TDD red | log | — | 3/5 new regression tests FAIL pre-fix (dispatch + capability-error + shim-parity); 2/5 pass (dry-run + no-password). Red phase confirms bug. |
| 230 | `.internal/evidence/msp-lab/230-zz2-tdd-green-2026-05-14.log` | ZZ2 Phase 1 TDD green | log | 0 | After elif insertion, all 5/5 new regression tests PASS. Green phase confirms fix. |
| 230b | `.internal/evidence/msp-lab/230b-zz2-regression-suite-2026-05-14.log` | ZZ2 Phase 1 regression | log | 0 | 67/67 tests pass across G1 schema, G2 provider apply, security, discovery, CLI-extended suites. No collateral damage from the fix. |
| 231 | `.internal/evidence/msp-lab/231-zz2-bootstrap-apply-acme-corp-2026-05-14.stdout` | ZZ2 Phase 2 Step B2 | apply (LIVE) | 0 | **First live admin bootstrap apply via click CLI:** acme-corp-labadmin provisioned at `keeper_uid=1413508096851975`, `stashed_record_uid=Mvs4Ths…`, `target_mc=329108`. No password in outcome. |
| 231 | `.internal/evidence/msp-lab/231-zz2-bootstrap-apply-acme-corp-2026-05-14.err` | ZZ2 Phase 2 Step B2 | apply (LIVE) | — | Paired stderr; clean auth, no L063. |
| 232 | `.internal/evidence/msp-lab/232-zz2-bootstrap-apply-acme-pam-2026-05-14.stdout` | ZZ2 Phase 2 Step B2 | apply (LIVE) | 0 | acme-pam-labadmin provisioned at `keeper_uid=1413516686786567`, `stashed_record_uid=oTvVmfCg…`, `target_mc=329110`. |
| 232 | `.internal/evidence/msp-lab/232-zz2-bootstrap-apply-acme-pam-2026-05-14.err` | ZZ2 Phase 2 Step B2 | apply (LIVE) | — | Paired stderr; clean auth. |
| 233 | `.internal/evidence/msp-lab/233-zz2-bootstrap-apply-acme-policy-2026-05-14.stdout` | ZZ2 Phase 2 Step B2 | apply (LIVE) | 0 | acme-policy-labadmin provisioned at `keeper_uid=1413520981753863`, `stashed_record_uid=YbJ8s…`, `target_mc=329111`. |
| 233 | `.internal/evidence/msp-lab/233-zz2-bootstrap-apply-acme-policy-2026-05-14.err` | ZZ2 Phase 2 Step B2 | apply (LIVE) | — | Paired stderr; clean auth. |
| 234 | `.internal/evidence/msp-lab/234-zz2-bootstrap-apply-acme-msp-child-2026-05-14.stdout` | ZZ2 Phase 2 Step B2 | apply (LIVE) | 0 | acme-msp-child-labadmin provisioned at `keeper_uid=1413512391819271`, `stashed_record_uid=rO…`, `target_mc=329109`. |
| 234 | `.internal/evidence/msp-lab/234-zz2-bootstrap-apply-acme-msp-child-2026-05-14.err` | ZZ2 Phase 2 Step B2 | apply (LIVE) | — | Paired stderr; clean auth. |
| 235 | `.internal/evidence/msp-lab/235-zz2-bootstrap-apply-acme-agents-2026-05-14.stdout` | ZZ2 Phase 2 Step B2 | apply (LIVE) | 0 | acme-agents-labadmin provisioned at `keeper_uid=1413503801884679`, `stashed_record_uid=cempB…`, `target_mc=329107`. **5/5 admins live.** |
| 235 | `.internal/evidence/msp-lab/235-zz2-bootstrap-apply-acme-agents-2026-05-14.err` | ZZ2 Phase 2 Step B2 | apply (LIVE) | — | Paired stderr; clean auth. |
| 236 | `.internal/evidence/msp-lab/236-zz2-bootstrap-replan-acme-corp-2026-05-14.json` | ZZ2 Phase 2 Step B3 | replan (commander) | 0 | acme-corp idempotency: 1 NOOP, `keeper_uid=1413508096851975` matches B2-231 exactly, reason "email match". |
| 236 | `.internal/evidence/msp-lab/236-zz2-bootstrap-replan-acme-corp-2026-05-14.err` | ZZ2 Phase 2 Step B3 | replan (commander) | — | Paired stderr; clean auth. |
| 237 | `.internal/evidence/msp-lab/237-zz2-bootstrap-replan-acme-pam-2026-05-14.json` | ZZ2 Phase 2 Step B3 | replan (commander) | 0 | acme-pam idempotency: 1 NOOP, `keeper_uid=1413516686786567`. |
| 237 | `.internal/evidence/msp-lab/237-zz2-bootstrap-replan-acme-pam-2026-05-14.err` | ZZ2 Phase 2 Step B3 | replan (commander) | — | Paired stderr. |
| 238 | `.internal/evidence/msp-lab/238-zz2-bootstrap-replan-acme-policy-2026-05-14.json` | ZZ2 Phase 2 Step B3 | replan (commander) | 0 | acme-policy idempotency: 1 NOOP, `keeper_uid=1413520981753863`. |
| 238 | `.internal/evidence/msp-lab/238-zz2-bootstrap-replan-acme-policy-2026-05-14.err` | ZZ2 Phase 2 Step B3 | replan (commander) | — | Paired stderr. |
| 239 | `.internal/evidence/msp-lab/239-zz2-bootstrap-replan-acme-msp-child-2026-05-14.json` | ZZ2 Phase 2 Step B3 | replan (commander) | 0 | acme-msp-child idempotency: 1 NOOP, `keeper_uid=1413512391819271`. |
| 239 | `.internal/evidence/msp-lab/239-zz2-bootstrap-replan-acme-msp-child-2026-05-14.err` | ZZ2 Phase 2 Step B3 | replan (commander) | — | Paired stderr. |
| 240 | `.internal/evidence/msp-lab/240-zz2-bootstrap-replan-acme-agents-2026-05-14.json` | ZZ2 Phase 2 Step B3 | replan (commander) | 0 | acme-agents idempotency: 1 NOOP, `keeper_uid=1413503801884679`. **5/5 idempotency proven.** |
| 240 | `.internal/evidence/msp-lab/240-zz2-bootstrap-replan-acme-agents-2026-05-14.err` | ZZ2 Phase 2 Step B3 | replan (commander) | — | Paired stderr. |
| 241 | `.internal/evidence/msp-lab/241-zz2-role-attach-plan-acme-corp-2026-05-14.json` | ZZ2 Phase 2 Step B4 | plan (commander) | 2 | acme-corp role-attach plan: 1 UPDATE `enterprise_user` (role_uid_refs: null → keeper-administrator) + 2 NOOP external markers + 3 SKIP orphan rows. Plan layer healthy. |
| 241 | `.internal/evidence/msp-lab/241-zz2-role-attach-plan-acme-corp-2026-05-14.err` | ZZ2 Phase 2 Step B4 | plan (commander) | — | Paired stderr; clean auth. |
| 242 | `.internal/evidence/msp-lab/242-zz2-role-attach-plan-acme-pam-2026-05-14.json` | ZZ2 Phase 2 Step B4 | plan (commander) | 2 | acme-pam role-attach plan: same shape (1 UPDATE + 2 NOOP + 3 SKIP). |
| 242 | `.internal/evidence/msp-lab/242-zz2-role-attach-plan-acme-pam-2026-05-14.err` | ZZ2 Phase 2 Step B4 | plan (commander) | — | Paired stderr. |
| 243 | `.internal/evidence/msp-lab/243-zz2-role-attach-plan-acme-policy-2026-05-14.json` | ZZ2 Phase 2 Step B4 | plan (commander) | 2 | acme-policy role-attach plan: same shape. |
| 243 | `.internal/evidence/msp-lab/243-zz2-role-attach-plan-acme-policy-2026-05-14.err` | ZZ2 Phase 2 Step B4 | plan (commander) | — | Paired stderr. |
| 244 | `.internal/evidence/msp-lab/244-zz2-role-attach-plan-acme-msp-child-2026-05-14.json` | ZZ2 Phase 2 Step B4 | plan (commander) | 2 | acme-msp-child role-attach plan: same shape. |
| 244 | `.internal/evidence/msp-lab/244-zz2-role-attach-plan-acme-msp-child-2026-05-14.err` | ZZ2 Phase 2 Step B4 | plan (commander) | — | Paired stderr. |
| 245 | `.internal/evidence/msp-lab/245-zz2-role-attach-plan-acme-agents-2026-05-14.json` | ZZ2 Phase 2 Step B4 | plan (commander) | 2 | acme-agents role-attach plan: same shape. **5/5 role-attach plans healthy.** |
| 245 | `.internal/evidence/msp-lab/245-zz2-role-attach-plan-acme-agents-2026-05-14.err` | ZZ2 Phase 2 Step B4 | plan (commander) | — | Paired stderr. |
| 246 | `.internal/evidence/msp-lab/246-zz2-role-attach-apply-acme-corp-2026-05-14.stdout` | ZZ2 Phase 2 Step B5 | apply (LIVE — FAILED) | 5 | **5th onion layer surfaced:** role-attach apply for acme-corp halts with `CommandError: enterprise-user: No such user(s)`. Plan rendering shows correct 1 UPDATE row; apply rejects before role mutation. Tenant state preserved. |
| 246 | `.internal/evidence/msp-lab/246-zz2-role-attach-apply-acme-corp-2026-05-14.err` | ZZ2 Phase 2 Step B5 | apply (LIVE — FAILED) | — | `WARNING:root:User acme-corp-labadmin is not found: Skipping` + `provider error: Enterprise user update failed`. Hypothesis: enterprise apply wire doesn't switch to MC context for `target_mc`-scoped manifests. L083 candidate. |
| 251 | `.internal/evidence/msp-lab/251-zz2-statecheck-bootstrap-after-roleattach-fail-acme-corp-2026-05-14.json` | ZZ2 Phase 2 state-check | replan (commander) | 0 | Post-fail state-check: acme-corp bootstrap still NOOP with `keeper_uid=1413508096851975`. Bootstrap state byte-clean despite role-attach apply failure. |
| 251 | `.internal/evidence/msp-lab/251-zz2-statecheck-bootstrap-after-roleattach-fail-acme-corp-2026-05-14.err` | ZZ2 Phase 2 state-check | replan (commander) | — | Paired stderr; clean auth. |
| 252 | `.internal/evidence/msp-lab/252-zz2-blocker-role-attach-no-such-user-2026-05-14.md` | ZZ2 Phase 2 Step B5 | summary (blocker) | — | STOP-and-report: 5th onion layer documented. Enterprise apply wire's `_active_params()` may not honour `target_mc` envelope for `keeper-enterprise.v1`. L083 lesson candidate drafted + structural fix recommendation. Per L073 onion budget, halted instead of absorbing into ZZ2. |
| 253 | `.internal/evidence/msp-lab/253-zz2-final-summary-2026-05-14.md` | ZZ2 final | summary | — | ZZ2 final summary: Phase 1 commit `9df6024` (CLI shim fix); Phase 2 unblocked 4 of ZZ's Phase B steps (5×bootstrap apply + 5×idempotency + 5×role-attach plan) and surfaced the 5th onion at role-attach apply. Friday-EOD verdict: PARTIAL-GO with bootstrap path fully demo-ready. |

---

## Self-verify

- `ls .internal/evidence/msp-lab/ | wc -l` → **324** (count
  includes this INDEX.md after ZZ Phase A + Phase B halt). Of the
  on-disk evidence files:
  - **119** rows are accounted for in this INDEX from the 01-38 phase
    coverage above.
  - **16** rows are accounted for in the `G4 live end-to-end
    execution` section (47–55, subagent-r).
  - **15** rows are accounted for in the `G4-retry execution`
    section (56–63, subagent-S).
  - **13** rows are accounted for in the `G4-retry-retry execution`
    section (64–70, subagent-Z) — see below; row count =
    2 (64) + 2 (65) + 2 (66) + 2 (67) + 2 (68) + 2 (69) + 1 (70) = 13.
  - **16** rows are accounted for in the `W parallel MC
    provisioning pilot (100–109)` section (subagent-W).
  - **45** rows are accounted for in the new `X dogfooding test
    matrix (120–149)` section (subagent-X, this dispatch — 15
    validate logs + 15 mock-plan json + 15 mock-plan err pairs).
  - **18** rows are accounted for in the new `AA MCP demo climax
    (150-167)` section (subagent-AA, this dispatch — 9 DSK tool
    JSON outputs + 9 interpretation MDs). One non-secret refusal
    fixture YAML lives at
    `fixtures-aa-150/over-shared-credential.yaml` (consumed by
    rows 164/166 only).
  - **55** rows are accounted for in the new `ZZ G4 demo recovery
    via re-email (200-227)` section (subagent-ZZ, this dispatch —
    Phase A: 10 validate log+err pairs + 10 mock-plan json+err pairs
    = 40 files at 200–219; Phase B Step B1: 5 plan json+err pairs =
    10 files at 220–224; Phase B Step B2: 1 apply stdout+err pair +
    1 state-check plan json+err pair + 1 blocker md = 5 files at
    225–227). Steps B3–B8 NOT executed per stop-on-error.
  - **42** rows are accounted for in the new `ZZ2 CLI shim parity
    fix + Phase B re-run (228-253)` section (subagent-ZZ2, this
    dispatch — Phase 1: 1 audit md + 3 TDD/regression logs = 4 files
    at 228–230b; Phase 2 Step B2: 5 apply stdout+err pairs = 10 files
    at 231–235; Phase 2 Step B3: 5 replan json+err pairs = 10 files
    at 236–240; Phase 2 Step B4: 5 plan json+err pairs = 10 files at
    241–245; Phase 2 Step B5: 1 apply stdout+err pair = 2 files at
    246; Phase 2 state-check: 1 replan json+err pair = 2 files at
    251; 1 blocker md at 252; 1 summary md at 253). Steps B5
    remaining 4 MCs + B6–B8 NOT executed per stop-on-error (5th
    onion at enterprise apply mixin).
  - **56** files are present on disk but **intentionally NOT
    yet INDEX'd** here, because they belong to parallel dispatches
    whose INDEX additions are sequenced separately:
    - G3 manifest authoring + teardown helper (`39-*` through `46-*`,
      23 files: 1 validate log + 10 mock-plan pairs + 10 commander-plan
      pairs + 1 summary md).
    - L063 EnvLoginHelper codification
      (`47-env-login-helper-totp-retry-summary-2026-05-14.md`, 1 file).
    - Other parallel dispatches that landed during the 2026-05-14
      session and used numeric ranges outside this dispatch's
      120–149 reservation (observed prefixes include `64-*` /
      `65-*` / `66-*` / `67-*` and any `86–99` / `110–119` ranges
      reserved by S/T/V/W). Those dispatches own their own INDEX
      rows and are sequenced independently of this dispatch.
- Numeric prefix coverage by this INDEX: 01, 02, 03, 04, 05, 06, 07,
  08, 09, 10, 11, 12, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25,
  26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 47, 48, 49, 50,
  51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63, 64, 65, 66, 67,
  68, 69, 70, 100, 101, 102, 103, 104, 105, 106, 107, 108, 109, 120,
  121, 122, 123, 124, 125, 126, 127, 128, 129, 130, 131, 132, 133,
  134, 135, 136, 137, 138, 139, 140, 141, 142, 143, 144, 145, 146,
  147, 148, 149, 150, 151, 152, 153, 154, 155, 156, 157, 158, 159,
  160, 161, 162, 163, 164, 165, 166, 167, 200, 201, 202, 203, 204,
  205, 206, 207, 208, 209, 210, 211, 212, 213, 214, 215, 216, 217,
  218, 219, 220, 221, 222, 223, 224, 225, 226, 227, 228, 229, 230,
  230b, 231, 232, 233, 234, 235, 236, 237, 238, 239, 240, 241, 242,
  243, 244, 245, 246, 251, 252, 253. (13, 39-46, 71-99, 110-119,
  168-179, 247-250 unallocated by this INDEX; Z reserved 64-98 and
  consumed 64-70; AA reserved 150-179 and consumed 150-167 — 168-179
  free for follow-up RF-MCP-* dispatches per design dossier Section
  E; ZZ2 reserved 228-252 + 253 for summary; 247-250 reserved for
  the 4 role-attach applies skipped per stop-on-error.)
- 119 + 16 + 15 + 13 + 16 + 45 + 18 = **242 rows above**; (count
  pre-existing reservations of `47-*` G4-prior + S 56-* + Z 64-* +
  W 100-* + X 120-* + AA 150-* + un-indexed 39-46 + 47, plus
  on-disk grows as parallel dispatches commit). Next-dispatch
  should re-run `ls .internal/evidence/msp-lab/ | wc -l` and recompute.
  AA does not touch the pre-existing on-disk counts to avoid
  colliding with parallel-dispatch bookkeeping (W/X/Z own their
  respective sequencing).
