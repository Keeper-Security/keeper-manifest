# Stream 6 — Reconcile v2 (post-Option-3 / post-L063-source / post-Phase-F) — 2026-05-14

**Audience:** Keeper PM/eng review, Friday demo prep, Stream 6 push-readiness
discussion. Operator-friendly enough for a single executive read; honest
enough that the push-readiness call can be made from this one doc.

**Date:** 2026-05-14, mid-afternoon refresh (~13:45 UTC+1) — replaces the
v1 mid-day snapshot. v1 (`./stream-6-reconcile-v1-2026-05-14.md`) is
preserved verbatim for institutional memory; v2 is additive.

**Authoring scope:** Phase E documentation deliverable for the
keeper-manifest + MSP-lab demo. Companion to
[`demo/msp-lab/design/DESIGN.md`](../demo/msp-lab/design/DESIGN.md),
[`demo/msp-lab/SCAFFOLD.md`](../demo/msp-lab/SCAFFOLD.md),
[`demo/msp-lab/evidence/INDEX.md`](../demo/msp-lab/evidence/INDEX.md),
[`docs/CAPABILITY_STATUS.md`](../docs/CAPABILITY_STATUS.md),
[`docs/KEEPER_MANIFEST_CAPABILITY_MATRIX.md`](../docs/KEEPER_MANIFEST_CAPABILITY_MATRIX.md).

---

## 1. Δ since v1

Four things have moved since the v1 doc landed at 2026-05-14T13:00 UTC+1:

1. **Option 3 (`external: true` adoption marker) — LANDED 2026-05-14T13:15 UTC+1.**
   Closes the v1 "BLOCKED on schema-vs-dispatch reconciliation" call-out for
   Phase D-post role-attach manifest authoring. Schema + loader + closed-world
   graph + diff + apply all respect the marker; +13 tests; full suite 2917
   passed; live smoke confirms zero CREATE for `enterprise_role` /
   `enterprise_node` when the row is `external: true`. Evidence:
   [`demo/msp-lab/evidence/23-external-marker-summary-2026-05-14.md`](../demo/msp-lab/evidence/23-external-marker-summary-2026-05-14.md),
   [`demo/msp-lab/evidence/23-external-marker-smoke-2026-05-14.json`](../demo/msp-lab/evidence/23-external-marker-smoke-2026-05-14.json).

2. **5× `02-mc-admin-roles/<mc-slug>.yaml` authored — LANDED 2026-05-14T13:35 UTC+1.**
   The Phase D-post role-attach manifests that were blocked in v1 now exist
   on disk using the canonical Option-3 shape (3 rows each: 1 external node,
   1 external role, 1 user). Validate 5/5 exit 0; mock-plan 5/5 exit 2 with
   zero CREATE for role/node; live commander plan 5/5 exit 2 via
   `with-msp-auth.sh`. **Pre-Phase-F, the live plan emitted 1 false-CREATE
   per MC for the user row** because the diff engine matched only on
   `uid_ref`; that false-CREATE is the only un-clean line in the per-MC
   live-plan output and was flagged as a separate identity-resolution gap.
   Evidence:
   [`demo/msp-lab/evidence/25-mc-admin-roles-authoring-summary-2026-05-14.md`](../demo/msp-lab/evidence/25-mc-admin-roles-authoring-summary-2026-05-14.md).

3. **L063 codified in source — LANDED 2026-05-14T13:45 UTC+1.**
   `KsmLoginHelper.keeper_login` now extracts `_do_login` and wraps it with a
   single bounded retry on `KeeperApiError`s matching
   `two_factor_code_invalid` / `Two-Factor code`, sleeping
   `(30 - now() % 30) + 2` s into the next rotation window. Walks
   `__cause__`/`__context__` for the `CapabilityError` unwrap. `EnvLoginHelper`
   unchanged (no rotation-boundary exposure). Full suite 2863 passed (+8
   delta); live smoke acme-corp.yaml plan exit 2 clean. Evidence:
   [`demo/msp-lab/evidence/27-ksm-totp-autoretry-summary-2026-05-14.md`](../demo/msp-lab/evidence/27-ksm-totp-autoretry-summary-2026-05-14.md).

4. **Phase F (`enterprise_user` email-as-secondary-key match) — LANDED 2026-05-14.**
   Closes the false-CREATE noise from item 2 above. The diff engine now
   matches `enterprise_user` rows on `uid_ref` primary; when that fails, it
   looks up the manifest's `email` (case-insensitive, whitespace-stripped)
   against a live tenant index and treats a hit as the same identity for
   `UPDATE` / `NOOP` classification. Identity-ambiguity (different primary
   vs. secondary matches) produces `CONFLICT`, not silent merge. +7 tests,
   suite 2932 passed, ruff clean. Single-MC live smoke (acme-corp) confirms
   the false-CREATE flips to a real UPDATE keyed on
   `user.1413508096851974`. Evidence:
   [`demo/msp-lab/evidence/26-phase-f-identity-resolution-summary-2026-05-14.md`](../demo/msp-lab/evidence/26-phase-f-identity-resolution-summary-2026-05-14.md),
   [`demo/msp-lab/evidence/26-commander-plan-acme-corp-roles-post-phase-f-2026-05-14.json`](../demo/msp-lab/evidence/26-commander-plan-acme-corp-roles-post-phase-f-2026-05-14.json).

Operator gate (single remaining blocker for Phase D-post live apply):
clicks on 5 invite-accept emails at
`msawczyn+{acme-corp,acme-pam,acme-policy,acme-msp-child,acme-agents}-admin@augenblik.eu`.
**0/5 done as of this doc write.** Until the operator accepts, the live
apply silent-no-ops the role attach for any unaccepted MC (Commander
rejects role binding to pending-invite users).

## 2. Reconciliation matrix (refreshed)

Status enum unchanged from v1:
- **DONE** — apply landed, evidence in hand, idempotency demonstrated where
  applicable.
- **PENDING** — code wired and plan green, gated on an external trigger
  (operator action, KSM provisioning, upstream release).
- **DEFERRED** — explicitly out of scope for the Friday demo window.

| # | Scope / row | Commander coverage | keeper-manifest coverage | Drift dimension(s) | Status | Evidence |
|---|---|---|---|---|---|---|
| 1 | `msp-environment.v1` provisioning | `MSPAddCommand` / `MSPUpdateCommand` / `MSPRemoveCommand` | apply path + R2 drift patches (file_plan slug, addon manifest-subset, mc_enterprise_id read-only) | (1)+(2)+(3) closed | **DONE** | `demo/msp-lab/evidence/08-commander-replan-clean-2026-05-14.json` (5×noop) |
| 2 | `keeper-enterprise.v1` `target_mc` apply framing | `SwitchToMcCommand` / `SwitchToMspCommand` | `_with_mc_context` wrapper on apply (Phase C2/C3) | framing-on-apply | **DONE** | `demo/msp-lab/evidence/17-phase-d-apply-summary-2026-05-14.md` |
| 3 | `keeper-enterprise.v1` `target_mc` plan-time discover wrap | (same SwitchToMc/SwitchToMsp) | `_PamCoreMixin.discover_enterprise_for_target_mc(...)` (Phase E) | framing-on-plan | **DONE** | `demo/msp-lab/evidence/19-framing-fix-note-2026-05-14.md` (8→0 MSP-parent skip rows) |
| 4 | `keeper-enterprise.v1` `external: true` adoption marker | n/a (manifest-side semantics) | schema + loader + graph + diff + apply (Option 3) | adoption-on-existing-tenant-object | **DONE** | `demo/msp-lab/evidence/23-external-marker-summary-2026-05-14.md` |
| 5 | `enterprise_user` CREATE (invite) — apply | `EnterpriseUserCommand --add --invite` | apply wire (Phase C3); 5 live invites issued | (none — single-shot mutation) | **DONE** | `demo/msp-lab/evidence/17-phase-d-apply-summary-2026-05-14.md` |
| 6 | `enterprise_user` UPDATE (role attach) — apply | `EnterpriseUserCommand --add-role / --remove-role` | apply wire (Phase C3); `_resolve_role_label` for external roles | (gated on user `status: active`) | **PENDING** (operator-gate) | `tests/test_enterprise_user_apply.py::test_update_user_adds_roles_from_diff` (offline); `demo/msp-lab/evidence/24-commander-plan-*` (live plan, 5×) |
| 7 | `enterprise_user` identity resolution — diff | n/a | `uid_ref` primary then `email` secondary (Phase F); `CONFLICT` on ambiguity | identity-resolution | **DONE** | `demo/msp-lab/evidence/26-phase-f-identity-resolution-summary-2026-05-14.md` |
| 8 | `enterprise_role` plan / apply (internal, declared in same manifest) | `EnterpriseRoleCommand` (apply wire present, untested live in this lab) | apply wire (Phase C3, role row management); not exercised by `02-*` (those are all external) | unchanged | (out-of-scope this dispatch — covered by C3 offline tests) | `tests/test_enterprise_apply.py` |
| 9 | `enterprise_role` adopt (`external: true`) — apply | n/a (no Commander invocation) | apply-path short-circuits to `action="adopt"` NOOP-shape `ApplyOutcome` | adoption | **DONE** | `demo/msp-lab/evidence/23-external-marker-summary-2026-05-14.md` |
| 10 | `enterprise_node` plan / apply (internal) | `EnterpriseNodeCommand` | apply wire (Phase C3); not exercised by `02-*` | unchanged | (out-of-scope) | `tests/test_enterprise_apply.py` |
| 11 | `enterprise_node` adopt (`external: true`) — apply | n/a | apply-path short-circuits to `action="adopt"` NOOP-shape | adoption | **DONE** | `demo/msp-lab/evidence/23-external-marker-summary-2026-05-14.md` |
| 12 | `enterprise_team` plan / apply | `EnterpriseTeamCommand` | apply wire (Phase C3); not exercised in this lab | unchanged | (out-of-scope) | `tests/test_enterprise_apply.py` |
| 13 | `pam-environment.v1` (acme-pam scenario) | gateway, PAM config, machines, dbs, dirs, users, RBI | per `docs/CAPABILITY_STATUS.md` — `supported-verified` | (per family) | DONE (per CAPABILITY_STATUS) | `docs/CAPABILITY_STATUS.md` |
| 14 | `keeper-tunnel.v1` (acme-pam scenario) | Keeper Tunnel GA upstream | schema + apply path | KSM record bind | PENDING (`closing-ksm-wiring-needed`) | `docs/CAPABILITY_STATUS.md` |
| 15 | `keeper-vault.v1` / `keeper-vault-sharing.v1` / `keeper-ksm.v1` (per-MC live apply) | various Vault / Sharing / KSM verbs | offline plan/apply round-trips green | per family | PENDING (gated on operator invite-accept) | `docs/CAPABILITY_STATUS.md` |
| 16 | `compliance-bundle.v1` / `spiffe-binding.v1` (per-MC live apply) | various | offline plan/apply round-trips green | per family | PENDING (gated on operator invite-accept) | `docs/CAPABILITY_STATUS.md` |
| 17 | KSM-backed TOTP rotation race (L063) — auth helper | n/a | `KsmLoginHelper.keeper_login` retry envelope (+8 tests) | auth-flake-self-recovery | **DONE** (codified in source) | `demo/msp-lab/evidence/27-ksm-totp-autoretry-summary-2026-05-14.md` |
| 18 | Scraper TLS pin refresh | upstream Keeper public docs HTML | offline cache feeds canvas + Stream-4 audit | (out-of-band) | **DEFERRED** | `~/.cursor-daybook-sync/JOURNAL.md` Stream-4 notes |

The v1 doc's per-family verdict matrix (§3) remains accurate for families
not in scope this dispatch — see v1 for that detail. The v2 matrix above
focuses on rows that moved or that are directly part of the MSP lab demo.

## 3. Open gaps

1. **Phase D-post live apply (operator-gate)** — 0/5 invite-accept clicks.
   Until the operator clicks on
   `msawczyn+{acme-corp,acme-pam,acme-policy,acme-msp-child,acme-agents}-admin@augenblik.eu`
   and sets master passwords, the `02-*.yaml` live apply silent-no-ops the
   role attach for any unaccepted MC. Plan output is meaningful (UPDATE
   keyed on `keeper_uid` post-Phase-F) regardless of acceptance state.

2. **Cohort-wide post-Phase-F re-plan** — only acme-corp has been re-planned
   under Phase F (single-MC smoke at
   `evidence/26-commander-plan-acme-corp-roles-post-phase-f-2026-05-14.json`).
   The four sibling MCs (acme-agents, acme-msp-child, acme-pam, acme-policy)
   still carry pre-Phase-F evidence
   (`evidence/24-commander-plan-<slug>-roles-2026-05-14.json`). Mechanical
   re-run; no design risk; recommended for the next dispatch.

3. **Scraper TLS** — deferred. No impact on the lab; flagged in Stream 4.

4. **`02-*` post-apply re-plan idempotency (operator-blocked)** — the
   acceptance check is whether, after a successful Phase D-post live apply,
   re-plan returns exit 0 / all NOOP / managed. Cannot be demonstrated
   until the operator-gate clears.

5. **The 4 v1-listed `closing-live-evidence-needed` family lanes
   (`keeper-vault.v1`, `keeper-vault-sharing.v1`, `compliance-bundle.v1`,
   `spiffe-binding.v1`)** — unchanged from v1. Per-MC live apply waits on
   operator invite-accept, then the per-family roll-out.

6. **`keeper-policy.v1` audit-policy verbs** — unchanged from v1
   (`tracking-upstream-commander-workflow`).

7. **`registered-no-file` bucket (~34 placeholder identifiers)** —
   unchanged from v1. Stream 6.1 follow-up: precise count + schema-author
   OR registry/upstream-doc purge.

## 4. Friday demo readiness

**What an operator can run end-to-end today:**

- `00-msp-environment.yaml` validate + plan + apply + re-plan-noop loop
  (true idempotency). Demonstrates the R2 drift patches and Commander
  `MSPAddCommand` / `MSPUpdateCommand` / `MSPRemoveCommand` coverage.
- `01-mc-admin-users/<slug>.yaml` validate + plan + apply for any one MC,
  end-to-end including the `target_mc` framing wrap. Demonstrates the
  Phase C2/C3 + Phase E wire and emits a real invitation email.
- `02-mc-admin-roles/<slug>.yaml` validate + plan (post-Phase-F shape
  shown for acme-corp; other 4 MCs need a quick re-run). Demonstrates the
  Option 3 `external: true` marker AND the Phase F email-secondary-key
  match in one shot.
- KSM auth wrapper (`scripts/with-msp-auth.sh`) + L063 auto-retry —
  demonstrable via repeated sequential applies; the next sequential apply
  is the first chance for an in-the-wild retry sighting.
- `99-teardown.yaml` plan (without `--allow-delete`) to demonstrate the
  destructive-intent surfacing safely.

**What is gated and CANNOT be demoed end-to-end:**

- Phase D-post live apply (role attach). Requires the operator to accept
  5 invitations + set 5 master passwords first. The plan output is the
  meaningful pre-apply artefact; live `apply --auto-approve` is the
  operator-gated demo finale.
- Per-MC family roll-out (vault, sharing, KSM, compliance, SPIFFE). All
  inherit the same operator-gate.
- The 99-teardown apply. Destructive; only run after a successful demo and
  with explicit operator authorisation.

Bottom-line: the demo can run all the wire-proving steps end-to-end today;
the closing live-evidence-needed roll-out is on the other side of the
operator-gate. Recommendation: run the demo through Phase D-post live plan
inclusive; pause on the operator-gate; resume the role-attach + family
roll-out post-acceptance.

## 5. Next reconcile (v3) triggers

A v3 refresh is warranted when any of these events lands:

- Operator accepts ≥1 of the 5 invitations → re-plan that MC's `01-*` and
  `02-*` and confirm the post-acceptance shape (UPDATE keyed on `keeper_uid`,
  external-marker NOOP for role/node, clean SKIP for any unmanaged tenant
  objects).
- Phase D-post live apply runs cleanly against ≥1 MC → first live
  evidence for `enterprise_user` UPDATE role attach in this lab.
- Cohort-wide post-Phase-F re-plan of the remaining 4 MCs lands → full
  5/5 post-fix evidence parity with the lab's invariants.
- A first in-the-wild L063 auto-retry sighting (INFO log line
  `Retrying login after TOTP rotation race (waited %ds)`) → closes the
  loop on L063 §codify item 2.
- A new resource type lands (e.g. `enterprise_team` for an MSP-admin
  cohort, or a Drive resource type when `FeatureFlag.KEEPER_DRIVE` flips).
- `keeper-drive.v1` flips from `tracking-upstream-keeper-drive` to a
  live-eligible state (Confluence 4918050850 / 4870012930).
- Any one of the `closing-live-evidence-needed` lanes (vault, sharing,
  compliance, SPIFFE) gains its first per-MC live apply.
- A failure mode appears that requires a new diagnose recipe in the
  SCAFFOLD operations cookbook.

## 6. Companion docs

- [`docs/stream-6-reconcile-v1-2026-05-14.md`](./stream-6-reconcile-v1-2026-05-14.md) — v1 (mid-day snapshot, preserved verbatim).
- [`demo/msp-lab/design/DESIGN.md`](../demo/msp-lab/design/DESIGN.md) — full Phase A→E design.
- [`demo/msp-lab/SCAFFOLD.md`](../demo/msp-lab/SCAFFOLD.md) — current state, ops cookbook, drift posture.
- [`demo/msp-lab/evidence/INDEX.md`](../demo/msp-lab/evidence/INDEX.md) — per-file map of every numbered evidence artifact (01-27).
- [`demo/msp-lab/evidence/17-phase-d-apply-summary-2026-05-14.md`](../demo/msp-lab/evidence/17-phase-d-apply-summary-2026-05-14.md) — Phase D apply narrative.
- [`demo/msp-lab/evidence/23-external-marker-summary-2026-05-14.md`](../demo/msp-lab/evidence/23-external-marker-summary-2026-05-14.md) — Option 3.
- [`demo/msp-lab/evidence/25-mc-admin-roles-authoring-summary-2026-05-14.md`](../demo/msp-lab/evidence/25-mc-admin-roles-authoring-summary-2026-05-14.md) — Phase D-post manifest authoring.
- [`demo/msp-lab/evidence/26-phase-f-identity-resolution-summary-2026-05-14.md`](../demo/msp-lab/evidence/26-phase-f-identity-resolution-summary-2026-05-14.md) — Phase F.
- [`demo/msp-lab/evidence/27-ksm-totp-autoretry-summary-2026-05-14.md`](../demo/msp-lab/evidence/27-ksm-totp-autoretry-summary-2026-05-14.md) — L063 source codification.
- [`docs/CAPABILITY_STATUS.md`](../docs/CAPABILITY_STATUS.md) — public release-status contract per family.
- [`docs/KEEPER_MANIFEST_CAPABILITY_MATRIX.md`](../docs/KEEPER_MANIFEST_CAPABILITY_MATRIX.md) — per-family validate / plan / apply matrix.
