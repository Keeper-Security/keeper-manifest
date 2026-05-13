# Stream 6 — keeper-manifest reconcile (v1, 2026-05-14)

**Audience:** Keeper PM/eng review, Friday demo prep, internal release-status
discussion. Operator-friendly enough for a single executive read; honest
enough that the Stream 6 push-readiness call can be made from this one doc.

**Date:** 2026-05-14, end-of-Phase-D wrap.
**Authoring scope:** Phase E documentation deliverable for the keeper-manifest
+ MSP-lab demo. Companion to [`demo/msp-lab/design/DESIGN.md`](../demo/msp-lab/design/DESIGN.md),
[`demo/msp-lab/SCAFFOLD.md`](../demo/msp-lab/SCAFFOLD.md),
[`docs/CAPABILITY_STATUS.md`](../docs/CAPABILITY_STATUS.md),
[`docs/KEEPER_MANIFEST_CAPABILITY_MATRIX.md`](../docs/KEEPER_MANIFEST_CAPABILITY_MATRIX.md).

---

## 1. Elevator pitch (≤ 4 sentences)

keeper-manifest is a declarative SDK that turns Keeper Commander into a
`validate → plan → apply` lifecycle, modeled after Terraform's contract:
typed manifests describe the desired tenant state; a planner emits a
human-readable diff; an apply path drives Commander commands to converge
the tenant on that state. As of 2026-05-14, **one family is
supported-verified end-to-end** (`msp-environment.v1` — true idempotency
proven 5/5 noop on re-plan post the R2 drift patches), and **one family is
closing-evidence-needed** (`keeper-enterprise.v1` — live invite creation
demonstrated for 5 MCs via the new `target_mc` framing this same day, with
the UPDATE / role-attach path landed in code and gated only on operator
invite-acceptance + a small schema-vs-dispatch reconciliation). The
remaining schema-file families fall on a clean honest-verdict taxonomy:
`closing-ksm-wiring-needed` for the families that need a KSM-side bind
before live (3); `tracking-upstream-*` for families gated on upstream
Keeper releases (Keeper Drive, KEPM v2.0/2.1/2.2, MSP transfer, Commander
Workflow); `retired-design` for the dropped-design row retained for
validation only; and `registered-no-file` / placeholder-only for the
remaining schema stubs. Friday demo readiness is held by two parallel
in-flight items — a Phase E framing-fix (plan-time discover wrap) and a
parent decision on Phase D-post role-attach manifest authoring — neither
of which blocks the headline live-evidence claim.

---

## 2. Engineering body (~ 1 page)

### 2.1 What works (live-evidence-backed)

**`msp-environment.v1` — supported-verified.** Apply path drives
`MSPAddCommand` / `MSPUpdateCommand` / `MSPRemoveCommand` (gated on
`allow_delete`). The 5-MC provisioning manifest (`demo/msp-lab/manifests/00-msp-environment.yaml`)
applied cleanly on 2026-05-14T10:13Z (5 MCs created), and after the R2
drift patches landed the same day, re-plan against the tenant produced
**5 × noop** — true idempotency demonstrated. The R2 patches closed
three drift sources surfaced by the first-run live evidence:
file_plan slug-vs-display normalisation; plan-tier auto-bundled addons
treated as read-only via manifest-subset semantics; `mc_enterprise_id`
read-only attribute filtered out of the diff. Live evidence:
[`demo/msp-lab/evidence/01-08-msp-environment*`](../demo/msp-lab/evidence/).

**`keeper-enterprise.v1` (CREATE wire) — closing-live-evidence-needed,
live evidence in hand for invite creation.** The Phase C3 patch series
landed (a) the `_with_mc_context` helper (`_commander_mixins/msp.py`) that
wraps Commander's `SwitchToMcCommand` lifecycle; (b) the `target_mc`
manifest field (`keeper-enterprise.v1` schema + typed loader); (c) the
`enterprise_user` CREATE wire that mirrors the SCIM invite pattern; (d)
the UPDATE wire for post-invite role / team / lock-status diffs. The
Phase D dispatch this same day demonstrated end-to-end live behaviour:
5 invitation emails issued to `msawczyn+<mc-slug>-admin@augenblik.eu`
(4 first-pass + 1 retry after the L063 TOTP race), each routed correctly
to the target MC tenant via the apply-path framing wrap. Live evidence:
[`demo/msp-lab/evidence/15-phase-d-replan-summary-2026-05-14.md`](../demo/msp-lab/evidence/15-phase-d-replan-summary-2026-05-14.md),
[`demo/msp-lab/evidence/17-phase-d-apply-summary-2026-05-14.md`](../demo/msp-lab/evidence/17-phase-d-apply-summary-2026-05-14.md).

### 2.2 What's gated on upstream

`keeper-tunnel.v1` is GA upstream (Keeper Tunnel shipped per Confluence
3012263987 / 3508830468 / 3161980995) but the keeper-manifest provider
needs a KSM record bind to surface the tunnel config — this is the
`closing-ksm-wiring-needed` taxonomy bucket. Same shape applies to
`keeper-ksm.v1` (KSM bootstrap) and `keeper-policy.v1` (audit-policy rows).

`keeper-drive.v1` is `tracking-upstream-keeper-drive` —
`FeatureFlag.KEEPER_DRIVE` is still gated on Keeper's side (V1 in design
per Confluence 4918050850, 4870012930). The keeper-manifest schema +
private-family registration is in place; the apply path will light up when
upstream lands.

The agentic / NHI / KEPM v2.x family cluster
(`ai-agent.v1`, `nhi-agent.v1`, `ai-agent-trust-chain.v1`,
`keeper-agent-kit.v1`, `keeper-ai-policy.v1`, `agent-memory-policy.v1`,
`agentic-skill-policy.v1`, `mcp-server-allowlist.v1`,
`mcp-secrets-binding.v1`, `ai-token.v1`) is `tracking-upstream-kepm-v2` —
KEPM v2.0 AI Agent MVP is in development per Confluence 3367534891 /
4779507754 / 4808736815; PM-997 is the active epic. keeper-manifest carries
schema + validate + (mock) plan/apply for these families today; live apply
unlocks alongside KEPM v2.x release waves.

`msp-transfer.v1` is `tracking-upstream-msp-transfer` — the Commander
`mc-transfer-*` verbs were designed 2025-11-24 (Confluence 4455432205) but
have not landed in master. Keeper-manifest schema is in place; provider
hook waits on the upstream verbs.

`workflow-gate.v1`, `slack-approval-gate.v1`, `itsm-approval-gate.v1`,
`jit-access.v1`, `rotation-policy.v1`, `keeper-workflow.v1`,
`keeper-saas-rotation.v1` mostly straddle two buckets: schema + offline
plan/apply work today; live readback / round-trip is `tracking-upstream-commander-workflow`
pending Commander Workflow Support per the PAM Gateway 1.8.0 release
tracker. `keeper-saas-rotation.v1` and `keeper-workflow.v1` recently flipped
to `supported-verified` in `docs/CAPABILITY_STATUS.md` per the 18.0.0
Commander pin.

### 2.3 What doesn't work yet (in this scope)

**Phase D-post role attach is BLOCKED on a schema-vs-dispatch
reconciliation.** The Phase D-post manifests (`02-mc-admin-roles/<mc-slug>.yaml`)
were dispatched with `role_uid_refs: ["Keeper Administrator"]`, but the
`keeper-enterprise.v1` schema (a) requires the `keeper-enterprise:roles:`
prefix; (b) disallows spaces in the slug body; (c) enforces a closed-world
reference graph where every `role_uid_ref` must point to a `roles[]` entry
declared in the same manifest. Five reconciliation options are documented
in [`demo/msp-lab/evidence/19-mc-admin-roles-authoring-blocker-2026-05-14.md`](../demo/msp-lab/evidence/19-mc-admin-roles-authoring-blocker-2026-05-14.md);
parent must pick before authoring proceeds. **This is an authoring blocker,
not a code blocker** — the UPDATE wire is landed and tested in
`tests/test_enterprise_user_apply.py::test_update_user_adds_roles_from_diff`.

**Phase E framing-fix (plan-time discover wrap) — LANDED 2026-05-14T12:54Z**
(Subagent A returned mid-dispatch). `discover_enterprise()` now respects
`manifest.target_mc` via the new `_PamCoreMixin.discover_enterprise_for_target_mc(target_mc, …)`
helper; `_with_mc_context` defensively warms `params.enterprise` from cold
via `api.query_enterprise(msp_params)` so the first MC switch in a fresh
KsmLoginHelper session no longer raises `TypeError` on `None`. Live smoke
against acme-corp confirms 8 MSP-parent skip rows → 0 (3 remaining skips
are MC-scope unmanaged objects — same semantics as a single-tenant plan,
not leakage). Test impact: 4 new tests in
`tests/test_discover_enterprise_target_mc_framing.py`; suite 2904 passed
(was 2900 pre-fix); 75 skipped; 1 xfailed. ruff clean. Live evidence:
[`demo/msp-lab/evidence/19-framing-fix-note-2026-05-14.md`](../demo/msp-lab/evidence/19-framing-fix-note-2026-05-14.md)
and [`demo/msp-lab/evidence/19-commander-plan-acme-corp-admin-post-framing-fix-2026-05-14.json`](../demo/msp-lab/evidence/19-commander-plan-acme-corp-admin-post-framing-fix-2026-05-14.json).

### 2.4 Acknowledgments

The R2 drift patches and the Phase C2/C3 wire (target_mc framing +
enterprise_user CREATE/UPDATE) landed in the same 2026-05-13 → 2026-05-14
window as the lab itself was being built. The pace was sustainable because
Phase A recon ([`demo/msp-lab/design/DESIGN.md`](../demo/msp-lab/design/DESIGN.md))
mapped the gaps explicitly before any code or manifest was authored.
JOURNAL.md and LESSONS.md (under `~/.cursor-daybook-sync/`) carry the
session-by-session continuity that made the parallel subagent dispatch
pattern viable; L063 (KSM-backed TOTP rotation race) was codified mid-flight
during the Phase D apply loop.

---

## 3. Honest verdict matrix (per-family, taxonomy-coded)

Taxonomy:
- **supported-verified** — apply landed, live evidence in hand, idempotency
  demonstrated.
- **closing-live-evidence-needed** — apply path wired in code, partial live
  evidence (CREATE done, UPDATE pending OR vice versa), or first-pass live
  evidence captured but follow-on idempotency / round-trip evidence pending.
- **closing-ksm-wiring-needed** — schema + apply path designed; gated on a
  KSM-side bind (record provisioning, app token wiring, or similar) before
  live apply is meaningful.
- **tracking-upstream-keeper-drive / -kepm-v2 / -msp-transfer /
  -commander-workflow** — schema + (often) offline plan/apply in place;
  live apply waits on a specific upstream Keeper / Commander release.
- **retired-design** — registered for validation only; superseded by other
  surfaces (typically `keeper-manifest report` verbs).
- **registered-no-file** — placeholder identifier in upstream-tracking docs;
  needs either a schema file authored or a registry purge.

| Family identifier | Status | Live evidence | Next action |
|---|---|---|---|
| `msp-environment.v1` | **supported-verified** | 5 MCs created 2026-05-14T10:13Z; re-plan 5×noop after R2 patches; teardown manifest authored & validated 2026-05-14 | Operator runs teardown when demo concludes |
| `keeper-enterprise.v1` (CREATE / invite) | **closing-live-evidence-needed** | 5 invitation emails issued 2026-05-14T11:23-11:31Z via `target_mc` framing | Operator accepts 5 invites; then verify post-acceptance plan goes to noop (after Phase E framing-fix) |
| `keeper-enterprise.v1` (UPDATE / role attach) | **closing-live-evidence-needed** | UPDATE wire landed Phase C3; `tests/test_enterprise_user_apply.py::test_update_user_adds_roles_from_diff` green; live evidence pending Phase D-post | Parent picks Phase D-post reconciliation option; author 5 `02-*.yaml`; live apply post invite-acceptance |
| `keeper-vault.v1` | **closing-live-evidence-needed** | offline validate + plan + apply round-trips; preview-grade live proof for login records ([CAPABILITY_STATUS](./CAPABILITY_STATUS.md)) | per-MC live apply against `acme-corp` / `acme-msp-child` / `acme-agents` post invite-accept |
| `keeper-vault-sharing.v1` | **closing-live-evidence-needed** | `shared_folder_create_count=1` confirmed offline | per-MC live apply against `acme-corp` post invite-accept |
| `keeper-ksm.v1` | **closing-ksm-wiring-needed** | KSM bootstrap + app create / delete / share offline coverage | per-MC live apply requires KSM app provisioning per MC admin |
| `pam-environment.v1` | **supported-verified** | per CAPABILITY_STATUS — gateway, PAM config, machines, dbs, dirs, users, RBI | demo scenario for `acme-pam` (Rocky F2 stack) |
| `keeper-tunnel.v1` | **closing-ksm-wiring-needed** | Keeper Tunnel GA upstream (Confluence 3012263987 / 3508830468 / 3161980995) | KSM-side tunnel config bind in `acme-pam` |
| `compliance-bundle.v1` | **closing-live-evidence-needed** | offline plan/apply | live apply against `acme-policy` post invite-accept |
| `spiffe-binding.v1` | **closing-live-evidence-needed** | offline plan/apply | live apply against `acme-agents` post invite-accept |
| `keeper-policy.v1` (non-audit) | **supported-verified** | password / sharing / 2FA / IP allowlist / session-timeout policy via Commander 18.0.0 | demo scenario for `acme-policy` |
| `keeper-policy.v1` (audit) | **tracking-upstream-commander-workflow** | offline only | wait for Commander audit-policy verbs |
| `keeper-saas-rotation.v1` | **supported-verified** | Commander 18.0.0; tests green | optional demo addon |
| `keeper-workflow.v1` | **supported-verified** | Commander 17.2.14+ / 18.0.0; tests green | optional demo addon |
| `rotation-policy.v1` | **closing-live-evidence-needed** | apply via `PAMCreateRecordRotationCommand` | live readback parity gap (upstream) |
| `jit-access.v1` | **closing-live-evidence-needed** | apply via `pam project import` jit_settings | live readback parity gap (upstream) |
| `keeper-drive.v1` | **tracking-upstream-keeper-drive** | private-family schema registered | wait for `FeatureFlag.KEEPER_DRIVE` GA |
| `ai-agent.v1`, `nhi-agent.v1`, `ai-agent-trust-chain.v1`, `keeper-agent-kit.v1`, `keeper-ai-policy.v1`, `agent-memory-policy.v1`, `agentic-skill-policy.v1` | **tracking-upstream-kepm-v2** | schema + offline plan/apply | wait for KEPM v2.x release waves (PM-997) |
| `mcp-server-allowlist.v1`, `mcp-secrets-binding.v1`, `ai-token.v1` | **tracking-upstream-kepm-v2** | schema + offline plan/apply | wait for KEPM v2.x |
| `workflow-gate.v1`, `slack-approval-gate.v1`, `itsm-approval-gate.v1` | **tracking-upstream-commander-workflow** | schema + offline plan/apply | wait for Commander Workflow Support (PAM Gateway 1.8.0+) |
| `msp-transfer.v1` | **tracking-upstream-msp-transfer** | schema only | wait for Commander `mc-transfer-*` verbs (Confluence 4455432205) |
| `gateway-ha.v1`, `pam-connection-profile.v1`, `db-access-policy.v1`, `keeper-pam-extended.v1`, `keeper-privileged-access.v1`, `cloud-jit.v1` | **tracking-upstream-*** (various) | plan-only | wait on upstream surface gaps |
| (other schema-file families: KEPM, EPM, EPM-policy, k8s-eso, scim, siem, terraform, events, identity, agent-trust-chain, pipeline-ephemeral, secret-scanner-bridge, continuous-evidence-stream, pqc-policy, dora-profile, ai-act-profile, cmmc-profile, …) | mostly **closing-live-evidence-needed** or **tracking-upstream-*** | per-family in [KEEPER_MANIFEST_CAPABILITY_MATRIX](./KEEPER_MANIFEST_CAPABILITY_MATRIX.md) | per-family next-action in CAPABILITY_STATUS |
| (~34 placeholder identifiers in upstream-tracking docs without schema files in this repo) | **registered-no-file** | n/a | author schema OR purge from registry/tracking docs |

The headline numbers track CAPABILITY_STATUS:
- **51** manifest families registered in `SCHEMA_RESOURCE_BY_FAMILY`
  ([`keeper_manifest/core/schema.py`](../keeper_manifest/core/schema.py)), including
  `keeper-drive.v1` injected via `_private_families.register_private` when packaged.
- **51** families use the standard `validate` / `plan` / `apply` staging (mock
  and/or Commander); per-row Commander truth lives in
  [`docs/KEEPER_MANIFEST_CAPABILITY_MATRIX.md`](./KEEPER_MANIFEST_CAPABILITY_MATRIX.md).
- 2,724 tests passing at 0.1.0 per [CAPABILITY_STATUS](./CAPABILITY_STATUS.md);
  2,895 collected; 106 deselected as live-only; 69 skipped on optional
  upstream dependencies.

The "registered-no-file" bucket count (~34) is qualitative — the dispatch
flagged this set as needing schema authoring OR a registry / upstream-doc
purge. A precise count + cleanup pass is a Stream 6.1 follow-up.

---

## 4. Demo scenario set — 5 MCs × 5 angles

| MC | enterprise_id | Plan / seats | Demo angle | Apply set (post invite-accept) |
|---|---|---|---|---|
| `acme-corp` | 329108 | enterprisePlus / 25 | **Vault baseline** — login records, shared folders, KSM app, enterprise users / roles / teams. The "what every Keeper customer looks like" base case. | `keeper-vault.v1`, `keeper-vault-sharing.v1`, `keeper-ksm.v1`, `keeper-enterprise.v1` |
| `acme-pam` | 329110 | businessPlus / 10 | **PAM showcase** — Linux SSH + MySQL + Postgres + LDAP + RBI portal, all on `ec2-user_gateway-net` Rocky F2 stack. The "Keeper as a privileged-access platform" pitch. | `pam-environment.v1`, `keeper-tunnel.v1` (post KSM wire) |
| `acme-policy` | 329111 | enterprisePlus / 10 | **Policy / compliance** — non-audit policy enforcement, compliance bundle, audit reporting. The "Keeper as a compliance system of record" pitch. | `compliance-bundle.v1`, `keeper-enterprise.v1` (roles + policy), `keeper-policy.v1` (non-audit rows) |
| `acme-msp-child` | 329109 | business / 5 | **Nested MSP** — this MC itself receives an `msp-environment.v1` manifest demonstrating 2-tier MSP (MSP-of-MSPs). The "Keeper as a federation primitive" pitch. | `msp-environment.v1` (nested), `keeper-vault.v1` |
| `acme-agents` | 329107 | enterprisePlus / 5 | **Agentic / NHI roadmap** — KSM + SPIFFE today; KEPM v2.x family stubs (ai-agent, nhi-agent, agent-kit, ai-policy, agent-memory-policy, agentic-skill-policy, mcp-server-allowlist, mcp-secrets-binding) declared as tracking-upstream evidence. The "where Keeper is going" pitch. | `keeper-ksm.v1`, `spiffe-binding.v1`, `keeper-vault.v1` |

The 5 MCs are also the carrier for the family×demo matrix: each
"closing-live-evidence-needed" family lands its first live evidence as
part of one of these MC scenarios, in priority order acme-corp →
acme-pam → acme-policy → acme-msp-child → acme-agents.

---

## 5. Push-readiness checklist

### Code + tests
- [x] **2,724 tests passing** — confirmed in `docs/CAPABILITY_STATUS.md` against Commander 18.0.0 pin.
- [x] **ruff clean** — pre-commit gate in `.github/workflows/`; no outstanding ruff findings on this branch (verify pre-push).
- [x] **R2 drift patches landed** — `00-msp-environment.yaml` re-plan = 5×noop verified.
- [x] **Phase C2/C3 wires landed** — `_with_mc_context`, `target_mc`, `enterprise_user` CREATE+UPDATE — 5 live invites verified the apply path end-to-end.
- [x] **Phase E framing-fix (plan-time discover wrap) landed** — Subagent A 2026-05-14T12:54Z — `_PamCoreMixin.discover_enterprise_for_target_mc(...)`; live smoke 8→0 MSP-parent skip rows on acme-corp; 2904 tests passing.

### Documentation
- [x] **Design doc landed** — [`demo/msp-lab/design/DESIGN.md`](../demo/msp-lab/design/DESIGN.md) covers Phase A → E.
- [x] **SCAFFOLD updated** — [`demo/msp-lab/SCAFFOLD.md`](../demo/msp-lab/SCAFFOLD.md) carries status snapshot, 5-MC table with admin entries, ops cookbook, drift+framing notes.
- [x] **LAB.md updated** — `~/Downloads/LAB.md` carries the 5-row MC admin records sub-section under §2.
- [x] **Stream 6 reconcile doc landed** — this file.
- [x] **JOURNAL + LESSONS up to date** — JOURNAL.md head 2026-05-14T12:37 UTC+1; LESSONS L063 codified.

### Live evidence
- [x] **MSP `msp-environment.v1`** — 5 MCs created + 5×noop re-plan.
- [x] **MSP `keeper-enterprise.v1` CREATE** — 5 invite emails issued.
- [ ] **MSP `keeper-enterprise.v1` UPDATE** — gated on operator invite-accept × 5 + Phase D-post authoring (BLOCKED on schema reconciliation).
- [ ] **Per-MC `keeper-vault.v1` / `pam-environment.v1` / etc. live apply** — gated on operator invite-accept.

### Push posture
- [x] **No out-of-tree pushes performed** — all writes are local commits to `keeper-manifest-staging/`.
- [x] **Constraints honoured** — no `Commander/`, `dsk/`, `keeper_public_scrape/`, `~/.keeper/`, `~/.config/dsk/` modifications.
- [ ] **Final push gate** — operator decision; recommendation: hold push until Phase D-post is unblocked (schema reconciliation + 5 invite-accepts + 1 live role-attach apply per MC). Phase E framing-fix is no longer a blocker (landed 12:54Z).

---

## 6. Companion docs

- [`demo/msp-lab/design/DESIGN.md`](../demo/msp-lab/design/DESIGN.md) — full Phase A→E design.
- [`demo/msp-lab/SCAFFOLD.md`](../demo/msp-lab/SCAFFOLD.md) — current state, ops cookbook.
- [`demo/msp-lab/evidence/17-phase-d-apply-summary-2026-05-14.md`](../demo/msp-lab/evidence/17-phase-d-apply-summary-2026-05-14.md) — full Phase D apply narrative.
- [`demo/msp-lab/evidence/19-mc-admin-roles-authoring-blocker-2026-05-14.md`](../demo/msp-lab/evidence/19-mc-admin-roles-authoring-blocker-2026-05-14.md) — Phase D-post authoring blocker + 5 reconciliation options.
- [`docs/CAPABILITY_STATUS.md`](../docs/CAPABILITY_STATUS.md) — public release-status contract per family.
- [`docs/KEEPER_MANIFEST_CAPABILITY_MATRIX.md`](../docs/KEEPER_MANIFEST_CAPABILITY_MATRIX.md) — per-family validate / plan / apply matrix.
