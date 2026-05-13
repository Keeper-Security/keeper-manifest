# RR — lab-cleanup master-manifest subagent

**Timestamp (UTC):** 2026-05-15T07:54:16Z
**Subagent:** lab-cleanup master-manifest
**Parent:** Opus orchestrator (msp-lab keeper-manifest staging stream)

---

## HEAD verification

- Parent quoted: `2a03450`
- `git rev-parse HEAD` returned: `2a03450b533303b33c47d90d198e0748389cec7a` ✅
- Branch: `chore/initial-drop`
- `git status`: working tree clean ✅
- Ahead of origin by 188 commits (expected; long-lived staging branch)

## Test baseline

- `python3 -m pytest tests/ -q --ignore=tests/integration` → **3222 passed, 59 skipped, 1 xfailed** in 15.44s ✅
  - Matches parent-quoted baseline exactly.
  - Lock-planner suite included implicitly via this command.

## Credentials present (no live calls made yet)

- `~/.keeper/msp-target-commander-config.json` exists (mode 0600, 253 bytes, last touched 2026-05-10).
- `~/.keeper/ksm-config.json` exists (mode 0600, 561 bytes, last touched 2026-04-29).
- Both gates required by `demo/msp-lab/scripts/with-msp-auth.sh` are satisfied.

## Live-tenant recon plan (read-only)

Will execute via `demo/msp-lab/scripts/with-msp-auth.sh` wrapping pure Commander discovery calls only.

1. `enterprise-info` against MSP root → MSP parent identity + node list.
2. `msp-info` / `mc-list` → managed-company inventory (name, plan, seats, status).
3. For each MC: `_with_mc_context(mc, lambda p: ...)` to enumerate users + KSM apps without writes.
4. KSM-app inventory: traverse the MSP-parent shared-folders / app records that survived prior session cleanups (orphan KSM apps in particular: `D2c_kTXw4ml3e7LFbtkp8Q`, `YHDMNU4vcf2qzMNLjIJ-MA` per `post-patch-blockers.md`).

NO write operations. NO `--allow-delete`. NO apply. STRICT additive posture even at recon.

## Design decisions (taken before authoring)

### File name
- `demo/msp-lab/manifests/00-msp-lab-master.yaml` — placed at the top of the alphabetic ordering so its semantic ("declarative roster of keepers, state-of-truth") is obvious, and it co-locates with the existing `00-msp-environment.yaml` (which becomes superseded once the master is applied). Both share the same `manager` string ("Keeper Manifest Demo MSP Lab") so the diff engine sees them as the same MSP scope, just two views of the same set.
- The existing `00-msp-environment.yaml` and `99-teardown.yaml` are NOT modified (operator pinned them as settled).

### Lock posture
- **Manifest-level `lock: { mode: enforce, unlock: gitops, reason: ... }`** at the top of `00-msp-lab-master.yaml`.
- WHY manifest-level rather than per-MC: the `msp-environment.v1` schema's `managed_company` $def has `additionalProperties: false` and does NOT enumerate `uid_ref`. The lock pre-loader at `keeper_manifest/core/locks.py:extract_lock_intents` only attaches per-resource locks to items carrying a `uid_ref`. Adding `uid_ref` to MC items would require a schema extension — out of scope for this task ("do not touch settled code"). Manifest-level lock falls back as the default for any change without a per-resource override (`_resolve_intent` returns `intents[None]` when no per-resource intent), so it correctly gates EVERY planned UPDATE/DELETE row against this manifest.
- Per-MC granularity will be surfaced as a recommended follow-up in the handoff doc (future schema extension: add optional `uid_ref` to `managed_company` $def + $ref the `lock.v1` fragment).
- `unlock: gitops` per parent's spec → operator flips `lock.mode: off` to authorise apply. This means the one-time stale-MC cleanup needs a 2-commit dance OR a temporary `KEEPER_MANIFEST_UNLOCK=` env var if we paired it with `unlock: env_flag`. Sticking with `gitops` per parent's instructions; documenting the apply ceremony in the handoff doc.

### Delete strategy
- Stale MCs surface by OMISSION from `00-msp-lab-master.yaml`.
- Plan invoked with `--allow-delete` to PROMOTE stale-MC rows from SKIP → DELETE in the plan output (per `keeper_manifest/core/msp_diff.py` line 169: `kind = ChangeKind.DELETE if allow_delete else ChangeKind.SKIP`).
- Plan must NOT call apply. The lock gate is expected to fire on the DELETE rows → `LockedResourceError` → planner refusal. That refusal is the evidence of correctness.
- Operator authorises apply separately with explicit unlock + `--allow-delete`.

### Recon classification framework
- **KEEP (locked)** — `craig-review` (parent-confirmed). Any others recommended after recon evidence.
- **DELETE (stale)** — operator-named: `acme-corp`, `acme-pam`, `acme-policy`, `acme-msp-child`, `acme-agents`, `SDK-Test-MC`, and any `agent-collab-*` (subject to recon evidence).
- **OPERATOR-REVIEW** — `agent-collab-test-source-persistent`, `agent-collab-test-target-persistent` (parent flagged as ambiguous — recommendation will be conservative DELETE absent evidence of active use).

## STOP point

Subagent STOPS after producing the four deliverables (recon report, master manifest, plan evidence, handoff doc) and a single cohesive commit. The destructive apply is deferred to the parent + operator with `--allow-delete` per the documented apply command. Subagent does NOT call `apply` under any circumstance.

## Risk register

| Risk | Mitigation |
| --- | --- |
| Commander session needs device approval (first-run prompt) | Approval already done in prior session per session logs (commit `2a03450` era). If a fresh prompt fires, STOP and surface to parent — do not auto-bypass. |
| MSP `discover_managed_companies` returns drift on read-back (slug normalisation) | Plan will normalise via `_msp_file_plan_slug` and `_msp_plan_slug_from_product_id` — expected behaviour, not an error condition. |
| Lock gate fires on the legitimate cleanup intent | EXPECTED. That refusal is the proof point. Operator unlocks explicitly via `gitops` (flip `lock.mode: off` in master.yaml) before the apply. |
| Orphan KSM apps surface as UPDATE/DELETE on per-MC plans | Out of scope for this manifest — orphans are in the MSP-parent vault space, not under any MC. Surface them in the recon report as a separate follow-up. |
| Manager string mismatch causes MSP planner to treat keepers as `manager_conflict` | The master manifest reuses `manager: "Keeper Manifest Demo MSP Lab"` verbatim from `00-msp-environment.yaml` (the value live-proven against the tenant). |

## Update points — COMPLETED

### 1. Live recon (2026-05-15T07:54:16Z → ~07:56:30Z)

- `discover_managed_companies` → **9 MCs** at MSP root (id range 327071..329236).
- `_with_mc_context(mc_id, ...)` per MC → user + role + team inventory per MC.
- `_ksm_app_rows` at MSP root → 1 KSM application (`qFbtZ-WAjulpoDxhvEcmlw` — bootstrap app, KEEP).
- Per-MC `secrets-manager app list` → 0 KSM apps in every MC.
- One Commander throttle retry on `acme-policy` (1/3 attempts, 60s wait) — benign per Commander semantics.
- All writes off. No `--allow-delete` issued at recon stage. No apply.
- Full evidence persisted to `.internal/orchestration/evidence/lab-cleanup-recon-full-20260515T075416Z.json` (cleaned of Commander spinner-output prefix) and `.internal/orchestration/evidence/lab-cleanup-recon-msp-mcs-20260515T075416Z.json`.

Classification (1 KEEPER + 8 DELETE):

- KEEP: `craig-review`
- DELETE: `acme-agents`, `acme-corp`, `acme-msp-child`, `acme-pam`, `acme-policy`, `agent-collab-test-source-persistent`, `agent-collab-test-target-persistent`, `SDK-Test-MC`

### 2. Master manifest authored + validated

- Path: `demo/msp-lab/manifests/00-msp-lab-master.yaml`
- `python3 -m keeper_manifest.cli.main validate demo/msp-lab/manifests/00-msp-lab-master.yaml` → `ok: msp-environment.v1 (1 managed_companies)` ✅
- Manifest mirrors live shape exactly for `craig-review` (verified against `discover_managed_companies` row at 07:54:16Z) — produces NOOP, not UPDATE.

### 3. Plans computed (TWO captures)

**Enforce-mode plan (the dogfood proof point):**
- `demo/msp-lab/scripts/with-msp-auth.sh python3 -m keeper_manifest.cli.main --provider commander plan demo/msp-lab/manifests/00-msp-lab-master.yaml --allow-delete --json`
- Exit code: **5** (`EXIT_CAPABILITY` — lock gate refused) ✅
- Stdout (JSON): empty (gate fires before plan-render)
- Stderr: 8 DELETE rows enumerated with uid_ref + unlock + reason
- Evidence: `.internal/orchestration/evidence/lab-cleanup-plan-20260515T075416Z.json` + `.stderr`

**Warn-only plan (operator-review evidence):**
- `KEEPER_MANIFEST_LOCK_PLAN_WARN_ONLY=1 demo/msp-lab/scripts/with-msp-auth.sh python3 -m keeper_manifest.cli.main --provider commander plan demo/msp-lab/manifests/00-msp-lab-master.yaml --allow-delete --json`
- Exit code: **2** (`EXIT_CHANGES` — plan has deltas, expected)
- Plan summary: `{"create":0,"update":0,"delete":8,"conflict":0,"noop":1}` ✅
- Evidence: `.internal/orchestration/evidence/lab-cleanup-plan-warn-only-20260515T075416Z.json` + `.stderr`

### 4. Lock-feature integration verified

- `python3 -m pytest tests/test_lock_planner_gate.py -q` → **16 passed in 0.55s** ✅
- Manifest-level lock fires for all 8 stale-MC DELETEs.
- `craig-review` NOOP not gated (only UPDATE/DELETE trip the gate).

### Final state confirmation (just before STOP)

- HEAD remains `2a03450` (no commits made yet — pending after deliverables ready).
- All four deliverables present (recon, master manifest, plan evidence, handoff doc).
- No live writes were performed. No `apply` was invoked.
- Subagent STOPS here. Operator authorises the apply per the handoff doc.
