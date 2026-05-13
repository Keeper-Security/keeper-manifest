# Lab cleanup — read-only recon report

**Subagent:** `lab-cleanup master-manifest`
**Captured at (UTC):** 2026-05-15T07:54:16Z
**Tenant:** `msplab` (MSP parent: `msawczyn+msplab@acme-demo.com`)
**Auth:** `~/.keeper/msp-target-commander-config.json` (Successfully authenticated with Master Password)
**HEAD:** `2a03450b533303b33c47d90d198e0748389cec7a`

All Commander calls below were **read-only** — `discover_managed_companies`, `discover_enterprise` (via `_with_mc_context` per MC), and `_ksm_app_rows`. No `--allow-delete`, no apply, no writes. Raw evidence persisted to:

- `.internal/orchestration/evidence/lab-cleanup-recon-msp-mcs-20260515T075416Z.json` (MSP MC inventory)
- `.internal/orchestration/evidence/lab-cleanup-recon-full-20260515T075416Z.json` (per-MC users + KSM apps + MSP-parent KSM apps)
- `.internal/orchestration/evidence/lab-cleanup-recon-full-20260515T075416Z.stderr` (recon driver log; one Commander throttle retry on acme-policy is benign)

---

## 1. MSP-parent inventory

### Managed companies (9 total)

| # | Name | mc_enterprise_id | Plan | Seats | File plan | Live users | Live KSM apps | Classification |
| - | ---- | ---------------- | ---- | ----- | --------- | ---------- | ------------- | -------------- |
| 1 | `acme-agents` | 329107 | enterprisePlus | 5 | STORAGE_1TB | 1 | 0 | **DELETE** (operator-named stale) |
| 2 | `acme-corp` | 329108 | enterprisePlus | 25 | STORAGE_1TB | 2 | 0 | **DELETE** (operator-named stale) |
| 3 | `acme-msp-child` | 329109 | business | 5 | STORAGE_100GB | 1 | 0 | **DELETE** (operator-named stale) |
| 4 | `acme-pam` | 329110 | businessPlus | 10 | STORAGE_1TB | 2 | 0 | **DELETE** (operator-named stale) |
| 5 | `acme-policy` | 329111 | enterprisePlus | 10 | STORAGE_1TB | 1 | 0 | **DELETE** (operator-named stale) |
| 6 | `agent-collab-test-source-persistent` | 328526 | business | 10 | STORAGE_100GB | 0 | 0 | **DELETE** (matches `agent-collab-*` pattern; 0 active users) |
| 7 | `agent-collab-test-target-persistent` | 328527 | business | 10 | STORAGE_100GB | 10 | 0 | **DELETE** with **OPERATOR-REVIEW** caveat (matches `agent-collab-*` pattern but carries 10 `randomuser-fleet-*` test accounts — see §3.2) |
| 8 | `craig-review` | 329236 | businessPlus | 25 | STORAGE_1TB | 1 | 0 | **KEEP** — locked; customer-shown MC |
| 9 | `SDK-Test-MC` | 327071 | business | 5 | STORAGE_100GB | 1 | 0 | **DELETE** (operator-flagged stale) |

### MSP-parent KSM applications (1 row)

| # | UID | Title | Classification |
| - | --- | ----- | -------------- |
| 1 | `qFbtZ-WAjulpoDxhvEcmlw` | `msp-target-admin-bootstrap.v1 Application` | **KEEP** — operational bootstrap app used by `msp-target-admin-bootstrap.v1` workflow |

**Orphan KSM apps from prior session?** None at the MSP root. The two UIDs flagged in `.internal/craig-review/evidence/post-patch-blockers.md` (`D2c_kTXw4ml3e7LFbtkp8Q`, `YHDMNU4vcf2qzMNLjIJ-MA`) are **NOT** in the live MSP-parent KSM list — already cleaned up in commit `642b8d3` ("Craig-review live-apply capstone + orphan KSM cleanup"). No further action required.

---

## 2. Per-MC details

Per-MC user enumeration ran via `_with_mc_context(mc_enterprise_id, …)` (the MSP-admin → MC impersonation helper at `keeper_manifest/providers/_commander_mixins/transport.py`). KSM app enumeration ran the same wrapper around `secrets-manager app list --format json`. The per-MC user `node_path` field is omitted from the table below because the JSON output captures the full enterprise tree per MC.

### 2.1 `acme-agents` (id 329107) — DELETE candidate

- Users (1): `msawczyn+acme-agents-labadmin@augenblik.eu` (active)
- KSM apps: none
- Notes: Lab-only MC admin. No customer-facing presence. Operator-named stale.

### 2.2 `acme-corp` (id 329108) — DELETE candidate

- Users (2):
  - `msawczyn+acme-corp-labadmin@augenblik.eu` (active)
  - `msawczyn+labg4corp01@augenblik.eu` (active)
- KSM apps: none
- Notes: Operator-named stale.

### 2.3 `acme-msp-child` (id 329109) — DELETE candidate

- Users (1): `msawczyn+acme-msp-child-labadmin@augenblik.eu` (active)
- KSM apps: none
- Notes: Was the nested-MSP scenario MC. Operator-named stale.

### 2.4 `acme-pam` (id 329110) — DELETE candidate

- Users (2):
  - `msawczyn+acme-pam-labadmin@augenblik.eu` (active)
  - `msawczyn+labg4pam01@augenblik.eu` (active)
- KSM apps: none
- Notes: Operator-named stale.

### 2.5 `acme-policy` (id 329111) — DELETE candidate

- Users (1): `msawczyn+acme-policy-labadmin@augenblik.eu` (active)
- KSM apps: none
- Notes: Operator-named stale.

### 2.6 `agent-collab-test-source-persistent` (id 328526) — DELETE candidate (low risk)

- Users (0): none
- KSM apps: none
- Notes: Parent flagged as ambiguous, but the MC has zero active users and zero KSM apps. Matches the `agent-collab-*` pattern in the stale-candidate list. **Recommendation: DELETE.**

### 2.7 `agent-collab-test-target-persistent` (id 328527) — DELETE candidate (operator-review caveat)

- Users (10):
  - `randomuser-fleet-002-07464c4a@augenblik.eu` (active)
  - `randomuser-fleet-004-76e4cacf@augenblik.eu` (active)
  - `randomuser-fleet-005-9a9f0c54@augenblik.eu` (active)
  - `randomuser-fleet-005-b9b5ef93@augenblik.eu` (active)
  - `randomuser-fleet-006-100fb345@augenblik.eu` (active)
  - `randomuser-fleet-007-4384760f@augenblik.eu` (active)
  - `randomuser-fleet-007-c5875c6b@augenblik.eu` (active)
  - `randomuser-fleet-008-b62e8360@augenblik.eu` (active)
  - `randomuser-fleet-009-4de610eb@augenblik.eu` (active)
  - `randomuser-fleet-009-6f11987c@augenblik.eu` (active)
- KSM apps: none
- Notes: Carries a fleet of 10 `randomuser-fleet-*` test accounts that look like they were generated by an agent-collab cross-MC sharing test. Pattern strongly suggests synthetic data. Matches the `agent-collab-*` operator-named stale pattern. **Recommendation: DELETE** with explicit operator confirmation that no in-flight test session depends on these accounts. Worst-case impact of a wrong DELETE: 10 synthetic test accounts plus the MC envelope are lost — none have customer data.

### 2.8 `craig-review` (id 329236) — KEEPER (locked)

- Users (1): `demoview@augenblik.eu` (active)
- KSM apps: none (KSM applications declared under `.internal/craig-review/manifests/` have not yet been applied — separate stream, not in scope for this cleanup)
- Notes: Customer-facing review MC. Locked in the master manifest. Demo wiring documented at `.internal/craig-review/README.md`.

### 2.9 `SDK-Test-MC` (id 327071) — DELETE candidate

- Users (1): `msawczyn+msptest@augenblik.eu` (active)
- KSM apps: none
- Notes: Operator-flagged stale-deletable. Pre-existing tenant MC older than the demo lab.

---

## 3. Classification rationale + edge cases

### 3.1 Operator-named stale roster (reconciled)

All five `acme-*` MCs (`acme-agents`, `acme-corp`, `acme-msp-child`, `acme-pam`, `acme-policy`) match the operator-named stale list and each contains only lab-admin / lab-only user accounts (`msawczyn+…labadmin@augenblik.eu` plus the optional `labg4…@augenblik.eu` pair on `acme-corp` and `acme-pam`). No customer presence. Safe to DELETE.

`SDK-Test-MC` matches the operator-named stale list. Carries a single `msawczyn+msptest@augenblik.eu` admin. Safe to DELETE.

### 3.2 `agent-collab-*` pattern (parent-flagged ambiguous)

Parent prompt said: "confirm whether `agent-collab-test-source-persistent` and `agent-collab-test-target-persistent` are still in use or are abandoned scaffolding."

Evidence:

- `agent-collab-test-source-persistent` has **zero users**. It is an empty MC envelope. Almost certainly abandoned scaffolding.
- `agent-collab-test-target-persistent` has **10 `randomuser-fleet-*` test accounts** — same naming convention used by lab-generated synthetic users elsewhere in the demo. No `demoview@`, no `craig@`, no `msawczyn+craig` style accounts.

Both fit the `agent-collab-*` pattern operator named as stale. **Recommendation: DELETE both**, with explicit operator sign-off on the `target-persistent` case (because of the 10 users — the worst case is irreversibly losing synthetic test fleet data, which is recreatable).

### 3.3 KSM applications

- Each MC carries **zero** KSM applications. The downstream KSM manifests under `.internal/craig-review/manifests/03-keeper-ksm.yaml`, `.internal/craig-review/manifests/06-ai-token-broker.yaml`, etc., have not been applied to `craig-review` yet.
- The only KSM application visible from the MSP-parent context is the `msp-target-admin-bootstrap.v1 Application` (`qFbtZ-WAjulpoDxhvEcmlw`), which is the operational bootstrap app used by `msp-target-admin-bootstrap.v1` manifests. **Keep.**

### 3.4 Pre-existing MCs from `99-teardown.yaml` header

The teardown header lists `SDK-Test-MC`, `agent-collab-test-source-persistent`, `agent-collab-test-target-persistent` as "the 3 pre-existing tenant MCs … remain unmanaged-skip because they are not enumerated in this manifest." That statement was true for the `99-teardown.yaml` semantics (empty list → SKIP without `--allow-delete`). With the **new** master-manifest workflow and the operator's explicit intent to delete these three, they are now reclassified as DELETE candidates.

---

## 4. Operator decisions captured in the master manifest

| MC | Decision | Lock posture in `00-msp-lab-master.yaml` |
| -- | -------- | ---------------------------------------- |
| `craig-review` | KEEP | Inherits manifest-level `lock: enforce, unlock: gitops` (no per-resource override; per-MC locks would require a `uid_ref` schema extension — see handoff doc) |
| Everything else | DELETE by OMISSION | Not declared; the diff engine produces a DELETE row when planned with `--allow-delete` |

The manifest-level lock applies to ALL planned UPDATE/DELETE changes (per `_resolve_intent` fallback to `intents[None]`). The eight DELETE rows for stale MCs trip the lock gate at plan time → operator must explicitly unlock to authorise the apply.

---

## 5. Plan evidence

Two plan captures are persisted as evidence:

### 5.1 Enforce-mode plan (the dogfooded refusal)

- Command:
  ```
  demo/msp-lab/scripts/with-msp-auth.sh python3 -m keeper_manifest.cli.main \
      --provider commander plan \
      demo/msp-lab/manifests/00-msp-lab-master.yaml \
      --allow-delete --json
  ```
- Exit code: **5** (`EXIT_CAPABILITY`)
- Stdout (JSON): empty (gate fires before plan-render)
- Stderr: `.internal/orchestration/evidence/lab-cleanup-plan-20260515T075416Z.stderr` — `LockedResourceError` with all 8 DELETE rows enumerated
- Stdout file (empty): `.internal/orchestration/evidence/lab-cleanup-plan-20260515T075416Z.json`

This proves the lock gate refuses the cleanup intent — exactly the behaviour the parent asked us to dogfood.

### 5.2 Warn-only plan (operator-review evidence)

To give the operator a structured JSON of what the apply WOULD do, a second plan was captured with `KEEPER_MANIFEST_LOCK_PLAN_WARN_ONLY=1` (per locks.py docstring: "downgrades enforcement to a warn log on the `plan`/`diff` paths only — `apply` always stays strict"):

- Command:
  ```
  KEEPER_MANIFEST_LOCK_PLAN_WARN_ONLY=1 \
  demo/msp-lab/scripts/with-msp-auth.sh python3 -m keeper_manifest.cli.main \
      --provider commander plan \
      demo/msp-lab/manifests/00-msp-lab-master.yaml \
      --allow-delete --json
  ```
- Exit code: **2** (`EXIT_CHANGES` — plan has changes to apply, not an error)
- Stdout: `.internal/orchestration/evidence/lab-cleanup-plan-warn-only-20260515T075416Z.json`
- Stderr: `.internal/orchestration/evidence/lab-cleanup-plan-warn-only-20260515T075416Z.stderr` — `WARNING:keeper_manifest.core.locks:manifest.lock.warn:` log lines for each blocked-by-warn DELETE
- Plan summary:
  ```
  {"create":0,"update":0,"delete":8,"conflict":0,"noop":1}
  ```
- NOOP rows (1): `craig-review` (live shape matches manifest exactly — no drift)
- DELETE rows (8): exactly the stale roster classified above

The `KEEPER_MANIFEST_LOCK_PLAN_WARN_ONLY=1` escape is plan/diff-only and explicitly cannot bypass apply. Documented in `keeper_manifest/core/locks.py:check_plan_against_locks` and exercised by `tests/test_lock_planner_gate.py`.

---

## 6. Open questions for the operator

1. **`agent-collab-test-target-persistent`** — confirm DELETE? 10 `randomuser-fleet-*` test accounts will be lost. Worst case is recreatable synthetic data, but please sign off explicitly.
2. **`SDK-Test-MC`** — confirm DELETE? Pre-existing tenant MC older than the demo lab. Operator already flagged stale-deletable in the prompt; this is a sanity check.
3. **Per-MC lock granularity** — the master manifest uses a manifest-level lock because the `msp-environment.v1` schema does not allow `uid_ref` on `managed_company` items. Extending the schema to enable per-MC locks is a separate (small) workstream — see the handoff doc, "Recommended follow-ups."
4. **Post-apply state** — once the stale-MC cleanup applies, this manifest becomes the sealed state-of-truth. Future drift attempts will trip the lock gate. Confirm that's the desired long-term posture.

---

## 7. STOP — operator sign-off required

This subagent has stopped after producing recon + manifest + plan evidence + handoff doc. The destructive apply is not attempted. See `.internal/orchestration/lab-cleanup-handoff-20260515T075416Z.md` for the EXACT apply command the operator must run after sign-off.
