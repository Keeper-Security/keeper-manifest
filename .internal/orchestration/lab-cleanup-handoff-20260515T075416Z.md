# Lab cleanup — handoff doc (operator sign-off required)

**Subagent:** `lab-cleanup master-manifest`
**Captured at (UTC):** 2026-05-15T07:54:16Z
**HEAD:** `2a03450b533303b33c47d90d198e0748389cec7a`
**Branch:** `chore/initial-drop`

---

## TL;DR

The destructive sweep-style lab cleanup is replaced by a **declarative master manifest** at `demo/msp-lab/manifests/00-msp-lab-master.yaml`. The manifest declares **one keeper** (`craig-review`) and dogfoods the lock feature (commit `acfc34c`) with a top-level `lock: enforce, unlock: gitops` block. Stale MCs are computed as DELETE rows by omission.

A live `--allow-delete` plan was captured. **No apply was performed.** The operator authorises the apply with a single command after signing off on the recon classification.

**Plan summary:** `{"create":0,"update":0,"delete":8,"conflict":0,"noop":1}`

| Classification | Count | MCs |
| -------------- | ----- | --- |
| KEEP (locked) | 1 | `craig-review` |
| DELETE (operator-named stale) | 6 | `acme-agents`, `acme-corp`, `acme-msp-child`, `acme-pam`, `acme-policy`, `SDK-Test-MC` |
| DELETE (`agent-collab-*` pattern) | 2 | `agent-collab-test-source-persistent`, `agent-collab-test-target-persistent` |
| Total MCs live | 9 | (1 KEEP + 8 DELETE) |

---

## STOP — operator sign-off required

The subagent stopped after producing:

1. Recon report: `.internal/orchestration/lab-cleanup-recon-20260515T075416Z.md`
2. Master manifest: `demo/msp-lab/manifests/00-msp-lab-master.yaml`
3. Plan evidence (two captures):
   - `.internal/orchestration/evidence/lab-cleanup-plan-20260515T075416Z.json` (empty stdout)
   - `.internal/orchestration/evidence/lab-cleanup-plan-20260515T075416Z.stderr` (lock refusal)
   - `.internal/orchestration/evidence/lab-cleanup-plan-warn-only-20260515T075416Z.json` (full plan body)
   - `.internal/orchestration/evidence/lab-cleanup-plan-warn-only-20260515T075416Z.stderr` (warn-mode logs)
4. Raw recon evidence: `.internal/orchestration/evidence/lab-cleanup-recon-msp-mcs-20260515T075416Z.json`, `.internal/orchestration/evidence/lab-cleanup-recon-full-20260515T075416Z.json`

**The destructive apply is NOT executed.** The operator must explicitly authorise the apply.

---

## EXACT apply command (one operator action after sign-off)

The lock is `unlock: gitops`. Authorising the apply is a 3-step gitops dance:

### Step 1 — Flip the lock to off in `demo/msp-lab/manifests/00-msp-lab-master.yaml`

Find this block at the top of the file:

```yaml
lock:
  mode: enforce
  unlock: gitops
  reason: >-
    msp-lab keeper roster — ...
  sealed_at: "2026-05-15T07:54:16Z"
```

Change `mode: enforce` to `mode: "off"`. Commit ("`ops: authorise msp-lab stale-MC cleanup (unlock master.yaml)`"). The version-control review IS the protection per the locks proposal memo (`.internal/proposals/locked-manifests.md`).

### Step 2 — Apply

```bash
demo/msp-lab/scripts/with-msp-auth.sh python3 -m keeper_manifest.cli.main \
    --provider commander apply \
    demo/msp-lab/manifests/00-msp-lab-master.yaml \
    --allow-delete --auto-approve --json \
    > .internal/orchestration/evidence/lab-cleanup-apply-$(date -u +%Y%m%dT%H%M%SZ).json \
    2> .internal/orchestration/evidence/lab-cleanup-apply-$(date -u +%Y%m%dT%H%M%SZ).stderr
```

Expected exit code: **0**. Expected outcomes: 8 DELETE rows applied (Commander `MSPRemoveCommand` per MC), 1 NOOP (`craig-review`).

If you want a dry-run preview before mutating, swap `apply --allow-delete --auto-approve` for `apply --allow-delete --dry-run` first.

### Step 3 — Re-seal the lock

Flip `mode` back to `enforce`. Commit ("`ops: re-seal msp-lab master.yaml after stale-MC cleanup`"). The repository is once again the declarative state-of-truth.

### Step 4 — Sanity replan (expected NOOP)

```bash
demo/msp-lab/scripts/with-msp-auth.sh python3 -m keeper_manifest.cli.main \
    --provider commander plan \
    demo/msp-lab/manifests/00-msp-lab-master.yaml \
    --json | head -20
```

Expected summary: `{"create":0,"update":0,"delete":0,"conflict":0,"noop":1}`. The lock does NOT fire because there are no UPDATE/DELETE rows — only one NOOP for `craig-review`.

---

## Plan diff details (warn-only capture)

Source: `.internal/orchestration/evidence/lab-cleanup-plan-warn-only-20260515T075416Z.json`

### NOOP (1)

- `craig-review` — reason `"no drift"`. Live shape matches manifest exactly:
  - `plan: businessPlus, seats: 25, file_plan: STORAGE_1TB`
  - Addons: `connection_manager:25, enterprise_audit_and_reporting:0, enterprise_breach_watch:0, keeper_endpoint_privilege_manager:50, password_rotation:0, privileged_access_manager:25, remote_browser_isolation:25, secrets_manager:0`

### DELETE (8)

| # | MC name | `mc_enterprise_id` | Plan / seats | Notes |
| - | ------- | ------------------ | ------------ | ----- |
| 1 | `acme-agents` | 329107 | enterprisePlus / 5 | Operator-named stale |
| 2 | `acme-corp` | 329108 | enterprisePlus / 25 | Operator-named stale |
| 3 | `acme-msp-child` | 329109 | business / 5 | Operator-named stale |
| 4 | `acme-pam` | 329110 | businessPlus / 10 | Operator-named stale |
| 5 | `acme-policy` | 329111 | enterprisePlus / 10 | Operator-named stale |
| 6 | `agent-collab-test-source-persistent` | 328526 | business / 10 | `agent-collab-*` pattern; 0 users |
| 7 | `agent-collab-test-target-persistent` | 328527 | business / 10 | `agent-collab-*` pattern; **10 `randomuser-fleet-*` test users will be lost** |
| 8 | `SDK-Test-MC` | 327071 | business / 5 | Operator-named stale |

No `create`, `update`, or `conflict` rows. The diff is purely additive of one NOOP plus eight subtractive DELETEs.

---

## Lock-feature dogfood: proof points

The cleanup intent is correctly refused by the planner gate at `keeper_manifest/core/locks.py:check_plan_against_locks` (commit `acfc34c`):

```
$ demo/msp-lab/scripts/with-msp-auth.sh python3 -m keeper_manifest.cli.main \
    --provider commander plan \
    demo/msp-lab/manifests/00-msp-lab-master.yaml \
    --allow-delete --json
$ echo $?
5
```

stderr (excerpt):

```
lock error: 8 planned change(s) blocked by lock.mode=enforce:
  - DELETE acme-agents (manifest=demo/msp-lab/manifests/00-msp-lab-master.yaml, unlock=gitops, reason=…, source=manifest)
  - DELETE acme-corp (…)
  - DELETE acme-msp-child (…)
  - DELETE acme-pam (…)
  - DELETE acme-policy (…)
  - DELETE agent-collab-test-source-persistent (…)
  - DELETE agent-collab-test-target-persistent (…)
  - DELETE SDK-Test-MC (…)
. Next: edit lock.mode to off in the manifest and commit (gitops path); OR; set KEEPER_MANIFEST_UNLOCK=<manifest-path> for env_flag-unlocked rows; OR; remove the offending UPDATE/DELETE from the manifest
```

The CLI exit code `5` is `EXIT_CAPABILITY` (see `keeper_manifest/cli/main.py:317`).

**Test suite still green:** `python3 -m pytest tests/test_lock_planner_gate.py -q` → `16 passed in 0.55s`.

---

## Recommended follow-ups

Out of scope for this subagent, surfaced for the parent / next operator session:

### 1. Per-MC lock granularity (small schema extension)

The current implementation uses a manifest-level lock because the `msp-environment.v1` schema's `managed_company` $def has `additionalProperties: false` and does not enumerate `uid_ref`. The lock pre-loader at `keeper_manifest/core/locks.py:extract_lock_intents` only attaches per-resource locks to items carrying `uid_ref`.

Proposed extension (small, low-risk, fully backward-compatible):

```diff
 "managed_company": {
   "type": "object",
   "required": ["name", "plan", "seats"],
   "additionalProperties": false,
   "properties": {
+    "uid_ref": {
+      "type": "string",
+      "minLength": 1,
+      "description": "Stable manifest-local identifier; defaults to MC name. Used by lock-intent resolver and cross-manifest references."
+    },
     "name": { "type": "string", "minLength": 1 },
     ...
```

This enables per-MC `lock:` blocks (e.g. only `craig-review` locked, stale MCs unlocked) and removes the "unlock the whole manifest to delete one stale MC" friction. Effort estimate: ~30 LOC + a handful of regression tests on `tests/test_lock_planner_gate.py` and `tests/test_msp_*.py`.

### 2. `99-teardown.yaml` deprecation note

Once the master manifest workflow is the established pattern, `demo/msp-lab/manifests/99-teardown.yaml` should be annotated as superseded (header comment). Do not delete — operator pinned it as historical evidence. Suggested header addition: "Superseded 2026-05-15 by `00-msp-lab-master.yaml` (declarative roster with lock-enforced state-of-truth). This file remains as historical evidence of the prior sweep-style teardown."

### 3. `00-msp-environment.yaml` reconciliation

The original `00-msp-environment.yaml` declares the 5 `acme-*` MCs. After the cleanup applies, that manifest will fail an idempotent re-plan (all 5 MCs gone → 5 CREATE rows). Two paths:

- **A.** Delete `00-msp-environment.yaml` from the tree once `00-msp-lab-master.yaml` is established as the canonical MSP manifest.
- **B.** Annotate `00-msp-environment.yaml` as deprecated/historical (header comment matching the `99-teardown.yaml` approach).

Recommendation: B is safer (preserves provenance). The operator decides.

### 4. Post-apply MC content workflow

`craig-review` currently has zero KSM applications applied (vault records, KSM apps, AI broker — all declared under `.internal/craig-review/manifests/` but unapplied). When the operator wants to apply those, the existing craig-review apply workflow at `.internal/craig-review/README.md` continues to work — it operates inside the MC, not at MSP root.

---

## Files touched by this subagent

| Path | Reason |
| ---- | ------ |
| `demo/msp-lab/manifests/00-msp-lab-master.yaml` | New: declarative keeper roster + manifest-level lock |
| `.internal/orchestration/lab-cleanup-recon-20260515T075416Z.md` | New: recon report |
| `.internal/orchestration/lab-cleanup-handoff-20260515T075416Z.md` | New: this document |
| `.internal/orchestration/rr/lab-cleanup-recon-20260515T075416Z.md` | New: RR statement |
| `.internal/orchestration/evidence/lab-cleanup-recon-msp-mcs-20260515T075416Z.json` | New: raw MSP MC inventory |
| `.internal/orchestration/evidence/lab-cleanup-recon-full-20260515T075416Z.json` | New: per-MC users + KSM apps |
| `.internal/orchestration/evidence/lab-cleanup-recon-full-20260515T075416Z.stderr` | New: recon driver log |
| `.internal/orchestration/evidence/lab-cleanup-plan-20260515T075416Z.json` | New: enforce-mode plan stdout (empty — gate fired) |
| `.internal/orchestration/evidence/lab-cleanup-plan-20260515T075416Z.stderr` | New: enforce-mode plan stderr (lock refusal) |
| `.internal/orchestration/evidence/lab-cleanup-plan-warn-only-20260515T075416Z.json` | New: warn-mode plan stdout (full plan JSON) |
| `.internal/orchestration/evidence/lab-cleanup-plan-warn-only-20260515T075416Z.stderr` | New: warn-mode plan stderr |

**No existing settled file is modified.** Specifically untouched: `demo/msp-lab/manifests/99-teardown.yaml`, `demo/msp-lab/manifests/00-msp-environment.yaml`, `.internal/craig-review/**`, everything from commit `2a03450`.

---

## Success-criteria check

- [x] Recon classifies every live MC and its contents — see `.internal/orchestration/lab-cleanup-recon-20260515T075416Z.md`.
- [x] Master manifest validates cleanly — `python3 -m keeper_manifest.cli.main validate demo/msp-lab/manifests/00-msp-lab-master.yaml` → `ok: msp-environment.v1 (1 managed_companies)`.
- [x] Plan produces expected DELETE list — 8 DELETEs matching the recon classification, 1 NOOP for `craig-review`, no surprise CREATEs/UPDATEs.
- [x] Lock blocks correctly formatted — `tests/test_lock_planner_gate.py` → 16 passed (verified post-authoring).
- [x] Handoff doc with EXACT apply command — this document.
- [ ] Full test suite still passes after commit — checked in commit step (see commit log).

---

## STOP

Operator sign-off required before any apply. The subagent does not execute the cleanup.
