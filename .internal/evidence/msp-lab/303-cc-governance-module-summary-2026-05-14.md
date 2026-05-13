# CC Governance Module Summary — 2026-05-14

Subagent CC: governance engine façade + per-family thin wrappers.
Sprint: Migration (SIBLING-M Wave 2, Batch 1).

---

## What Was Created

### Package: `keeper_manifest/governance/`

Engine façade — READ+PROPOSE ONLY. Coexists with `keeper_manifest.core.governance` (G4a ownership-transfer data model); different Python paths, no import collision.

| File | Purpose |
|------|---------|
| `__init__.py` | Package init; re-exports all public symbols; docstring distinguishes from core.governance |
| `_receipt.py` | Private: unsigned SCITT-style receipt builder (`build_receipt`) |
| `refusal.py` | Re-exports refusal substrate; exposes `RefusalRow` (alias for `RefusalViolation`) + `evaluate_refusal_pack` |
| `blast_radius.py` | `blast_radius(record_uid, manifest_data)` — dependency graph + principal-grant graph |
| `policy_check.py` | `policy_check(manifest_data)` — refusal predicates + optional OPA bridge |
| `proposals.py` | `propose_rotation`, `propose_revoke`, `propose_offboard` — canonical implementations |
| `audit_log.py` | `build_audit_entry` — structured audit log with receipt anchor |

### Symbol Table — `keeper_manifest.governance`

| Symbol | Type | Source |
|--------|------|--------|
| `blast_radius` | function | governance/blast_radius.py |
| `policy_check` | function | governance/policy_check.py |
| `propose_rotation` | function | governance/proposals.py |
| `propose_revoke` | function | governance/proposals.py |
| `propose_offboard` | function | governance/proposals.py |
| `RefusalRow` | class alias | ← `RefusalViolation` from core.refusal |
| `evaluate_refusal_pack` | function | governance/refusal.py (wraps RefusalRunner) |
| `build_audit_entry` | function | governance/audit_log.py |

### Per-Family Governance Wrappers

| File | Class | Status | Verbs |
|------|-------|--------|-------|
| `keeper_vault_governance.py` | `KeeperVaultGovernanceMixin` | **LIVE** | propose_rotation, propose_revoke, propose_offboard |
| `keeper_enterprise_governance.py` | `KeeperEnterpriseGovernanceMixin` | **LIVE** | propose_offboard, propose_revoke |
| `msp_environment_governance.py` | `MspEnvironmentGovernanceMixin` | **LIVE** | propose_rotation, propose_revoke |
| `keeper_pam_extended_governance.py` | `KeeperPamExtendedGovernanceMixin` | **LIVE** | propose_rotation |
| `rotation_policy_governance.py` | `RotationPolicyGovernanceMixin` | **LIVE** | propose_rotation |
| `keeper_ksm_governance.py` | `KeeperKsmGovernanceMixin` | **STUB** | all raise NotImplementedError (pending Sibling-D Y1) |
| `msp_target_admin_bootstrap_governance.py` | `MspTargetAdminBootstrapGovernanceMixin` | **STUB** | all raise NotImplementedError (pending Sibling-D Y2) |

---

## Substrate Surprises (Symbol Name Discrepancies)

The task spec assumed DSK prototype names; actual keeper-manifest substrate names differ:

| Spec assumed | Actual in substrate | Resolution |
|---|---|---|
| `RefusalRow` | `RefusalViolation` | `RefusalRow = RefusalViolation` alias in `governance/refusal.py` |
| `evaluate_refusal_pack(doc)` | Does not exist | Implemented in `governance/refusal.py` using `RefusalRunner(DEFAULT_PREDICATES).check(doc)` |
| `Plan` in `core/diff.py` | `Plan` lives in `core/planner.py` | Not needed directly; referenced from `core/planner.py` in vault mixin |
| `compute_blast_radius` in `core/diff.py` | Does not exist | Implemented inline in `governance/blast_radius.py` |
| `propose_rotation/revoke/offboard` in `core/diff.py` | Do not exist | Implemented in `governance/proposals.py` with fallback receipts |
| `RefusalPack` (mentioned in brief) | Does not exist as class | `DEFAULT_PREDICATES` list is the predicate pack; `RefusalRunner` is the runner |

## Test Evidence

| Evidence File | Result |
|---|---|
| `300-cc-substrate-verify-2026-05-14.log` | SUBSTRATE_OK (with actual symbol names) |
| `301-cc-tests-red-2026-05-14.log` | 23 FAILED (all ImportError — correct RED phase) |
| `302-cc-tests-green-2026-05-14.log` | **23 PASSED** (0 failed) |

## Known Gaps / Deferred

- `KeeperKsmGovernanceMixin` — STUB pending Sibling-D Y1 (keeper-ksm.v1 schema extension)
- `MspTargetAdminBootstrapGovernanceMixin` — STUB pending Sibling-D Y2 (bootstrap admin flag schema)
- `evaluate_refusal_pack` does not surface OPA/Cedar violations (only offline predicates); OPA bridge available in `policy_check.py` via `keeper_manifest.policy.engine`
- `blast_radius` uses manifest-level dependency and grant arrays; deeper graph traversal (e.g. transitive KSM refs) could be added post-Sibling-D

## Invariants Verified

- No `apply` symbol in `keeper_manifest.governance` public API (enforced by `test_no_apply_in_governance`)
- All 5 live mixin classes pass `no_apply` tests
- `governance/__init__.__doc__` references "core.governance" — naming distinction documented
