# Code Quality Report - 2026-05-17

## Executive Summary

Audit scope: `keeper_manifest/` (335 Python files, ~89 600 LOC).
Tools: `ruff` F401/F811/F841, `vulture` (60 % and 80 % confidence), AST-based
duplicate-body scanner, grep for bare-except / migration-marker / magic-string patterns.
Test inventory: W23 baseline **4531 passed**; current local collection is 4608 tests after
the review-P2 regression tests.

---

## 1. Dead Code

### Ruff (F401 / F811 / F841)

`ruff check keeper_manifest/ --select F401,F811,F841 --no-fix` → **0 issues**.
All imports, redefinitions, and local variables are exercised.

### Vulture (80 % confidence)

No items flagged at 80 % confidence.

### Vulture (60 % confidence - informational)

60 %-confidence items are mostly false positives caused by dynamic registration
(CLI callbacks attached by Click decorators, auth-callback interface methods,
Pydantic model fields).  Genuine candidates worth a future pass:

| Item | File | Type | Notes |
|------|------|------|-------|
| `DEFAULT_PHASES` | `cli/_live/runbook.py:24` | var | Reserved for future multi-phase runbook |
| `line_end` | `cli/_precommit/scan.py:31` | var | Computed but never read |
| `build_fake_acquire` | `cli/_run/acquire.py:145` | fn | Test helper, low risk |
| `FileLock` | `core/lock.py:96` | class | Reserved unless `_Lock` is the only lock implementation in use |
| `reconcile_siem_manifest`, `classify_secret`, `schedule_rotation` | `core/__init__.py:337` | re-export | Aliased but never imported downstream |
| `cmd_discover` | `cli/cmd_discover.py:157` | fn | Not wired into Click group |

**Action**: None applied automatically (all < 80 % confidence or false positives).
Tracked for Phase 2 cleanup.

---

## 2. Duplication

### Functions with identical bodies (AST hash comparison)

Consolidated helpers present in HEAD:

| Helper | Copies eliminated | Destination |
|--------|-------------------|-------------|
| `_normalise_value` | 6 → 1 | `core/diff_helpers.py` |
| `_field_delta` | 5 → 1 | `core/diff_helpers.py` |
| `_duplicates` | 4 → 1 | `core/diff_helpers.py` |
| `_live_rows` | 3 → 1 | `core/diff_helpers.py` |
| `_workflow_gate_steps/approver_list/approver_value/required_approvals` | 2×4 → imported | `core/workflow_gate_diff.py` |
| `propose_revoke/propose_offboard` | 2×2 → 1 mixin | `_commander_mixins/_shared.GovernanceProposalsMixin` |
| `_workflow_gate_manifest_rows` / `_workflow_manifest_rows` | 2 → alias | `_commander_mixins/workflow_epm.py` |

### Fixes applied in this audit

| Helper | Copies eliminated | Destination |
|--------|-------------------|-------------|
| `_block_rows` | 2 → 1 | `core/diff_helpers.py` |
| `_roles_from_readback` | 2 → 1 | `core/diff_helpers.py` |
| `_role_action_from_readback` | 2 → 1 | `core/diff_helpers.py` |
| `_marker_value` | 2 → 1 | `core/diff_helpers.py` |

Files updated: `integrations_events_diff.py`, `integrations_identity_diff.py`,
`sharing_diff.py`, `vault_diff.py` - all now import from `core/diff_helpers.py`.

### Remaining duplicate (deferred)

`_payload_for_delta` exists in both `integrations_events_diff.py` and
`integrations_identity_diff.py` with identical bodies but different local type
annotations (`_EventsObject` vs `_IdentityObject`).  Consolidation would require
a shared `Protocol` - deferred to Phase 2 to avoid annotation churn.

---

## 3. Slop

### Migration Markers / Debt Markers

The Python migration transformer now emits `KSM-MIGRATION-PENDING` rather than
a generic debt marker. It is generated guidance for the operator, not an
internal unfinished-code marker:

```
keeper_manifest/migrate/transformers/python_code.py:57
    f"{original}  # KSM-MIGRATION-PENDING: {uid_ref}"   ← emitted in generated output
keeper_manifest/migrate/transformers/python_code.py:84
    "Remove the KSM migration comments after migration is verified"  ← user-facing instruction
```

No internal technical debt markers.

### Broad `except` guards (202 package grep hits; 90 `# noqa: BLE001` annotations)

Most are deliberate defensive guards (import probes, version detection, unit-test
shims).  Two were silently swallowing application-level errors without any
diagnostic output:

| Location | Fix applied |
|----------|------------|
| `governance/proposals.py:143` | Added `log.debug("blast_radius failed for %s: %s", ...)` |
| `governance/policy_check.py:58` | Added `log.debug("policy engine unavailable: %s", exc)` |

Current grep over `keeper_manifest/` finds 202 broad `except Exception` /
`except BaseException` sites and 0 literal bare `except:` handlers. 90 sites now
carry `# noqa: BLE001` plus an intentional fallback or boundary reason (for
example optional Commander version probes, cleanup/reporting boundaries, and
cache fallbacks). Ruff BLE001 remains clean under the project gate.

### Magic strings

Only `'enterprise/approve_user_devices'` occurs 3× (at the
`--select` threshold used).  Below the 5× extraction threshold; noted for
reference.

### Long functions (>150 lines)

| Function | File | Lines | Action |
|----------|------|-------|--------|
| `_load_plan_context` | `cli/main.py:1311` | 816 | Phase 2 - large plan loader, safe as-is |
| `apply_ksm_plan` | `_commander_mixins/ksm.py:679` | 663 | Phase 2 |
| `validate` | `cli/cmd_validate.py:45` | 655 | Phase 2 |
| `_apply_enterprise_plan_inner` | `_commander_mixins/enterprise.py:815` | 638 | Phase 2 |
| `apply_plan` (PAM) | `_commander_mixins/pam_core.py:913` | 559 | Phase 2 |
| `apply_scim_plan` | `_commander_mixins/enterprise.py:232` | 557 | Phase 2 |
| `load_declarative_manifest_string` | `core/manifest.py:490` | 520 | Phase 2 |

All are state-machine or plan-execution loops that grow linearly with resource
families.  Safe to leave intact until family count stabilises.

---

## 4. Fixes Applied

### Summary

| Category | Items | Action |
|----------|-------|--------|
| Duplicate helpers in diff modules | 4 pairs (8 functions) | Consolidated into `core/diff_helpers.py` |
| Silent bare excepts in governance | 2 | Added `log.debug(exc)` |
| Unused `json` / `Sequence` imports introduced by consolidation | 3 | Removed |
| `decode_marker` no longer imported directly in 2 diff files | 2 | Removed; now called via `diff_helpers._marker_value` |

### Files changed

```
keeper_manifest/core/diff_helpers.py          (extended: +_block_rows, +_roles_from_readback,
                                               +_role_action_from_readback, +_marker_value)
keeper_manifest/core/integrations_events_diff.py   (removed 3 local defs, updated import)
keeper_manifest/core/integrations_identity_diff.py (removed 3 local defs, updated import)
keeper_manifest/core/sharing_diff.py               (removed _marker_value, updated import)
keeper_manifest/core/vault_diff.py                 (removed _marker_value, updated import)
keeper_manifest/governance/proposals.py            (added logging, log.debug on blast_radius exc)
keeper_manifest/governance/policy_check.py         (added logging, log.debug on policy exc)
```

---

## 5. Wave W17-W22 summary

- **W17**: PAM extended foundation - `keeper-pam-extended.v1` typed load/diff/schema groundwork for discovery-rule parity.
- **W18**: CI/CD native integration - `ci-check`, workflow generation, SARIF migration scan output, and plan-format coverage.
- **W19**: Secret lifecycle management - env inspection, audit-ref lookup, orphan detection, rotation coverage, and staleness commands.
- **W20**: External migration bridges - 1Password/AWS/Vault importers plus Compose/Kubernetes generation helpers.
- **W21**: Observability and reporting - history, snapshot, SBOM, plan explainer, WebUI history, and quality/security scorecard refresh.
- **W22**: Documentation audit - 166-doc Lurey-style refresh across ADRs, start guides, integrations, security, and capability docs.

New capabilities since W10 include CI workflow generation, secret-lifecycle
audit commands, external migration bridges, observability/reporting verbs, WebUI
history, SBOM/snapshot support, and partial Commander-backed coverage for
newer families documented in the capability matrix.

W23 fixed auto-discovered quality issues around validation exit-code contracts,
CLI wrapper coverage, MSP drift normalization, and schema/migration scaffold
consistency. The typed surface was tightened in the touched CLI/provider paths;
the separate strict mypy ledger remains in `docs/quality/typing.md`.

---

## 6. Remaining Items (Phased)

| Item | Effort | Phase |
|------|--------|-------|
| `_payload_for_delta` - 2 identical bodies in events/identity diff (different type stubs) | S | 2 |
| Long functions (7 functions, 520-816 lines) - split into named sub-steps | L | 2 |
| `cmd_discover` not wired into CLI group (vulture 60 %) | XS | 2 |
| `line_end` unused var in `_precommit/scan.py` | XS | 2 |
| `FileLock` class candidate dead code (`core/lock.py`) | S | 2 |
| Magic string `'enterprise/approve_user_devices'` (3×) - extract constant | XS | 3 |
| Broad-catch guard audit - continue annotating remaining unmarked wrappers/boundaries | M | 3 |
| `_obs` re-exports (`reconcile_siem_manifest`, `classify_secret`, `schedule_rotation`) - verify they are public API or remove | S | 3 |

---

## 7. Gate Results

```
ruff check keeper_manifest/ tests/     → All checks passed
pytest baseline after W23: 4531 passed
pytest collection after review-P2 tests: 4608 collected
```

The review-P2 gate is recorded separately in the task commit and updates this
section with the final full-suite tail when run.
