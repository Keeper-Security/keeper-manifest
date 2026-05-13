# L083 sibling audit — `apply_*_plan` vs `target_mc` / `_active_params` MC framing

**Date:** 2026-05-14  
**Scope:** Read-only audit per ZZ2 Phase 2.4 §1.2. **No code changes** outside `enterprise.py` + CLI in this dispatch (L073 onion budget).

## Method

```bash
rg -n "def apply_\w+_plan" keeper_manifest/providers/_commander_mixins/ -t py
rg -n "_active_params\(" keeper_manifest/providers/_commander_mixins/ -t py
rg -n "_with_mc_context" keeper_manifest/providers/_commander_mixins/ -t py
```

## `(a)(b)(c)` checklist

For each `apply_*_plan`: does it accept a `manifest` (or equivalent) with `target_mc`, and does the apply path wrap Commander calls in `_with_mc_context` when `target_mc` is set?

| Module | Method | `(a) manifest w/ target_mc` | `(b) _with_mc_context when set` | Notes / L083-candidate |
|--------|--------|----------------------------|----------------------------------|------------------------|
| `enterprise.py` | `apply_enterprise_plan` | Yes (`EnterpriseManifestV1.target_mc`) | Yes — full inner apply wrapped when `target_mc` and not `dry_run` | **This dispatch** — CLI now passes `manifest=bundle.enterprise` keyword (KSM parity). |
| `enterprise.py` | `apply_scim_plan` | N/A (SCIM family) | No `_with_mc_context` in mixin | Not analogous — different family. |
| `enterprise.py` | `apply_governance_transfer_plan` | TBD per manifest shape | **Audit:** confirm if MSP/MC switches needed | Flag for follow-up if governance rows ever ship with `target_mc`. |
| `msp.py` | `apply_msp_plan` | Via MSP plan rows | Uses MSP helpers; not `target_mc` envelope on enterprise manifest | Shape differs. |
| `msp_target_admin_bootstrap.py` | `apply_msp_target_admin_bootstrap_plan` | Yes | Yes — `_apply_one_create` uses `_with_mc_context` | Reference pattern (ZZ2 Phase 1). |
| `ksm.py` | `apply_ksm_plan` | Yes (`manifest.target_mc`) | Yes for MC-scoped creates | Sibling-D / Y₁.3 territory — already uses `manifest=` kw in apply dispatch. |
| `rotation.py` | `apply_rotation_plan` | rotation-policy family | No `target_mc` / no `_with_mc_context` here | Likely N/A unless PAM manifests gain MC envelope. |
| `rotation.py` | `apply_pam_extended_plan` | No `manifest` param | No `_with_mc_context` | **L083-candidate shape:** if extended PAM ever needs MC tenant scope, today’s wire has no `manifest.target_mc` hook. |
| `workflow_epm.py` | `apply_workflow_plan`, `apply_saas_rotation_plan`, `apply_epm_policy_plan`, `apply_policy_plan`, `apply_privileged_access_plan`, `apply_ai_agent_plan`, `apply_nhi_plan` | Mostly `plan` + `dry_run` only | No `_with_mc_context` in these methods | **L083-candidates** only if product adds `target_mc` envelope to those families — currently out of scope. |
| `pam_core.py` | Protocol stubs for PAM apply methods | n/a | `pam_core` references `_with_mc_context` for **plan-path** helpers (not all apply stubs) | Distinguish plan-time vs apply-time. |

## `_active_params` usage

Only `enterprise.py` defines `_active_params()` inside `_apply_enterprise_plan_inner` — it correctly prefers `mc_params` when the outer `apply_enterprise_plan` ran through `_with_mc_context`.

## Follow-up dispatches (do not absorb here)

1. **`apply_pam_extended_plan`** — add `manifest` + `target_mc` story only if schema gains managed-company scope.  
2. **workflow / PAM apply* family** — same; avoid widening L083 fix surface.  
3. **`apply_governance_transfer_plan`** — verify MC framing if live governance apply is exercised under MSP login.

## RCA alignment (evidence 252)

Plan layer already used `discover_enterprise_for_target_mc` (Phase F). Production failure was **apply** running with MSP-parent params for `EnterpriseUserCommand` on `target_mc`-scoped manifests. Inner `_active_params()` was correct **when** `mc_params` was supplied; ensuring the **caller** always passes the manifest (`manifest=bundle.enterprise`) plus the existing outer `_with_mc_context` wrap closes the gap. CLI/shim keyword parity prevents silent divergence like L082.
