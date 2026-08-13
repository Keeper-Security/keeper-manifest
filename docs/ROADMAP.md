# Keeper Manifest - Roadmap

**Current release:** v0.1.0 pre-release · Branch `chore/initial-drop` · [CHANGELOG](https://github.com/Keeper-Security/keeper-manifest/blob/main/CHANGELOG.md)

This roadmap describes the progression from pre-release polish to GA and beyond. Dates are targets, not commitments. The Commander version dependency column is the binding external constraint on each milestone.

---

## v0.1.0 - Pre-release polish (current)

**Status:** Complete. Squash commit `4e8d032` on `chore/initial-drop`.

| Area | What shipped |
|------|-------------|
| Core lifecycle | `validate → plan → apply → diff → import → export` with stable exit codes (0-5) |
| 58 manifest families | 20 Commander-backed apply, 18 partial, 2 REST/env, 2 external CLI shim, 16 upstream-gap (validate/mock-plan) |
| Security hardening | 6 findings resolved (1 CRITICAL, 3 HIGH, 2 MEDIUM); full red/blue team reports |
| Developer tooling | `init`, `fmt`, `lint`, `run --`, `hooks install`, `ci-check`, `generate-workflow` |
| Secret lifecycle | `staleness-report`, `orphan-detect`, `audit-refs`, `rotation-coverage`, `env`, `history` |
| Observability | `snapshot --format spdx/cyclonedx`, `plan --explain` |
| Migration bridges | `from-aws`, `from-vault`, `from-1password`, `migrate scan`, SARIF output |
| Container integration | `generate-compose`, `generate-k8s-externalsecret` |
| Sibling distributions | MCP server, WebUI (with Migrate/Timeline tabs), drift-watch daemon |
| Ecosystem adapters | Kubernetes ESO/Flux/ArgoCD generators, Terraform shim; Crossplane and Pulumi ship as preview under `preview/` |
| Test coverage | 4,610 non-live tests passing; Ruff, Ruff format, and mypy green |

**Commander dependency:** `keepercommander>=18.0,<19`

---

## v0.2.0 - Commander 18.1 unlock + code quality

**Target:** Q3 2026 (conditioned on Commander 18.1 ship date)

The primary objective is converting upstream-gap families to Commander-backed apply as Commander 18.1 lands, combined with planned code quality improvements.

### Commander 18.1 family unlocks (expected)

| Family | Commander API needed | Gap today |
|--------|---------------------|-----------|
| `keeper-ksm.v1` record-share readback | Stable KSM app inventory with record-share bindings | Re-plans record-share creates on re-apply |
| `keeper-drive.v1` | Stable folder/file keys after create | Offline diff only |
| Discovery rule UPDATE/DELETE | `--rule-id` on `pam discover rule update/remove` | CREATE only |
| `keeper-enterprise.v1` enforcement readback | `enterprise-info` enforcement exposure | Enforcements discarded on read |

See `docs/capabilities/COMMANDER_ROADMAP.md` for the full upstream-gap inventory.

### Code quality

| Item | Notes |
|------|-------|
| Refactor 7 long functions (500-829 lines) | `_load_plan_context`, `apply_ksm_plan`, `validate`, `_apply_enterprise_plan_inner`, PAM `apply_plan`, `apply_scim_plan`, `load_declarative_manifest_string` |
| `core/` per-family subgrouping | Move 143 flat files into `core/families/<family>/` subdirectories |
| MockProvider split | Break 3,313-line mock into per-family mock modules |

### Lifecycle

| Item | Notes |
|------|-------|
| PyPI publish | First public release under `keeper-security` PyPI org |
| Commander 18.1 compatibility CI | Run full suite against Commander HEAD candidates |
| Distributed apply lock | KSM-backed CAS for multi-host operator deployments |

**Commander dependency:** `keepercommander>=18.1,<19`

---

## v0.3.0 - Ecosystem depth + NHI/agent families

**Target:** Q4 2026

| Area | What's planned |
|------|---------------|
| NHI / agent families | `nhi-agent.v1`, `ai-agent.v1` Commander-backed (pending Commander AI-surface APIs) |
| Cloud JIT | `cloud-jit.v1` apply path (pending Commander cloud-JIT writers) |
| EPM full apply | `keeper-epm.v1` apply path beyond current guard (pending Commander EPM writer expansion) |
| WebUI native SDK | Replace ~700ms subprocess-per-click with Commander session reuse |
| Terraform provider bridge | `keeper_manifest_apply` resource for Terraform-native workflows |

---

## v1.0.0 - GA

**Target:** H1 2027 (conditioned on Commander API stabilisation for target families)

Criteria for GA:
1. All 35 currently-live or partial families have stable apply paths with no field-limit caveats
2. Commander session contract formalised (breaking Commander changes cause Keeper Manifest CI to fail within 24h)
3. Public SLA defined and staffed
4. PyPI under `keeper-security` org with signed releases
5. Crossplane and Kubernetes operator integrations have independent E2E CI (Backstage plugins were removed for v0.1.0; revisit when a product-owned plugin returns)

---

## Family status by release

| Tier | v0.1.0 | v0.2.0 target | v1.0.0 target |
|------|--------|---------------|---------------|
| Commander-backed apply | 20 | 22-24 | 35+ |
| Partial (field limits) | 18 | 12-14 | 5 |
| Upstream-gap | 16 | 12-14 | <5 |

The upstream-gap count decreases as Commander ships writers. Each closure is a ~2h wave of work on this repo once the Commander API is available.

---

## What is NOT on this roadmap

- End-user vault clients (Web Vault, mobile, desktop) - out of scope; Keeper Manifest is operator-facing
- Replacing Commander - this project wraps Commander, not replaces it
- A competing SIEM/audit destination - ARAM remains the audit endpoint
- Keeper Terraform provider changes - the official provider is read-only KSM retrieval; this project is the operator-facing companion, not a replacement

---

## Open questions for product leadership

1. **Commander 18.1 ship date** - The v0.2.0 milestone is the primary dependency
2. **GA support tier** - Official Keeper product with SLA, or Keeper-published community tool?
3. **`keeper_manifest.shim` → `keepercommander.declarative`** - Should the Tier-1 surface fold into Commander as a subpackage? This would solve the version-pin problem permanently
4. **Naming at GA** - "Keeper Manifest" is the current name. Any rename decision should happen before PyPI publish

---

*Updated 2026-05-17. Run `python3 scripts/coverage/capability_audit.py` for the current live family counts.*
