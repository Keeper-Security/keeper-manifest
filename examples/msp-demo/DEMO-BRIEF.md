# DEMO BRIEF - Keeper Manifest MSP Demo Library
> `reviewer-lab.invalid` → MSP tenant `msp-admin.invalid`
> Last updated: 2026-05-15

---

## What this is

A complete, realistic MSP demo universe built entirely with **Keeper Manifest** -
the declarative configuration tool for Keeper. 18 Managed Companies across 6
industries, each with PAM targets, KSM applications, admin credentials, and gateway
infrastructure running on a live lab Linux host.

Everything visible in the Keeper Manifest WebUI at `http://webui:8765/` (launch via
the `dsk-demo-20260507-webui-rbi` RBI record in your vault).

---

## Vault folder structure

```
Keeper Manifest/
  ├── Demo Brief/
  │   └── Keeper Manifest Demo - Welcome          ← this record
  ├── MC Admin Credentials/
  │   ├── FinTech/                                 ← 3 MC admins
  │   ├── Healthcare/                              ← 3 MC admins
  │   ├── Retail/                                  ← 3 MC admins
  │   ├── SaaS & Tech/                             ← 3 MC admins
  │   ├── Manufacturing/                           ← 3 MC admins
  │   └── Legal & Professional/                    ← 3 MC admins
  ├── Gateway Infrastructure/                      ← 4 gateway configs
  ├── PAM Resources/                               ← PAM targets per industry
  └── KSM Applications/                            ← 8 KSM app records
```

---

## The 18 Managed Companies

| MC | Industry | Plan | PAM | KSM | Gateway |
|----|----------|------|-----|-----|---------|
| Meridian Trust Partners | FinTech | Enterprise | ✓ | - | GW-MSP-CORE |
| Apex Payment Solutions | FinTech | Enterprise | ✓ | ✓ | GW-MSP-CORE |
| Cornerstone Credit Union | FinTech | Enterprise | ✓ | - | GW-MSP-CORE |
| Helix Diagnostics Inc | Healthcare | Enterprise | ✓ | - | GW-HEALTHCARE-01 |
| Cardeon Medical Systems | Healthcare | Business+ | ✓ | - | GW-HEALTHCARE-01 |
| PacificCare Clinics | Healthcare | Enterprise | ✓ | - | GW-HEALTHCARE-01 |
| Elevate Commerce Group | Retail | Business+ | - | ✓ | - |
| Nordic Goods Co | Retail | Business+ | - | - | - |
| Prism Marketplace | Retail | Enterprise | ✓ | ✓ | GW-SAAS-01 |
| Stackwise Labs | SaaS & Tech | Business+ | - | ✓ | - |
| Aurea Analytics | SaaS & Tech | Enterprise | ✓ | ✓ | GW-SAAS-01 |
| Nexbridge Systems | SaaS & Tech | Enterprise | ✓ | - | GW-SAAS-01 |
| Irongate Fabrication | Manufacturing | Enterprise | ✓ | - | GW-OT-01 |
| Lumina Packaging | Manufacturing | Enterprise | ✓ | - | GW-OT-01 |
| Tethys Controls | Manufacturing | Enterprise | ✓ | - | GW-OT-01 |
| Hartwell & Crane LLP | Legal | Business+ | ✓ | ✓ | GW-HEALTHCARE-01 |
| Veritas Compliance Group | Legal | Enterprise | ✓ | - | GW-HEALTHCARE-01 |
| Quorum Advisory Partners | Legal | Business+ | ✓ | - | GW-HEALTHCARE-01 |

---

## 4 PAM Gateways on lab

| Gateway | Status | Network | Serves |
|---------|--------|---------|--------|
| GW-MSP-CORE | **existing** ("Do not touch") | ec2-user_gateway-net | FinTech MCs |
| GW-HEALTHCARE-01 | new container | gateway-net | Healthcare + Legal MCs |
| GW-SAAS-01 | new container | gateway-net | SaaS + Retail MCs |
| GW-OT-01 | new container | gateway-net | Manufacturing MCs |

---

## Demo flow: step by step

### 1. Open the WebUI via RBI

1. Open Keeper vault → navigate to `Keeper Manifest / Demo Brief`
2. Launch the RBI record `dsk-demo-20260507-webui-rbi`
3. The bearer token is pre-seeded - no manual entry needed
4. The workspace defaults to `/sdk` → shows `examples/msp-demo/` in the file tree

### 2. Show the MSP universe plan

```
File: examples/msp-demo/00-msp-universe.yaml
Action: Plan
```
 - Explains 18 MCs will be created/reconciled under the MSP tenant
 - Shows seat counts, plans, addon licensing

### 3. Show admin credential vault records

```
File: examples/msp-demo/01-mc-admin-vault.yaml
Action: Validate → Plan
```
 - 18 login records organised by industry in the WebUI
 - In Keeper vault: browse to `Keeper Manifest / MC Admin Credentials`

### 4. Show gateway infrastructure

```
File: examples/msp-demo/02-gateway-infrastructure.yaml
Action: Plan
```
 - Existing GW-MSP-CORE referenced by UID
 - 3 new gateways created with KSM OTT bootstrapping

### 5. Show a PAM industry pack (pick FinTech for demo)

```
File: examples/msp-demo/industries/fintech/fintech-pam.yaml
Action: Plan
```
 - SSH bastion with rotation → Meridian Trust
 - MySQL + PostgreSQL with rotation → Apex Payments + Cornerstone CU
 - RBI portals with autofill credentials
 - Full session recording on all targets

### 6. Show KSM applications

```
File: examples/msp-demo/ksm/ksm-applications.yaml
Action: Plan
```
 - 8 KSM apps across 6 MCs
 - Covers CI/CD, data pipelines, legal APIs, e-commerce webhooks

### 7. Apply MSP universe (live demo if requested)

```bash
# From WebUI: apply 00-msp-universe.yaml (creates/reconciles 18 MCs)
# Requires: MSP admin auth via commander provider
```

---

## Keeper Manifest WebUI quick reference

| Task | How |
|------|-----|
| Change workspace | Settings → Workspace path → `/sdk/examples/msp-demo` |
| Validate a manifest | File tree → click file → Validate button |
| Plan a manifest | File tree → click file → Plan (provider: commander for live) |
| Apply a manifest | File tree → click file → Apply (requires auth) |
| View plan output | Plan tab → JSON or YAML diff |
| Check file errors | Validation tab → inline schema errors with line numbers |

---

## Files in this demo library

```
examples/msp-demo/
  00-msp-universe.yaml          18 Managed Companies (msp-environment.v1)
  01-mc-admin-vault.yaml        18 admin login records (keeper-vault.v1)
  02-gateway-infrastructure.yaml  4 gateways + 5 PAM configs (pam-environment.v1)
  industries/
    fintech/fintech-pam.yaml    FinTech PAM pack (6 resources, 7 users)
    healthcare/healthcare-pam.yaml  Healthcare PAM pack (7 resources, 6 users)
    saas/saas-pam.yaml          SaaS PAM pack (6 resources, 4 users)
    manufacturing/manufacturing-pam.yaml  OT PAM pack (8 resources, 5 users)
    legal/legal-pam.yaml        Legal PAM pack (8 resources, 4 users) - NEW
  ksm/
    ksm-applications.yaml       8 KSM app vault records (keeper-vault.v1)
  BUGS-AND-IMPROVEMENTS.md      18 bugs + 4 improvements + Commander workarounds
  DEMO-BRIEF.md                 This file
```

---

## Known limitations and workarounds

| Issue | Status | Workaround |
|-------|--------|------------|
| `shared_folders` in keeper-vault.v1 not yet implemented | BUG-01 | Use Commander `keeper mkdir` + `keeper mv` |
| Flat record format rejected (must use fields[]) | BUG-02 | Fixed - all records use fields[] |
| Top-level `users[].rotation_settings` is preview-only | BUG-07 | Nested rotated users under resources[].users[] |
| `reference_existing` PAM config proposed for deletion | BUG-18 | Fixed in diff.py - now emits NOOP |
| `keeper-manifest` defaults to mock provider | BUG-16 | Always pass `--provider commander` |
| `pam project import` creates ghost gateways | BUG-17 | Re-associate via `PAMConfigurationEditCommand` |
| Multi-file plan/validate | IMPROVEMENT-04 | Use repeated `--include` paths |
| Cross-file references show as errors in single-file validate | Expected | Use `validate --include base.yaml --include resources.yaml` |

See `BUGS-AND-IMPROVEMENTS.md` for the full list.
