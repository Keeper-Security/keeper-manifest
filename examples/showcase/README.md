# Keeper Manifest — MSP Showcase

A comprehensive, **sanitized**, layered manifest set exercising **all 58**
manifest families against a fictional MSP (`acme-demo`) with **18 Managed
Companies (MCs)** across **6 verticals** (FinTech · Healthcare · Retail · SaaS
· Manufacturing · Legal — 3 MCs each).

> **OFFLINE / PUBLIC examples.** Every value is illustrative. No real UIDs,
> emails, IPs, or KSM record UIDs. Emails use `@example.com` / `@augenblik.eu`,
> record UIDs use `REPLACE_WITH_YOUR_*`, IPs use RFC-5737 ranges
> (`192.0.2.0/24`). `manager:` marker = `keeper-manifest-showcase`.

Validate any file offline (no tenant, no network):

```bash
keeper-manifest validate examples/showcase/<path>.yaml
```

All 95 manifests in this tree validate clean under the mock provider.

---

## Layer map

| Layer | Path | Schema(s) | Auth context | Purpose |
|---|---|---|---|---|
| **0 · Universe** | `00-msp-universe.yaml` | `msp-environment.v1` | **MSP-admin** | The 18 MCs, plans, seats, add-ons. The root of the demo. |
| **1 · Bootstrap** | `bootstrap/<mc>.yaml` (18) | `msp-target-admin-bootstrap.v1` | **MSP-admin** | One target-admin per MC, `admin: true`, TOTP enrol, reserved-domain email. Run **after** the universe, **before** any per-MC stack. |
| **2 · Shared infra** | `shared/01-gateways.yaml`, `shared/02-ksm-platform-apps.yaml` | `pam-environment.v1`, `keeper-ksm.v1` | **MSP-admin** | Shared PAM gateways (4) + platform KSM apps (CI / drift-watch / MCP). |
| **3 · Per-MC stacks** | `per-mc/<vertical>/*.yaml` | 35 families | **MC-admin** | One representative MC per vertical drives the 20 Commander-backed + 15 partial families. |
| **4 · Personas** | `personas/*.yaml` + `personas/README.md` | 9 families | mixed (per-file) | One slice per operator persona — the "who runs what" view. |
| **5 · Non-MSP MC** | `non-msp-mc/<company>/*.yaml` + README | enterprise/pam/ksm/vault/rotation/siem | **MC-admin** | 2-3 STANDALONE enterprise customers — same families, no MSP parent. |
| **6 · Roadmap-gap** | `roadmap-gap/*.yaml` (20) | 16 upstream-gap + 2 REST/env + 2 CLI-shim | n/a (mock/plan only) | `# STATUS: ROADMAP` slices — validate + mock plan ONLY, never live. |

---

## Apply choreography (live order)

Mixed MSP-admin + MC-admin operations in a **single** apply are **unsupported**
(see *Auth-context split* below). Run in two auth phases:

**Phase A — MSP-admin auth (parent tenant):**

```bash
# 1. Create/reconcile the 18 MCs
keeper-manifest apply --provider commander 00-msp-universe.yaml

# 2. Bootstrap one target admin per MC (loop over bootstrap/*.yaml)
keeper-manifest apply --provider commander bootstrap/fintech-meridian.yaml
#    ... repeat per MC ...

# 3. Shared PAM gateways + platform KSM apps
keeper-manifest apply --provider commander shared/01-gateways.yaml
keeper-manifest apply --provider commander shared/02-ksm-platform-apps.yaml
```

**Phase B — MC-admin auth (re-auth per MC, using the bootstrapped admin):**

```bash
# Per MC, in dependency order: enterprise/scim -> pam -> ksm -> vault ->
# vault-sharing -> rotation -> workflow -> compliance.
keeper-manifest apply --provider commander per-mc/fintech/enterprise.yaml
keeper-manifest apply --provider commander per-mc/fintech/pam-environment.yaml
keeper-manifest apply --provider commander per-mc/fintech/ksm.yaml
keeper-manifest apply --provider commander per-mc/fintech/vault.yaml
keeper-manifest apply --provider commander per-mc/fintech/vault-sharing.yaml
keeper-manifest apply --provider commander per-mc/fintech/rotation.yaml
keeper-manifest apply --provider commander per-mc/fintech/workflow.yaml
keeper-manifest apply --provider commander per-mc/fintech/compliance-bundle.yaml
```

**Non-MSP-MC** (`non-msp-mc/`) skips Phase A entirely — apply directly under
that company's own admin auth.

---

## Auth-context split (read before you apply)

- **MSP-admin** (parent tenant) owns: `msp-environment.v1`,
  `msp-target-admin-bootstrap.v1`, and shared infra you choose to host at the
  parent.
- **MC-admin** (per-company) owns: everything inside that MC — enterprise,
  vault, PAM, KSM, policy, compliance, etc.
- **Do not mix them in one apply.** Re-authenticate between Phase A and Phase B.
  A single manifest carrying both MSP and MC operations is unsupported and will
  not reconcile cleanly.

---

## Footguns encoded in this tree

| ID | Footgun | Where it shows up |
|---|---|---|
| BUG-01 | `keeper-vault` `shared_folders` Commander workaround | `per-mc/fintech/vault.yaml` header |
| BUG-22 | nested `pamUser` needs a post-apply step | `per-mc/*/pam-environment.yaml` headers |
| — | enterprise `--plan-ignore-fields enforcements` | `per-mc/*/enterprise.yaml`, `personas/customer-admin.yaml` |
| — | KSM re-plan marker (idempotency caveat) | `shared/02-ksm-platform-apps.yaml`, `per-mc/*/ksm.yaml` |
| — | never `--provider mock` for live | every header's Usage block |
| — | cross-file `uid_ref` → use `mode: reference_existing` | `per-mc/fintech/pam-environment.yaml` (references shared `gw.msp.core`) |

---

## Per-family support-bucket coverage (all 58)

Buckets (from `capability_audit.py`): **CB** = Commander-backed (live-capable) ·
**P** = partial (live with caveats) · **RE** = REST/env-only · **CS** = CLI-shim
(mock only) · **RG** = upstream-gap ROADMAP (mock/plan only).

### Commander-backed — 20 (live-capable)

| Family | Bucket | Exercised in |
|---|---|---|
| `msp-environment.v1` | CB | `00-msp-universe.yaml`, `personas/msp-administrator.yaml` |
| `msp-target-admin-bootstrap.v1` | CB | `bootstrap/*.yaml` (18) |
| `pam-environment.v1` | CB | `shared/01-gateways.yaml`, `per-mc/fintech`, `per-mc/manufacturing`, `non-msp-mc/northwind-industries` |
| `keeper-ksm.v1` | CB | `shared/02-ksm-platform-apps.yaml`, `per-mc/fintech`, `per-mc/retail`, `non-msp-mc/{atlas,northwind}`, `personas/ksm-owner-devsecops` |
| `keeper-vault.v1` | CB | `per-mc/fintech/vault.yaml`, `non-msp-mc/blackpeak-capital/vault.yaml`, `personas/vault-records-admin` |
| `keeper-vault-sharing.v1` | CB | `per-mc/fintech/vault-sharing.yaml` |
| `keeper-enterprise.v1` | CB | `per-mc/fintech/enterprise.yaml`, `non-msp-mc/*`, `personas/customer-admin` |
| `keeper-scim.v1` | CB | `per-mc/healthcare/scim.yaml`, `personas/identity-compliance-officer` |
| `keeper-policy.v1` | CB | `per-mc/healthcare/policy.yaml`, `personas/security-architect` |
| `rotation-policy.v1` | CB | `per-mc/fintech/rotation.yaml`, `non-msp-mc/blackpeak-capital/rotation.yaml` |
| `keeper-workflow.v1` | CB | `per-mc/fintech/workflow.yaml` |
| `workflow-gate.v1` | CB | `per-mc/saas/workflow-gate.yaml` |
| `keeper-saas-rotation.v1` | CB | `per-mc/retail/saas-rotation.yaml` |
| `keeper-siem.v1` | CB | `per-mc/healthcare/siem.yaml`, `non-msp-mc/atlas-logistics/siem.yaml` |
| `keeper-tunnel.v1` | CB | `per-mc/retail/tunnel.yaml` |
| `device-approval.v1` | CB | `per-mc/healthcare/device-approval.yaml` |
| `keeper-automator.v1` | CB | `per-mc/retail/automator.yaml` |
| `keeper-enterprise-api-key.v1` | CB | `per-mc/saas/enterprise-api-key.yaml` |
| `keeper-manifest-spec.v1` | CB | `per-mc/legal/manifest-spec.yaml` |
| `epm-policy.v1` | CB | `per-mc/saas/epm-policy.yaml` |

### Partial — 15 (live with caveats)

| Family | Bucket | Exercised in |
|---|---|---|
| `pam-connection-profile.v1` | P | `per-mc/healthcare/connection-profile.yaml`, `personas/pam-administrator` |
| `keeper-pam-extended.v1` | P | `per-mc/manufacturing/pam-extended.yaml` |
| `keeper-privileged-access.v1` | P | `per-mc/manufacturing/privileged-access.yaml` |
| `jit-access.v1` | P | `per-mc/healthcare/jit.yaml` |
| `gateway-ha.v1` | P | `per-mc/saas/gateway-ha.yaml` |
| `keeper-integrations-events.v1` | P | `per-mc/retail/integrations-events.yaml` |
| `keeper-integrations-identity.v1` | P | `per-mc/saas/integrations-identity.yaml` |
| `keeper-drive.v1` | P | `per-mc/legal/keeper-drive.yaml` |
| `keeper-epm.v1` | P | `per-mc/legal/keeper-epm.yaml` |
| `compliance-bundle.v1` | P | `per-mc/fintech/compliance-bundle.yaml`, `personas/compliance-engineer` |
| `continuous-evidence-stream.v1` | P | `per-mc/manufacturing/continuous-evidence.yaml` |
| `cmmc-profile.v1` | P | `per-mc/manufacturing/cmmc-profile.yaml` |
| `dora-profile.v1` | P | `per-mc/legal/dora-profile.yaml` |
| `cspm-remediation.v1` | P | `per-mc/legal/cspm-remediation.yaml` |
| `secret-scanner-bridge.v1` | P | `per-mc/legal/secret-scanner.yaml` |

### REST/env-only — 2

| Family | Bucket | Exercised in |
|---|---|---|
| `ai-token.v1` | RE | `per-mc/saas/ai-token-broker.yaml`, `roadmap-gap/ai-token.yaml`, `personas/ai-platform-lead` |
| `keeper-ai-policy.v1` | RE | `roadmap-gap/keeper-ai-policy.yaml`, `personas/ai-platform-lead` |

### CLI-shim — 2 (mock only)

| Family | Bucket | Exercised in |
|---|---|---|
| `keeper-k8s-eso.v1` | CS | `roadmap-gap/keeper-k8s-eso.yaml` |
| `keeper-terraform.v1` | CS | `roadmap-gap/keeper-terraform.yaml` |

### Upstream-gap ROADMAP — 16 (mock/plan only, never live)

| Family | Bucket | Exercised in |
|---|---|---|
| `nhi-agent.v1` | RG | `roadmap-gap/nhi-agent.yaml` |
| `ai-agent.v1` | RG | `roadmap-gap/ai-agent.yaml` |
| `cloud-jit.v1` | RG | `roadmap-gap/cloud-jit.yaml` |
| `db-access-policy.v1` | RG | `roadmap-gap/db-access-policy.yaml` |
| `agent-memory-policy.v1` | RG | `roadmap-gap/agent-memory-policy.yaml` |
| `agentic-skill-policy.v1` | RG | `roadmap-gap/agentic-skill-policy.yaml` |
| `mcp-server-allowlist.v1` | RG | `roadmap-gap/mcp-server-allowlist.yaml` |
| `mcp-secrets-binding.v1` | RG | `roadmap-gap/mcp-secrets-binding.yaml` |
| `ai-act-profile.v1` | RG | `roadmap-gap/ai-act-profile.yaml` |
| `ai-agent-trust-chain.v1` | RG | `roadmap-gap/ai-agent-trust-chain.yaml` |
| `keeper-agent-kit.v1` | RG | `roadmap-gap/keeper-agent-kit.yaml` |
| `pipeline-ephemeral-environment.v1` | RG | `roadmap-gap/pipeline-ephemeral-environment.yaml` |
| `itsm-approval-gate.v1` | RG | `roadmap-gap/itsm-approval-gate.yaml` |
| `slack-approval-gate.v1` | RG | `roadmap-gap/slack-approval-gate.yaml` |
| `spiffe-binding.v1` | RG | `roadmap-gap/spiffe-binding.yaml` |
| `pqc-policy.v1` | RG | `roadmap-gap/pqc-policy.yaml` |

**Coverage: 58 / 58 families.**

---

## The 18 Managed Companies

| Vertical | Managed Companies |
|---|---|
| FinTech | Meridian Trust Partners · Apex Payment Solutions · Cornerstone Credit Union |
| Healthcare | Helix Diagnostics Inc · Cardeon Medical Systems · PacificCare Clinics |
| Retail | Elevate Commerce Group · Nordic Goods Co · Prism Marketplace |
| SaaS | Stackwise Labs · Aurea Analytics · Nexbridge Systems |
| Manufacturing | Irongate Fabrication · Lumina Packaging · Tethys Controls |
| Legal | Hartwell & Crane LLP · Veritas Compliance Group · Quorum Advisory Partners |

Per-MC stacks use **one representative MC per vertical** to keep the family
matrix readable; the pattern copies to the other two MCs in each vertical by
swapping names, `uid_ref` prefixes, and the bootstrap admin email.
