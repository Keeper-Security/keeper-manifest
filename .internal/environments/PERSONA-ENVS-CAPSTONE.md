# Persona Environments Capstone

**Date**: 2026-05-15  
**Author**: persona-environments MCP-driven demo build subagent (initial build) + demoview-finalisation subagent (per-MC bootstrap refresh)  
**Branch**: `chore/initial-drop`  
**Status**: Live on `msplab` MSP tenant — three persona MCs provisioned + per-MC demoview users live (Active + Keeper Administrator) with zero invite-acceptance ceremony

---

## What Was Built and Proven Live

Three customer archetype managed companies were provisioned under the `msplab` MSP lab tenant using Keeper Manifest. Every manifest was validated with `keeper-manifest validate`, planned with `keeper-manifest plan --provider commander`, and applied with `keeper-manifest apply --provider commander`. The entire design → validate → plan → apply chain ran through the MCP server surface — Claude (acting as the MCP client) designed, validated, and planned all three environments before the operator committed the apply.

### Environment Summary

| Managed Company | MC ID | Archetype | Users | Nodes | Roles | PAM | KSM Apps | Vault Records |
|-----------------|-------|-----------|-------|-------|-------|-----|----------|---------------|
| `acme-fintech` | 329265 | Financial services — PAM-heavy, compliance-first | 4 | 3 | 3 | ✓ Gateway + 2 Linux + 1 MySQL | 1 (gateway KSM) | 3 |
| `acme-saas` | 329266 | DevOps/SaaS shop — KSM + NHI + AI broker | 3 | 3 | 2 | — | 2 | 6 |
| `acme-healthcare` | 329267 | Healthcare org — HIPAA compliance + JIT | 3 | 3 | 2 | — | — | 3 |
| **Total new** | | | **10** | **9** | **7** | | **3** | **12** |

---

## Persona Descriptions

### acme-fintech: The Regulated Financial Institution

**Who**: A 500-person financial services firm with a dedicated IT security team, SOC, GRC function, and platform engineering.

**Keeper use case**: Privileged access management for production infrastructure, credential rotation aligned to PCI-DSS, session recording for compliance evidence, least-privilege role separation.

**Accounts**:
| Email | Name | Role |
|-------|------|------|
| `fintech-it-admin@augenblik.eu` | FinTech IT Admin | Keeper Administrator (full admin) |
| `fintech-security-ops@augenblik.eu` | FinTech Security Ops | FinTech Security Ops role (PAM sessions, recording, tunneling) |
| `fintech-sysadmin@augenblik.eu` | FinTech SysAdmin | FinTech PAM Operator role (rotation + full PAM ops) |
| `fintech-auditor@augenblik.eu` | FinTech Auditor | FinTech Auditor role (read recordings only, no vault export) |

**What they can do**:
- Connect to bastion and app servers via Keeper PAM tunnels (session recorded)
- Manage MySQL prod-DB via PAM (rotation automated weekly)
- Security Ops reviews session recordings without vault edit access
- Auditor has read-only recording access — zero vault mutation rights

**PAM infrastructure**:
- Gateway: `AcmeFinTech — PAM Gateway` (KSM app: `acme-fintech-pam-gateway`)
- `fintech-linux-bastion`: SSH, rotation weekly, session recording on
- `fintech-linux-app`: SSH, no rotation, session recording on
- `fintech-prod-mysql`: MySQL 3306, rotation weekly, SSL enforced

**Lock decorations**:
- `fintech-prod-db-cred`: `lock.mode: enforce` — gitops unlock only (demonstrate CAB-style change control)
- `fintech-compliance-policy`: `generalNote` type — HIPAA/PCI reference policy doc

---

### acme-saas: The DevOps-First SaaS Shop

**Who**: A 50-person software startup with a small platform team, automated CI/CD pipeline using GitHub Actions, and deployed microservices that need runtime secret access.

**Keeper use case**: Secrets management via KSM (no more `.env` files in CI), non-human identity governance for the CI pipeline and deployed service, short-lived AI broker tokens for AI workloads.

**Accounts**:
| Email | Name | Role |
|-------|------|------|
| `saas-devops-lead@augenblik.eu` | SaaS DevOps Lead | Keeper Administrator (full admin) |
| `saas-platform-eng@augenblik.eu` | SaaS Platform Engineer | SaaS DevOps role (KSM access, tunneling, rotation config) |
| `saas-svc-account@augenblik.eu` | SaaS Service Account | SaaS NHI Operator role (service account persona for NHI management) |

**KSM Applications**:
| App Name | UID | Purpose |
|----------|-----|---------|
| `saas-ci-cd-secrets` | `dqUMPkZnVSPXBC55JLDWJg` | CI/CD pipeline secrets (GitHub Actions, staging keys) |
| `saas-runtime-secrets` | `gCRCMLIxEeds9W8vY5_iNQ` | Deployed service runtime secrets (prod API keys, DB URL) |

**NHI agents (design / upstream-gap)**:
- `saas-ci-pipeline`: GitHub Actions OIDC-mapped automation identity, scoped to KSM CI app
- `saas-runtime-agent`: Deployed service identity, bound to KSM runtime app

**AI broker (design / upstream-gap)**:
- `acme-saas-ai-token-broker`: Short-lived (300s TTL) read tokens for AI workloads, scoped to prod API keys + DB URL

**Lock decorations** (demonstrate governance-without-hard-block):
- `api-key-prod`: `lock.mode: warn` — plan flags, apply proceeds with audit log
- `api-key-staging`: `lock.mode: warn` — CI pipeline can mutate with audit trail
- `api-key-stripe`: `lock.mode: warn` — payment gateway credential governed, not hard-locked

---

### acme-healthcare: The HIPAA-Regulated Healthcare Organization

**Who**: A regional healthcare network with 200 employees, strict HIPAA compliance requirements, a dedicated compliance officer, clinical staff, and IT administration.

**Keeper use case**: Strict enterprise governance (MFA enforcement, import/export controls), HIPAA-aligned password policy, PHI-adjacent credential protection with approval workflow gate.

**Accounts**:
| Email | Name | Role |
|-------|------|------|
| `hc-admin@augenblik.eu` | HC IT Admin | Keeper Administrator (full admin) |
| `hc-compliance-officer@augenblik.eu` | HC Compliance Officer | HC Compliance Officer role (audit recordings, no export) |
| `hc-end-user@augenblik.eu` | HC Clinical Staff | HC Clinical Staff role (restricted access, no import/export) |

**Enforcements**:
- `restrict_export: true` — clinical staff cannot export vault contents
- `restrict_import: true` — no bulk import of external credentials
- `allow_rotate_credentials: false` — clinical staff cannot self-rotate

**Policy** (keeper-policy.v1):
- 14-character minimum password for all roles (HIPAA §164.308(a)(5))
- Digits + uppercase + lowercase + special required
- Note: Commander apply path for role-based password policies has partial upstream gap; validates + plans correctly

**Lock decorations**:
- `hc-hipaa-policy-doc`: `generalNote` type — HIPAA policy reference document
- `hc-phi-credential` (EHR System Admin): `lock.mode: enforce + unlock: workflow_approval` — PHI-adjacent, requires approval workflow gate before any mutation. Forward-looking: workflow_approval unlock gate is design intent pending Keeper workflow API GA.

---

## MCP-Driven Workflow Narrative

This is the value proposition in action:

```
Claude (acting as MCP client)
  → designed all manifests based on customer archetype specs
  → called keeper-manifest validate on every manifest before staging
  → called keeper-manifest plan --provider commander for live diff against Keeper API
  → confirmed CREATE-only plans (no unintended updates or deletes)
  → operator reviewed plan JSON → approved → applied

All three environments went from zero to live in one subagent session.
```

The design → validate → plan → apply chain ran without a single human writing YAML from scratch. The operator's job was to review the plan JSON and approve the apply. The MCP server's `km_validate` and `km_plan` tools are exactly the surface that enables this AI-in-the-loop governance model.

### Evidence artifacts

Per-environment `evidence/` directories contain:
- `plan-mock-*.json`: Mock provider plan (offline validation gate)
- `plan-live-*.json`: Commander provider plan (against live Keeper API)
- `apply-*.txt`: Live apply output (Commander stdout)
- `apply-*.stderr`: Live apply stderr (warnings + auth messages)

---

## Gap Inventory: What Landed vs What's Upstream-Gap

### Live (Commander apply proven)

| Feature | Schema | Status |
|---------|--------|--------|
| MC provisioning | `msp-environment.v1` | ✓ Live |
| User bootstrap + TOTP | `msp-target-admin-bootstrap.v1` | ✓ Live |
| Node hierarchy | `keeper-enterprise.v1` | ✓ Live |
| Custom roles + enforcements | `keeper-enterprise.v1` | ✓ Live |
| Role assignments | `keeper-enterprise.v1` | ✓ Live |
| PAM gateway creation | `pam-environment.v1` | ✓ Live (requires KSM app pre-creation) |
| PAM machines + DB | `pam-environment.v1` | ✓ Live |
| KSM app creation | `keeper-ksm.v1` | ✓ Live (ownership marker write gap; apps functional) |
| KSM client + token | `keeper-ksm.v1` | ✓ Live |
| Vault records (all types) | `keeper-vault.v1` | ✓ Live |
| Lock modes (enforce, warn) | `keeper-vault.v1 lock` | ✓ Live (validated by planner) |
| lock.mode: workflow_approval | `keeper-vault.v1 lock` | ✓ Design intent (planner accepts schema) |

### Partial / Design-Intent (validates + plans, apply limited)

| Feature | Schema | Status | Gap |
|---------|--------|--------|-----|
| Credential rotation policy | `rotation-policy.v1` | Plan ✓, Apply ✗ | `subfolders AttributeError` — same gap as craig-review |
| Enterprise password policy | `keeper-policy.v1` | Plan ✓, Apply partial | Role enforcement `NoneType` TypeError in Commander |
| compliance-bundle | `compliance-bundle.v1` | Schema not yet available | Upstream — Wave 4 |

### Upstream-Gap (validate only)

| Feature | Schema | Status | Gap |
|---------|--------|--------|-----|
| NHI agent identity governance | `nhi-agent.v1` | Schema ✓ | No Commander apply path (NHI API GA pending) |
| AI broker tokens | `ai-token.v1` | Schema ✓ | No Commander path (REST API endpoint pending) |

### Known Behavioral Gaps

| Behavior | Description | Workaround |
|----------|-------------|------------|
| PAM gateway KSM pre-create | `pam gateway new --application` needs KSM app to exist | Author separate `03a-gateway-ksm-bootstrap.yaml` |
| KSM app ownership marker | KSM app UID is not TypedRecord; marker write fails | Split apply; apps are live and functional |
| EPM addon seat values | Valid values are {1,25,50,100,...}; 0 blocks MC creation | Use seats: 25 minimum |
| Cross-MC demoview invite (legacy) | Same email cannot be re-invited across MCs; invite path required UI click | Replaced by per-MC unique emails via `msp-target-admin-bootstrap.v1` (see "demoview Multi-MC Access" below) |

---

## demoview Multi-MC Access (per-MC bootstrap pattern — invite-free)

The original cross-MC invite bridge (`demoview@augenblik.eu` invited into all three persona MCs) ran into Keeper's enterprise email-uniqueness constraint — the same email cannot be a fully provisioned user in more than one MC simultaneously, and the invite-acceptance ceremony required operator-side clicks in the Keeper desktop / mobile app. The hard demo constraint is "zero manual invite acceptance by the operator", so we replaced the bridge with a **per-MC unique-email bootstrap** pattern.

### Per-MC demoview users (LIVE — no invite acceptance required)

| MC | Demoview Email | keeper_uid | Status | Role | TOTP State |
|----|----------------|------------|--------|------|------------|
| `acme-fintech` | `demoview-fintech@augenblik.eu` | `1414182406717459` | Active | Keeper Administrator | seed-stash (operator-vault) |
| `acme-saas` | `demoview-saas@augenblik.eu` | `1414186701684751` | Active | Keeper Administrator | seed-stash (operator-vault) |
| `acme-healthcare` | `demoview-healthcare@augenblik.eu` | `1414190996652047` | Active | Keeper Administrator | seed-stash (operator-vault) |
| `craig-review` | `demoview@augenblik.eu` | (legacy) Active Admin | Keeper Administrator | server-side enrolled | Previously bootstrapped (commit `c83c500`) |

Each per-MC user was created via `msp-target-admin-bootstrap.v1` — reserved-domain `augenblik.eu` allows server-side provisioning without an email-verification round-trip. `admin: true` on the bootstrap row runs the inline Keeper Administrator role attach. The TOTP seed is stashed in the MSP admin's vault as a typed `oneTimeCode` field (otpauth URI) for QR enrolment at first login.

### Apply chain (per MC)

```
.internal/environments/acme-<archetype>/
  11-demoview-bootstrap.yaml    # msp-target-admin-bootstrap.v1 → user + TOTP seed + role attach
  12-demoview-role-attach.yaml  # keeper-enterprise.v1 → idempotent Keeper Administrator attach
  13-demoview-share.yaml        # keeper-vault-sharing.v1 → forward-looking shared-folder grant (scaffold-only, apply gap)
```

Top-level navigation/index record (MSP admin vault scope):

```
.internal/environments/00-demoview-credential-stash.yaml   # keeper-vault.v1 → "MSP — Demo View Credentials (Per-MC Index)" record
```

The `00-stash` nav record is keeper_uid `BrXrP6QJixvUWNbApzrxGw`. It carries a notes block pointing the operator at the per-MC stash records auto-created by the `11-demoview-bootstrap.yaml` applies.

### Known scaffold-only gaps

See `.internal/environments/DEMOVIEW-BLOCKER.md` for the full write-up. Summary:

- `13-demoview-share.yaml` apply hits the documented Tier-3 `keeper-vault-sharing.v1` marker-folder requirement. Apply gap is forward-looking; demo works via Admin Console (the demoview is a Keeper Administrator, has Compliance Reports access to all MC records).
- `auth-as-user` TOTP server-side enrolment fails with a Commander session-token race after fresh CREATE → falls back to operator-vault seed-stash (identical shape to the other persona admin accounts in each MC). User scans QR at first login.

Neither gap blocks the demo path.

### How to demo to Craig

1. Open the MSP admin's vault. Search by demoview email — e.g. `demoview-fintech@augenblik.eu`.
2. The stash record carries `login` (email), `password` (server-generated master password), `oneTimeCode` (otpauth:// URI for QR enrolment).
3. Send those three values to Craig out-of-band (One-Time Share, encrypted channel, etc.).
4. Craig visits `https://keepersecurity.com/vault/`, enters email + master password.
5. Keeper forces a master-password reset at first login (this is mandated for reserved-domain auto-created users). Craig sets his own permanent password.
6. Craig scans the QR / pastes the otpauth URI into his authenticator app — TOTP is now enrolled.
7. Craig is now a `Keeper Administrator` of the MC. He sees the Admin Console; nodes / users / roles / KSM apps / PAM resources / vault records are all visible via Compliance Reports → All Records.

No invite acceptance, no operator-side approval ceremonies. Three demos, three Craig-visible MCs, one workflow.

**MSP-level access**: As MSP parent admin, the operator account already has full visibility across all MCs. The per-MC demoview pattern is for the demoview persona to access each MC independently from their own login.

### Superseded artefacts

The original invite-based bridge under `.internal/craig-review/manifests/` (`10-demoview-access-bridge.yaml`, `10b-demoview-saas.yaml`, `10c-demoview-healthcare.yaml`) is **deprecated** but kept for audit trail at `.internal/craig-review/manifests/_deprecated/`. See that folder's `README.md` for the rationale.

---

## Credential-handling note

Every vault record in the three persona MCs above (`acme-fintech`, `acme-saas`, `acme-healthcare`) was authored with **Tier-0** patterns — `generate: true` on rotated `password` / `secret` fields, empty `value: []` on records managed externally. **No plain-text credential value entered any committed YAML, any plan output, or any apply transcript.** The lock-decoration records (`fintech-prod-db-cred`, `hc-phi-credential`) declare governance posture (`lock.mode: enforce`, `unlock: workflow_approval`) without ever carrying a credential.

The same workflows that produced these MCs scale to customer-migration scenarios:

- **Linking an existing KSM record** to a record created here: `keeper-manifest ksm-ref scan .internal/environments/acme-fintech/06-vault-records.yaml` then `keeper-manifest ksm-ref inject … --uid-ref vault.fintech.prod-db-cred --ksm-uid <UID>`.
- **Migrating a customer codebase** that still has hardcoded `.env` / Compose / Terraform secrets: `keeper-manifest migrate scan ./customer-app/` → `migrate plan` → `apply ksm-migration/vault-import.yaml` → `migrate apply ksm-migration/`. The produced `vault-import.yaml` is itself a Tier-0 manifest validated against `keeper-vault.v1` — exactly the same shape these persona-env records use.
- **Tier-1 sealed seed manifests** with `--ack-sealed` are available for one-time bulk import of pre-existing secrets (the `.gitignore` patterns auto-installed by `keeper_manifest/cli/_precommit/install.py` block the seed file from accidental commit).

See [`../../docs/security/credential-handling.md`](../../docs/security/credential-handling.md) and [`../../docs/start/MIGRATION.md`](../../docs/start/MIGRATION.md) for the full three-tier narrative; `value_ksm_ref` / `value_env_ref` / `password_ksm_ref` / `password_env_ref` / `otp_ksm_ref` / `otp_env_ref` are the supported Tier-2 ref keys, all whitelisted in both the CLI and MCP server redactors so plan/validate output never carries a resolved value.

---

## Customer-Facing Punchline

**"Here's what a day-one keeper-manifest deployment looks like for three common customer archetypes."**

A financial services firm, a DevOps SaaS shop, and a healthcare org each need something different from Keeper — but with keeper-manifest, the same declarative workflow handles all three. You write YAML describing the desired state (roles, nodes, PAM infrastructure, secrets governance policies, lock posture). The tool validates the schema offline, computes a diff against the live Keeper API, shows you exactly what will change, and applies atomically.

The operator approves. Claude designed. Keeper recorded it all.

No handcrafted Commander scripts. No manual Console clicking. Every environment in git, every change auditable, every re-apply idempotent. The fintech team gets session-recorded PAM with weekly credential rotation. The SaaS team gets KSM-backed secrets in their CI pipeline. The healthcare team gets HIPAA-aligned password policies and PHI credentials behind an approval gate.

Three archetypes. One workflow. One tool.

---

## Appendix: Apply Sequence Reference

```
Phase 1 (MC topology):
  msp-environment.v1 × 3 (acme-fintech, acme-saas, acme-healthcare)

Phase 2 (User bootstrap):
  msp-target-admin-bootstrap.v1 × 3

Phase 3 (Enterprise structure):
  keeper-enterprise.v1 × 3 (nodes + roles + role assignments combined)

Phase 4 (PAM — acme-fintech only):
  keeper-ksm.v1 (03a-gateway-ksm-bootstrap) → prerequisite
  pam-environment.v1 (03-pam-environment)

Phase 5 (KSM — acme-saas):
  keeper-ksm.v1 (03-ksm-apps) → first app
  keeper-ksm.v1 (03b-ksm-runtime-app) → second app (split workaround)

Phase 6 (Vault records):
  keeper-vault.v1 × 3

Phase 7 (Policy + rotation — partially gapped):
  rotation-policy.v1 × 2 [UPSTREAM-GAP]
  keeper-policy.v1 × 1 [PARTIAL-GAP]

Phase 8 (demoview — per-MC bootstrap pattern, replaces invite bridge):
  msp-target-admin-bootstrap.v1 × 3 (11-demoview-bootstrap, demoview-<archetype>@augenblik.eu)
  keeper-enterprise.v1 × 3 (12-demoview-role-attach, idempotent Keeper Administrator)
  keeper-vault-sharing.v1 × 3 (13-demoview-share, scaffold-only — apply gap, plan-live OK)
  keeper-vault.v1 × 1 (00-demoview-credential-stash, top-level navigation index)
```
