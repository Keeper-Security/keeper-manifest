# Keeper Manifest — MSP Showcase Walkthrough

A persona-driven tour of the **18-Managed-Company MSP universe** in
[`examples/showcase/`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/showcase/),
the sanitized manifest set that exercises **all 58 Keeper Manifest families**
against a fictional MSP (`acme-demo`).

> **Everything below is offline and reproducible.** Every command in this guide
> runs under the **mock provider** (`--provider mock`) — no tenant, no network,
> deterministic output. The `plan` excerpts are real captures from running the
> showcase manifests through `keeper-manifest --provider mock` on
> `release/v0.1.0`. Nothing here was applied to a live tenant.

---

## What this showcase is

`examples/showcase/` is a layered manifest tree that models an MSP operating
**18 Managed Companies (MCs)** across **6 verticals** — FinTech, Healthcare,
Retail, SaaS, Manufacturing, and Legal (3 MCs each). The layers:

| Layer | Path | Auth context | Purpose |
|---|---|---|---|
| 0 · Universe | `00-msp-universe.yaml` | MSP-admin | The 18 MCs, plans, seats, add-ons. |
| 1 · Bootstrap | `bootstrap/<mc>.yaml` (18) | MSP-admin | One target-admin per MC. |
| 2 · Shared infra | `shared/*.yaml` | MSP-admin | Shared PAM gateways + platform KSM apps. |
| 3 · Per-MC stacks | `per-mc/<vertical>/*.yaml` | MC-admin | One representative MC per vertical drives 35 families. |
| 4 · Personas | `personas/*.yaml` | mixed | The "who runs what" slices — the spine of this guide. |
| 5 · Non-MSP MC | `non-msp-mc/<company>/*.yaml` | MC-admin | Standalone customers, no MSP parent. |
| 6 · Roadmap-gap | `roadmap-gap/*.yaml` (20) | n/a | `# STATUS: ROADMAP` slices — validate + mock plan only. |

Full tree map: [`examples/showcase/README.md`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/showcase/README.md).

### The honesty model

Every family carries a **support bucket** from
[`docs/capabilities/CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md).
This guide labels each family the operator touches with its bucket so you never
mistake a rehearsal for a live capability:

| Bucket | Count | Meaning | Live apply? |
|---|:---:|---|---|
| **Commander-backed** | 21 | Concrete Commander write path, live-proven. | Yes (row notes call out readback gaps). |
| **Partial** | 17 | Wired + verified offline; live with documented caveats. | Yes, with caveats. |
| **REST/env-only** | 2 | Endpoint-driven; no Commander verb. | Only with the REST endpoint env var set. |
| **CLI-shim** | 2 | Delivered via `kubectl` / `terraform`. | `apply(mock)` is in-memory only. |
| **Upstream-gap ROADMAP** | 16 | Validates + mock-applies; no Commander path. | **Never live** — names a recheck trigger. |

**58 = 21 + 17 + 2 + 2 + 16.** A "roadmap" family is shown so you can see the
declarative shape today, but it has no `--provider commander` apply path and
must never be implied to apply live.

### MSP vs non-MSP framing

The default story is an MSP managing many MCs, which forces a **two-phase auth
choreography**:

- **MSP-admin** (parent tenant) owns MC creation (`msp-environment.v1`),
  target-admin bootstrap (`msp-target-admin-bootstrap.v1`), and any shared infra
  hosted at the parent.
- **MC-admin** (per-company) owns everything inside one org — enterprise, vault,
  PAM, KSM, policy, compliance.
- **You cannot mix the two in a single apply.** Re-authenticate between phases.

A **standalone enterprise** (see the [Non-MSP section](#non-msp-single-enterprise))
drives the exact same families under one identity, skipping Phase A entirely.
The declarative contract does not care whether you are an MSP or a single
enterprise — that is the point.

---

## Running the showcase offline

The mock provider is the safe, deterministic lane used throughout this guide:

```bash
# Validate any showcase manifest (schema + cross-ref, no tenant):
keeper-manifest validate examples/showcase/<path>.yaml

# Plan against manifest state only (mock = offline, reproducible):
keeper-manifest --provider mock plan examples/showcase/<path>.yaml
```

Mock `plan` always prints a banner reminding you it is not live:

```text
⚠  Running with mock provider — discovery is skipped; plan reflects manifest state only.
   Pass --provider commander to run against a live Keeper tenant.
```

Exit codes: `validate` → `0` ok / `2` schema invalid; `plan` → `0` no changes /
`2` changes pending. A clean showcase manifest validates `0` and plans `2`
(all rows are `create` against an empty mock tenant).

**Live apply choreography** (for reference — do **not** run against a tenant
from this guide): Phase A under MSP-admin auth applies the universe, the
bootstrap admins, then shared infra; Phase B re-auths per MC and applies the
per-MC stack in dependency order. Full order in
[`examples/showcase/README.md`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/showcase/README.md).

---

## Personas

Nine persona slices live under `examples/showcase/personas/`. Each is the
smallest manifest a given role would own. Only the **MSP Administrator** runs
under MSP-parent auth; every other persona runs under **MC-admin** auth.

---

### 1 · MSP Administrator

**Who / what they want.** The MSP operator who owns the parent tenant and
onboards customers. They want to declare a fleet of Managed Companies — plans,
seats, add-ons — and reconcile drift between the manifest and the live MSP
registry.

**Families exercised**

| Family | Bucket |
|---|---|
| `msp-environment.v1` | Commander-backed |

**Auth context:** MSP-parent (the only persona that creates MCs).

**Commands** (slice = a 3-MC onboarding wave; full fleet = `00-msp-universe.yaml`):

```bash
keeper-manifest validate examples/showcase/personas/msp-administrator.yaml
keeper-manifest --provider mock plan examples/showcase/personas/msp-administrator.yaml
# Live (Phase A, MSP-admin auth):
# keeper-manifest --provider commander apply examples/showcase/00-msp-universe.yaml
```

**Expected output (mock, real capture):**

```text
$ keeper-manifest --provider mock validate examples/showcase/personas/msp-administrator.yaml
ok: msp-environment.v1 (3 managed_companies)

$ keeper-manifest --provider mock plan examples/showcase/personas/msp-administrator.yaml
                        Plan: persona-msp-administrator
 Action   Type              uid_ref            Title                  Keeper UID
 create   managed_company   Helix Diagnostics  Helix Diagnostics Inc  -
 create   managed_company   Meridian Trust     Meridian Trust Partne  -
 create   managed_company   Prism Marketplace  Prism Marketplace      -
+3 create, ~0 update, -0 delete, !0 conflict, ·0 noop
```

The full universe plans **+18 create** (one row per MC).

**Honest caveats.** `msp-environment.v1` create/verify/surgical-teardown is
live-proven, but **manifest-driven managed-company deletion is effectively
disabled** against live tenants: Commander exposes no persisted per-MC ownership
marker, so `plan --allow-delete` never selects a live MC as a deletion
candidate. Use explicit Commander `msp-remove <id>` for live removal. A benign
fresh-create UPDATE row can appear on re-plan.

**Live evidence — APPLY-PROVEN (live, RC=0):**
[`docs/live-proof/2026-06-05-msp-showcase-live-proof.md`](../live-proof/2026-06-05-msp-showcase-live-proof.md).
`msp-environment.v1` reconciled 18 MCs (`+0 create ~14 update ·4 noop`, **0 delete**)
and `msp-target-admin-bootstrap.v1` provisioned 18 MC admins (2 new + 16 idempotent)
under MSP-admin auth — see Layer 0 / Layer 1 in the per-layer results table. Prior MSP proof:
[`docs/live-proof/2026-06-03-msp-live-proof.md`](../live-proof/2026-06-03-msp-live-proof.md).

---

### 2 · Customer (per-MC) Admin

**Who / what they want.** The administrator inside a single Managed Company
(Apex Payments here). They manage only their own org — nodes, users, roles — and
want their enterprise structure expressed declaratively.

**Families exercised**

| Family | Bucket |
|---|---|
| `keeper-enterprise.v1` | Commander-backed |

**Auth context:** MC-admin (not MSP-parent).

**Commands:**

```bash
keeper-manifest validate examples/showcase/personas/customer-admin.yaml
keeper-manifest --provider mock plan examples/showcase/personas/customer-admin.yaml
# Live (Phase B, MC-admin auth) — note the enforcements footgun below:
# keeper-manifest --provider commander apply examples/showcase/personas/customer-admin.yaml \
#   --plan-ignore-fields enforcements
```

**Expected output (mock, real capture):**

```text
$ keeper-manifest --provider mock validate examples/showcase/personas/customer-admin.yaml
ok: keeper-enterprise.v1 (4 uid_refs)

$ keeper-manifest --provider mock plan examples/showcase/personas/customer-admin.yaml
                              Plan: customer-admin
 Action   Type              uid_ref          Title                Keeper UID
 create   enterprise_node   node.apex.root   Apex Payment Soluti  -
 create   enterprise_node   node.apex.paym   Payments Platform    -
 create   enterprise_user   user.apex.admin  admin@apex-payments  -
 create   enterprise_role   role.apex.platf  Apex Platform Admin  -
+4 create, ~0 update, -0 delete, !0 conflict, ·0 noop
```

**Honest caveats.** Enterprise nodes, roles, users, and memberships are
live-proven. **Role enforcement rows write correctly but Commander omits them
from plan readback**, so they look like perpetual drift — apply with
`--plan-ignore-fields enforcements` to suppress the false delta.

**Live evidence — PLAN-VALIDATED; live apply pending per-MC MC-admin auth.**
`keeper-enterprise.v1` is an MC-admin family and was **deliberately not applied** in the
2026-06-05 showcase run: bringing it live requires re-authenticating as each MC's
bootstrapped admin (the MSP session must not mutate the parent enterprise). See the
"need MC-admin auth" / auth-split section of
[`docs/live-proof/2026-06-05-msp-showcase-live-proof.md`](../live-proof/2026-06-05-msp-showcase-live-proof.md).
Enterprise apply itself is independently live-proven in the prior lab capture:
[`docs/live-proof/2026-06-03-lab-live-proof.md`](../live-proof/2026-06-03-lab-live-proof.md).

---

### 3 · PAM Administrator

**Who / what they want.** Owns gateways, PAM configs, and the reusable
connection profiles consumed by per-MC PAM stacks. They want standard SSH/RDP
profiles (recording, timeouts, redirection policy) declared once and reused.

**Families exercised**

| Family | Bucket |
|---|---|
| `pam-connection-profile.v1` | **Partial** (live with caveats) |

Pairs with `pam-environment.v1` (Commander-backed) for the gateways/configs/
resources the profiles attach to — see `per-mc/fintech/pam-environment.yaml`.

**Auth context:** MC-admin (or the infra account that owns the gateway).

**Commands:**

```bash
keeper-manifest validate examples/showcase/personas/pam-administrator.yaml
keeper-manifest --provider mock plan examples/showcase/personas/pam-administrator.yaml
```

**Expected output (mock, real capture):**

```text
$ keeper-manifest --provider mock validate examples/showcase/personas/pam-administrator.yaml
ok: schema-valid (pam-connection-profile.v1); uid_ref graph + online stages skipped (PAM-only ...).

$ keeper-manifest --provider mock plan examples/showcase/personas/pam-administrator.yaml
                            Plan: pam-administrator
 Action   Type                     uid_ref              Title              Keeper UID
 create   pam_connection_profile   pam-administrator..  linux-ssh-standa   -
 create   pam_connection_profile   pam-administrator..  windows-rdp-secu   -
+2 create, ~0 update, -0 delete, !0 conflict, ·0 noop
```

**Honest caveats.** Profile apply is live-proven; manifest-scoped readback
matches `protocol`/`port` so applied rows re-plan as NOOP. **Commander 18.0.3
has no standalone profile list/delete verb** — DAG-only fields, admin user, and
launch-credential readback remain partial, and DELETE is absent.

**Live evidence — mixed:** the paired `pam-environment.v1` **gateways are
APPLY-PROVEN (live, RC=0)** — Layer 2 of
[`docs/live-proof/2026-06-05-msp-showcase-live-proof.md`](../live-proof/2026-06-05-msp-showcase-live-proof.md)
created 4 shared gateways (`+4 create -0 delete`). `pam-connection-profile.v1`
itself is an MC-admin family and is **PLAN-VALIDATED; live apply pending per-MC
MC-admin auth** (see the auth-split section of the same proof). Note the
gateway-onlining footgun: containers register out-of-band, so a re-apply is not
idempotent until onlining completes.

---

### 4 · Vault / Records Admin

**Who / what they want.** Curates shared credential records and folder structure
for an MC. They want login records (service accounts, partner tokens) declared
with hosts and notes.

**Families exercised**

| Family | Bucket |
|---|---|
| `keeper-vault.v1` | Commander-backed |

**Auth context:** MC-admin.

**Commands:**

```bash
keeper-manifest validate examples/showcase/personas/vault-records-admin.yaml
keeper-manifest --provider mock plan examples/showcase/personas/vault-records-admin.yaml
```

**Expected output (mock, real capture).** The showcase records carry
`REPLACE_ME` placeholders, so the credential scanner fires its (expected)
plain-text warning before the plan — in production, replace these with
`generate: true`, `sealed: true`, or KSM refs:

```text
⚠️  SECURITY WARNING — vault-records-admin.yaml contains 2 plain-text credential value(s):
   • records[0].fields[1].value  [password]
   • records[1].fields[1].value  [password]
   Preferred patterns:
   • Rotated users  → omit 'password' (rotation sets it on first run)
   • Non-rotated    → add 'generate: true' (provider auto-generates)
   • Bulk seed      → add 'sealed: true' at manifest top + apply with --ack-sealed

ok: vault (2 uid_refs)

                           Plan: vault-records-admin
 Action   Type    uid_ref               Title                       Keeper UID
 create   login   rec.persona.shared..  Shared service account ...  -
 create   login   rec.persona.api-tok.. Partner API token (mirror)  -
+2 create, ~0 update, -0 delete, !0 conflict, ·0 noop
```

**Honest caveats.** **BUG-01:** creating records directly into a *new*
`shared_folder` is not reliable on Commander — records land in the personal
vault and must be moved post-apply with `keeper mv`. The showcase therefore
places records at the vault root and documents target folders in notes; use
`keeper-vault-sharing.v1` (`per-mc/fintech/vault-sharing.yaml`) for folder
grants. Host fields **must** be `{ hostName, port }` objects.

**Live evidence — PLAN-VALIDATED; live apply pending per-MC MC-admin auth.**
`keeper-vault.v1` is an MC-admin family and was not applied in the 2026-06-05
showcase run (it requires re-auth as the MC admin, not the MSP session). See the
auth-split section of
[`docs/live-proof/2026-06-05-msp-showcase-live-proof.md`](../live-proof/2026-06-05-msp-showcase-live-proof.md).

---

### 5 · KSM Owner / DevSecOps

**Who / what they want.** Owns the KSM apps that vend secrets to CI/CD and
runtime workloads. They want an app, a client, a one-time bootstrap token, and a
record share to a CI runner — declared and reproducible.

**Families exercised**

| Family | Bucket |
|---|---|
| `keeper-ksm.v1` | Commander-backed |

**Auth context:** MC-admin (or platform identity for shared apps).

**Commands:**

```bash
keeper-manifest validate examples/showcase/personas/ksm-owner-devsecops.yaml
keeper-manifest --provider mock plan examples/showcase/personas/ksm-owner-devsecops.yaml
```

**Expected output (mock, real capture):**

```text
$ keeper-manifest --provider mock plan examples/showcase/personas/ksm-owner-devsecops.yaml
                           Plan: ksm-owner-devsecops
 Action   Type               uid_ref           Title             Keeper UID
 create   ksm_app            ksm.persona.ci    persona-devsecops  -
 create   ksm_token          tok.persona.ci..  persona-ci-otat    -
 create   ksm_client         dev.persona.ci..  persona-ci-runner  -
 create   ksm_record_share   share:keeper-...  keeper-ksm:app ->  -
+4 create, ~0 update, -0 delete, !0 conflict, ·0 noop
```

**Honest caveats.** App create/delete, one-time token generation, share
readback, config output, and `ksm-usage` reporting are live-proven.
**Declarative ApplicationRecord marker readback is partial** — re-run `plan`
after the first apply; a residual token row is convergence, not drift. Generated
token material is redacted and never stored in desired state.

**Live evidence — APPLY-PROVEN (live, RC=0):**
[`docs/live-proof/2026-06-05-msp-showcase-live-proof.md`](../live-proof/2026-06-05-msp-showcase-live-proof.md).
`keeper-ksm.v1` went live two ways: the **platform apps** (Layer 2 — CI +
drift-watch, `+6 create -0 delete`) and **per-MC stacks via `target_mc`** (Layer 3 —
Meridian/fintech `+4 create`, Prism/retail `+5 create`), both `-0 delete`. The
`target_mc` path is the one per-MC family that runs cleanly under the MSP session;
the rest of each per-MC stack needs MC-admin auth (see the auth-split section).

---

### 6 · Identity / Compliance Officer

**Who / what they want.** Governs identity lifecycle — nodes, roles, teams,
users — and SCIM convergence for an MC. They want the org tree and a compliance
team/role declared with 2FA enforcement.

**Families exercised**

| Family | Bucket |
|---|---|
| `keeper-scim.v1` | Commander-backed |

**Auth context:** MC-admin.

**Commands:**

```bash
keeper-manifest validate examples/showcase/personas/identity-compliance-officer.yaml
keeper-manifest --provider mock plan examples/showcase/personas/identity-compliance-officer.yaml
```

**Expected output (mock, real capture):**

```text
$ keeper-manifest --provider mock plan examples/showcase/personas/identity-compliance-officer.yaml
                       Plan: persona-identity-compliance
 Action   Type        uid_ref               Title                  Keeper UID
 create   scim_node   node.persona.root     Persona Corp           -
 create   scim_node   node.persona.compli   Compliance             -
 create   scim_role   role.persona.compli   Compliance Officers    -
 create   scim_team   team.persona.compli   Compliance             -
 create   scim_user   user.persona.cco      Chief Compliance Offi  -
+5 create, ~0 update, -0 delete, !0 conflict, ·0 noop
```

**Honest caveats.** SCIM push (Google / Active Directory) requires a
vault-bound `creds_record_uid`. Enterprise enforcement readback is the named
Commander export gap (same `--plan-ignore-fields enforcements` story as the
Customer Admin persona).

**Live evidence — PLAN-VALIDATED; live apply pending per-MC MC-admin auth.**
`keeper-scim.v1` is an MC-admin family and was not applied in the 2026-06-05
showcase run (MSP session must not write the parent enterprise). See the
auth-split section of
[`docs/live-proof/2026-06-05-msp-showcase-live-proof.md`](../live-proof/2026-06-05-msp-showcase-live-proof.md).

---

### 7 · AI Platform Lead

**Who / what they want.** Governs AI/agent access to PAM sessions and AI session
anomaly monitoring. They want session policies (anomaly rules, recording
requirements, terminate-on-geo-anomaly) declared for production PAM configs.

**Families exercised**

| Family | Bucket |
|---|---|
| `keeper-ai-policy.v1` | **REST/env-only** |

Pairs with `ai-token.v1` (also REST/env-only) for agent credential brokering —
see `per-mc/saas/ai-token-broker.yaml`.

**Auth context:** MC-admin / platform.

**Commands:**

```bash
keeper-manifest validate examples/showcase/personas/ai-platform-lead.yaml
keeper-manifest --provider mock plan examples/showcase/personas/ai-platform-lead.yaml
```

**Expected output (mock, real capture):**

```text
$ keeper-manifest --provider mock plan examples/showcase/personas/ai-platform-lead.yaml
                             Plan: ai-platform-lead
 Action   Type                 uid_ref           Title               Keeper UID
 create   ai_session_policy    ai-platform-le..  dev-baseline-monit  -
 create   ai_session_policy    ai-platform-le..  prod-high-sensitiv  -
+2 create, ~0 update, -0 delete, !0 conflict, ·0 noop
```

**Honest caveats.** **There is no Commander apply path for this family.**
`--provider commander` routes `keeper-ai-policy.v1` to a REST/env provider that
raises `CapabilityError` unless `KEEPER_MANIFEST_KEEPER_AI_POLICY_ENDPOINT_BASE`
is set; `ai-token.v1` likewise needs `KEEPER_MANIFEST_KEEPER_AI_TOKEN_ENDPOINT_BASE`.
Mock plan/apply work normally, but do **not** present this as a Commander-backed
live capability.

**Live evidence:** N/A for live Commander apply (REST/env-only). Mock plan above
is the reproducible artifact.

---

### 8 · Security Architect

**Who / what they want.** Sets enterprise-wide password, sharing, and 2FA
posture. They want strong-password and phishing-resistant-2FA policies bound to
admin roles.

**Families exercised**

| Family | Bucket |
|---|---|
| `keeper-policy.v1` | Commander-backed (non-audit rows) |

**Auth context:** MC-admin.

**Commands:**

```bash
keeper-manifest validate examples/showcase/personas/security-architect.yaml
keeper-manifest --provider mock plan examples/showcase/personas/security-architect.yaml
```

**Expected output (mock, real capture):**

```text
$ keeper-manifest --provider mock plan examples/showcase/personas/security-architect.yaml
                        Plan: persona-security-architect
 Action   Type               uid_ref            Title             Keeper UID
 create   password_policy    policy.persona..   Admin password p  -
 create   two_fa_policy      policy.persona..   Admin 2FA         -
+2 create, ~0 update, -0 delete, !0 conflict, ·0 noop
```

**Honest caveats.** Non-audit enforcement rows (password, sharing, 2FA, IP
allowlist, session timeout) are wired through `enterprise-role --enforcement`.
**Audit-policy rows have no Commander enforcement verb** — they raise
`CapabilityError` and remain an upstream gap. `role_uid_ref` values resolve
against your enterprise roles.

**Live evidence — PLAN-VALIDATED; live apply pending per-MC MC-admin auth.**
`keeper-policy.v1` enforcement rows are MC-admin scoped and were not applied in
the 2026-06-05 showcase run (audit-policy rows have no Commander verb regardless).
See the auth-split section of
[`docs/live-proof/2026-06-05-msp-showcase-live-proof.md`](../live-proof/2026-06-05-msp-showcase-live-proof.md).

---

### 9 · Compliance Engineer

**Who / what they want.** Renders audit-evidence bundles for assessors. They
want NIST-style controls (AC-2, AC-17, IA-5) mapped to Commander reports and
emitted as structured JSON evidence.

**Families exercised**

| Family | Bucket |
|---|---|
| `compliance-bundle.v1` | **Partial** (evidence rendered, not signed) |

**Auth context:** MC-admin. Rendered with `keeper-manifest bundle <file>`.

**Commands:**

```bash
keeper-manifest validate examples/showcase/personas/compliance-engineer.yaml
keeper-manifest --provider mock plan examples/showcase/personas/compliance-engineer.yaml
# Render the evidence directory:
# keeper-manifest bundle examples/showcase/personas/compliance-engineer.yaml
```

**Expected output (mock, real capture):**

```text
$ keeper-manifest --provider mock plan examples/showcase/personas/compliance-engineer.yaml
                           Plan: compliance-engineer
 Action   Type                  uid_ref            Title             Keeper UID
 create   compliance_evidence   compliance-eng..   compliance-eng..  -
 create   compliance_evidence   compliance-eng..   compliance-eng..  -
 create   compliance_evidence   compliance-eng..   compliance-eng..  -
 create   compliance_framework  compliance-eng..   fedramp-high      -
 create   compliance_framework  compliance-eng..   soc2-type2        -
+5 create, ~0 update, -0 delete, !0 conflict, ·0 noop
```

**Honest caveats.** Report evidence generation works through Commander reports
and writes structured JSON. **Attestation vault records remain manual** —
Commander has no attestation-record writer, and the evidence is *rendered, not
cryptographically attested*. The `scope.manifest_paths` reference other showcase
manifests; keep them repo-relative.

**Live evidence — PLAN-VALIDATED; live apply pending per-MC MC-admin auth.**
`compliance-bundle.v1` renders under MC-admin auth and was not applied in the
2026-06-05 showcase run; evidence remains *rendered, not cryptographically
attested* regardless of auth. See the auth-split section of
[`docs/live-proof/2026-06-05-msp-showcase-live-proof.md`](../live-proof/2026-06-05-msp-showcase-live-proof.md).

---

## Non-MSP / single-enterprise

**You don't need to be an MSP to benefit from Keeper Manifest.**

`examples/showcase/non-msp-mc/` makes the counter-point explicit: a **direct
Keeper enterprise customer** drives the exact same families under its **own
enterprise-admin auth** — no MSP parent, no `target_mc:` pin, no bootstrap step.

| Standalone customer | Vertical | Families exercised |
|---|---|---|
| `northwind-industries/` | Manufacturing / distribution | `keeper-enterprise.v1`, `pam-environment.v1`, `keeper-ksm.v1` |
| `blackpeak-capital/` | FinTech / asset management | `keeper-enterprise.v1`, `keeper-vault.v1`, `rotation-policy.v1` |
| `atlas-logistics/` | Logistics / 3PL | `keeper-enterprise.v1`, `keeper-ksm.v1`, `keeper-siem.v1` |

All three families per customer are **Commander-backed**.

### What changes vs the MSP path

| | MSP path | Standalone path |
|---|---|---|
| Tenant creation | `msp-environment.v1` creates the MC | customer already owns the tenant |
| Admin bootstrap | `msp-target-admin-bootstrap.v1` | normal enterprise admin login |
| Auth at apply | MSP-parent → MC-admin (two phases) | one identity: enterprise-admin |
| `target_mc:` | present on MC-scoped families | **absent** |
| Gateways | shared fleet by vertical | customer owns its own gateway (`mode: create`) |

Everything else — schemas, footguns, apply choreography — is identical.

**Commands (offline):**

```bash
# Validate every standalone manifest:
for d in northwind-industries blackpeak-capital atlas-logistics; do
  for f in examples/showcase/non-msp-mc/$d/*.yaml; do keeper-manifest validate "$f"; done
done

keeper-manifest --provider mock plan examples/showcase/non-msp-mc/northwind-industries/enterprise.yaml
keeper-manifest --provider mock plan examples/showcase/non-msp-mc/atlas-logistics/siem.yaml
```

**Expected output (mock, real captures):**

```text
$ keeper-manifest --provider mock plan examples/showcase/non-msp-mc/northwind-industries/enterprise.yaml
                                Plan: enterprise
 Action   Type              uid_ref           Title                 Keeper UID
 create   enterprise_node   node.northwind..  Northwind Industries  -
 create   enterprise_node   node.northwind..  IT & Security         -
 create   enterprise_node   node.northwind..  Plant Operations      -
 create   enterprise_user   user.northwind..  it-admin@northwind..  -
 create   enterprise_role   role.northwind..  Northwind Security A  -
+5 create, ~0 update, -0 delete, !0 conflict, ·0 noop

$ keeper-manifest --provider mock plan examples/showcase/non-msp-mc/atlas-logistics/siem.yaml
                            Plan: atlas-siem-alerts
 Action   Type         uid_ref               Title              Keeper UID
 create   siem_alert   alert.atlas.admin..   Admin Action Moni  -
+1 create, ~0 update, -0 delete, !0 conflict, ·0 noop
```

The footguns are identical to the MSP path: Northwind's nested admin `pamUser`
carries the **BUG-22** post-apply re-bind caveat; Blackpeak's vault records carry
**BUG-01** and the plain-text credential warning. The standalone customer simply
owns its own gateway (`gw.northwind-prod`, `mode: create`) instead of referencing
the MSP shared fleet.

Details: [`examples/showcase/non-msp-mc/README.md`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/showcase/non-msp-mc/README.md).

---

## Roadmap families — shown, never applied live

`examples/showcase/roadmap-gap/` carries 20 slices covering the 16 upstream-gap
ROADMAP families plus the 2 REST/env and 2 CLI-shim families. They **validate**
and **mock-apply** so you can see the declarative shape, but they have **no
Commander apply path**. For example, a roadmap family validates clean yet plans
to zero concrete rows under mock:

```text
$ keeper-manifest --provider mock validate examples/showcase/roadmap-gap/nhi-agent.yaml
ok: schema-valid (nhi-agent.v1); uid_ref graph + online stages skipped (PAM-only ...).

$ keeper-manifest --provider mock plan examples/showcase/roadmap-gap/nhi-agent.yaml
                    Plan: nhi-agent
 Action   Type   uid_ref   Title   Keeper UID
+0 create, ~0 update, -0 delete, !0 conflict, ·0 noop
```

Never present a roadmap family as a live capability. Each row in
[`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md) names the upstream
recheck trigger that would promote it.

---

## Support matrix

The showcase exercises **all 58 families**. The authoritative split:

| Bucket | Count | Live apply lane |
|---|:---:|---|
| Commander-backed | **21** | `--provider commander` (live-proven; row notes name readback gaps) |
| Partial | **17** | `--provider commander` with documented caveats |
| REST/env-only | **2** | REST endpoint via env var (`ai-token.v1`, `keeper-ai-policy.v1`) |
| CLI-shim | **2** | `kubectl` / `terraform` (`keeper-k8s-eso.v1`, `keeper-terraform.v1`); `apply(mock)` in-memory |
| Upstream-gap ROADMAP | **16** | none — mock/plan only, never live |
| **Total** | **58** | |

Per-family bucket assignments and the manifest each family is exercised in:
[`examples/showcase/README.md`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/showcase/README.md)
(§ "Per-family support-bucket coverage").

The statement of record for support claims is
[`docs/capabilities/CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md);
per-family `validate` / `plan` / `apply` posture is in
[`docs/capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md`](../capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md).

---

## Where to go next

- [Showcase manifest tree](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/showcase/README.md) — the source this guide documents.
- [Persona slices README](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/showcase/personas/README.md) — the per-role manifest index.
- [Capability Status](../capabilities/CAPABILITY_STATUS.md) — the support contract.
- [Use cases by persona](./README.md) — the longer-form persona walkthroughs.
- **Live evidence:** [`docs/live-proof/2026-06-05-msp-showcase-live-proof.md`](../live-proof/2026-06-05-msp-showcase-live-proof.md)
  — the 2026-06-05 18-MC showcase run. **APPLY-PROVEN (live, RC=0):**
  `msp-environment.v1`, `msp-target-admin-bootstrap.v1`, `pam-environment.v1`
  (shared gateways), `keeper-ksm.v1` (platform apps **and** per-MC Meridian/Prism
  via `target_mc`). **PLAN-VALIDATED; live apply pending per-MC MC-admin auth:**
  the remaining 34 per-MC families (enterprise, vault, scim, policy, compliance,
  rotation, workflow, …) — see the proof's auth-split section. AI families remain
  N/A for live Commander apply (REST/env-only).
