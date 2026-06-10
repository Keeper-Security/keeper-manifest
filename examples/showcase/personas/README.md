# Showcase Personas

Each file in this folder is a **persona-scoped slice** — the smallest manifest a
given role would own. Personas exist to answer "what does *my* job look like in
keeper-manifest?" without reading the whole 18-MC universe.

> **Auth context is the load-bearing distinction.** Only the MSP Administrator
> operates under MSP-parent auth (it creates Managed Companies). Every other
> persona operates under **MC-admin** auth against a single org. You cannot mix
> MSP-admin and MC-admin operations in one apply — see `../README.md`.

| Persona | File | Family | Bucket | Auth |
|---|---|---|---|---|
| MSP Administrator | `msp-administrator.yaml` | `msp-environment.v1` | Commander-backed | MSP-parent |
| Customer (per-MC) Admin | `customer-admin.yaml` | `keeper-enterprise.v1` | Commander-backed | MC-admin |
| PAM Administrator | `pam-administrator.yaml` | `pam-connection-profile.v1` | partial | MC-admin |
| Vault / Records Admin | `vault-records-admin.yaml` | `keeper-vault.v1` | Commander-backed | MC-admin |
| KSM Owner / DevSecOps | `ksm-owner-devsecops.yaml` | `keeper-ksm.v1` | Commander-backed | MC-admin |
| Identity / Compliance Officer | `identity-compliance-officer.yaml` | `keeper-scim.v1` | Commander-backed | MC-admin |
| AI Platform Lead | `ai-platform-lead.yaml` | `keeper-ai-policy.v1` | REST/env-only | MC-admin / platform |
| Security Architect | `security-architect.yaml` | `keeper-policy.v1` | Commander-backed | MC-admin |
| Compliance Engineer | `compliance-engineer.yaml` | `compliance-bundle.v1` | partial | MC-admin |

## Per-persona notes

- **MSP Administrator** — the onboarding wave. Owns `00-msp-universe.yaml`; this
  slice is a 3-MC subset. Apply against the MSP parent, then hand each MC to its
  Customer Admin.
- **Customer (per-MC) Admin** — full control inside one org (Apex Payments here).
  Apply with `--plan-ignore-fields enforcements` (role enforcement drift).
- **PAM Administrator** — reusable connection profiles consumed by the per-MC PAM
  stacks. Pairs with `pam-environment.v1` (gateways/configs/resources).
- **Vault / Records Admin** — credential records + folders. BUG-01: records into a
  *new* shared folder land in the personal vault on Commander; move with
  `keeper mv` post-apply.
- **KSM Owner / DevSecOps** — apps/clients/tokens vended to CI + runtime. Re-plan
  after the first apply (token-row residual is convergence, not drift).
- **Identity / Compliance Officer** — node/role/team/user lifecycle via SCIM.
- **AI Platform Lead** — AI session anomaly policy. REST/env-only: there is no
  Commander apply path; consumed alongside `ai-token.v1` for agent brokering.
- **Security Architect** — enterprise password / sharing / 2FA posture.
- **Compliance Engineer** — renders audit evidence bundles (`keeper-manifest
  bundle`); evidence is rendered, not cryptographically attested.

## Validate (offline, all personas)

```bash
for f in examples/showcase/personas/*.yaml; do keeper-manifest validate "$f"; done
```
