# `.internal/environments/` — LLM Scaffold

Live tenant artefacts for the persona-environments demo + per-MC demoview Craig-review path. Everything here applies against the `msplab` MSP tenant (operator `msawczyn+msplab@acme-demo.com`).

## Layout

```
.internal/environments/
├── PERSONA-ENVS-CAPSTONE.md        # Top-level capstone — what is live, archetype narratives, gap inventory, demo-to-Craig runbook
├── DEMOVIEW-BLOCKER.md             # Per-MC demoview state + two documented scaffold-only gaps (share schema, auth-as-user race)
├── SCAFFOLD.md                     # (this file) — folder layout for agents
├── 00-demoview-credential-stash.yaml   # MSP admin vault navigation/index record pointing at per-MC stash records
│
├── acme-fintech/                   # Persona 1 — financial services (PAM-heavy, compliance-first)
│   ├── 00-mc-add.yaml              # MC provisioning (msp-environment.v1)
│   ├── 01-bootstrap-admin.yaml     # Four persona admins via msp-target-admin-bootstrap.v1 + TOTP + device approval
│   ├── 02-enterprise-roles.yaml    # Nodes + custom roles + enforcements (keeper-enterprise.v1)
│   ├── 03a-gateway-ksm-bootstrap.yaml  # PAM gateway KSM app (keeper-ksm.v1) — pre-req
│   ├── 03-pam-environment.yaml     # PAM gateway + 2 Linux + MySQL (pam-environment.v1)
│   ├── 04-rotation-policy.yaml     # rotation-policy.v1 (upstream-gap on apply; plan OK)
│   ├── 05-compliance-bundle.yaml   # compliance-bundle.v1 (Wave 4 schema)
│   ├── 06-vault-records.yaml       # keeper-vault.v1 — orientation + governance records + lock-mode demos
│   ├── 11-demoview-bootstrap.yaml  # demoview-fintech@augenblik.eu via msp-target-admin-bootstrap.v1
│   ├── 12-demoview-role-attach.yaml    # Idempotent Keeper Administrator attach (keeper-enterprise.v1)
│   ├── 13-demoview-share.yaml      # keeper-vault-sharing.v1 — forward-looking shared folder grant (apply gap)
│   └── evidence/                   # plan-mock-*, plan-live-*, apply-*  transcripts (sanitized)
│
├── acme-saas/                      # Persona 2 — DevOps SaaS (KSM-heavy, NHI, AI broker)
│   ├── 00-mc-add.yaml
│   ├── 01-bootstrap-admin.yaml     # Three persona admins (devops-lead, platform-eng, svc-account)
│   ├── 02-enterprise-setup.yaml    # Nodes + roles
│   ├── 03-ksm-apps.yaml + 03b-ksm-runtime-app.yaml    # Two KSM apps (CI/CD + runtime)
│   ├── 04-vault-records.yaml       # Six vault records, three with lock.mode: warn
│   ├── 05-rotation-policy.yaml     # rotation-policy.v1 (upstream-gap)
│   ├── 06-compliance-bundle.yaml   # Forward-looking
│   ├── 11-demoview-bootstrap.yaml  # demoview-saas@augenblik.eu
│   ├── 12-demoview-role-attach.yaml
│   ├── 13-demoview-share.yaml
│   └── evidence/
│
├── acme-healthcare/                # Persona 3 — HIPAA-regulated healthcare
│   ├── 00-mc-add.yaml
│   ├── 01-bootstrap-admin.yaml     # Three persona admins (it-admin, compliance-officer, end-user)
│   ├── 02-enterprise-setup.yaml    # Nodes + roles + restrict_export/restrict_import/allow_rotate_credentials enforcements
│   ├── 03-policy.yaml              # keeper-policy.v1 — 14-char minimum, HIPAA-aligned (partial-gap on apply for role policies)
│   ├── 04-vault-records.yaml       # HIPAA policy doc + phi-credential with lock.mode: enforce + unlock: workflow_approval
│   ├── 11-demoview-bootstrap.yaml  # demoview-healthcare@augenblik.eu
│   ├── 12-demoview-role-attach.yaml
│   ├── 13-demoview-share.yaml
│   └── evidence/
│
└── evidence/                       # Top-level evidence for 00-demoview-credential-stash.yaml
    ├── plan-live-00-demoview-credential-stash.json
    └── apply-00-demoview-credential-stash.txt   # Nav record keeper_uid: BrXrP6QJixvUWNbApzrxGw
```

## Per-MC demoview state (post 2026-05-15 demoview-finalisation pass)

| MC | demoview email | keeper_uid | Status | 2FA | Role | Stashed credential UID (in MSP admin vault) |
|----|----------------|------------|--------|-----|------|---------------------------------------------|
| `acme-fintech` | `demoview-fintech@augenblik.eu` | `1414182406717459` | Active | seed-stashed (oneTimeCode field) | Keeper Administrator | `Rl9_k9knl…` |
| `acme-saas` | `demoview-saas@augenblik.eu` | `1414186701684751` | Active | seed-stashed | Keeper Administrator | `xt0LiZrdhJ_c…` |
| `acme-healthcare` | `demoview-healthcare@augenblik.eu` | `1414190996652047` | Active | seed-stashed | Keeper Administrator | (see apply-11 outcome) |

Full UIDs are visible to the MSP admin via `keeper search --record <email>` once they `keeper login` against the msplab Commander session.

## Apply chain per MC (always in this order)

1. `11-demoview-bootstrap.yaml` — `msp-target-admin-bootstrap.v1` → user CREATE + inline role attach + TOTP seed-stash
2. (let Commander session settle for a few seconds)
3. `12-demoview-role-attach.yaml` — `keeper-enterprise.v1` → idempotent `Keeper Administrator` attach (UPDATE on first apply, NOOP thereafter)
4. `13-demoview-share.yaml` — `keeper-vault-sharing.v1` → forward-looking shared folder grant. Plan-live succeeds; apply gap is documented in `DEMOVIEW-BLOCKER.md`.

Top-level (run once, MSP-admin scope):

5. `00-demoview-credential-stash.yaml` — keeper-vault.v1 → nav/index record in MSP admin's personal vault.

## How to apply

```bash
export KEEPER_MANIFEST_LOGIN_HELPER=ksm
export KEEPER_MANIFEST_KSM_CREDS_RECORD_UID=<msp-admin-ksm-creds-record-uid>
export KEEPER_MANIFEST_KSM_CONFIG="$HOME/.keeper/ksm-config.json"
unset KEEPER_EMAIL KEEPER_PASSWORD KEEPER_CONFIG

for mc in acme-fintech acme-saas acme-healthcare; do
    python3 -m keeper_manifest validate .internal/environments/$mc/11-demoview-bootstrap.yaml
    python3 -m keeper_manifest --provider commander plan --json .internal/environments/$mc/11-demoview-bootstrap.yaml \
        > .internal/environments/$mc/evidence/plan-live-11-demoview-bootstrap.json
    python3 -m keeper_manifest --provider commander apply --auto-approve .internal/environments/$mc/11-demoview-bootstrap.yaml \
        > .internal/environments/$mc/evidence/apply-11-demoview-bootstrap.txt 2> .internal/environments/$mc/evidence/apply-11-demoview-bootstrap.stderr
    # repeat for 12 and 13
done
```

## Cross-references

- Original cross-MC invite bridge (superseded): `.internal/craig-review/manifests/_deprecated/`
- Provider mixin: `keeper_manifest/providers/_commander_mixins/msp_target_admin_bootstrap.py`
- Auth-as-user helper: `keeper_manifest/providers/_commander_mixins/auth_as_user.py`
- Device approval: `keeper_manifest/providers/_commander_mixins/device_approval.py`
- Schema model: `keeper_manifest/core/models_msp_target_admin_bootstrap.py`
- Design doc: `docs/msp/target-admin-provisioning.md`
- Family overview: `docs/families/MSP_FAMILY_DESIGN.md`

## Design intent reconciliation (per user request: "check if it meets the design requirements or if anything has been dropped")

| Requirement | Status | Note |
|-------------|--------|------|
| demoview-class user in each persona MC | ✓ Met | Three per-MC users, all Active, all Keeper Administrator |
| Zero manual invite acceptance | ✓ Met | Reserved-domain `augenblik.eu` bypass; no invite cycle |
| TOTP pre-enrolled (admin-on-behalf) | Partial | Commander has no admin-on-behalf TOTP endpoint today; seed-stash fallback (oneTimeCode in operator vault) is the designed safety net. Pattern is identical to the existing four-persona admins per MC. |
| Bootstrap device pre-approved | ✓ Met | MSP admin device identity bound onto MC params during apply; `_with_mc_context` + `device_approval.approve_user_devices` |
| Keeper Administrator role attach | ✓ Met | Inline via `admin: true` (commit `e524248`); plus belt-and-braces 12-demoview-role-attach.yaml |
| Credential stash in MSP admin vault | ✓ Met | Per-MC stash records auto-created; 00-stash nav record indexes them |
| Read-only shared folder of per-MC records | ✗ Scaffold-only | 13-demoview-share.yaml apply requires marker shared folder UID (V9b record-share lifecycle pending). Demoview already sees all MC records via Admin Console / Compliance Reports because of Keeper Administrator role — share is additive, not blocking. |
| Programmatic verification | Partial | Apply-12 outputs include Commander's `enterprise-user` describe block proving Active + Keeper Administrator. No CLI surface for "log in as user and list records" today; auth-as-user mixin is invoked only inside the bootstrap apply for TOTP enrolment. |
