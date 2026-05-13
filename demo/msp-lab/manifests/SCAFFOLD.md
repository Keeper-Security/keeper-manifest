# SCAFFOLD — `demo/msp-lab/manifests/`

Manifest set for the MSP lab demo. Apply order matters: MC provisioning first, then per-MC families.

## Live MC UIDs (post-apply 2026-05-14T10:13Z)

| uid_ref | enterprise_id | plan | seats | actual addons (manifest + plan-tier auto-bundled) |
|---|---|---|---|---|
| `acme-agents` | **329107** | enterprisePlus | 5 | breach_watch, PAM(5), SM, **+audit_reporting** |
| `acme-corp` | **329108** | enterprisePlus | 25 | compliance, breach_watch, SM, **+audit_reporting** |
| `acme-msp-child` | **329109** | business | 5 | SM |
| `acme-pam` | **329110** | businessPlus | 10 | KCM(10), rotation, PAM(10), RBI(10), SM, **+audit_reporting, +breach_watch, +KEPM(20)** |
| `acme-policy` | **329111** | enterprisePlus | 10 | compliance, audit_reporting, SM |

These IDs are stable across re-applies. Per-MC manifests should bind by `enterprise_id` (not by `name`, which can drift — LESSON `[live-tenant-name-drift-vs-uid-binding]` 2026-05-07). For `switch-to-mc` invocations from MSP context, use the `enterprise_id`.

⚠ See parent SCAFFOLD `## Idempotency drift` — current `00-msp-environment.yaml` causes destructive `remove_addon` on re-apply. Do not re-apply without first picking R1/R2/R3 from parent SCAFFOLD.

## Apply order

```text
1. 00-msp-environment.yaml      # creates 5 MCs in the MSP parent tenant (mutation)
2. (switch-to-mc per MC)         # Commander session context switch
3. acme-corp/01-vault.yaml       # baseline vault records
4. acme-corp/02-vault-sharing.yaml
5. acme-corp/03-ksm.yaml
6. acme-corp/04-enterprise.yaml
7. (switch-to-mc acme-pam)
8. acme-pam/01-pam-environment.yaml  # gateway ref + Rocky F2 resources
9. acme-pam/02-tunnel.yaml            # keeper-tunnel.v1 (KSM wiring needed)
10. ... etc per MC
```

## Files (current state — only the parent is authored)

```text
manifests/
└── 00-msp-environment.yaml     # AUTHORED 2026-05-14 — 5 MCs, plan slugs from keepercommander.constants:27
```

## Files (to author next, gated on operator go after 00-msp-environment apply succeeds)

```text
manifests/
├── acme-corp/
│   ├── SCAFFOLD.md
│   ├── 01-vault.yaml             # keeper-vault.v1
│   ├── 02-vault-sharing.yaml     # keeper-vault-sharing.v1
│   ├── 03-ksm.yaml               # keeper-ksm.v1
│   └── 04-enterprise.yaml        # keeper-enterprise.v1
├── acme-pam/
│   ├── SCAFFOLD.md
│   ├── 01-pam-environment.yaml   # pam-environment.v1 — Rocky F2 attach
│   └── 02-tunnel.yaml            # keeper-tunnel.v1
├── acme-policy/
│   ├── SCAFFOLD.md
│   ├── 01-enterprise.yaml        # keeper-enterprise.v1 (roles + policy)
│   ├── 02-compliance-bundle.yaml # compliance-bundle.v1
│   └── 03-policy.yaml            # keeper-policy.v1
├── acme-msp-child/
│   ├── SCAFFOLD.md
│   ├── 00-msp-environment.yaml   # nested msp-environment.v1 (THIS IS THE NESTED-MSP DEMO)
│   └── 01-vault.yaml             # keeper-vault.v1
├── acme-agents/
│   ├── SCAFFOLD.md
│   ├── 01-ksm.yaml               # keeper-ksm.v1 (NHI app device)
│   ├── 02-spiffe-binding.yaml    # spiffe-binding.v1
│   └── 03-vault.yaml             # keeper-vault.v1
└── teardown/
    └── SCAFFOLD.md                # explicit teardown sequence — separate operator decision
```

## Idempotency contract

- `00-msp-environment.yaml` apply is idempotent: re-running with same plan/seats/addons is a no-op.
- Per-MC manifests are idempotent per their family contract (vault records key off title or uid_ref, sharing keys off path, etc.).
- "Can be done several times" per operator 2026-05-14 — re-applying is the verification mechanism.

## Plan slug references

`keeper_manifest/providers/_commander/msp.py:21-39` resolves plan/file_plan from `keepercommander.constants.MSP_PLANS` / `MSP_FILE_PLANS`. Valid values (Commander constants.py:21-51):

- Plans: `business`, `businessPlus`, `businessStarter`, `enterprise`, `enterprisePlus`
- File plans: `STORAGE_100GB`, `STORAGE_1TB`, `STORAGE_10TB`
- Addons that require seats: `connection_manager`, `privileged_access_manager`, `keeper_endpoint_privilege_manager`
- Addons that don't require seats (seats=0 OK): `secrets_manager`, `chat`, `enterprise_audit_and_reporting`, `consumer_breach_watch`, `enterprise_breach_watch`, `compliance_report`, `password_rotation`, `remote_browser_isolation`, support tiers
