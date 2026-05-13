# craig-review dogfood — 2026-05-15

Tier B of the `dogfood-e2e` dispatch. Targets the **`craig-review` MC**
(`mc_enterprise_id=329236`).

Mirror of the Tier A pattern but scoped to the MC. Exercises:

- Custom roles ("Platform Engineer", "Auditor") inside the MC tenant
- Three-node hierarchy under the MC root
- Four personas — admin + engineer + auditor + end-user — with varied
  role attach posture

## Apply order

```
01-craig-dogfood-roles.yaml          # MC custom roles
02-craig-dogfood-nodes.yaml          # MC node hierarchy
03-craig-dogfood-users.yaml          # MC user cohort (msp-target-admin-bootstrap.v1)
04-craig-dogfood-role-assignments.yaml  # attach custom roles
```

## Known landmines

The craig-review MC was created fresh in commit `cdfe98f` / `2fa03450`.
The MSP-parent's `acme-demo.com` reserved domain is **NOT** inherited
by the MC — Commander rejects auto-create on unreserved domains with
the `reserved domain` error. Tier B will likely surface this gap at
apply time. Two paths:

1. Operator out-of-band: ask Keeper support to reserve `acme.com` (or
   another domain) for craig-review. Then re-apply `03-`.
2. In-flight: drop Tier B's user provisioning and just exercise the
   roles + nodes families (still demonstrates declarative coverage
   without hitting the reserved-domain landmine).

The dispatch captures whichever outcome lands as honest evidence.

## Hands-off paths in `.internal/craig-review/`

- `manifests/00-msp-add-craig-review.yaml`, `manifests/01-bootstrap-craig-admin.yaml`,
  and the rest of the numbered demo set — settled in prior dispatches.
- `manifests/02-pam-environment.yaml`'s existing rows — last touched
  by `039c8de` (Rocky-runner overlay). Do not edit those rows; this
  folder's `dogfood/` manifests are additive only.
