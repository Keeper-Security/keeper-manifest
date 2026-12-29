# Identity / Compliance Officer - teams, roles, SCIM pushes, refusal posture

**Who this is for:** Enterprise admins and compliance partners who reconcile Keeper teams/nodes/users, shepherd SCIM automation, and insist on repeatable evidence tying policy intent to Keeper enforcement data. Typical stack: Keeper Web Console, Commander SSO sessions, and exported JSON artefacts checked into manifests.

## Current operating surface

`keeper-policy.v1` non-audit rows apply via Commander `enterprise-role --enforcement` (see [`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md)); audit-policy enforcement remains upstream-gap. **`keeper-enterprise.v1` applies nodes, roles, users, role memberships, and non-audit enforcement rows through Commander today.** Enforcement rows write correctly; Keeper Commander does not return them in plan readback, so operators suppress that field with `--plan-ignore-fields enforcements` during proof loops.

`keeper-scim.v1` push paths are Commander-backed (`ScimPushCommand`). Enterprise **read-heavy reporting** spans `keeper-manifest report`.

## Snapshot your existing tenant

Start from [`examples/use-cases/identity-compliance/acme-enterprise.yaml`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/use-cases/identity-compliance/acme-enterprise.yaml) and [`acme-scim.yaml`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/use-cases/identity-compliance/acme-scim.yaml) for ACME handles, or continue anchoring from [`examples/enterprise/keeper-enterprise.yaml`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/enterprise/keeper-enterprise.yaml) when you need the smaller tutorial file. Evidence: [`examples/use-cases/identity-compliance/evidence/`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/use-cases/identity-compliance/evidence/).

PAM JSON export solves gateways and resources, not IAM topology. Hydrate evidence with read-only envelopes once your enterprise / SCIM YAML is anchored:

```
python3 -P -m keeper_manifest.cli export pam-project.json -o infra/pam-baseline.yaml
python3 -P -m keeper_manifest.cli report team-roles --sanitize-uids
python3 -P -m keeper_manifest.cli report security-audit-report --sanitize-uids --quiet
```

Iterate manifests until `validate`/`plan` show no structural drift offline, then escalate to `--provider commander` when mutating enforced rows.

## A first apply

```
keeper-manifest validate iam/policy-acme.yaml
keeper-manifest --provider commander plan iam/policy-acme.yaml --json
keeper-manifest --provider commander apply iam/policy-acme.yaml --dry-run
keeper-manifest --provider commander plan --json --out plan.json iam/policy-acme.yaml
keeper-manifest --provider commander apply --plan plan.json --expected-plan-sha256 <plan_sha256> --auto-approve iam/policy-acme.yaml
```

SCIM pushes follow the same pattern once `creds_record_uid` binds vault records.

## Combining families

**Policy + drift signal.** Capability Status requires `KEEPER_MANIFEST_PREVIEW` to **contain substring `drift-watch`** (not merely `KEEPER_MANIFEST_PREVIEW=1`) before autonomous drift daemons activate; pair that gate with manifests under review per [`../families/DRIFT_WATCH.md`](../families/DRIFT_WATCH.md).

```
KEEPER_MANIFEST_PREVIEW=tenant-drift-watch keeper-manifest drift-watch iam/*.yaml --dry-run
```

**Reporting bundle.** Compose automated evidence by pairing manifests with standardized report commands ingested downstream (JSON envelopes already redact fingerprints when `--sanitize-uids` flows).

Example SCIM tandem:

```
schema: keeper-scim.v1
scim_providers:
  - uid_ref: scim.enterprise.google
    source: google
    creds_record_uid: rec.vault.scim.google
```

Always pair manifests with refusal checks before enabling automation:

```
python3 -P -m keeper_manifest.cli refusal iam/policy-acme.yaml
```

## Where to go next

- [`../capabilities/CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md)
- [`../capabilities/COMMANDER_COVERAGE.md`](../capabilities/COMMANDER_COVERAGE.md)
- [`../families/NHI_GOVERNANCE.md`](../families/NHI_GOVERNANCE.md)
- [`../compliance/control-mapping.md`](../compliance/control-mapping.md)

## Verification status

[`examples/use-cases/identity-compliance/evidence/`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/use-cases/identity-compliance/evidence/)
