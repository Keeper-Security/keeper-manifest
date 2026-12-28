# MSP Administrator - managed companies plus per-customer Keeper governance

**Who this is for:** MSP operators who oversee a Keeper parent tenant, license SKUs across child businesses, delegate enterprise admins (`mc.acme-corp`, `mc.acme-pam`), and stitch managed-company PAM stacks per customer. Daily tools include Keeper Commander MCP sessions scoped to MSP parents plus per-MC escalation windows.

## Current operating surface

`msp-environment.v1`, `msp-target-admin-bootstrap.v1`, and Commander-backed `keeper-enterprise.v1` / `keeper-scim.v1` occupy the GA-style surface per [`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md). `keeper-policy.v1` non-audit rows are wired Preview until the lab role-enforcement apply/re-plan proof is rerun. Enterprise nodes, roles, users, and memberships are live-proven; enforcement readback remains the named Commander export gap.

Because MSP manifests almost always pair with per-customer `pam-environment.v1` stacks, carve Git paths such as:

```
manifests/msp/registry.yaml           # schema: msp-environment.v1
manifests/msp/target-admins/acme.yaml
customers/acme/pam/core.yaml       # gateways + resources uid_ref graph
customers/acme/policy/enforce.yaml # keeper-policy.v1
```

This splits blast radius: MSP admins review registry merges while customer squads iterate PAM deltas.

## Snapshot your existing tenant

Start from [`examples/use-cases/msp-administrator/acme-msp-topology.yaml`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/use-cases/msp-administrator/acme-msp-topology.yaml) for an ACME-named MSP registry, and [`acme-msp-admin-bootstrap.yaml`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/use-cases/msp-administrator/acme-msp-admin-bootstrap.yaml) for a delegated-admin bootstrap row; [`evidence/`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/use-cases/msp-administrator/evidence/) holds `validate` / `plan` / `apply --dry-run` captures.

MSPs reuse the **same Commander-shaped JSON ingestion** path as tenants: MSP operators export each managed customer's PAM project JSON (or synthesized snapshot) locally, lift it with `keeper-manifest export`, and diff it in CI.

```
keeper-manifest export acme-pam/project.json -o manifests/mc/acme-pam/stack.yaml
keeper-manifest --provider commander validate --online manifests/mc/acme-pam/stack.yaml
```

`validate --online` pairs with MSP lab documentation to prove inventory bindings before mutating MSP metadata. Anchor managed-company rows using [`examples/templates/multi-domain-msp.yaml`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/templates/multi-domain-msp.yaml).

## A first apply

**Managed company drift**

```
keeper-manifest --provider commander validate msp-registry.yaml --online
keeper-manifest --provider commander plan msp-registry.yaml --json
keeper-manifest --provider commander apply msp-registry.yaml --dry-run
keeper-manifest --provider commander plan --json --out msp-registry.plan.json msp-registry.yaml
keeper-manifest --provider commander apply --plan msp-registry.plan.json --expected-plan-sha256 <plan_sha256> --auto-approve msp-registry.yaml
```

**Provisioning per-child admins (`msp-target-admin-bootstrap.v1`)**

```
keeper-manifest validate msp-target-admins/acme.yaml
keeper-manifest --provider commander plan msp-target-admins/acme.yaml
keeper-manifest --provider commander plan --json --out acme.plan.json msp-target-admins/acme.yaml
keeper-manifest --provider commander apply --plan acme.plan.json --expected-plan-sha256 <plan_sha256> --auto-approve msp-target-admins/acme.yaml
```

MSPs rehearse onboarding using committed manifests under [`../../examples/msp-demo/`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/msp-demo/); sanitized Commander evidence is summarized in [`LIVE_TEST_RESULTS.md`](../capabilities/LIVE_TEST_RESULTS.md). Treat sample enterprise IDs strictly as illustrative.

## Combining families

**MSP registry + enforcement.** Maintain `msp-environment.v1`, then overlay `keeper-policy.v1` manifests per MC so enforcement rows converge through `enterprise-role --enforcement` while audit rows remain guarded. Operational tip: fingerprint JSON reports (`--sanitize-uids`) before sharing outside the MSP SOC.

**SCIM push per segment.** Bind `keeper-scim.v1` manifests with credential records (`vault` bind documented in regression tests cited by [`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md)).

```
schema: keeper-scim.v1
scim_providers:
  - uid_ref: scim.mc.acme-corp.google
    source: google
    creds_record_uid: rec.vault.scim.bridge
```

**Enterprise governance.** Combine `msp-target-admin-bootstrap.v1` with `keeper-enterprise.v1` manifests so delegated admins inherit nodes, teams, roles, and scoped enforcement rows through the same reviewed apply lane.

## Where to go next

- [`../msp/target-admin-provisioning.md`](../msp/target-admin-provisioning.md)
- [`../msp/README.md`](../msp/README.md)
- [`../capabilities/COMMANDER_COVERAGE.md`](../capabilities/COMMANDER_COVERAGE.md)
- [`../../examples/templates/multi-domain-msp.yaml`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/templates/multi-domain-msp.yaml)

## Verification status

[`examples/use-cases/msp-administrator/evidence/`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/use-cases/msp-administrator/evidence/)
