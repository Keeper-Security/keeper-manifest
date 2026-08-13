# Enterprise teams and roles - supported Commander apply slice

**Family schema:** `keeper-enterprise.v1` (`teams[]`, `roles[]` blocks)  
**Support classification:** supported for the Commander apply scope named in [`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md). Code proof: `_EnterpriseMixin.apply_enterprise_plan` routes team rows through `EnterpriseTeamCommand`, role rows through `EnterpriseRoleCommand`, and user membership updates through `EnterpriseUserCommand`; tests cover team create/update and role/name secondary matching.

## What this gives you

YAML examples and offline validation for team/role graph edges that now match the supported Commander write path, so Git carries enterprise intent with the same review discipline as user and node changes.

Keeping teams and roles in the same file as `users[]` helps reviewers see membership intent. Apply fails closed only for unsupported sub-slices such as atomic role/team attachment during user CREATE; membership UPDATE rows are wired.

## When you'd reach for it

Reach for this doc when reviewers ask whether enterprise team and role mutations are safe to apply. The answer is yes for the supported Commander slice, with explicit caveats for enforcement readback and atomic invite-time membership attachment.

## Shape

```yaml
schema: keeper-enterprise.v1

nodes:
  - uid_ref: node.acme.root
    name: ACME Root

roles:
  - uid_ref: role.acme.pam-operator
    name: ACME PAM Operator
    node_uid_ref: keeper-enterprise:nodes:node.acme.root

teams:
  - uid_ref: team.acme.platform
    name: Platform Engineering
    node_uid_ref: keeper-enterprise:nodes:node.acme.root
    user_uid_refs:
      - keeper-enterprise:users:user.acme.pam-admin
    role_uid_refs:
      - keeper-enterprise:roles:role.acme.pam-operator
```

## What's supported today

[`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md) lists `keeper-enterprise.v1` under **Supported** for nodes, roles, users, role memberships, and non-audit enforcement writes.

[`KEEPER_MANIFEST_CAPABILITY_MATRIX.md`](../capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md) marks **`apply(commander)` yes** for `keeper-enterprise.v1` and records the enforcement readback gap. That matrix row is the row-level contract for teams/roles in this family.

## What's still upstream

Commander 18.0.0 does not return enforcement payloads in plan readback after `enterprise-role --enforcement`, so enforcement drift needs `--plan-ignore-fields enforcements` until Commander exposes per-role enforcement readback. User CREATE cannot atomically attach roles or teams in the invite flow; apply those memberships as UPDATE rows after the user exists.

## How it combines

- Example graph: [`examples/use-cases/identity-compliance/acme-enterprise.yaml`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/use-cases/identity-compliance/acme-enterprise.yaml) includes teams, roles, users, and membership edges.
- Commander primitives (`EnterpriseTeamCommand`, `EnterpriseRoleCommand`, `EnterpriseUserCommand`) are wrapped by provider guardrails, diff ordering, and tests; do not bypass them with raw CLI scripts in reviewed flows.

## Try it

```
keeper-manifest validate examples/use-cases/identity-compliance/acme-enterprise.yaml
keeper-manifest --provider mock plan examples/use-cases/identity-compliance/acme-enterprise.yaml --json
```

## Where to go next

- **Persona walkthrough:** [`docs/use-cases/identity-compliance.md`](../use-cases/identity-compliance.md)
- **Example folder:** [`examples/use-cases/identity-compliance/`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/use-cases/identity-compliance/)
- **Capability status:** [`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md#supported)

## Design notes

Read surfaces: `api.query_enterprise`, `enterprise-info -t -v --format json`, and `enterprise-info -r -v --format json`. Deletes and high-blast-radius membership changes remain behind `--allow-delete` and disposable-tenant proofs. Reject **name-only ownership** for adoption semantics; supported apply relies on graph refs, Commander IDs, secondary matching where documented, and explicit conflict rows for ambiguity.

When demos show [`acme-enterprise.yaml`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/use-cases/identity-compliance/acme-enterprise.yaml), state the current contract directly: teams and roles apply through Commander today; enforcement readback and atomic invite-time membership remain the tracked boundaries.
