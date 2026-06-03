# Keeper Enterprise — nodes, users, teams, roles in one manifest

**Family schema:** `keeper-enterprise.v1`  
**Support classification:** fully supported for the Commander apply scope named in [`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md), with explicit caveats on enforcement readback and atomic invite-time membership attachment.

## What this gives you

Declare enterprise structure: organizational nodes, enterprise users, roles, and teams with membership edges. Keeper Manifest validates and plans diffs, then applies **supported** mutations through Commander for the scope that status and the matrix mark **yes** for `apply(commander)`.

## When you'd reach for it

Reach for this when identity/compliance teams want Git-reviewed enterprise changes that mirror how they already run Commander sessions: nodes, users, teams, roles, memberships, and non-audit enforcement writes.

Pair [`examples/use-cases/identity-compliance/acme-enterprise.yaml`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/use-cases/identity-compliance/acme-enterprise.yaml) with SCIM manifests when directory push and enterprise graph must stay coherent.

## Shape

```yaml
schema: keeper-enterprise.v1

nodes:
  - uid_ref: node.acme.root
    name: ACME Root

users:
  - uid_ref: user.acme.pam-admin
    email: admin@acme.com
    name: "ACME PAM Admin"
    node_uid_ref: keeper-enterprise:nodes:node.acme.root

roles:
  - uid_ref: role.acme.pam-operator
    name: ACME PAM Operator
    node_uid_ref: keeper-enterprise:nodes:node.acme.root
    user_uid_refs:
      - keeper-enterprise:users:user.acme.pam-admin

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

[`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md) **Supported** section lists `keeper-enterprise.v1` with Phase E discovery framing, Phase F email-secondary-key matching, and live-proven CREATE/UPDATE paths for nodes, roles, users, memberships, and non-audit enforcement writes. [`KEEPER_MANIFEST_CAPABILITY_MATRIX.md`](../capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md) rows show `validate/plan/apply(mock)/apply(commander)` all **yes** for this family.

Those lines are the public contract. Keep the enforcement readback caveat and the user CREATE membership caveat when summarizing support.

## What's still upstream

Commander 18.0.0 writes non-audit enforcements through `enterprise-role --enforcement` but does not return those enforcement payloads in readback. Use `--plan-ignore-fields enforcements` for clean replans until Commander exposes that export slice. User CREATE cannot atomically attach roles or teams during the invite flow; apply those memberships as UPDATE rows after the user exists. Audit-policy enforcement rows remain upstream-gap.

## How it combines

- With `keeper-scim.v1` in [`examples/use-cases/identity-compliance/acme-scim.yaml`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/use-cases/identity-compliance/acme-scim.yaml) for directory push plus enterprise anchors.
- With **PAM personas** when `admin@acme.com` enterprise users must match machine session actors.
- With **audit/report** flows that consume enterprise envelopes under redaction flags documented in status (`--quiet`, `sanitize-uids` patterns in compliance reporting).

## Try it

```
keeper-manifest validate examples/use-cases/identity-compliance/acme-enterprise.yaml
keeper-manifest --provider mock plan examples/use-cases/identity-compliance/acme-enterprise.yaml --json
keeper-manifest --provider mock apply examples/use-cases/identity-compliance/acme-enterprise.yaml --dry-run
```

## Where to go next

- **Persona walkthrough:** [`docs/use-cases/identity-compliance.md`](../use-cases/identity-compliance.md)
- **Example folder:** [`examples/use-cases/identity-compliance/`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/use-cases/identity-compliance/)
- **Capability status:** use matrix row `keeper-enterprise.v1` in [`KEEPER_MANIFEST_CAPABILITY_MATRIX.md`](../capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md) plus [`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md#supported)

## Design notes

`CAPABILITY_STATUS.md` is the statement of record for CREATE and UPDATE apply proof dates and counts. Enterprise deletes remain high blast-radius: future defaults keep `--allow-delete` and explicit confirmation strings aligned with SDK guardrails. Ownership markers for enterprise objects are as critical as PAM markers; name-only matching is insufficient for adopt/import semantics, and current secondary matching continues to surface conflicts for ambiguity.
