### Keeper Enterprise — nodes, users, teams, roles in one manifest

**Family schema:** `keeper-enterprise.v1`  
**Support classification:** fully supported for the Commander apply scope named in [`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md), with explicit caveats on enterprise UPDATE/role-attach live proof and separate preview language for teams/roles/node **read** surfaces — see matrix row and **Not yet supported (preview)** section there.

### What this gives you

Declare enterprise structure: organizational nodes, enterprise users, roles, and teams with membership edges. Keeper Manifest validates and plans diffs, then applies **supported** mutations through Commander for the scope that status and the matrix mark **yes** for `apply(commander)`.

### When you'd reach for it

Reach for this when identity/compliance teams want Git-reviewed enterprise changes that mirror how they already run Commander sessions—especially user and invite flows that the platform has live-proven, while remembering that teams/roles **mutation** contracts remain preview-class per status.

Pair [`examples/use-cases/identity-compliance/acme-enterprise.yaml`](../../examples/use-cases/identity-compliance/acme-enterprise.yaml) with SCIM manifests when directory push and enterprise graph must stay coherent.

### Shape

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

### What's supported today

[`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md) **Supported** section lists **`keeper-enterprise.v1`** with Phase E discovery framing, Phase F email-secondary-key matching, **live CREATE apply** proof (2026-05-14, 5/5 invites), and notes that **UPDATE / role-attach apply wire landed but not yet live-proven** (operator invite-accept gate). [`KEEPER_MANIFEST_CAPABILITY_MATRIX.md`](../capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md) rows show **`validate/plan/apply(mock)/apply(commander)`** all **yes** for this family (`import` **yes**).

Those lines are the verbatim public contract—do not shorten the UPDATE caveat when summarizing support.

### What's still upstream

[`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md) **Not yet supported (preview)** lists **enterprise read surfaces for teams, roles, and nodes**: validation and reporting exist; **mutation needs a separate write/readback contract**. Treat teams/roles **writes** as preview-gated at the narrative level even when exploratory argv exists in Commander.

### How it combines

- With **`keeper-scim.v1`** in [`examples/use-cases/identity-compliance/acme-scim.yaml`](../../examples/use-cases/identity-compliance/acme-scim.yaml) for directory push plus enterprise anchors.
- With **PAM personas** when `admin@acme.com` enterprise users must match machine session actors.
- With **audit/report** flows that consume enterprise envelopes under redaction flags documented in status (`--quiet`, `sanitize-uids` patterns in compliance reporting).

### Try it

```
keeper-manifest validate examples/use-cases/identity-compliance/acme-enterprise.yaml
keeper-manifest --provider mock plan examples/use-cases/identity-compliance/acme-enterprise.yaml --json
keeper-manifest --provider mock apply examples/use-cases/identity-compliance/acme-enterprise.yaml --dry-run
```

### Where to go next

- **Persona walkthrough:** [`docs/use-cases/identity-compliance.md`](../use-cases/identity-compliance.md)
- **Example folder:** [`examples/use-cases/identity-compliance/`](../../examples/use-cases/identity-compliance/)
- **Capability status:** use matrix row `keeper-enterprise.v1` in [`KEEPER_MANIFEST_CAPABILITY_MATRIX.md`](../capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md) plus [`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md#supported)

### Design notes

Historical drafts claimed “design review / not implemented”; **`CAPABILITY_STATUS.md`** supersedes that posture for CREATE apply proof dates and counts. Enterprise deletes remain high blast-radius: any future default must keep **`--allow-delete`** and explicit confirmation strings aligned with SDK guardrails. Ownership markers for enterprise objects are as critical as PAM markers—name-only matching is insufficient for adopt/import semantics; status already separates **live proof** from **wired but unproven** UPDATE paths.
