### Enterprise teams and roles — read-first, mutation contracts still forming

**Family schema:** `keeper-enterprise.v1` (`teams[]`, `roles[]` blocks)  
**Support classification:** preview-class mutation surface per [`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md) **Not yet supported (preview)** — **Enterprise read surfaces for teams, roles, and nodes: validation and reporting are available; mutation needs a separate write/readback contract.** Do not contradict the broader **`keeper-enterprise.v1` Supported** paragraph about user CREATE proofs without noting teams/roles remain on the preview side of that fence.

### What this gives you

YAML placeholders and offline validation for team/role graph edges while platform engineering finishes readback-heavy contracts and ownership markers comparable to PAM markers—so Git can carry intent without silent overwrites of manually managed objects.

Keeping teams and roles in the same file as `users[]` helps reviewers see membership intent, even when apply raises `CapabilityError` for those slices until the preview bullet graduates.

### When you'd reach for it

Reach for this doc when reviewers ask whether they may `apply` enterprise team mutations safely: today’s honest answer cites the preview paragraph above; user/invite flows may be farther along per the separate enterprise status bullet—split the concerns carefully.

### Shape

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

### What's supported today

[`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md) **Not yet supported (preview)** bullet quoted above is the teams/roles mutation posture. Complement it with the **Supported** **`keeper-enterprise.v1`** paragraph for user/node invites where CREATE has live proof—those scopes are not interchangeable.

[`KEEPER_MANIFEST_CAPABILITY_MATRIX.md`](../capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md) still marks **`apply(commander)` yes** for `keeper-enterprise.v1`; interpret combined truth using both status sections (supported user create vs preview read/mutation contract for teams/roles reads).

### What's still upstream

Ownership markers (`keeper_declarative_manager` parity), enterprise import safety, and verified readback for `enterprise-info` JSON snapshots before non-create mutations ship without `CapabilityError`.

### How it combines

- Example graph: [`examples/use-cases/identity-compliance/acme-enterprise.yaml`](../../examples/use-cases/identity-compliance/acme-enterprise.yaml) (includes teams/roles for rehearsal).
- Commander primitives (`enterprise-team`, `enterprise-role`) exist but are insufficient alone—SDK requires proven adoption semantics.

### Try it

```
keeper-manifest validate examples/use-cases/identity-compliance/acme-enterprise.yaml
keeper-manifest --provider mock plan examples/use-cases/identity-compliance/acme-enterprise.yaml --json
```

### Where to go next

- **Persona walkthrough:** [`docs/use-cases/identity-compliance.md`](../use-cases/identity-compliance.md)
- **Example folder:** [`examples/use-cases/identity-compliance/`](../../examples/use-cases/identity-compliance/)
- **Capability status:** [`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md#not-yet-supported-preview)

### Design notes

Candidate read surfaces: `enterprise-info -t -v --format json`, `-r -v` for roles, plus `query_enterprise` when it yields stabler IDs than formatted tables. Deletes and membership changes must remain behind **`--allow-delete`** and disposable-tenant proofs once writes reopen. Reject **name-only ownership**—future design must pick Keeper metadata markers or explicit adoption files. This memo intentionally blocked v1.x team/role writes; current status shows partial enterprise progress—update nothing here without first updating [`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md).

When demos show [`acme-enterprise.yaml`](../../examples/use-cases/identity-compliance/acme-enterprise.yaml), label the teams/role portion explicitly as rehearsal-only until preview language is removed.

Add engineer-facing FAQs about the difference between **user invite CREATE proof** and **teams/roles mutation preview**—mixing the two in executive summaries creates false confidence.

FAQ answers should hyperlink straight to [`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md) anchors, not to static PDF exports that go stale.

Add a “do not demo” list for sales engineers when teams/roles slides still carry preview labels—verbal shortcuts become contractual assumptions.

Legal should approve any customer contract clauses referencing “enterprise YAML apply”—ensure attachments cite [`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md) date stamps.
