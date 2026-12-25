# Post-quantum cryptography policy (`pqc-policy.v1`)

> **Roadmap.** This family validates and plans offline. Live apply is refused, and nothing on this page is enforced by Keeper today. See [Capability status](../capabilities/CAPABILITY_STATUS.md).

`pqc-policy.v1` tracks which resources need post-quantum algorithms and how far each has moved. It is a planning and audit record. It does not change which cryptography Keeper uses.

## Example

```yaml
schema: pqc-policy.v1
name: acme-pqc-migration
frameworks: [nsm-10, nist-pqc]
default_algorithm: kyber-768
migration_deadline: "2027-12-31"
requirements:
  - uid_ref: res.db-prod
    required_algorithm: kyber-768
    current_status: in_progress
  - uid_ref: res.break-glass-admin
    required_algorithm: kyber-1024
    current_status: completed
```

`current_status` moves from `not_started` to `in_progress` to `completed`. Use `exempt`, with a justification, for resources that will not move.

For the cryptography Keeper itself uses, see [Keeper's encryption model](https://docs.keeper.io/enterprise-guide/keeper-encryption-model).
