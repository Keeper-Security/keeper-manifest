# SPIFFE workload identity binding (`spiffe-binding.v1`)

> **Preview.** This family validates and plans offline. Check [Capability status](../capabilities/CAPABILITY_STATUS.md) before you rely on it.

SPIFFE gives a workload, such as a CI runner or a pod, an identity it can prove without a stored password. `spiffe-binding.v1` describes which Keeper resources each identity may use.

## Example

```yaml
schema: spiffe-binding.v1
name: acme-spiffe
trust_domain: acme.com
allowed_audiences:
  - keeper-manifest
rules:
  - spiffe_id: "spiffe://acme.com/ns/prod/sa/ci-runner"
    trust_domain: acme.com
    match: exact
    resources:
      - uid_ref: res.ci-secrets
        role: read
        ttl_seconds: 900
```

`allowed_audiences` is required. A token issued for any other audience is rejected.

## What works today

- `validate` and offline `plan`.
- `keeper-manifest spiffe-verify` checks a workload's token (JWT-SVID) against a manifest.

Live apply is refused. A successful check does not grant access in Keeper.
