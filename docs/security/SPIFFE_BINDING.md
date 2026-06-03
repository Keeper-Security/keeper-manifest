# Keeper Manifest — SPIFFE Workload Identity Binding (`spiffe-binding.v1`)

Status: Preview design. Review support status before treating this as a committed feature.

## The problem

Static credentials for workloads (CI runners, microservices, K8s pods) are a
top breach vector. SPIFFE/SVID gives workloads cryptographic identities.
But no PAM tool declaratively maps SPIFFE IDs to PAM resource access.

## Keeper Manifest solution

`spiffe-binding.v1` manifests bind SPIFFE workload identities to Keeper PAM
resources declaratively:

```yaml
schema: spiffe-binding.v1
name: acme-spiffe
trust_domain: acme.com
rules:
  - spiffe_id: "spiffe://acme.com/ns/prod/sa/ci-runner"
    match: exact
    resources:
      - uid_ref: res.ci-secrets
        role: read
        ttl_seconds: 900
```

A workload presents its SVID → Keeper Manifest verifies SPIFFE ID → grants scoped,
time-limited Keeper access. No static credentials. No shared secrets.

## Why now

- **Vault 2.0** (April 2026): standardized SPIFFE as the identity primitive
- **Idira** (formerly CyberArk): available SPIFFE/SVID in April 2026
- **Keeper Manifest**: first declarative, GitOps-native SPIFFE→PAM binding model

## Competitive table

| | SPIFFE/SVID support | Declarative binding | GitOps-native |
|---|---|---|---|
| **Keeper + Keeper Manifest** | yes `spiffe-binding.v1` | yes | yes |
| Idira | yes (portal-only) | no | no |
| HashiCorp Vault 2.0 | yes (auth method) | no (HCL role) | Partial |
| BeyondTrust | no | no | no |

## Status

`preview-gated` — models registered, example validates offline. SVID
verification runtime requires SPIRE agent sidecar. Full `apply` path
pending `pam spiffe bind` Commander hook.
