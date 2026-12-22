# Keeper Manifest - Post-Quantum Cryptography Policy (`pqc-policy.v1`)

Status: Preview design. Review support status before treating this as a committed feature.

## Why now

- **Keeper ML-KEM live**: Commander `18.2.0` enables quantum-resistant ML-KEM transport key wrapping across all commercial production regions (US, EU, AU, CA, JP), including Python 3.14 and Linux arm64 without a C compiler. `pqc-policy.v1` itself remains an offline preview migration tracker because Keeper exposes no tenant-level PQC policy writer/readback API.
- **NSM-10**: US federal mandate - all agencies migrate to PQC by 2030
- **NIST standards**: ML-KEM (Kyber) and ML-DSA (Dilithium) finalized August 2024

## Keeper Manifest solution

`pqc-policy.v1` declares PQC requirements as code - tracks migration status,
enforces algorithm standards, and produces audit evidence:

```yaml
schema: pqc-policy.v1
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

## Migration states

`not_started` → `in_progress` → `completed` | `exempt` (with justification)

## Competitive moat

No PAM vendor ships a declarative PQC migration tracker.
Keeper is the only enterprise PAM with Kyber already live.
Keeper Manifest makes that capability auditable and GitOps-governed.
