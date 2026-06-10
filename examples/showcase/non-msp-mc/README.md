# Standalone (non-MSP) Enterprise Customers

**"You don't need to be an MSP to benefit from keeper-manifest."**

The rest of this showcase is framed around an MSP managing 18 Managed Companies.
This folder makes the counter-point explicit: a **direct Keeper enterprise
customer** drives the exact same families under its **own enterprise-admin
auth** — no MSP parent, no `target_mc:` pin, no bootstrap step.

| Standalone customer | Vertical | Families exercised |
|---|---|---|
| `northwind-industries/` | Manufacturing / distribution | `keeper-enterprise.v1`, `pam-environment.v1`, `keeper-ksm.v1` |
| `blackpeak-capital/` | FinTech / asset management | `keeper-enterprise.v1`, `keeper-vault.v1`, `rotation-policy.v1` |
| `atlas-logistics/` | Logistics / 3PL | `keeper-enterprise.v1`, `keeper-ksm.v1`, `keeper-siem.v1` |

## What changes vs the MSP path

| | MSP path | Standalone path (this folder) |
|---|---|---|
| Tenant creation | `msp-environment.v1` creates the MC | customer already owns the tenant |
| Admin bootstrap | `msp-target-admin-bootstrap.v1` | normal enterprise admin login |
| Auth at apply | MSP-parent (universe) → MC-admin (stacks) | one identity: enterprise-admin |
| `target_mc:` | present on MC-scoped families | **absent** |
| Gateways | shared fleet by vertical | customer owns its own gateway |

Everything else — the schemas, the footguns, the apply choreography — is
identical. That is the point: the declarative contract does not care whether
you are an MSP or a single enterprise.

## Validate (offline)

```bash
for d in northwind-industries blackpeak-capital atlas-logistics; do
  for f in examples/showcase/non-msp-mc/$d/*.yaml; do keeper-manifest validate "$f"; done
done
```
