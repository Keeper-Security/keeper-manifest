# MSP-parent dogfood — 2026-05-15

Tier A of the `dogfood-e2e` dispatch. Targets the **MSP parent**
enterprise (`Acme Demo Martin MSPlab`, node_id=1403011196780546).

These manifests exercise declarative provisioning of:

- Custom roles ("Platform Engineer", "Auditor") via `keeper-enterprise.v1`
- A three-node hierarchy under the MSP root (engineering → platform | security)
- Four user personas with varied role attachments via
  `msp-target-admin-bootstrap.v1` (`target_mc: msp`)

## Apply order

```
01-msp-dogfood-roles.yaml          # create custom roles
02-msp-dogfood-nodes.yaml          # create node hierarchy
03-msp-dogfood-users.yaml          # bootstrap 4 users
04-msp-dogfood-role-assignments.yaml  # attach custom roles to non-admin users
```

`03-` admin row attaches the canonical `Keeper Administrator` role
inline via `msp-target-admin-bootstrap.v1`'s `admin: true` default;
the other three rows set `admin: false` to defer to `04-` for custom
role attach.

## Live-applied evidence

See `.internal/orchestration/evidence/dogfood-{plan,apply}-tierA-*` for
plan/apply JSON captures, and the dogfood capstone for a narrative
summary.

## Hands-off paths (do not edit from this folder)

- `demo/msp-lab/manifests/00-msp-lab-master.yaml` — settled lab cleanup
  (deferred), commit `ce7059b`.
- All `01-mc-admin-bootstraps/`, `02-mc-admin-roles/`, `04-mc-test-users/`
  scaffolding — landed in prior dispatches.
