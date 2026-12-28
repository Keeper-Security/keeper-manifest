# Authentication Contexts

Keeper Manifest runs one live `apply` under one Commander auth context. That
keeps the blast radius clear: every create, update, delete, and audit row belongs
to the user or service account that started the command.

Mixed MSP and tenant workflows need more care because one identity usually
cannot perform every operation in the same manifest.

## Current Contract

In the current release line, `keeper-manifest apply` loads one manifest document and uses one
active session for the whole plan. It does not switch between an MSP
administrator and a tenant user during one apply.

Some single-family Commander paths support `target_mc` framing. That is still
one MSP-admin session switching managed-company scope inside a supported
operation; it is not multi-user authentication and it is not a multi-family
apply envelope.

Use separate manifests, or separate apply runs, when a workflow spans these
contexts:

| Context | Typical operations |
|---|---|
| MSP administrator | Managed-company lifecycle, target-admin bootstrap, PAM configuration writes, enterprise role or node changes. |
| Tenant or lab user | Vault record writes, personal folder access, KSM app ownership, tenant-local record sharing. |

If the wrong identity runs a plan, the provider may return a capability error,
permission error, or a partial/no-op write that cannot prove convergence. Treat
that as a manifest boundary issue, not as drift.

## Operator Workflow

Plan and apply MSP-owned infrastructure from the MSP admin session:

```bash
keeper-manifest --provider commander plan infra.msp.yaml --json
keeper-manifest --provider commander apply infra.msp.yaml --dry-run
keeper-manifest --provider commander plan --json --out infra.plan.json infra.msp.yaml
keeper-manifest --provider commander apply --plan infra.plan.json --expected-plan-sha256 <plan_sha256> --auto-approve infra.msp.yaml
```

Then switch credentials and apply tenant-owned vault or KSM resources:

```bash
keeper-manifest --provider commander plan tenant-vault.yaml --json
keeper-manifest --provider commander apply tenant-vault.yaml --dry-run
keeper-manifest --provider commander plan --json --out vault.plan.json tenant-vault.yaml
keeper-manifest --provider commander apply --plan vault.plan.json --expected-plan-sha256 <plan_sha256> --auto-approve tenant-vault.yaml
```

For CI, use distinct secret sets and job names so reviews can see which identity
owns each step. Do not reuse an MSP admin credential for tenant-local vault
records just to collapse jobs.

## Manifest Split

Keep the split visible in filenames and folders:

```text
manifests/
  msp/
    managed-companies.yaml
    target-admin-bootstrap.yaml
  tenants/
    acme-prod-vault.yaml
    acme-prod-ksm.yaml
```

Cross-reference by stable Keeper identifiers when needed, but avoid making one
file depend on another identity applying first unless the runbook says so.

## Verification

After both applies, run read-only checks from the least-privileged identity that
can see the target state:

```bash
keeper-manifest --provider commander plan manifests/msp/managed-companies.yaml --json
keeper-manifest --provider commander plan manifests/tenants/acme-prod-vault.yaml --json
```

The goal is two clean plans, not one mixed plan that hides which identity changed
what.

## Future Multi-Context Apply

Multi-context apply is a future release design idea, not a current-release feature.

The proposed shape is an `auth_contexts:` block in the manifest envelope, with
each resource family declaring which context it requires. Keeper Manifest would
then sequence operations by context and prompt or broker credentials for each
phase.

That depends on two missing primitives: a multi-family manifest envelope in the
CLI loader and Commander exposing a safe session-multiplexing contract. Until
then, split runs are the supported path.

## Related Reading

- [Capability status](../capabilities/CAPABILITY_STATUS.md)
- [MSP administrator use case](../use-cases/msp-administrator.md)
- [Vault records administrator use case](../use-cases/vault-records-admin.md)
- [GitHub Actions integration](../integrations/GITHUB_ACTIONS.md)
