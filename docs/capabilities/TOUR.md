# Keeper Manifest capability tour

Keeper Manifest is a declarative layer over Keeper Commander: express intent in YAML, run `validate → plan → apply`, and live tenants converge without ad-hoc scripting. This tour maps what is worth your time **today**, grouped by the surface you are managing. Check [`CAPABILITY_STATUS.md`](./CAPABILITY_STATUS.md) before you declare anything production-safe.

```mermaid
flowchart TB
  subgraph Supported[Commander-backed today]
    A[PAM - gateways, configs, machines, databases, browsers]
    B[MSP topology, MC bootstrap]
    C[KSM apps, bootstrap helpers]
    D[Enterprise, SCIM, non-audit policy]
    E[Vault records, sharing graph]
    F[Rotation, workflows, SaaS plugins, reports]
    I[Connection profiles, Drive, EPM, privileged access]
  end
  subgraph Preview[Preview / wired]
    G[Compliance evidence, cloud JIT, approval gates, AI token and AI policy, drift watch]
  end
  subgraph Gap[Roadmap - offline only]
    H[AI agent, agent memory, trust chain, agent kit, PQC, AI Act profile]
  end
```

---

The YAML below validates as shown. Longer examples are in the `examples/` directory. Tiers here are a summary; [`CAPABILITY_STATUS.md`](./CAPABILITY_STATUS.md) has the details.

## Manage PAM declaratively

`pam-environment.v1` - full PAM lifecycle via Commander `pam project import/extend`. Gateways, PAM configs, machines, databases, directories, users, and remote browsers. RBI list-shaped fields (autofill targets, URL allowlists) round-trip via argv. Set `keeper_uid` on `reference_existing` gateway entries for cross-enterprise scenarios.

```yaml
schema: pam-environment.v1
version: "1"
name: acme-prod
gateways:
  - uid_ref: gw.acme-prod
    name: "ACME prod gateway"
    mode: reference_existing
pam_configurations:
  - uid_ref: cfg.acme-prod
    environment: local
    title: "ACME prod configuration"
    gateway_uid_ref: gw.acme-prod
```

**Support:** Supported - [`CAPABILITY_STATUS.md`](./CAPABILITY_STATUS.md)  
**Example:** [`examples/use-cases/pam-administrator/`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/use-cases/pam-administrator/)

---

## Provision and govern managed companies (MSP)

`msp-environment.v1` - managed-company lifecycle from MSP admin session. `msp-target-admin-bootstrap.v1` - provision enterprise admins in a target MC via Commander with no invite-accept loop; TOTP seed stashed in the MSP admin vault.

```yaml
schema: msp-environment.v1
name: acme-msp-fleet
managed_companies:
  - name: "ACME Corp"
    plan: business
    seats: 25
```

**Support:** Supported MSP topology and target-admin bootstrap - [`CAPABILITY_STATUS.md`](./CAPABILITY_STATUS.md)  
**Example:** [`examples/use-cases/msp-administrator/`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/use-cases/msp-administrator/)

---

## Bootstrap and operate KSM apps

`keeper-ksm.v1` - app create/delete/share-update via Commander APIs. `keeper-manifest bootstrap-ksm` handles initial provisioning envelopes before every token/client knob is modeled declaratively.

```bash
keeper-manifest validate examples/use-cases/ksm-owner/acme-ksm-apps.yaml
keeper-manifest --provider mock plan    examples/use-cases/ksm-owner/acme-ksm-apps.yaml
```

**Support:** Supported - [`CAPABILITY_STATUS.md`](./CAPABILITY_STATUS.md)  
**Example:** [`examples/use-cases/ksm-owner/`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/use-cases/ksm-owner/)

---

## Govern teams, roles, and policy

`keeper-enterprise.v1` - nodes, roles, users, role memberships. CREATE and UPDATE live-proven. Enforcement round-trip gap documented: writes succeed; Commander omits enforcement rows from plan readback.

`keeper-scim.v1` - Google and Active Directory push with vault-bound `creds_record_uid`.

`keeper-policy.v1` - non-audit enforcement rows (password, sharing, 2FA, IP allowlists, session timeout) via `enterprise-role --enforcement` (a Commander release that exposes the required command surface). Commander does not return every enforcement, so `plan` cannot confirm all of them. Audit rows are not supported.

```yaml
schema: keeper-enterprise.v1
nodes:
  - uid_ref: node.root
    name: Root
teams:
  - uid_ref: team.platform
    name: Platform Team
    node_uid_ref: keeper-enterprise:nodes:node.root
```

**Support:** Supported - [`CAPABILITY_STATUS.md`](./CAPABILITY_STATUS.md)  
**Example:** [`examples/use-cases/identity-compliance/`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/use-cases/identity-compliance/)

---

## Track vault records and sharing

`keeper-vault.v1` - login record L1 create/update/diff. `keeper-vault-sharing.v1` - shared-folder and record-share lifecycle via Commander vault API.

```yaml
schema: keeper-vault.v1
records:
  - uid_ref: rec.db-admin
    type: login
    title: "ACME DB admin"
    fields:
      - type: password
        generate: true
```

**Support:** Supported - [`CAPABILITY_STATUS.md`](./CAPABILITY_STATUS.md)  
**Example:** [`examples/use-cases/vault-records-admin/`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/use-cases/vault-records-admin/)

---

## Run scheduled rotation and JIT access

`rotation-policy.v1` - rotation blocks via `PAMCreateRecordRotationCommand`. `jit-access.v1` - JIT settings via `pam project import` (rotation command support). `keeper-workflow.v1` - workflow settings via `pam workflow create/update` (requires `pam workflow create/update`). `keeper-saas-rotation.v1` - SaaS plugins via `pam saas config/set/update` (requires the named Commander command/API). Inline `rotation_settings` on PAM resources requires `KEEPER_MANIFEST_PREVIEW=1`.

```yaml
schema: rotation-policy.v1
name: acme-weekly-rotation
policies:
  - name: weekly-databases
    applies_to: [res.db-prod-mysql]
    schedule:
      type: interval
      interval_hours: 168
```

**Support:** Supported; `jit-access.v1` covers import-rendered settings only - [`CAPABILITY_STATUS.md`](./CAPABILITY_STATUS.md)  
**Example:** [`examples/use-cases/pam-administrator/`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/use-cases/pam-administrator/)

---

## Govern AI agents and non-human identity

`keeper-manifest-mcp-server` gives AI clients read-only and propose-only tools: manifest inspection, policy checks, proposals, `validate`, `plan`, and dry runs. It cannot apply. `keeper-manifest run` starts a command under a declared identity, but it cannot mint credentials scoped to one run yet.

The AI governance families record intent. Some can be stored in Keeper as policy documents, but Keeper does not enforce them on agents today.

```bash
keeper-manifest-mcp-server --test-list-tools
keeper-manifest run --identity ci-pipeline-bot \
  --manifest examples/agent-kit/keeper-manifest-run-ci-bot.yaml --dry-run -- npm test
```

**Support:** MCP tools are Supported; AI governance families are Preview or Roadmap - [`CAPABILITY_STATUS.md`](./CAPABILITY_STATUS.md)  
**Example:** [`examples/use-cases/ai-agent-platform/`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/use-cases/ai-agent-platform/)

---

## Build evidence for audit and compliance

Commander-backed reports (`password-report`, `compliance-report`, `security-audit-report`, `ksm-usage`) with `--sanitize-uids` and redacted envelopes. `keeper-policy.v1` covers non-audit enforcement rows. `keeper-drive.v1` covers folders, files, and shares.

```bash
keeper-manifest --provider commander report password-report
keeper-manifest validate examples/use-cases/compliance-engineer/acme-compliance-policy.yaml
```

**Support:** Supported, except audit-policy rows - [`CAPABILITY_STATUS.md`](./CAPABILITY_STATUS.md)  
**Example:** [`examples/use-cases/compliance-engineer/`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/use-cases/compliance-engineer/)

---

## Plug Keeper into your existing toolchain

Keeper Manifest bolts onto what you already use - it does not replace it.

```mermaid
flowchart LR
  GitOps[GitHub Actions, Git hooks] --> CLI[keeper-manifest CLI]
  Assist[MCP hosts, assistants] --> MCP[keeper-manifest-mcp-server]
  CLI --> Commander[Commander session]
  MCP -->|validate / plan / dry-run| CLI
```

- **[GitHub Actions](../integrations/GITHUB_ACTIONS.md)** - install the CLI in CI; `validate` + `plan` run offline, `apply` requires a Commander session.
- **[Pre-commit intercept](../integrations/PRE_COMMIT_INTERCEPT.md)** - block plaintext secrets before they are committed.
- **[MCP server](../mcp/MCP_SERVER.md)** - read-only and propose-only stdio tools for AI assistants; apply blocked by design (`APPLY_BLOCKED = True`).
- **drift-watch** (`keeper-manifest drift-watch`) - preview-gated; set `KEEPER_MANIFEST_PREVIEW=drift-watch`.
- **ESO / Terraform** - `keeper-k8s-eso.v1` and `keeper-terraform.v1` are CLI-shim lanes; Kubernetes and Terraform own live state while Keeper Manifest validates intent.

**Support:** GitHub Actions and MCP are Supported; drift-watch, ESO, and Terraform delivery are Preview

---

## Where next

- **Support contract:** [`CAPABILITY_STATUS.md`](./CAPABILITY_STATUS.md)
- **Per-family staging:** [`KEEPER_MANIFEST_CAPABILITY_MATRIX.md`](./KEEPER_MANIFEST_CAPABILITY_MATRIX.md)
- **First live apply:** [`docs/start/QUICK_START.md`](../start/QUICK_START.md)
- **Snapshot an existing tenant:** [`docs/start/snapshot-existing-tenant.md`](../start/snapshot-existing-tenant.md)
- **Pick a persona:** [`docs/use-cases/README.md`](../use-cases/README.md)
