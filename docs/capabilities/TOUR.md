# Keeper Manifest capability tour

Keeper Manifest is a declarative layer over Keeper Commander: express intent in YAML, run `validate → plan → apply`, and live tenants converge without ad-hoc scripting. This tour maps what is worth your time **today**, grouped by the surface you are managing. Check [`CAPABILITY_STATUS.md`](./CAPABILITY_STATUS.md) before you declare anything production-safe.

```mermaid
flowchart TB
  subgraph Supported[Commander-backed today]
    A[PAM — gateways · configs · machines · databases · browsers]
    B[MSP topology · MC bootstrap]
    C[KSM apps · bootstrap helpers]
    D[Enterprise · SCIM · non-audit policy]
    E[Vault records · sharing graph]
    F[Rotation · JIT · workflows · SaaS plugins · reports]
  end
  subgraph Preview[Preview / wired]
    G[Connection profiles · Drive · EPM · workflow-gate · privileged access]
  end
  subgraph Gap[Upstream gap]
    H[kubectl · Terraform · NHI · REST-only]
  end
```

---

YAML shapes below are fragments showing intent only. Runnable examples are in the examples/ directory.

### Manage PAM declaratively

**`pam-environment.v1`** — full PAM lifecycle via Commander `pam project import/extend`. Gateways, PAM configs, machines, databases, directories, users, and remote browsers. RBI list-shaped fields (autofill targets, URL allowlists) round-trip via argv. Set `keeper_uid` on `reference_existing` gateway entries for cross-enterprise scenarios.

```yaml
pam_project:
  gateways:
    gw.acme-prod: { display_name: "ACME prod gateway" }
  pam_configurations:
    cfg.acme-prod: { gateway_ref: gw.acme-prod }
  resources:
    res.db-prod-mysql:
      type: database
      pam_configuration_ref: cfg.acme-prod
```

**Support:** ✅ Fully supported — [`CAPABILITY_STATUS.md`](./CAPABILITY_STATUS.md)  
**Example:** [`examples/use-cases/pam-administrator/`](../../examples/use-cases/pam-administrator/)

---

### Provision and govern managed companies (MSP)

**`msp-environment.v1`** — managed-company lifecycle from MSP admin session. **`msp-target-admin-bootstrap.v1`** — provision enterprise admins in a target MC via Commander with no invite-accept loop; TOTP seed stashed in the MSP admin vault.

```yaml
msp:
  mc.acme-corp:
    display_name: "ACME Corp"
msp_target_admin_bootstrap:
  mc.acme-corp:
    primary_admin_email: admin@acme.com
```

**Support:** ✅ Fully supported — [`CAPABILITY_STATUS.md`](./CAPABILITY_STATUS.md)  
**Example:** [`examples/use-cases/msp-administrator/`](../../examples/use-cases/msp-administrator/)

---

### Bootstrap and operate KSM apps

**`keeper-ksm.v1`** — app create/delete/share-update via Commander APIs. `keeper-manifest bootstrap-ksm` handles initial provisioning envelopes before every token/client knob is modeled declaratively.

```bash
keeper-manifest validate examples/use-cases/ksm-owner/acme-ksm-apps.yaml
keeper-manifest --provider mock plan    examples/use-cases/ksm-owner/acme-ksm-apps.yaml
```

**Support:** ✅ Fully supported — [`CAPABILITY_STATUS.md`](./CAPABILITY_STATUS.md)  
**Example:** [`examples/use-cases/ksm-owner/`](../../examples/use-cases/ksm-owner/)

---

### Govern teams, roles, and policy

**`keeper-enterprise.v1`** — nodes, roles, users, role memberships. CREATE and UPDATE live-proven. Enforcement round-trip gap documented (writes correctly; not yet in plan read-back).

**`keeper-scim.v1`** — Google and Active Directory push with vault-bound `creds_record_uid`.

**`keeper-policy.v1`** — non-audit enforcement rows (password, sharing, 2FA, IP allowlists, session timeout) via `enterprise-role --enforcement` (Commander 18.0.0+). Audit rows are an upstream gap.

```yaml
enterprise:
  target_mc: mc.acme-corp
keeper_scim:
  push:
    source: google
    creds_record_uid: "<vault-record-uid>"
keeper_policy:
  roles:
    acme.standard:
      password: { enforce: required_complexity }
```

**Support:** ✅ Supported — [`CAPABILITY_STATUS.md`](./CAPABILITY_STATUS.md)  
**Example:** [`examples/use-cases/identity-compliance/`](../../examples/use-cases/identity-compliance/)

---

### Track vault records and sharing

**`keeper-vault.v1`** — login record L1 create/update/diff. **`keeper-vault-sharing.v1`** — shared-folder and record-share planning with idempotent offline re-plan.

```yaml
keeper_vault:
  records:
    rec.db-admin: { type: login, title: "ACME DB admin" }
vault_shares:
  shared_folder.acme-infra:
    name: ACME-INFRA
    record_share:
      rec.db-admin: { can_edit: true }
```

**Support:** ✅ Fully supported — [`CAPABILITY_STATUS.md`](./CAPABILITY_STATUS.md)  
**Example:** [`examples/use-cases/vault-records-admin/`](../../examples/use-cases/vault-records-admin/)

---

### Run scheduled rotation and JIT access

**`rotation-policy.v1`** — rotation blocks via `PAMCreateRecordRotationCommand`. **`jit-access.v1`** — JIT settings via `pam project import` (17.2.7+). **`keeper-workflow.v1`** — workflow settings via `pam workflow create/update` (17.2.14+/18.0.0). **`keeper-saas-rotation.v1`** — SaaS plugins via `pam saas config/set/update` (18.0.0). Inline `rotation_settings` on PAM resources requires `KEEPER_MANIFEST_PREVIEW=1`.

```yaml
rotation_policy:
  res.db-prod-mysql: { interval_hours: 168 }
jit_access:
  res.db-prod-mysql: { enabled: true }
pam_user:
  pamuser.saas:
    saas_plugins:
      o365: { enabled: true }
```

**Support:** ✅ Fully supported — [`CAPABILITY_STATUS.md`](./CAPABILITY_STATUS.md)  
**Example:** [`examples/use-cases/pam-administrator/`](../../examples/use-cases/pam-administrator/)

---

### Govern AI agents and non-human identity

`keeper-manifest mcp serve` exposes 14 supported MCP tools for AI clients (validate, plan, dry-run apply, KSM bus). `keeper-manifest run` brokers scoped CI and agent identities.

AI governance posture YAML (`agent-memory-policy.v1`, `agentic-skill-policy.v1`, `mcp-server-allowlist.v1`) validates and plans against the mock provider today — Commander hooks are an upstream gap. `nhi-agent.v1` / `ai-agent.v1` apply is pending Keeper NHI PAM API GA.

```bash
keeper-manifest mcp serve
keeper-manifest run --identity ci-bot -- npm test
```

**Support:** ✅ MCP tools · 🔵 Rehearsal for posture YAML — [`CAPABILITY_STATUS.md`](./CAPABILITY_STATUS.md)  
**Example:** [`examples/use-cases/ai-agent-platform/`](../../examples/use-cases/ai-agent-platform/)

---

### Build evidence for audit and compliance

Commander-backed reports (`password-report`, `compliance-report`, `security-audit-report`, `ksm-usage`) with `--sanitize-uids` and redacted envelopes. `keeper-policy.v1` non-audit enforcement rows are fair game; audit-enforcement rows are an upstream gap. `keeper-drive.v1` folder CREATE is live-proven; file and share wiring are preview.

```bash
keeper-manifest report password-report
keeper-manifest validate examples/use-cases/compliance-engineer/acme-compliance-policy.yaml
```

**Support:** ✅ Reports + non-audit policy · ⚡ Drive preview — [`CAPABILITY_STATUS.md`](./CAPABILITY_STATUS.md)  
**Example:** [`examples/use-cases/compliance-engineer/`](../../examples/use-cases/compliance-engineer/)

---

### Plug Keeper into your existing toolchain

Keeper Manifest bolts onto what you already use — it does not replace it.

```mermaid
flowchart LR
  GitOps[GitHub Actions · Git hooks] --> CLI[keeper-manifest CLI]
  Assist[MCP hosts · assistants] --> MCP[MCP validate/plan tools]
  CLI --> Commander[Commander session]
  MCP --> Commander
```

- **[GitHub Actions](../integrations/GITHUB_ACTIONS.md)** — install the CLI in CI; `validate` + `plan` run offline, `apply` requires a Commander session.
- **[Pre-commit intercept](../integrations/PRE_COMMIT_INTERCEPT.md)** — catch manifest drift before merge.
- **[MCP server](../mcp/MCP_SERVER.md)** — 14 stdio tools for AI assistants; apply blocked by design.
- **drift-watch** (`keeper-manifest drift-watch`) — preview-gated; set `KEEPER_MANIFEST_PREVIEW=drift-watch`.
- **ESO / Terraform** — `keeper-k8s-eso.v1` and `keeper-terraform.v1` are upstream gaps for Commander semantics; integration docs describe CI adjacency.

**Support:** ✅ GitHub Actions / MCP · ⚡ drift-watch preview · 🔶 ESO / Terraform gap

---

### Where next

- **Support contract:** [`CAPABILITY_STATUS.md`](./CAPABILITY_STATUS.md)
- **Per-family staging:** [`KEEPER_MANIFEST_CAPABILITY_MATRIX.md`](./KEEPER_MANIFEST_CAPABILITY_MATRIX.md)
- **First live apply:** [`docs/start/QUICK_START.md`](../start/QUICK_START.md)
- **Snapshot an existing tenant:** [`docs/start/snapshot-existing-tenant.md`](../start/snapshot-existing-tenant.md)
- **Pick a persona:** [`docs/use-cases/README.md`](../use-cases/README.md)
