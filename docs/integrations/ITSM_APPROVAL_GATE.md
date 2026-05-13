### ITSM approval gate — ServiceNow and Jira Service Management

**Integration target:** Keeper ITSM integrations (ServiceNow + Jira Service Management approvals) surfaced through **`itsm-approval-gate.v1`** manifests plus GitOps script hooks [`scripts/gitops/sync.sh`](../../scripts/gitops/sync.sh)  
**Support classification:** **partial / Commander upstream-gap** — matrix lists **`validate/plan/mock apply yes`** while **`apply(commander)`** column is **`warning`** ([`KEEPER_MANIFEST_CAPABILITY_MATRIX.md`](../capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md)). **`CAPABILITY_STATUS.md` Supported** bullets do **not** name this gate; treat narration as guarded automation until Capability Status aligns.

### What this gives you

Declare platform (`servicenow`/`jira_sm`), env-indirection for secrets (`*_env` credential keys), CAB categories (**`normal|standard|emergency`**), ticketing policies (**block vs approve semantics**), and optional **`auto_create_ticket`** so CI can pause **`keeper-manifest apply`** pending ITSM approvals mirroring Keeper’s GA ITSM tooling.

Keeps manifests free of URLs/tokens while still pinning enforcement intent beside Git-reviewed YAML.

### When you'd reach for it

Operationalize regulated change windows demanding ServiceNow **`CHG`**/Jira tickets reach approved states prior to Keeper mutations—particularly when combining GitOps CronJobs (**`GITOPS_INTEGRATION.md`**) with production Commander sessions.

Document fallback approvers/on-call contacts outside manifests (ticket templates, paging policies).

### Shape

Validated example: [`examples/itsm_gate/acme-itsm-approval.yaml`](../../examples/itsm_gate/acme-itsm-approval.yaml).

Conceptual excerpt:

```yaml
schema: itsm-approval-gate.v1
version: "1"
name: acme-itsm-posture
manager: keeper-manifest

default_gate: prod-cab-required

gates:
  - name: prod-cab-required
    platform: servicenow
    instance_url_env: ACME_SERVICENOW_INSTANCE_URL
    api_token_env: ACME_SERVICENOW_REST_TOKEN
    change_category: normal
    ticket_policy:
      block_until_approved: true
    auto_create_ticket: false
```

### What's supported today

- JSON Schema-backed manifests + pydantic loaders (`keeper_manifest/core/models_itsm_gate`).
- Offline validation + scaffolding for hooking ticketing clients (matrix **`warning`** denotes Commander/live enforcement still maturing).

### What's still upstream

Capability Status affirmation + live transcripts proving unattended applies honour ITSM state transitions without race conditions (`plan` rerun while CAB pending, partial approvals, mirrored comments).

Hosted SaaS egress policies for secret env references.

### How it combines

- Pair with **`SLACK_APPROVAL_GATE.md`** for messenger-first approvals layered atop ITSM mandates.
- Use **`GITOPS_INTEGRATION.md`** **`--ticket-gate`** shorthand when scripts verify ticket IDs before invoking **`keeper-manifest apply`**.
- Tie identities to Keeper directory rows referenced in manifests under [`identity-compliance.md`](../use-cases/identity-compliance.md).

### Try it

```bash
keeper-manifest --provider mock validate examples/itsm_gate/acme-itsm-approval.yaml

bash scripts/gitops/sync.sh manifests/ \
  --ticket-gate=CHG000000 \
  --ticket-system=servicenow \
  --ticket-status=Approved \
  --dry-run
```

### Where to go next

- **Persona walkthrough:** [`docs/use-cases/pam-administrator.md`](../use-cases/pam-administrator.md), [`docs/use-cases/identity-compliance.md`](../use-cases/identity-compliance.md)
- **Related gate:** [`SLACK_APPROVAL_GATE.md`](./SLACK_APPROVAL_GATE.md), [`TICKET_GATE.md`](./TICKET_GATE.md)
- **Capability matrix:** [`KEEPER_MANIFEST_CAPABILITY_MATRIX.md`](../capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md)
- **Capability status:** [`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md)

### Design notes

ServiceNow REST tokens require least privilege (`interaction`/`change_request` scopes). Prefer discrete env vars referencing vault-stored secrets (never plaintext in CI logs). Harmonize ticket numbering formats between regions (`CHG` prefixes vs scoped projects). Maintain audit exports correlating Keeper apply receipts with ITSM `sys_id`s for regulated industries.

