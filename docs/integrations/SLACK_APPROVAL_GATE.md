### Slack approval gate (`slack-approval-gate.v1`)

**Integration target:** Keeper’s Slack workspace app + manifest-declared **`slack-approval-gate.v1`** policies consumed by **`keeper_manifest.integrations.slack_gate`**  
**Support classification:** **partial / Commander upstream-gap on live apply semantics** — matrix row (**`slack-approval-gate.v1`**) shows **`apply(commander)`** **`warning`**; Capability Status omitting Supported bullet means narration stays cautious until explicit proof lands.

Keeper’s Slack app reached general availability (Keeper release notes)—Manifest gates align GitOps approvals with emoji-reaction workflows.

### What this gives you

Declare named gates pinning Slack channel IDs, eligible approvers (Slack member IDs/groups/`keeper_uid_ref` hints), quorum modes (**`any_approver`**, **`all_approvers`**, **`majority`**), timeouts, and escalation outcomes (**`block`**, **`auto_approve`**, **`auto_reject`**). Optional **`message_template`** tailors wording.

Bots post approvals; watchers react with `:white_check_mark:` (approve) or `:x:` (reject); the integration polls **`reactions.get`**.

### When you'd reach for it

Operationalize conversational approvals before **`keeper-manifest apply`** when teams already coordinate in Slack and want parity with ticketing gates (**`ITSM_APPROVAL_GATE.md`**) without abandoning Slack UX.

Treat **`SLACK_BOT_TOKEN`** as tightly scoped infra secrets—not committed tokens.

### Shape

Worked example cited in-repository:

[`examples/slack_gate/acme-slack-approval.yaml`](../../examples/slack_gate/acme-slack-approval.yaml)

Conceptual excerpt:

```yaml
schema: slack-approval-gate.v1
version: "1"
name: acme-chatops-governance
manager: keeper-manifest

default_gate: breakglass-pam

gates:
  - name: breakglass-pam
    channel: C0123456789ACME
    approvers:
      slack_user_ids:
        - U0ACMEREL1
      slack_group_ids:
        - S01234ACMETEAM
    mode: majority
    timeout_minutes: 45
    on_timeout: block
```

### What's supported today

- JSON Schema manifests + pydantic models (`keeper_manifest/core/models_slack_gate.py`).
- Python integration posting messages / polling emoji reactions referencing Slack Web API primitives.

[`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md) excludes Supported paragraph—defer external guarantees.

### What's still upstream

Capability Status affirmation, dual-control attestations tying Slack identity to Keeper directory personas, unattended apply race mitigations (`plan` regen vs pending threads).

Regional compliance logging for ephemeral Slack message retention policies.

### How it combines

- **`GITOPS_INTEGRATION.md`** passing bot tokens env through hook pods / CI before **`sync.sh apply`** phases.
- **`ITSM_APPROVAL_GATE.md`** for enterprises requiring CAB + chat approvals stacked.
- Persona arcs [`pam-administrator.md`](../use-cases/pam-administrator.md).

### Try it

```bash
keeper-manifest --provider mock validate examples/slack_gate/acme-slack-approval.yaml
export SLACK_BOT_TOKEN=xoxb-acme-lab-demo-token
keeper-manifest --provider mock apply examples/slack_gate/acme-slack-approval.yaml --dry-run
```

### Where to go next

- **Persona walkthrough:** [`docs/use-cases/pam-administrator.md`](../use-cases/pam-administrator.md), [`docs/use-cases/identity-compliance.md`](../use-cases/identity-compliance.md)
- **Related integrations:** [`ITSM_APPROVAL_GATE.md`](./ITSM_APPROVAL_GATE.md), [`TICKET_GATE.md`](./TICKET_GATE.md)
- **Capability matrix:** [`KEEPER_MANIFEST_CAPABILITY_MATRIX.md`](../capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md)
- **Capability status:** [`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md)

### Design notes

Message templates referencing Jinja variables must whitelist fields to prevent injection. Persist thread timestamps for audit bundles correlating Keeper apply receipts ↔ Slack timestamps. Emoji collisions (custom reactions) intentionally ignored—only documented pairs count. Maintain separate bot installs per regulated vs nonregulated Slack workspaces.

