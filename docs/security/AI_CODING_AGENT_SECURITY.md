# Governing AI coding agents with Keeper Manifest

AI coding agents often hold broad, long-lived credentials that nobody reviews. Keeper Manifest helps you write down what each agent should have, review it in Git, and keep the real secrets in Keeper.

> **What this does and does not do.** Most families on this page record intent. They validate and plan offline, but Keeper does not enforce them on the agent. Use them for inventory and review, alongside limits that are enforced elsewhere, such as token scopes at the provider and the agent's own permissions. See [Capability status](../capabilities/CAPABILITY_STATUS.md).

## 1. Keep an inventory

List each agent with `nhi-agent.v1`:

```yaml
schema: nhi-agent.v1
resources:
  - uid_ref: nhi.ci-review-agent
    name: CI review agent
    type: ai_agent
    purpose: Code review and pull request triage for acme-backend
    scope:
      - github:repo:read
      - github:pr:write
    allowed_tools:
      - github
    expiration: "2027-06-30"
    credential_ref: rec.ci-review-agent-token
    tags:
      team: platform-eng
      risk: medium
```

`keeper-manifest audit nhi --manifest agents.yaml` summarizes the identities you have declared.

## 2. Write down the access each agent needs

Use `ai-token.v1` for resources and time limits:

```yaml
schema: ai-token.v1
name: ci-agent-tokens
tokens:
  - name: ci-review
    agent_uid_ref: nhi.ci-review-agent
    resources:
      - uid_ref: rec.ci-review-agent-token
        scope: read
        allow_secret_fetch: true
    ttl_seconds: 900
```

Set the matching limit where the credential is issued. For GitHub, use a fine-grained token with only the repositories and permissions the agent needs.

## 3. Rotate the credentials

`rotation-policy.v1` applies to PAM resources that Keeper can rotate:

```yaml
schema: rotation-policy.v1
name: agent-credential-rotation
policies:
  - name: ninety-day-agents
    applies_to:
      - res.agent-service-account
    schedule:
      type: interval
      interval_hours: 2160
```

Keeper cannot rotate every kind of token. Set an expiry date at the provider for the rest.

## 4. Record which commands and secrets are allowed

`keeper-agent-kit.v1` records the Keeper skills, secrets, and Commander commands you approve for an agent. **Nothing enforces this list today.** Use it in review, and set the same limits in the agent's own configuration.

```yaml
schema: keeper-agent-kit.v1
name: acme-ai-coding-agents
manager: keeper-manifest
policies:
  - uid_ref: sak.dev-agent
    enabled_agents:
      - claude-code
    ksm_binding:
      ksm_app_uid_ref: ksm.dev-app
      allowed_secret_refs:
        - rec.dev-db-password
    commander_binding:
      allowed_commands:
        - record get
    audit_log_enabled: true
    session_timeout_minutes: 60
```

The enforced boundary is the KSM application. Share only the folders the agent needs with it.

## 5. Review changes

Run the plan in pull requests:

```bash
keeper-manifest --provider mock plan examples/ai-coding-agents/acme-agents.yaml
```

This shows what the manifest declares. It does not discover agents or tokens that nobody declared.

## Checklist

- [ ] Every agent has an entry, an owner, and an expiry date.
- [ ] Each token is limited at the provider to what the agent needs.
- [ ] Secrets reach the agent through a KSM application limited to its folders.
- [ ] No agent holds Commander admin credentials.
- [ ] Assistants that work on Keeper changes use the [MCP server](../mcp/MCP_SERVER.md), which cannot apply.
