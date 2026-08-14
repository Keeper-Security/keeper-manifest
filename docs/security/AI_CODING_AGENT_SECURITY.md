# AI Coding Agent Security Hardening with Keeper Manifest

> Context: Six research teams disclosed exploits against Codex, Claude Code, Copilot, and
> Vertex AI between 2025-2026. Every exploit followed the same pattern: an AI coding agent
> held a credential, executed an action, and authenticated to a production system without a
> human session anchoring the request. (VentureBeat, April 30 2026)

## The core failure

Enterprises approved an AI interface, not the underlying credential scope. The agent's
OAuth token was scoped too broadly, rotated never, and invisible to PAM/IGA tooling.

## How Keeper Manifest addresses each exploit pattern

### 1. Credential inventory and lifecycle (counters: Codex token theft, Vertex AI P4SA)

Use `nhi-agent.v1` to declare every AI coding agent identity as a managed NHI resource:

```yaml
schema: nhi-agent.v1
resources:
  - uid_ref: nhi.codex-cicd
    name: OpenAI Codex CI/CD Agent
    type: ai_agent
    purpose: Code review and automated PR triage for acme-backend
    scope:
      - github:repo:read
      - github:pr:write
    allowed_tools:
      - github
    expiration: "2026-12-31"
    credential_ref: rec.codex-oauth-token
    tags:
      team: platform-eng
      risk: medium
```

This registers the agent in Keeper vault as an auditable NHI record. Scope declarations
are machine-readable - drift from declared to actual scope triggers a plan diff.

### 2. Least-privilege token scoping (counters: Vertex AI P4SA, Copilot GITHUB_TOKEN)

Use `ai-token.v1` to enforce narrow OAuth scopes per agent:

```yaml
schema: ai-token.v1
tokens:
  - uid_ref: tok.codex-github
    agent_ref: nhi.codex-cicd
    provider: github
    scopes:
      - repo:read
      - pull_requests:write
    expiry_days: 90
    rotation_policy_ref: rot.90day-agents
```

Never grant `repo` (full read/write). Scope to the minimum the task requires.

### 3. Credential rotation (counters: long-lived token reuse in all 6 exploits)

Use `rotation-policy.v1` to rotate AI agent credentials on schedule:

```yaml
schema: rotation-policy.v1
policies:
  - uid_ref: rot.90day-agents
    rotation_interval_days: 90
    applies_to:
      - nhi.codex-cicd
      - nhi.claude-code-dev
      - nhi.copilot-enterprise
```

Rotation ensures a stolen token has a bounded blast radius.

### 4. Session policy and allowed-command governance (counters: Claude Code deny-rule bypass, Copilot auto-approve flip)

Use `keeper-agent-kit.v1` to declare what each agent is allowed to do inside a Keeper session:

```yaml
schema: keeper-agent-kit.v1
name: acme-ai-coding-agents
manager: keeper-manifest
policies:
  - uid_ref: sak.claude-code-dev
    enabled_agents:
      - claude-code
    ksm_binding:
      ksm_app_uid_ref: ksm.dev-app
      allowed_secret_refs:
        - rec.dev-db-password
    commander_binding:
      allowed_commands:
        - record get
        - pam tunnel
    audit_log_enabled: true
    session_timeout_minutes: 60
```

`allowed_commands` enforces a command allowlist at the Keeper session layer - separate from
and independent of the agent's own deny-rule enforcement, which Adversa proved can be bypassed.

### 5. AI session policy (counters: Vertex AI P4SA excessive scope, agent privilege escalation)

Use `keeper-ai-policy.v1` to bind AI sessions to least-privilege access rules:

```yaml
schema: keeper-ai-policy.v1
policies:
  - uid_ref: pol.ai-dev-sessions
    applies_to_pam_config_uid_refs:
      - cfg.dev-pam
    max_session_minutes: 60
    require_reason: true
    allowed_record_types:
      - login
      - serverCredentials
```

### 6. Audit and drift detection (counters: agent identity invisibility)

`keeper-manifest plan` computes a diff between declared NHI/AI agent state and live vault state. Any
credential added outside Keeper Manifest is reported as an unmanaged drift item:

```bash
keeper-manifest plan examples/ai-coding-agents/acme-agents.yaml
```

Output flags agents not in the manifest ("unmanaged"), agents with expired credentials,
and scope drift (declared scope ≠ actual token scope where Keeper can read it).

## Defense coverage matrix

| Exploit | CVE / Source | Keeper Manifest family | Status |
|---|---|---|---|
| Codex branch-name token exfil | BeyondTrust P1 | `nhi-agent.v1`, `ai-token.v1` | Schema + offline plan |
| Claude Code sandbox escape | CVE-2026-25723 | `keeper-agent-kit.v1` allowed_commands | Schema + offline plan |
| Claude Code deny-rule bypass | Adversa (50-subcmd) | `keeper-agent-kit.v1` session_timeout | Schema + offline plan |
| Claude Code settings.json trust bypass | CVE-2026-33068 | `nhi-agent.v1` credential_ref | Schema + offline plan |
| Copilot PR injection → auto-approve | CVE-2025-53773 | `keeper-agent-kit.v1` audit_log | Schema + offline plan |
| Copilot Codespaces GITHUB_TOKEN | Orca RoguePilot | `ai-token.v1` scope + rotation | Schema + offline plan |
| Vertex AI P4SA excessive scopes | Unit 42 | `ai-token.v1`, `keeper-ai-policy.v1` | Schema + offline plan |
| Agent identity invisibility | Industry-wide | `nhi-agent.v1`, `ai-agent.v1` | Schema + offline plan |

**Apply (live tenant mutation) status:** `nhi-agent.v1` and `ai-agent.v1` provider apply is an upstream gap pending Keeper NHI PAM API GA. `ai-token.v1` and `keeper-ai-policy.v1` are REST/env-endpoint providers, not Commander mixins; live apply requires configured endpoints and the `keeper-manifest run` scoped-KSM credential path remains fail-closed until an upstream scoped-client API exists. `keeper-agent-kit.v1` and `rotation-policy.v1` retain their documented apply lanes.

## Operational checklist (adapted from VentureBeat security director action plan)

- [ ] Declare every AI coding agent as an `nhi-agent.v1` resource in your Keeper Manifest manifest
- [ ] Scope each agent's `ai-token.v1` to minimum required scopes - never `repo` (full), always specific operations
- [ ] Attach a `rotation-policy.v1` with ≤90 day interval to every AI agent credential
- [ ] Define `keeper-agent-kit.v1` allowed_commands - separate from the agent's own deny rules
- [ ] Run `keeper-manifest plan` on agent manifests weekly; treat any unmanaged drift as a P1 finding
- [ ] Require `audit_log_enabled: true` and `session_timeout_minutes` on every agent session policy
- [ ] Upgrade: Claude Code ≥2.1.90, Copilot August 2025 patch, Vertex AI bring-your-own-SA model

## References

- VentureBeat: "Six Exploits Broke AI Coding Agents. IAM Never Saw Them." (April 30 2026)
- BeyondTrust: Codex OAuth token branch-name injection (Critical P1, remediated Feb 5 2026)
- CVE-2026-25723: Claude Code sandbox escape via piped commands
- CVE-2026-33068: Claude Code settings.json trust dialog bypass
- CVE-2025-53773: GitHub Copilot RCE via PR description prompt injection
- Unit 42: Vertex AI P4SA double-agent excessive scopes
- Orca Security: RoguePilot - Copilot Codespaces GITHUB_TOKEN exfil
