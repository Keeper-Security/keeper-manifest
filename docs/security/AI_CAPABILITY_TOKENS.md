# Keeper Manifest — AI Agent Capability Tokens (`ai-token.v1`)

Status: Preview design. Review support status before treating this as a committed feature.

## The problem

AI agents (LangChain, AutoGPT, CI runners, Copilots) are the fastest-growing
NHI class. They need scoped, time-limited access to PAM resources — but most
PAM tools only offer static API keys or standing service accounts. AI agents
with standing access are the next major breach vector.

## Keeper Manifest solution

`ai-token.v1` manifests declare short-lived "capability tokens" for AI agents:

```yaml
schema: ai-token.v1
tokens:
  - name: langchain-retrieval-token
    agent_uid_ref: nhi.langchain-retrieval-agent
    resources:
      - uid_ref: res.docs-vault
        scope: read
    ttl_seconds: 300
    revocation: any   # first of: expiry, task_complete, error
```

No standing access. No static credentials. Every automation run gets a fresh token.

## Revocation triggers

| Trigger | When | Use case |
|---|---|---|
| `expiry` | TTL elapsed | Always active |
| `task_complete` | Agent signals done | Long-running tasks |
| `error` | Agent signals error | Security-critical paths |
| `any` | First to fire | Default (most secure) |

## Why now

- **BeyondTrust 26.03/04**: available dedicated "AI agent inventory" tab
- **Gartner**: NHI governance = #1 identity priority 2026
- **Keeper Manifest**: first declarative, GitOps-native capability token model for AI agents

## Competitive moat

No competitor offers a declarative capability token model for AI agents.
BeyondTrust tracks them in a UI table. Keeper Manifest manages them as code.
