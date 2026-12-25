# AI agent capability tokens (`ai-token.v1`)

> **Preview.** This family validates and plans offline. Check [Capability status](../capabilities/CAPABILITY_STATUS.md) before you rely on it.

`ai-token.v1` describes which resources an AI agent or automation job may use, and for how long. It keeps that decision in Git, where someone can review it.

## Example

```yaml
schema: ai-token.v1
name: retrieval-agent-tokens
tokens:
  - name: retrieval-token
    agent_uid_ref: nhi.retrieval-agent
    resources:
      - uid_ref: res.docs-vault
        scope: read
    ttl_seconds: 300
    revocation: any
```

`revocation` sets when the token should end:

| Value | Ends when |
|---|---|
| `expiry` | The time limit is reached |
| `task_complete` | The agent reports it is done |
| `error` | The agent reports an error |
| `any` | Whichever comes first (default) |

## What works today

- `validate` and offline `plan`.
- Live apply goes to a REST endpoint that you configure with `KEEPER_MANIFEST_KEEPER_AI_TOKEN_ENDPOINT_BASE`. Without it, apply stops with a capability error.
- [`keeper-manifest run`](../families/KEEPER_MANIFEST_RUN.md) reads these manifests, but it cannot mint credentials limited to one run yet. By default it stops instead of handing over broader access.

So treat scope and time limits here as **declared intent**. Keeper does not enforce them for you today.
