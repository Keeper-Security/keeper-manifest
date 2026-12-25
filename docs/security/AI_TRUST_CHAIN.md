# AI agent trust chain (`ai-agent-trust-chain.v1`)

> **Roadmap.** This family validates and plans offline. Live apply is refused, and nothing on this page is enforced by Keeper today. See [Capability status](../capabilities/CAPABILITY_STATUS.md).

When one agent starts others, the helpers should not inherit everything the first one can reach. `ai-agent-trust-chain.v1` describes what may be passed on.

## Example

```yaml
schema: ai-agent-trust-chain.v1
name: supervisor-delegation
rules:
  - name: supervisor-to-workers
    orchestrator_uid_ref: nhi.supervisor
    sub_agent_uid_refs: [nhi.worker-retrieval, nhi.worker-analysis]
    mode: attenuation
    attestation: signed_jwt
    scope:
      uid_refs: [res.docs-vault]
      max_ttl_seconds: 900
      allow_re_delegation: false
```

- `mode: attenuation` means a helper gets only part of the supervisor's access.
- `attestation` names how a helper should prove who it is.
- `allow_re_delegation: false` means a helper cannot pass its access on.
