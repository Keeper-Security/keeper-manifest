# Keeper Manifest - AI Agent Trust Chain (`ai-agent-trust-chain.v1`)

Status: Preview design. Review support status before treating this as a committed feature.

## The problem

When an AI coordinator (LangChain supervisor, AutoGPT coordinator) spawns delegated agents,
those delegated agents need credentials - but the coordinator can't safely share its own.
Gartner 2026: "inter-agent credential delegation" is the #1 unsolved identity problem.

## Keeper Manifest solution

`ai-agent-trust-chain.v1` declares delegation policies as code:

```yaml
schema: ai-agent-trust-chain.v1
rules:
  - name: supervisor-to-workers
    orchestrator_uid_ref: nhi.langchain-supervisor
    sub_agent_uid_refs: [nhi.worker-retrieval, nhi.worker-analysis]
    mode: attenuation        # workers get subset of supervisor's access
    attestation: signed_jwt  # workers prove identity with signed JWT
    scope:
      uid_refs: [res.docs-vault]
      max_ttl_seconds: 900
      allow_re_delegation: false
```

- **Attenuation**: delegated agent gets strict subset of parent permissions
- **Attestation**: cryptographic proof of agent identity (JWT, SPIFFE, KSM token)
- **Auto-revoke**: all delegations revoked when parent session ends

## Competitive moat

No PAM vendor has a declarative inter-agent delegation model.
Keeper Manifest addresses Gartner's named 2026 gap first.
