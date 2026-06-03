# Keeper Manifest — MCP Secrets Binding (`mcp-secrets-binding.v1`)

Status: Preview design. Review support status before treating this as a committed feature.

## The problem

GitGuardian 2026: **24,008 secrets found in MCP server configs**. 2,117 valid/active.
MCP (Model Context Protocol) is the emerging standard for AI agent tool integration.
MCP configs normalize hardcoding — local MCP JSON files often ship with raw API keys.

This is the fastest-growing new secrets sprawl vector, with zero existing governance tooling.

## Keeper Manifest solution

`mcp-secrets-binding.v1` declares which Keeper KSM/vault/PAM records back each
MCP server credential slot:

```yaml
schema: mcp-secrets-binding.v1
servers:
  - name: desktop-mcp-openai
    mcp_server_id: openai
    credentials:
      - slot: api_key
        source: ksm
        uid_ref: ksm.openai-api-key
        inject_as_env: OPENAI_API_KEY
    alert_on_hardcoded: true
```

- No hardcoded secrets in local MCP JSON files
- Credentials rotate automatically via `rotation_policy_uid_ref`
- `alert_on_hardcoded: true` detects drift from Keeper governance

## Why this is the top DD priority

1. **Fastest-growing attack surface**: MCP ecosystem grew from 0 → 10,000+ servers in 12 months
2. **No existing governance tooling**: Wiz, Orca, GitGuardian can detect — none can remediate declaratively
3. **Natural Keeper extension**: extends `keeper-ksm.v1` + `rotation-policy.v1` already available
4. **First-mover**: no PAM vendor has published a declarative MCP secrets governance model

## Supported credential sources

| Source | What it binds |
|---|---|
| `ksm` | Keeper Secrets Manager record |
| `vault_record` | keeper-vault.v1 managed record |
| `pam_resource` | PAM machine/database credential |

## Status

`preview-gated` — models validate offline. Injection runtime (`inject_as_env`)
pending MCP server process hook implementation.
