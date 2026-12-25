# MCP secrets binding (`mcp-secrets-binding.v1`)

> **Preview.** This family validates and plans offline. Check [Capability status](../capabilities/CAPABILITY_STATUS.md) before you rely on it.

MCP configuration files often contain API keys in plain text. `mcp-secrets-binding.v1` records which Keeper record should supply each credential instead.

## Example

```yaml
schema: mcp-secrets-binding.v1
name: desktop-mcp-bindings
servers:
  - name: desktop-mcp-openai
    mcp_server_id: openai
    credentials:
      - slot: api_key
        label: "OpenAI API key"
        source: ksm
        uid_ref: ksm.openai-api-key
        inject_as_env: OPENAI_API_KEY
    alert_on_hardcoded: true
```

## Credential sources

| Source | What it points to |
|---|---|
| `ksm` | A Keeper Secrets Manager record |
| `vault_record` | A record in a `keeper-vault.v1` manifest |
| `pam_resource` | A PAM machine or database credential |

## What works today

`validate` and offline `plan`. Keeper Manifest does not yet inject credentials into MCP servers, so `inject_as_env` records what you intend. To supply the secret at runtime, use the `ksm` CLI or another KSM integration when you start the server.
