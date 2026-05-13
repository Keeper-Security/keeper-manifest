# Keeper Security Agent Kit (`keeper-agent-kit.v1`)

This document explains a Keeper Manifest capability, workflow, or maintenance boundary for first-time readers.
## What is Keeper SAK?

Keeper **Security Agent Kit (SAK)** available **v1.0.0** on **4 April 2026**. It lets AI coding assistants (Claude Code, AI assistant, Codex, GitHub Copilot, and similar) use **Keeper Secrets Manager (KSM)** and **Commander** without embedding raw credentials in prompts or environment files. SAK publishes three skills:

| Skill | Role |
| ----- | ---- |
| `keeper-secrets` | KSM integration |
| `keeper-admin` | Commander integration |
| `keeper-setup` | Install and configuration |

This repository adds **`keeper-agent-kit.v1`** as a declarative manifest family so teams can describe **who may use which SAK skills**, **against which KSM app and record sets**, and **which Commander verbs are allowed**—alongside audit and session policy fields.

## What the manifest models

The typed model is `AgentKitManifestV1` in `keeper_manifest/core/models_agent_kit.py`. Each `SakPolicy` row can set:

- **`enabled_skills`** — subset of `keeper-secrets`, `keeper-admin`, `keeper-setup`
- **`enabled_agents`** — e.g. `cursor`, `codex`, `claude-code`, `github-copilot`, `vscode-copilot`, `generic`
- **`ksm_binding`** — `ksm_app_uid_ref` plus optional `allowed_secret_refs` (empty list = all secrets in the app, per policy semantics you enforce downstream)
- **`commander_binding`** — optional `config_uid_ref` and optional `allowed_commands` (empty = unrestricted at manifest level)
- **`audit_log_enabled`**, **`session_timeout_minutes`** (1–480)

## Example manifest

See `examples/agent_kit/acme-agent-kit.yaml`.

## Integration with other families

- **`ai-agent-trust-chain.v1`** — use trust-chain rules to cap **delegation** between agents; pair with SAK policies so delegated sub-agents never receive broader KSM/Commander scope than the orchestrator’s SAK policy allows.
- **`mcp-secrets-binding.v1`** — bind MCP servers to **specific** KSM records; reference the same `uid_ref` / record refs as `allowed_secret_refs` in SAK policy so MCP and editor skills stay aligned.

## Commander apply status

**Upstream-gap:** there is no Commander API today that applies SAK skill configuration from this manifest. Treat `keeper-agent-kit.v1` as **governance + validation** (CI, policy-as-code, human review). Installation and runtime wiring remain via **Claude Plugin Marketplace**, **`npx` skills**, or your org’s distribution path for SAK, until a stable apply surface exists.

Validate offline: `keeper-manifest validate examples/agent_kit/acme-agent-kit.yaml`.
