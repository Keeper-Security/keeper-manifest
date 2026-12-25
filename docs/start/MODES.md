# Keeper Manifest modes of operation

Keeper Manifest has three interfaces: terminal CLI, MCP server, and the `run` broker. They reuse one semantic core so operators, auditors, and agents speak the same language.

```mermaid
flowchart TB
  CLI[CLI in-process Python]
  MCP[MCP stdio tools]
  RUN[run broker exec]
  Core[Shared validation, planning, redaction rules]
  CLI --> Core
  MCP --> Core
  RUN --> Core
```

---

## Command-line interface

The `keeper-manifest` executable exposes the core workflow: validate, plan, diff, apply, import, adopt, export, report, MCP hosting, drift-watch helpers, Git hooks, and the agent broker.

```bash
keeper-manifest doctor
keeper-manifest validate examples/use-cases/pam-administrator/acme-pam-baseline.yaml
```

Core actions:

- Validate schemas offline (`validate`).
- Preview deltas versus mock storage or a Commander-backed tenant (`plan`, `diff`).
- Apply writes once approvals land (`apply` asks for confirmation; add `--dry-run` to rehearse).
- Adopt existing PAM resources (`import`), turn a Commander PAM export into YAML (`export`), and list unmanaged PAM rows (`discover`).
- Run refusal tooling (`refusal`), compliance-facing reports (`report ...`), bundles (`bundle`), or Keeper Commander passthrough when debugging (`keeper-run`).

---

## MCP server

The MCP server is a separate package, [`keeper-manifest-mcp-server`](https://github.com/Keeper-Security/keeper-manifest/blob/main/src/keeper-manifest-mcp-server/README.md) (`keeper_manifest_mcp_server.server:main`): read-only and propose-only MCP tools surfaced over stdio JSON-RPC to any MCP-compatible host.

```bash
uv tool install keeper-manifest-mcp-server
keeper-manifest-mcp-server
```

Apply-through-MCP remains `APPLY_BLOCKED = True` (`assert_no_apply()` prevents loading `keepercommander` in the MCP parent process, and `validate` / `plan` / `apply --dry-run` delegate to a child CLI subprocess). Receipts returned by propose helpers intentionally omit signatures until operators approve runs separately with `keeper-manifest apply` or a CI harness.

---

## Agent broker (`keeper-manifest run`)

Declare agent identities as manifests (`ai-token.v1`) and run a command under one of them. The broker validates the manifest, writes an audit record, and starts your command.

**Preview limit:** the broker cannot mint credentials scoped to one run yet, so a normal run stops with exit code `2`. Use `--dry-run` to check the setup. Setting `KEEPER_MANIFEST_RUN_ALLOW_PASSTHROUGH=1` forwards your existing KSM configuration instead. That configuration is not limited by the manifest's scope or time limit.

```bash
keeper-manifest run --identity ci-pipeline-bot \
  --manifest examples/agent-kit/keeper-manifest-run-ci-bot.yaml \
  --dry-run -- npm test
```

Read deeper:

- **[Agent broker integration](../integrations/agent-broker-run.md)**.
- **[AI agent platform use case](../use-cases/ai-agent-platform.md)**.
