# Keeper Manifest modes of operation

Keeper Manifest ships three intentional interfaces: terminal CLI, MCP server, and the `run` broker. They reuse one semantic core so operators, auditors, and agents speak the same language.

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
uv sync --extra mcp
keeper-manifest doctor
keeper-manifest validate examples/use-cases/pam-administrator/acme-pam-baseline.yaml
```

Core actions:

- Validate schemas offline (`validate`).
- Preview deltas versus mock storage or a Commander-backed tenant (`plan`, `diff`).
- Apply writes once approvals land (`apply`; `--dry-run` stays default until explicitly lifted).
- Write a live tenant as YAML (`export --tenant`), take ownership of what is already there across vault, PAM, sharing, KSM, enterprise, and MSP (`import` — ownership-only; Python-only in this release), and list unmanaged rows in a PAM project file (`discover`).
- Run refusal tooling (`refusal`), compliance-facing reports (`report ...`), bundles (`bundle`), or Keeper Commander passthrough when debugging (`keeper-run`).

---

## MCP server

`keeper-manifest mcp serve` launches [`keeper-manifest-mcp-server`](https://github.com/Keeper-Security/keeper-manifest/blob/main/src/keeper-manifest-mcp-server/README.md) (`keeper_manifest_mcp_server.server:main`): 17 read-only and propose-only MCP tools surfaced over stdio JSON-RPC to any MCP-compatible host.

```bash
uv pip install -e "src/keeper-manifest-mcp-server[test]"
keeper-manifest mcp serve
```

Apply-through-MCP remains `APPLY_BLOCKED = True` (`assert_no_apply()` prevents loading `keepercommander` in the MCP parent process, and `validate` / `plan` / `apply --dry-run` delegate to a child CLI subprocess). Receipts returned by propose helpers intentionally omit signatures until operators approve runs separately with `keeper-manifest apply` or a CI harness.

---

## Agent broker (`keeper-manifest run`)

Wrap brittle `.env` files by declaring agent identities as manifests (`ai-token.v1`). The broker validates manifests, honours TTL overrides (`--max-seconds`), writes immutable audit sinks, resolves scoped credential references, injects env vars, and executes your subprocess.

```bash
keeper-manifest run --identity ci-bot --audit-sink ./audit.jsonl -- npm test
keeper-manifest run --identity model-training-agent --dry-run -- python train.py
```

Read deeper:

- **[Agent broker integration](../integrations/agent-broker-run.md)**.
- **[AI agent platform use case](../use-cases/ai-agent-platform.md)**.
