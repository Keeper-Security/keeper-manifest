# Keeper Manifest modes of operation

Keeper Manifest ships four intentional interfaces — terminal, browser, MCP, and agent broker. They deliberately reuse one semantic core so operators, auditors, and agents speak the same language.

```mermaid
flowchart TB
  CLI[CLI in-process Python]
  WEB[Web UI subprocess CLI]
  MCP[MCP stdio tools]
  RUN[run broker exec]
  Core[Shared validation · planning · redaction rules]
  CLI --> Core
  WEB --> CLI
  MCP --> Core
  RUN --> Core
```

---

## Command-line interface (~core workflow)

### What it is

The `keeper-manifest` executable exposes **38** leaf commands covering validation, planning, diffing, importing adopting workloads, exports from Commander JSON, reporting, MCP hosting, drift-watch helpers, Git hooks, and the agent broker. It is the contract every other surface mirrors.

### Who it is for

Automation authors, release engineers, SREs, MSP admins living in SSH sessions, and anyone integrating Keeper governance into CI that already shells out to Python tools.

### How to start

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[mcp]"
keeper-manifest doctor
keeper-manifest validate examples/use-cases/pam-administrator/acme-pam-baseline.yaml
```

### Core actions

- Validate schemas offline (`validate`).
- Preview deltas versus mock storage or a Commander-backed tenant (`plan`, `diff`).
- Apply writes once approvals land (`apply`; `--dry-run` stays default until explicitly lifted).
- Import unmanaged entities (`import`), lift Commander exports (`export`), discover unmanaged rows (`discover`).
- Run refusal tooling (`refusal`), compliance-facing reports (`report …`), bundles (`bundle`), or Keeper Commander passthrough when debugging (`keeper-run`).

### Example session

```bash
MANIFEST=examples/use-cases/identity-compliance/acme-enterprise.yaml
keeper-manifest validate "$MANIFEST"
keeper-manifest --provider mock plan "$MANIFEST" --json | jq '.summary'
keeper-manifest --provider mock apply "$MANIFEST" --dry-run
keeper-manifest --provider commander plan "$MANIFEST" --json  # live tenant preview
```

### Read deeper

- **[Capability Tour](../capabilities/TOUR.md)** for topical grouping.
- **[Capability Status](../capabilities/CAPABILITY_STATUS.md)** before widening production claims.
- **[Families](../families/)** when stitching multi-manifest repos.

---

## Web UI (~guided exploration)

### What it is

`keeper-manifest webui` (see companion package [`keeper-manifest-webui`](https://github.com/Keeper-Security/keeper-manifest/blob/main/keeper-manifest-webui/README.md)) wraps FastAPI plus static HTML. Each POST shells out to the CLI (`keeper-manifest … --json`), parses envelopes, and returns stdout/stderr/exit codes verbatim — intentionally preserving parity while accepting interpreter startup latency.

### Who it is for

Architects reviewing manifests visually, trainers demonstrating Keeper Manifest live, MSP admins validating drift summaries beside spreadsheets — situations where context-switching to terminals slows comprehension.

### How to start

```bash
pip install -e keeper-manifest-webui/
keeper-manifest webui --host 127.0.0.1 --port 8765
# Browse http://127.0.0.1:8765 — defaults refuse WAN binds unless opted-in explicitly.
```

### What each tab does

1. **Dashboard** — renders structured output from `keeper-manifest doctor` plus workspace cues.
2. **Manifests** — searchable workspace tree of manifests with sticky selection chips.
3. **Validate** — POST `/api/validate`; streamed SSE optional for noisy manifests.
4. **Plan** — POST `/api/plan`; includes caching indicators surfaced as pills when replies reuse memoised JSON.
5. **Diff** — POST `/api/diff`; emphasises change rationale identical to CLI rendering.
6. **Apply** — POST `/api/apply`; defaults dry-run with acknowledgment gates mirroring CLI safeguards.
7. **Import** — POST `/api/import`; adopts unmanaged rows identical to CLI import semantics.
8. **Migrate** — scans paths for legacy secrets and emits migration artefacts mirroring CLI migrate semantics.
9. **Timeline** — audit-log timeline scoped to the workspace with filters aligned to CLI audit envelopes.
10. **Reports** — POST `/api/report`; exposes Commander-backed read-only analytics consistent with CLI envelopes.

| Dashboard after boot | Active manifest preview |
|---|---|
| ![Dashboard after boot, prior to any user action.](../assets/webui/boot-sequence/01-dashboard-fresh-light.png) | ![Active manifest preview after selecting acme-pam-baseline.yaml.](../assets/webui/boot-sequence/04-manifests-preview-active-light.png) |

*Both captured 2026-05-19; see `docs/RECONCILIATION-WEBUI-SCREENSHOTS-2026-05-19.md` for design-vs-implementation reconciliation.*

Responses bundle stdout/stderr plus `exit_code` copied from the CLI subprocess. Mirror CLI scripting conventions instead of assuming HTTP status alone captures workflow failure.

### Honest caveats

Automated coverage (**35** tests) validates routing and subprocess orchestration — **not** a full UX/accessibility audit, SSO integration review, or multi-operator SaaS hardening. Operate on trusted workstations or behind your own reverse proxy/TLS stack before widening exposure.

### Example usage snippet

```bash
KEEPER_MANIFEST_WEBUI_WORKSPACE=/srv/git/acme-infra keeper-manifest webui --port 8765
```

### Read deeper

- **[Persona walkthroughs](../use-cases/README.md)** while pairing CLI transcripts with UI buttons.
- **[GitHub Actions integration](../integrations/GITHUB_ACTIONS.md)** when translating flows back into CI.

---

## MCP server (~assistants stay read-mostly)

### What it is

`keeper-manifest mcp serve` launches [`keeper-manifest-mcp-server`](https://github.com/Keeper-Security/keeper-manifest/blob/main/keeper-manifest-mcp-server/README.md) — fourteen FastMCP tools surfaced over stdio JSON-RPC to Claude Desktop, ChatGPT, Windsurf, or bespoke MCP gateways.

### Who it is for

Teams pairing Keeper Manifest reviews with coding assistants that need deterministic tools instead of shell improvisation.

### How to start

```bash
pip install -e keeper-manifest-mcp-server/
keeper-manifest mcp serve               # blocks on stdio; configure IDE accordingly
```

### Tool catalogue

**Inspection**

- `keeper-manifest.list_records`
- `keeper-manifest.inspect_record`
- `keeper-manifest.list_principals`
- `keeper-manifest.blast_radius`

**Policy / refusal**

- `keeper-manifest.refusal_explain`
- `keeper-manifest.policy_check`

**Proposals**

- `keeper-manifest.propose_rotation`
- `keeper-manifest.propose_revoke`
- `keeper-manifest.propose_offboard`

**Validate · plan · dry-run**

- `keeper-manifest.validate_manifest`
- `keeper-manifest.plan_manifest`
- `keeper-manifest.apply_manifest_dry`

**Discovery helpers**

- `keeper-manifest.list_families`
- `keeper-manifest.describe_family`

Apply-through-MCP remains `APPLY_BLOCKED`. Receipts returned by propose helpers intentionally omit signatures until operators approve runs separately (`keeper-manifest apply` or CI harness).

### Trust model sketch

```mermaid
sequenceDiagram
  participant IDE as MCP Host
  participant MCP as Keeper MCP
  participant FS as Workspace manifests
  IDE->>MCP: tool.validate_manifest(path)
  MCP->>FS: Read YAML (bounded IO)
  MCP-->>IDE: JSON envelope redacted
  IDE->>MCP: tool.plan_manifest(path)
  MCP-->>IDE: Planned deltas · receipts stubbed
  Note over IDE: Human acknowledges CLI apply offline
```

### Sample Claude Desktop configuration fragment

```json
{
  "mcpServers": {
    "keeper-manifest": {
      "command": "keeper-manifest",
      "args": ["mcp", "serve"],
      "env": {
        "KEEPER_MANIFEST_WEBUI_WORKSPACE": "/path/to/repo"
      }
    }
  }
}
```

Use whichever workspace env vars your distro expects — MCP inherits Keeper Manifest CLI discovery identical to terminals.

### Read deeper

- **[MCP Server narrative](../mcp/MCP_SERVER.md)** — broader positioning versus Commander secrets bindings.
- **[Security posture](https://github.com/Keeper-Security/keeper-manifest/blob/main/SECURITY.md)** before widening manifests assistants can touch.

---

## Agent broker (`keeper-manifest run`)

### What it is

Wrap brittle `.env` files by declaring agent identities as manifests (`ai-token.v1`). The broker validates manifests, optionally honours TTL overrides (`--max-seconds`), writes immutable audit sinks (`--audit-sink` accepts filesystem paths or `http(s)` collectors), acquires scoped KSM credentials, injects env vars, and executes your subprocess (`npm`, model trainers, etc.).

### Who it is for

Continuous-integration bots, large-language-model coding loops that truly require Vault-hosted secrets, and regulated workloads enforcing scoped principals plus centralized auditing without dumping vault-wide exports onto disks.

### How to start

```bash
cat manifests/ci-bot-ai-token.yaml   # declare ai-token.v1 identity bindings per docs/use-cases/ai-agent-platform.md
keeper-manifest run --identity ci-bot --dry-run --manifest manifests/ci-bot-ai-token.yaml -- npm test
keeper-manifest run --identity ci-bot --audit-sink /tmp/ci-bot-audit.jsonl --manifest manifests/ci-bot-ai-token.yaml -- npm test
```

### Behaviour bullets

- **Scoped credential envelopes** — only manifests reachable via referenced identities hydrate secrets — agents never inherit blanket Keeper passwords accidentally when manifests obey principle-of-least-privilege.
- `--dry-run` — prints resolved principal metadata plus downstream argv without acquiring vault secrets — handy during manifests peer-review meetings.
- **Human gates elsewhere** — while MCP refuses writes outright, broker workflows rely on adjacent approvals (`workflow_gate.v1`, ITSM approvals) layered atop manifests instead of trusting unattended bots blindly.

### Worked narrative (`npm test`)

```bash
keeper-manifest run \
  --identity ci-bot \
  --audit-sink /var/log/keeper-manifest/ci-bot.jsonl \
  --manifest infra/ci-bot-ai-token.yaml \
  -- npm test -- --watch=false
```

Interpret logs downstream exactly like immutable SIEM append streams — nothing rotates silently beyond TTL enforced inside manifests.

### Read deeper

- **[AI agent platform persona](../use-cases/ai-agent-platform.md)** plus runnable manifests (`examples/use-cases/ai-agent-platform`).
- Contributor-only run scaffolds document credential backend internals; they are intentionally excluded from public docs.

---

Modes interplay recap:

| Mode | Writes Vault/PAM by itself | Mirrors CLI semantics |
|------|---------------------------|-----------------------|
| CLI | Yes — via Commander pathways approved per Capability Status | Source of truth |
| Web UI | Yes — via subprocess CLI | Matches stderr JSON/redaction |
| MCP | No — propose/read tooling only | Enforces APPLY_BLOCKED |
| `run` | Executes downstream binaries using scoped secrets resolved via Keeper Manifest logic | Shares audit/redaction helpers |

Choose consciously — mixing modes preserves Keeper Manifest safety defaults while tailoring ergonomics to each audience.
