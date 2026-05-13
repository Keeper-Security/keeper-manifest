# Keeper Manifest

> Describe your Keeper vault, PAM, KSM, and identity setup as files you can review in Git. Check them, preview changes, and apply them the same way platform teams treat cloud infrastructure with Terraform or workloads with Kubernetes.

## Why this exists

Identity teams often rely on standards such as SCIM. Platform engineers often rely on Terraform. Teams running workloads often rely on Kubernetes. Privileged access and secrets management have historically lived in admin consoles, ad hoc scripts, or one-off commands. Day‑to‑day changes were hard to review, repeat, and hand off.

Keeper Manifest adds a human-readable layer on top of what you already trust: **Keeper Commander**, Keeper's official Python automation toolkit for Keeper Cloud. You maintain YAML that states what should be true. Keeper Manifest checks it, builds a change preview, and applies updates through Commander — with conservative gates so surprises are rare.

This project is **not** a Terraform competitor. Keeper is extending the Keeper Terraform provider for teams that live in HCL. Keeper Manifest is for teams that want a Keeper-shaped YAML workflow plus a local CLI, an optional browser UI, an MCP surface for AI assistants, and an agent broker — **without** a Terraform state file.

## How it fits with what you already use

```mermaid
flowchart LR
  User[👤 Operator / engineer / architect / agent] --> Choice{Choose interface}
  Choice -->|Terminal| CLI[keeper-manifest CLI]
  Choice -->|Browser| WebUI[Web UI · localhost]
  Choice -->|AI workstation| MCP[MCP server · stdio JSON-RPC]
  Choice -->|Automation| Run[keeper-manifest run broker]
  CLI --> CmdPy[Commander Python APIs in-process]
  WebUI --> SubCLI[CLI subprocess per action]
  MCP --> Libs[Keeper Manifest libraries read-only]
  Run --> CmdPy
  CmdPy --> Commander[Keeper Commander 18.x]
  SubCLI --> CmdPy
  Libs --> CmdPy
  Commander --> Keeper[Keeper Cloud · Vault · PAM · KSM · MSP]
```

The command-line tool runs Keeper Manifest and Commander-backed logic **in one Python process** with the live provider — no separate Keeper Manifest REST proxy or daemon holds credentials. The Web UI shells out to that CLI per action so outputs stay aligned (latency per click is the trade-off). MCP tooling validates and plans only — **never apply**. The `run` broker resolves scoped identities, injects credentials, emits audit records, then execs your workload.

## Quickstart

```bash
pip install -e ".[dev]"  # from git clone

keeper-manifest --provider mock validate examples/use-cases/pam-administrator/acme-pam-baseline.yaml
keeper-manifest --provider mock plan    examples/use-cases/pam-administrator/acme-pam-baseline.yaml --json
keeper-manifest --provider mock apply   examples/use-cases/pam-administrator/acme-pam-baseline.yaml --dry-run
```

Not yet published on PyPI. Install from source until v0.1.0 release.

Read **[Quick Start](./docs/start/QUICK_START.md)** before the first live apply and **[Snapshot an existing tenant](./docs/start/snapshot-existing-tenant.md)** when you want to import what you already have instead of writing YAML from memory.

## Credential handling — zero values in git

Keeper Manifest's whole point is to make credentials reviewable without ever placing them in a YAML file. Three tiers cover every case:

| Tier | Pattern | When to use |
|---|---|---|
| **0** | `generate: true` on the field | Default for new records — the provider generates a strong value at apply time. |
| **1** | `sealed: true` manifest applied with `--ack-sealed` | One-time bulk import of pre-existing secrets. Apply, then delete the file. |
| **2** | `password_ksm_ref:` / `value_ksm_ref:` / `password_env_ref:` notation | Steady-state — the manifest cites a KSM record or env var; `apply` resolves it in-memory. |

### Already have hardcoded secrets in a codebase?

The `migrate` command group converts a legacy project to KSM in four steps:

```bash
keeper-manifest migrate scan ./my-app/                      # detect credentials (value previews only)
keeper-manifest migrate plan ./my-app/ --output ./ksm-migration/
keeper-manifest apply ./ksm-migration/vault-import.yaml     # create KSM records (commit-safe import)
keeper-manifest apply ./ksm-migration/vault-folders.yaml    # optional: group records under a named folder
keeper-manifest migrate apply ./ksm-migration/ \
  --uid-map ./ksm-migration/uid-map.yaml --no-dry-run       # rewrite source files (creates .ksm-backup)
keeper-manifest migrate inject-sdk ./my-app/ --language python  # write language bootstrap
```

### Linking an existing KSM record to a manifest

```bash
keeper-manifest ksm-ref list                                  # see what's in KSM
keeper-manifest ksm-ref show AbCdEf1234567890123456           # copy-paste notations
keeper-manifest ksm-ref scan demo/showcase/01-pam-environment.yaml   # what needs linking
keeper-manifest ksm-ref inject demo/showcase/01-pam-environment.yaml \
  --uid-ref pamuser.linux-root --ksm-uid AbCdEf1234567890123456
```

### Why this matters

- **Credential leakage is structurally prevented.** No tier puts a value in a committed file. Even Tier 1 enforces a `sealed: true` gate (`--ack-sealed` required) and ships `.gitignore` patterns that catch `*-seed.yaml`, `*-sealed.yaml`, `*-secrets.yaml`, `*-credentials.yaml`.
- **The MCP server cannot leak values.** All MCP tool responses pass through the same redaction layer used by the CLI. Ref notation strings (`password_ksm_ref`, `value_env_ref`, etc.) are whitelisted because they are structurally non-secret; the resolved values are masked everywhere else.
- **Redaction is centralised.** One allow-list in `keeper_manifest/core/redact.py` plus a mirror in the MCP server — the entire credential-handling story is covered offline by **56 tests** in `tests/test_credential_refs.py` and **62 tests** in `tests/test_migrate.py`.
- **`apply` is the only verb that touches live values.** `validate`, `plan`, `diff`, and `export` always emit ref notations rather than resolved values. Round-tripping a ref-bearing tenant always produces commit-safe YAML.

Full details: **[Credential handling](./docs/security/credential-handling.md)** · **[Migrating a legacy codebase](./docs/start/MIGRATION.md)** · **[`migrate` & `ksm-ref` reference](./docs/reference/MIGRATE.md)**.

## Three ways to use it

### Command line

The CLI exposes **30 top-level commands**. Typical workflow: `validate`, then `plan`, then `apply`, optionally `diff` for field-level review. See **[Quick Start](./docs/start/QUICK_START.md)** and **[Snapshot existing tenant](./docs/start/snapshot-existing-tenant.md)** when you move beyond mocks.

### Web UI

Local dashboard for browsing manifests and stepping through the same validate / plan / diff / apply loop visually — backed by automated tests (**35** passing today). Bind to loopback by default; treat it as an operator convenience on a trusted workstation, not a hardened multi-tenant service without additional controls.

```bash
keeper-manifest webui --port 8080
# Open http://127.0.0.1:8080
```

Tabs: **Dashboard**, **Manifests**, **Validate**, **Plan**, **Diff**, **Apply**, **Import**, **Reports** — each mirrors a CLI capability and preserves exit-code semantics.

Walkthrough: **[keeper-manifest-webui/README.md](./keeper-manifest-webui/README.md)**.

### MCP server (for AI assistants)

Fourteen stdio tools for Claude Desktop, Cursor, ChatGPT, or any MCP host. Inspect manifests, run offline policy checks, validate, plan, and dry-run apply — **apply through MCP is blocked by design**; humans or CI run `keeper-manifest apply`.

```mermaid
flowchart LR
  Desk[Claude Desktop / Cursor / ChatGPT] -->|stdio JSON-RPC| MCP[Keeper Manifest MCP]
  MCP --> Read[Read manifests]
  MCP --> Sim[Validate · plan · dry-run]
  Sim --> Receipt[Plan summaries redacted]
  Receipt --> Human[👤 Human or CI approves]
  Human --> CLI[keeper-manifest apply]
```

README for packaging and trust posture: **[keeper-manifest-mcp-server/README.md](./keeper-manifest-mcp-server/README.md)**.

### Agent broker (`keeper-manifest run`)

For CI jobs and coding agents, declare an `ai-token.v1` manifest that names the identity, scope, and lifetime. The broker resolves it, writes a pre‑exec audit record, injects short-lived credentials, and replaces itself with your command.

```bash
keeper-manifest run --identity ci-bot --audit-sink /var/log/keeper-manifest-audit.jsonl -- npm test
keeper-manifest run --identity codex-agent --dry-run -- python train.py
```

Walkthrough: **[AI Platform Lead](./docs/use-cases/ai-agent-platform.md)**.

## What you can manage with manifests today

```mermaid
flowchart TB
  subgraph Today[Strong Commander-backed slices today]
    PAM[PAM gateways · configs · machines · databases · directories · browsers]
    Rotation[Rotation · JIT access · workflows · SaaS rotation plugins]
    Vault[Vault records · folders · sharing graph planning]
    Enterprise[Teams · roles · SCIM push · policy rows without audit enforcement gaps]
    MSP[MSP companies · per-customer admin bootstrap]
    KSM[KSM applications · sharing helpers · bootstrap command]
    Reports[Password · compliance · security audit · KSM usage reports]
  end
  subgraph Preview[Preview or gated lanes]
    PrevA[Inline rotation hints · drift-watch operator · vault behaviour expansions]
  end
  subgraph Coming[Needs upstream Commander surfaces]
    NextA[EPM · richer AI policy enforcement · extra integrations]
  end
  Today -.->|documentation-led promotion| Preview
  Preview -.->|proof-driven promotion| Coming
```

There are **52** YAML manifest families in this codebase; **13** have fully proven Commander `apply` paths discussed in the matrix while others remain rehearsed or upstream‑blocked — **[Capability Status](./docs/capabilities/CAPABILITY_STATUS.md)** is the contract, **[Capability Tour](./docs/capabilities/TOUR.md)** is the guided narrative.

## Examples — pick the persona that fits you

| If you are… | Start here | One command |
|-------------|------------|-------------|
| A PAM admin | [pam-administrator/](./examples/use-cases/pam-administrator/) | `keeper-manifest validate examples/use-cases/pam-administrator/acme-pam-baseline.yaml` |
| An MSP admin | [msp-administrator/](./examples/use-cases/msp-administrator/) | same loop on `examples/use-cases/msp-administrator/acme-msp-topology.yaml` |
| A DevSecOps / KSM owner | [ksm-owner/](./examples/use-cases/ksm-owner/) | `examples/use-cases/ksm-owner/acme-ksm-apps.yaml` |
| Identity / compliance | [identity-compliance/](./examples/use-cases/identity-compliance/) | `acme-enterprise.yaml`, `acme-scim.yaml` |
| Vault / records admin | [vault-records-admin/](./examples/use-cases/vault-records-admin/) | `acme-vault-records.yaml`, `acme-vault-sharing.yaml` |
| AI platform lead | [ai-agent-platform/](./examples/use-cases/ai-agent-platform/) | `acme-nhi-governance.yaml`, `acme-mcp-allowlist.yaml` |
| Security architect | [security-architect/](./examples/use-cases/security-architect/) | `acme-refusal-pack.yaml` |
| Compliance engineer | [compliance-engineer/](./examples/use-cases/compliance-engineer/) | `acme-compliance-policy.yaml`, `acme-drive-evidence-stub.yaml` |

Each persona folder includes README notes and `evidence/` transcripts from validate / plan / apply `--dry-run` runs.

## Start from your existing Keeper tenant

```bash
keeper-manifest export pam-project.json -o current-state.yaml
keeper-manifest discover --input pam-project.json -o unmanaged.yaml
keeper-manifest validate current-state.yaml
keeper-manifest --provider commander plan current-state.yaml --json
```

Full narrative: **[Snapshot existing tenant](./docs/start/snapshot-existing-tenant.md)**.

## How this differs from the Keeper Terraform provider

| Topic | Keeper Manifest | Keeper Terraform provider |
|-------|-----------------|---------------------------|
| Language | YAML | HCL |
| Execution | Python + Commander | Terraform + Go SDK |
| State file | None — tenant is source of truth | Terraform state |
| MCP tools included | Yes — fourteen read‑only / propose surfaces | No |
| Agent broker | Yes — `keeper-manifest run` | No |
| Browser UI | Yes — local FastAPI shell (**35** UI tests) | Use Terraform Cloud / IDE |

Teams may use **both**: Terraform for platform pipelines already standardized on HashiCorp, Keeper Manifest for Keeper-native loops and AI-facing tooling.

## Documentation

**[Modes](./docs/start/MODES.md)** · **[Capability Tour](./docs/capabilities/TOUR.md)** · **[Use Cases](./docs/use-cases/README.md)** · **[Quick Start](./docs/start/QUICK_START.md)** · **[Capability Status](./docs/capabilities/CAPABILITY_STATUS.md)** · **[Matrix](./docs/capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md)** · **[Families](./docs/families/)** · **[Integrations](./docs/integrations/)**

Packages live at repository root: `keeper_manifest/` (CLI), `keeper-manifest-webui/` (**35** UI tests), `keeper-manifest-mcp-server/` (**43** MCP tests), `keeper-manifest-drift-watch/`, plus `docs/` and **15** manifests under `examples/use-cases/` across eight personas.

## Contributing

Pull requests welcome — keep changes focused. Before opening a PR run `pytest tests/ -q`, `(cd keeper-manifest-webui && pytest -q)`, `(cd keeper-manifest-mcp-server && pytest -q)`, and follow **[Conventional Commits](./CONTRIBUTING.md)** when practical.

## License

[MIT License](./LICENSE).

### About Keeper Security

Keeper Security is the creator of KeeperPAM — the zero-trust and zero-knowledge privileged access management ("PAM") platform for securing and managing access to your critical infrastructure.

- [Keeper Security Homepage](https://keepersecurity.com)
- [Privileged Access Management](https://www.keepersecurity.com/privileged-access-management/)
- [Endpoint Privilege Manager](https://www.keepersecurity.com/endpoint-privilege-management/)
- [Encryption and Security Model](https://docs.keeper.io/en/enterprise-guide/keeper-encryption-model)
- [Downloads](https://www.keepersecurity.com/download.html?t=d)
