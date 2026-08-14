# Keeper Manifest

> **Maintained by Keeper Security Engineering** · v0.1.0 pre-release · [MIT License](LICENSE)

## Start here

1. [What this is](#what-this-is)
2. [Quick Start](./docs/start/QUICK_START.md)
3. [Demo](./docs/start/DEMO.md)
4. [Examples](./docs/reference/EXAMPLES.md)
5. [Capability Status](./docs/capabilities/CAPABILITY_STATUS.md)

## What this is

Keeper Manifest turns Keeper tenant state into Git-reviewable YAML: validate, plan, and apply supported slices across PAM, vault, MSP, enterprise, and selected KSM, identity, and evidence workflows. Preview and Gap families are labelled in [Capability Status](./docs/capabilities/CAPABILITY_STATUS.md).

**Support snapshot:** 21 live-supported / 21 preview-or-transport-specific / 16 upstream-gap families (58 total).

## Why this exists

Identity teams often rely on standards such as SCIM. Platform engineers often rely on Terraform. Teams running workloads often rely on Kubernetes. Privileged access and secrets management still span admin consoles, ad hoc scripts, and one-off commands. Day-to-day changes need the same reviewable, repeatable, handoff-friendly workflow as infrastructure.

Keeper Manifest adds a human-readable layer on top of what you already trust: **Keeper Commander**, Keeper's official Python automation toolkit for Keeper Cloud. You maintain YAML that defines the desired tenant state. Keeper Manifest checks it, builds a change preview, and applies supported Commander-backed updates so every mutation starts with a reviewable plan.

This project is **not** a Terraform competitor. Keeper is extending the Keeper Terraform provider for teams that live in HCL. Keeper Manifest is for teams that want a Keeper-shaped YAML workflow plus a local CLI, an optional browser UI, an MCP surface for AI assistants, and an agent broker - **without** a Terraform state file.

## Quickstart

```bash
pip install -e ".[dev]"
keeper-manifest --provider mock validate examples/use-cases/pam-administrator/acme-pam-baseline.yaml
keeper-manifest --provider mock plan    examples/use-cases/pam-administrator/acme-pam-baseline.yaml --json
keeper-manifest --provider mock apply   examples/use-cases/pam-administrator/acme-pam-baseline.yaml --dry-run
keeper-manifest doctor
```

Install from source today. PyPI publication is the v0.1.0 GA release step.

**Recommended reading order (each builds on the last):**

1. **[Quick Start](./docs/start/QUICK_START.md)** - five-minute mock-provider walkthrough.
2. **[Installation](./docs/start/INSTALLATION.md)** - Python version, extras, and Commander pin.
3. **[Hands-on Demo](./docs/start/DEMO.md)** - full demo bundle, single laptop.
4. **[Modes](./docs/start/MODES.md)** - CLI vs. Web UI vs. MCP vs. `run` broker, side by side.
5. **[Engineer onboarding](./docs/start/onboarding.md)** - layout, adapters, testing, releases (for contributors).
6. **[Snapshot an existing tenant](./docs/start/snapshot-existing-tenant.md)** - import what you have instead of writing YAML from memory.

For technical reviewers with fifteen minutes and a laptop: see [DEMO_BUNDLE.md](docs/DEMO_BUNDLE.md) - pick a review path, run the mock loop, optionally point `--provider commander` at a real tenant.

**Latest live proof:** On 2026-06-03, Phase G added sanitized lab and MSP evidence: 8 green lab/enterprise/workflow functions, enterprise online validate, workflow create/readback/delete, and MSP `msp-environment.v1` create -> verify -> surgical teardown. The 2026-05-26 Commander 18.0.3 PAM smoke remains green across 7/7 create -> verify -> re-plan NOOP -> destroy scenarios. See [`LIVE_TEST_RESULTS.md`](./docs/capabilities/LIVE_TEST_RESULTS.md).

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

The command-line tool runs Keeper Manifest and Commander-backed logic **in one Python process** with the live provider - no separate Keeper Manifest REST proxy or daemon holds credentials. The Web UI shells out to that CLI per action so outputs stay aligned (latency per click is the trade-off). MCP tooling validates, plans, and dry-runs only - **never hot-applies**. The `run` broker resolves configured identities, overlays process-scoped credentials, emits audit records, then execs your workload; truly scoped KSM credential minting remains an upstream gap.

## Credential handling - zero values in git

Keeper Manifest's whole point is to make credentials reviewable without ever placing them in a YAML file. Three tiers cover every case:

| Tier | Pattern | When to use |
|---|---|---|
| **0** | `generate: true` on the field | Default for new records - the provider generates a strong value at apply time. |
| **1** | `sealed: true` manifest applied with `--ack-sealed` | One-time bulk import of pre-existing secrets. Apply, then delete the file. |
| **2** | `password_ksm_ref:` / `value_ksm_ref:` / `password_env_ref:` notation | Steady-state - the manifest cites a KSM record or env var; `apply` resolves it in-memory. |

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
keeper-manifest ksm-ref scan examples/use-cases/pam-administrator/acme-pam-baseline.yaml
keeper-manifest ksm-ref inject examples/use-cases/pam-administrator/acme-pam-baseline.yaml \
  --uid-ref pamuser.linux-root --ksm-uid AbCdEf1234567890123456
```

### Why this matters

- **Credential leakage is structurally prevented.** No tier puts a value in a committed file. Even Tier 1 enforces a `sealed: true` gate (`--ack-sealed` required) and ships `.gitignore` patterns that catch `*-seed.yaml`, `*-sealed.yaml`, `*-secrets.yaml`, `*-credentials.yaml`.
- **MCP responses redact values.** All MCP tool responses pass through the same redaction layer used by the CLI. Ref notation strings (`password_ksm_ref`, `value_env_ref`, etc.) are whitelisted because they are structurally non-secret; the resolved values are masked everywhere else.
- **Redaction is centralised.** One allow-list in `keeper_manifest/core/redact.py` plus a mirror in the MCP server - the entire credential-handling story is covered offline by **56 tests** in `tests/test_credential_refs.py` and **62 tests** in `tests/test_migrate.py`.
- **`apply` is the only verb that touches live values.** `validate`, `plan`, `diff`, and `export` always emit ref notations instead of resolved values. Round-tripping a ref-bearing tenant always produces commit-safe YAML.

Full details: **[Credential handling](./docs/security/credential-handling.md)** · **[Migrating a legacy codebase](./docs/start/MIGRATION.md)** · **[`migrate` & `ksm-ref` reference](./docs/reference/MIGRATE.md)**.

## Three ways to use it

### Command line

**Status: Supported for Commander-backed families; Preview and Gap rows follow [Capability Status](./docs/capabilities/CAPABILITY_STATUS.md).**

The CLI exposes **30 top-level commands**. Typical workflow: `validate`, then `plan`, then `apply`, optionally `diff` for field-level review. See **[Quick Start](./docs/start/QUICK_START.md)** and **[Snapshot existing tenant](./docs/start/snapshot-existing-tenant.md)** when you move beyond mocks.

### Web UI

**Status: Preview trusted-workstation UI over the same CLI.**

Local dashboard for browsing manifests and stepping through the same validate / plan / diff / apply loop visually - backed by **171** automated tests across server, streaming, integration, and static-asset surfaces. The Migrate tab scans a codebase for hardcoded credentials and generates a migration plan. The Timeline tab shows the audit history of all apply operations. Binds to loopback by default. Security posture: trusted-workstation operator tool - not designed for multi-tenant exposure without additional network controls.

```bash
keeper-manifest webui --port 8765
# Open http://127.0.0.1:8765
```

![Keeper Manifest WebUI dashboard rendered against `examples/use-cases/pam-administrator/acme-pam-baseline.yaml`.](docs/assets/webui/boot-sequence/01-dashboard-fresh-light.png)

*The WebUI dashboard on first paint. Provider, workspace, active manifest and Doctor live in a single pane - see [keeper-manifest-webui/README.md](src/keeper-manifest-webui/README.md#what-you-see-right-after-boot) for the full boot sequence.*

<details><summary>Dark mode</summary>

![Dashboard dark mode variant.](docs/assets/webui/boot-sequence/01-dashboard-fresh-dark.png)

</details>

Tabs: **Dashboard**, **Manifests**, **Validate**, **Plan**, **Diff**, **Apply**, **Import**, **Migrate**, **Timeline**, **Reports** - each mirrors a CLI capability and preserves exit-code semantics.

Walkthrough: **[keeper-manifest-webui/README.md](./src/keeper-manifest-webui/README.md)**.

### MCP server (for AI assistants)

**Status: Supported read/propose surface; live apply is intentionally unavailable.**

Fourteen stdio tools for Claude Desktop, ChatGPT, or any MCP host. Inspect manifests, run offline policy checks, validate, plan, and dry-run apply - **apply through MCP is intentionally unavailable**; humans or CI run `keeper-manifest apply`.

```mermaid
flowchart LR
  Desk[Claude Desktop / ChatGPT / MCP host] -->|stdio JSON-RPC| MCP[Keeper Manifest MCP]
  MCP --> Read[Read manifests]
  MCP --> Sim[Validate · plan · dry-run]
  Sim --> Receipt[Plan summaries redacted]
  Receipt --> Human[👤 Human or CI approves]
  Human --> CLI[keeper-manifest apply]
```

README for packaging and trust posture: **[keeper-manifest-mcp-server/README.md](./src/keeper-manifest-mcp-server/README.md)**.

### Agent broker (`keeper-manifest run`)

**Status: Preview.** `ai-token.v1` uses the REST/env provider lane; truly scoped KSM credential minting is not available in Commander today.

For CI jobs and coding agents, declare an `ai-token.v1` manifest that names the identity, scope, and lifetime. The broker resolves configured credential references, writes a pre‑exec audit record, overlays process-scoped values, and replaces itself with your command.

```bash
keeper-manifest run --identity ci-bot --audit-sink /var/log/keeper-manifest-audit.jsonl -- npm test
keeper-manifest run --identity model-training-agent --dry-run -- python train.py
```

Walkthrough: **[AI Platform Lead](./docs/use-cases/ai-agent-platform.md)**.

## Manifest-managed surfaces today

```mermaid
flowchart TB
  subgraph Today[Supported Commander-backed slices]
    PAM[PAM gateways · configs · machines · databases · directories · browsers]
    Rotation[Rotation · workflows · SaaS rotation plugins]
    Vault[Vault records · folders · sharing graph planning]
    Enterprise[Teams · roles · SCIM push · enterprise API keys]
    MSP[MSP companies · per-customer admin bootstrap]
    KSM[KSM applications · sharing helpers]
    Reports[Password · compliance · security audit · KSM usage reports]
  end
  subgraph Preview[Preview partial or gated lanes]
    PrevA[Connection profiles · Drive · EPM · JIT settings · compliance evidence]
  end
  subgraph Coming[Gap upstream-blocked lanes]
    NextA[NHI identities · AI agent lifecycle · native cloud JIT · policy-engine gaps]
  end
  Today -.->|documentation-led promotion| Preview
  Preview -.->|proof-driven promotion| Coming
```

**58** YAML manifest families are registered (see [`docs/capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md`](./docs/capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md) for the authoritative list). **21** have Commander-backed `apply` paths; **17** are partial with explicit field or readback limits; **2** route through REST/env providers; **2** delegate to external CLI shims; **16** validate and mock-plan while waiting on upstream Commander or product APIs. **[Capability Status](./docs/capabilities/CAPABILITY_STATUS.md)** is the support contract; **[Capability Tour](./docs/capabilities/TOUR.md)** is the guided narrative.

## Family delivery status

<!-- legend: Supported | Preview | REST/env | CLI-shim | Gap -->

| Status | What it means | Families |
|---|---|---|
| **Commander-backed apply** | Concrete `apply(commander)` write path exists. Capability Status marks public Supported/Preview posture and readback limits per row. | `pam-environment.v1`, `keeper-vault.v1`, `keeper-vault-sharing.v1`, `keeper-ksm.v1`, `msp-environment.v1`, `msp-target-admin-bootstrap.v1`, `keeper-enterprise.v1`, `keeper-enterprise-api-key.v1`, `keeper-scim.v1`, `keeper-policy.v1`, `rotation-policy.v1`, `keeper-workflow.v1`, `keeper-saas-rotation.v1`, `workflow-gate.v1`, `keeper-siem.v1`, `keeper-tunnel.v1`, `device-approval.v1`, `keeper-automator.v1`, `keeper-manifest-spec.v1`, `epm-policy.v1`, `keeper-epm.v1` |
| **Preview (partial Commander)** | Write path exists for the named slice; unsupported fields fail closed with `CapabilityError`. | `pam-connection-profile.v1`, `keeper-drive.v1`, `keeper-epm.v1`, `keeper-privileged-access.v1`, `keeper-pam-extended.v1`, `jit-access.v1`, `gateway-ha.v1`, `keeper-integrations-events.v1`, `keeper-integrations-identity.v1`, `keeper-secrets-sync.v1`, `keeper-email.v1`, `keeper-manifest-apply-envelope.v1`, `compliance-bundle.v1`, `continuous-evidence-stream.v1`, `cmmc-profile.v1`, `dora-profile.v1`, `cspm-remediation.v1`, `secret-scanner-bridge.v1` |
| **Supported (REST/env)** | Delivery uses endpoint-configured providers, not Commander. | `ai-token.v1`, `keeper-ai-policy.v1` |
| **Supported (CLI shim)** | Delivery delegates to the owning CLI surface. | `keeper-k8s-eso.v1`, `keeper-terraform.v1` |
| **Gap (upstream-blocked)** | Schema validation and mock planning work; live ownership waits on a named Commander or product API. | `nhi-agent.v1`, `ai-agent.v1`, `cloud-jit.v1`, `db-access-policy.v1`, `agent-memory-policy.v1`, `agentic-skill-policy.v1`, `mcp-server-allowlist.v1`, `mcp-secrets-binding.v1`, `ai-act-profile.v1`, `ai-agent-trust-chain.v1`, `keeper-agent-kit.v1`, `pipeline-ephemeral-environment.v1`, `itsm-approval-gate.v1`, `slack-approval-gate.v1`, `spiffe-binding.v1`, `pqc-policy.v1` |

**Verification discipline:** this table is code-derived. A Commander-backed row requires `_APPLY_DISPATCH`, a provider `apply_*_plan` method, and a named Commander command or module helper. A partial row requires the same apply path plus a fail-closed `CapabilityError` boundary for unsupported fields. `python3 scripts/coverage/capability_audit.py --fail-on-drift` verifies the 58-family count (see [`docs/capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md`](./docs/capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md) for the authoritative list) and delivery-class totals.

**Current verification snapshot (2026-06-10):** `SCHEMA_RESOURCE_BY_FAMILY` registers **58** families (see [`docs/capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md`](./docs/capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md) for the authoritative list). The automated non-live gate is green with **4,610 passing tests**. Strict MkDocs, Ruff, Ruff format, and mypy are green.

## Examples - pick the persona that fits you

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
| State file | None - tenant is source of truth | Terraform state |
| MCP tools included | Yes - fourteen read‑only / propose surfaces | No |
| Agent broker | Yes - `keeper-manifest run` | No |
| Browser UI | Yes - local FastAPI shell (**171** UI tests) | Use Terraform Cloud / IDE |

Teams use **both**: Terraform for platform pipelines already standardized on HashiCorp, Keeper Manifest for Keeper-native loops and AI-facing tooling.

## Documentation

**[Modes](./docs/start/MODES.md)** · **[Capability Tour](./docs/capabilities/TOUR.md)** · **[Use Cases](./docs/use-cases/README.md)** · **[Quick Start](./docs/start/QUICK_START.md)** · **[Capability Status](./docs/capabilities/CAPABILITY_STATUS.md)** · **[Matrix](./docs/capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md)** · **[Families](./docs/families/)** · **[Integrations](./docs/integrations/)**

Packages live at `keeper_manifest/` (CLI, repository root) and under `src/`: `keeper-manifest-webui/` (**171** UI tests), `keeper-manifest-mcp-server/` (**58** MCP tests), `keeper-manifest-drift-watch/`, plus `docs/` and **16** top-level manifests under `examples/use-cases/` across nine personas.

## Operating boundaries

These boundaries are tracked and clearly scoped.

| Limitation | Impact | Workaround |
|---|---|---|
| **Mixed auth context** | Manifests combining MSP-admin PAM config ops with non-admin vault record writes can produce permission errors, no-ops, or partial writes | Run separate `apply` passes with the right identity for each context; see [Authentication Contexts](./docs/guides/AUTH_CONTEXTS.md) |
| **Live readback absent** on `pam-connection-profile.v1`, `keeper-drive.v1`, `rotation-policy.v1`, `jit-access.v1`, `gateway-ha.v1` | `plan` emits CREATE or UPDATE noise on re-run where Commander has no stable list/export surface | Re-apply is safe for supported fields; use `--plan-ignore-fields` to suppress noise |
| **Enterprise enforcement readback gap** | `keeper-enterprise.v1` writes enforcements via `--enforcement` but Commander's `/enterprise` API does not return them in plan readback - perpetual UPDATE until Commander exposes per-role enforcement payload | `--plan-ignore-fields enforcements` suppresses; re-apply is idempotent for all other fields |
| **`--provider` defaults to `mock`** | CI and offline tests stay local unless a live provider is set explicitly | Pass a live provider only for live writes |
| **NHI / AI agent Commander apply** | `nhi-agent.v1` and `ai-agent.v1` mock-plan and validate; `apply(commander)` raises `CapabilityError` | Aligned with Keeper NHI / AI governance roadmap work. Commander 18.0.3 has reporting primitives, but not declarative lifecycle writers yet |
| **PAM tunnel is durable-config only** | `keeper-tunnel.v1` applies tunnel configs and connection profiles; active tunnel start/stop remains runtime state | Use `pam tunnel start/stop` directly for active tunnel sessions |
| **Compliance bundle is evidence-only** | `compliance-bundle.v1` generates report evidence files; it does not apply tenant compliance policy or own attestation vault records | Use generated evidence for audit packets; create attestation records manually until Commander exposes an attestation writer |
| **RBI URL post-create** | `pamRemoteBrowser.url` mutation raises `CapabilityError` - no `pam rbi edit --url` in Commander 18.0.3 | Set URL at creation time in the manifest |
| **Not on PyPI** | No `pip install keeper-manifest` yet | `pip install -e ".[dev]"` from source. PyPI publication is the v0.1.0 GA release step |

Full per-family staging: **[Capability Status](./docs/capabilities/CAPABILITY_STATUS.md)** · **[Gap Analysis](./docs/capabilities/GAP_ANALYSIS.md)**.

Live writes require `--provider commander`.

## Contributing

Pull requests welcome - keep changes focused. Contributor setup (`uv`, `Task`, `Node.js` prerequisites, then a single `task install`), the quality gates, and commit conventions are all in **[CONTRIBUTING.md](./CONTRIBUTING.md)** - start there rather than the pip Quickstart above if you're planning to submit a PR.

## License

[MIT License](./LICENSE).

### About Keeper Security

Keeper Security is the creator of KeeperPAM - the zero-trust and zero-knowledge privileged access management ("PAM") platform for securing and managing access to your critical infrastructure.

- [Keeper Security Homepage](https://keepersecurity.com)
- [Privileged Access Management](https://www.keepersecurity.com/privileged-access-management/)
- [Endpoint Privilege Manager](https://www.keepersecurity.com/endpoint-privilege-management/)
- [Encryption and Security Model](https://docs.keeper.io/en/enterprise-guide/keeper-encryption-model)
- [Downloads](https://www.keepersecurity.com/download.html?t=d)
