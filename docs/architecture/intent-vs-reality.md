# Design Reconciliation

This document compares Keeper Manifest's design intent with the repository state that a new Keeper maintainer will see on first read.

| Design intent | Implemented state | Where to verify |
|---|---|---|
| Declarative tenant state in YAML or JSON. | Delivered through 52 registered manifest families (51 with packaged schemas) with schema validation and typed loaders. | [`docs/capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md`](../capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md), [`keeper_manifest/core/schemas/`](../../keeper_manifest/core/schemas/) |
| Predictable `validate -> plan -> apply` lifecycle. | Delivered in the CLI with stable JSON envelopes and documented exit codes. | [`AGENTS.md`](../../AGENTS.md), [`docs/reference/VALIDATION_STAGES.md`](../reference/VALIDATION_STAGES.md), [`keeper_manifest/cli/`](../../keeper_manifest/cli/) |
| Field-level review with redaction. | Delivered through per-family diff engines and redaction helpers before output serialization. | [`keeper_manifest/core/`](../../keeper_manifest/core/), [`keeper_manifest/security/`](../../keeper_manifest/security/) |
| Ownership-marker enforcement. | Delivered for supported apply paths; unmanaged records are not silently modified. | [`keeper_manifest/core/metadata.py`](../../keeper_manifest/core/metadata.py), [`docs/security/threat-model.md`](../security/threat-model.md) |
| Commander remains the tenant authority. | Delivered through mock, Commander, and service provider modes; live mutation goes through Commander-backed providers. | [`keeper_manifest/providers/`](../../keeper_manifest/providers/), [`docs/COMMANDER.md`](../capabilities/COMMANDER.md) |
| AI-agent and automation support. | Delivered through `keeper-manifest run`, pre-commit secret checks, MCP server, LangChain wrappers, and NHI/AI manifest families. | [`docs/families/KEEPER_MANIFEST_RUN.md`](../families/KEEPER_MANIFEST_RUN.md), [`keeper-manifest-mcp-server/`](../../keeper-manifest-mcp-server/), [`docs/integrations/AI_INTEGRATION.md`](../integrations/AI_INTEGRATION.md) |
| Platform integration reach. | Delivered through Crossplane, Kubernetes, ESO, Pulumi, Terraform, Backstage, GitHub Actions, Slack/Jira/ITSM gates, and drift watch. | [`crossplane/`](../../crossplane/), [`kubernetes/`](../../kubernetes/), [`pulumi/`](../../pulumi/), [`terraform/`](../../terraform/), [`docs/integrations/GITOPS_INTEGRATION.md`](../integrations/GITOPS_INTEGRATION.md) |
| Honest support classification. | Delivered as `supported`, `preview-gated`, and `upstream-gap` rows; unsupported capabilities fail loud with `next_action`. | [`docs/capabilities/CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md), [`docs/capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md`](../capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md) |
| Local-first security boundary. | Delivered with fail-closed run broker, redaction, loopback WebUI defaults, bearer-token exposure gate, and webhook HMAC requirements. | [`SECURITY.md`](../../SECURITY.md), [`docs/security/threat-model.md`](../security/threat-model.md) |
| First-commit repository identity. | Delivered by documenting only product contracts, current support status, and maintainer handoff information. | [`README.md`](../../README.md), [`LLM_SCAFFOLD.md`](../../LLM_SCAFFOLD.md) |
| Per-folder LLM scaffold (every directory carries `SCAFFOLD.md`). | Delivered: every meaningful directory in the repository carries a local `SCAFFOLD.md` describing purpose, files, where new work lands, hard rules, sibling pointers, and reasoning notes. | [`SCAFFOLD.md`](../../SCAFFOLD.md), [`LLM_SCAFFOLD.md`](../../LLM_SCAFFOLD.md) |

## Notes For Reviewers And Agents

Use these notes to navigate the repository on first read.

- **Repository entry point:** [`SCAFFOLD.md`](../../SCAFFOLD.md). Top-level layout table links into every package, sibling distribution, and integration tree.
- **Per-directory guidance:** every meaningful directory carries a `SCAFFOLD.md`. The structure is consistent: *Purpose -> Files -> Where to land new work -> Hard rules / Design requirements check -> Sibling pointers -> Reasoning notes*. Read the local scaffold before editing any file in that directory.
- **Capability claims have three layers:**
  1. [`docs/capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md`](../capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md) — raw family x verb matrix sourced from the registry.
  2. [`docs/capabilities/CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md) — public support contract, intentionally narrower than the raw matrix.
  3. [`docs/capabilities/CAPABILITY_MATRIX.md`](../capabilities/CAPABILITY_MATRIX.md) — auto-generated upstream Commander surface snapshot. Do not hand-edit; regenerated on Commander pin bumps.
- **Decisions live in ADRs:** [`docs/adr/`](../adr/). Architecture overviews stay in this folder; design *decisions* belong in ADRs.
- **Quality posture is auditable:** anything marked `PARTIAL` or `DEFERRED` in a scaffold maps to a row in [`docs/quality/`](../quality/). New deferrals must land there before claims ship in user-facing docs.
- **Security posture is documented end-to-end:** [`docs/security/threat-model.md`](../security/threat-model.md) is the load-bearing artefact; every "available" status maps to runnable evidence (test, signed artefact, or runbook).
- **No internal sprint vocabulary in the repository:** sprint codes, internal agent orchestration vocabulary, and historical workflow markers were intentionally removed for this initial review. Anything you find that looks like sprint vocabulary is a cleanup candidate.

## Reconciliation Status (current pass)

| Area | Status | Notes |
|---|---|---|
| Per-directory scaffold coverage | PASS | Every meaningful directory has a local `SCAFFOLD.md`. Verified by listing repo directories and confirming presence. |
| Public docs `lurey`-style | PASS | Cleanup passes A-I removed marketing language, internal sprint markers, and stale fixtures. |
| Capability claim sources reconciled | PASS | Family matrix, public-status doc, and Commander snapshot are explicitly differentiated and cross-linked. |
| Quality / coverage / typing posture documented | PASS | See `docs/quality/`. |
| Security posture documented | PASS | See `docs/security/`. |
| Live-proof template path documented | PASS | See `docs/live-proof/`. |
| Functional verification (ruff / mypy / pytest / mkdocs strict / sdist+wheel build / twine check) | PASS | All clean as of the most recent verification pass. |
| Push to upstream | DEFERRED | Per maintainer instruction, push only after final review. |

## Preserved External Names

These names remain because they are upstream KeeperCMD contracts or signed fixture bytes, not Keeper Manifest branding:

| Name | Boundary |
|---|---|
| `keeper_tenant_migrate.integrations.dsk_hooks` | Upstream migration module path. |
| `dsk_adoptable` | Upstream migration CSV column. |
| `dsk-minisign-rehearsal` | Signed fixture string covered by checksum and minisign tests. |

If upstream publishes replacement names, Keeper Manifest can add support without changing the current initial-review contract.
