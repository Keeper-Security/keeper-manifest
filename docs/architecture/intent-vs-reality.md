# Design Reconciliation

> **Upstream wire identifiers (do not rename):** Symbols such as `dsk_hooks`, `dsk_adoptable`, and `dsk-minisign-rehearsal` are fixed strings in upstream `keeper_tenant_migrate` / fixture wire formats; keep them verbatim in docs, migrations, and tests.

This document compares Keeper Manifest's design intent with the repository state that a new Keeper maintainer will see on first read.

| Design intent | Implemented state | Where to verify |
|---|---|---|
| Declarative tenant state in YAML or JSON. | Delivered through 55 registered manifest families (55 with packaged schemas) with schema validation and typed loaders. | [`docs/capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md`](../capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md), [`keeper_manifest/core/schemas/`](https://github.com/Keeper-Security/keeper-manifest/blob/main/keeper_manifest/core/schemas/) |
| Predictable `validate -> plan -> apply` lifecycle. | Delivered in the CLI with stable JSON payloads and documented exit codes; report/evidence commands use JSON envelopes. | [`AGENTS.md`](https://github.com/Keeper-Security/keeper-manifest/blob/main/AGENTS.md), [`docs/reference/VALIDATION_STAGES.md`](../reference/VALIDATION_STAGES.md), [`keeper_manifest/cli/`](https://github.com/Keeper-Security/keeper-manifest/blob/main/keeper_manifest/cli/) |
| Field-level review with redaction. | Delivered through per-family diff engines and redaction helpers before output serialization. | [`keeper_manifest/core/`](https://github.com/Keeper-Security/keeper-manifest/blob/main/keeper_manifest/core/), [`keeper_manifest/security/`](https://github.com/Keeper-Security/keeper-manifest/blob/main/keeper_manifest/security/) |
| Ownership-marker enforcement. | Delivered for supported apply paths; unmanaged records are not silently modified. | [`keeper_manifest/core/metadata.py`](https://github.com/Keeper-Security/keeper-manifest/blob/main/keeper_manifest/core/metadata.py), [`docs/security/threat-model.md`](../security/threat-model.md) |
| Commander remains the tenant authority. | Delivered through mock, Commander, and service provider modes; live mutation goes through Commander-backed providers. | [`keeper_manifest/providers/`](https://github.com/Keeper-Security/keeper-manifest/blob/main/keeper_manifest/providers/), [`docs/COMMANDER.md`](../capabilities/COMMANDER.md) |
| AI-agent and automation support. | Delivered through `keeper-manifest run`, pre-commit secret checks, MCP server, LangChain wrappers, and NHI/AI manifest families. | [`docs/families/KEEPER_MANIFEST_RUN.md`](../families/KEEPER_MANIFEST_RUN.md), [`keeper-manifest-mcp-server/`](https://github.com/Keeper-Security/keeper-manifest/blob/main/keeper-manifest-mcp-server/), [`docs/integrations/AI_INTEGRATION.md`](../integrations/AI_INTEGRATION.md) |
| Platform integration reach. | **Supported today:** Terraform (`keeper-terraform.v1`), Kubernetes ESO bridge, GitHub Actions, Slack/Jira/ITSM gates, drift-watch daemon. **Preview / scaffolding:** Crossplane and Pulumi providers (moved to `preview/`). **Removed:** Backstage plugins (deleted; not part of v0.1.0). | [`kubernetes/`](https://github.com/Keeper-Security/keeper-manifest/blob/main/kubernetes/), [`terraform/`](https://github.com/Keeper-Security/keeper-manifest/blob/main/terraform/), [`preview/crossplane/`](https://github.com/Keeper-Security/keeper-manifest/blob/main/preview/crossplane/), [`preview/pulumi/`](https://github.com/Keeper-Security/keeper-manifest/blob/main/preview/pulumi/), [`docs/integrations/GITOPS_INTEGRATION.md`](../integrations/GITOPS_INTEGRATION.md) |
| Honest support classification. | Delivered as `supported`, `preview-gated`, and `upstream-gap` rows; unsupported capabilities fail loud with `next_action`. | [`docs/capabilities/CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md), [`docs/capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md`](../capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md) |
| Local-first security boundary. | Delivered with fail-closed run broker, redaction (single canonical source in `core/redact.py`), loopback WebUI defaults, bearer-token exposure gate, and webhook HMAC requirements. Vault tokens and other sensitive argv flags pass through `_redact_argv` before reaching response payloads. | [`SECURITY.md`](https://github.com/Keeper-Security/keeper-manifest/blob/main/SECURITY.md), [`docs/security/threat-model.md`](../security/threat-model.md), [`docs/security/credential-handling.md`](../security/credential-handling.md) |
| First-commit repository identity. | Delivered by documenting only product contracts, current support status, and maintainer handoff information. | [`README.md`](https://github.com/Keeper-Security/keeper-manifest/blob/main/README.md), [`AGENTS.md`](https://github.com/Keeper-Security/keeper-manifest/blob/main/AGENTS.md) |

## Notes For Reviewers

Use these notes to navigate the repository on first read.

- **Repository entry point:** [`README.md`](https://github.com/Keeper-Security/keeper-manifest/blob/main/README.md). Contributor-only scaffold files are author notes, not public navigation.
- **Capability claims have three layers:**
  1. [`docs/capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md`](../capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md) — raw family × verb matrix sourced from the registry.
  2. [`docs/capabilities/CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md) — public support contract, intentionally narrower than the raw matrix.
  3. [`docs/capabilities/CAPABILITY_MATRIX.md`](../capabilities/CAPABILITY_MATRIX.md) — auto-generated upstream Commander surface snapshot. Do not hand-edit; regenerated on Commander pin bumps.
- **Decisions live in ADRs:** [`docs/adr/`](../adr/). Architecture overviews stay in this folder; design *decisions* belong in ADRs.
- **Quality posture is auditable:** [`docs/quality/`](../quality/) tracks coverage, typing, dependency, and fuzz status. The mypy gate is currently informational (18 errors against a clean checkpoint); see [`docs/quality/typing.md`](../quality/typing.md).
- **Security posture is documented end-to-end:** [`docs/security/threat-model.md`](../security/threat-model.md) is the load-bearing artefact; every "available" status maps to runnable evidence (test, signed artefact, or runbook). The credential-handling story is in [`docs/security/credential-handling.md`](../security/credential-handling.md).
- **Reference material lives under [`docs/reference/`](../reference/):** CLI commands and exit codes, the Python library API, validation stages, and the `migrate` reference.

## Reconciliation Status (current pass, 2026-05-22)

| Area | Status | Notes |
|---|---|---|
| Capability claim sources reconciled | PASS | Family matrix, public-status doc, and Commander snapshot are explicitly differentiated and cross-linked. |
| Quality / coverage / typing posture documented | PASS (with regression flagged) | Coverage CI floor is 80%, rounded down from the 80.14% non-live measurement on 2026-06-03. `docs/quality/typing.md` honestly reports 18 mypy errors against a clean checkpoint; gate is informational pending cleanup. |
| Security posture documented | PASS | See `docs/security/` for threat model, credential-handling tiers, and minisign integration flow. |
| Live-proof template path documented | PASS | See `docs/live-proof/`. |
| IaC integrations classified | PASS | Terraform supported; Crossplane and Pulumi moved to `preview/`; Backstage removed. drift-watch documented as daemon, not operator. |
| MCP server boundary | PASS | Read+propose only; `--dry-run` hardcoded in subprocess argv; live providers require explicit env opt-in. See [`keeper-manifest-mcp-server/README.md`](https://github.com/Keeper-Security/keeper-manifest/blob/main/keeper-manifest-mcp-server/README.md). |
| Functional verification (lint / type check / test / strict docs / package build / metadata check) | PASS on the gates that are wired; mypy gate informational. | CI now runs on `chore/**` branches. Coverage floor 80%. |
| Push to upstream | DEFERRED | Per maintainer instruction, push only after final review. |

## Preserved External Names

These names remain because they are upstream Keeper Migration Tool contracts or signed fixture bytes, not Keeper Manifest branding:

| Name | Boundary |
|---|---|
| `keeper_tenant_migrate.integrations.dsk_hooks` | Upstream migration module path. |
| `dsk_adoptable` | Upstream migration CSV column. |
| `dsk-minisign-rehearsal` | Signed fixture string covered by checksum and minisign tests. |

If upstream publishes replacement names, Keeper Manifest can add support without changing the current initial-review contract.
