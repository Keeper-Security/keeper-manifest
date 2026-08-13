---
root: true
targets: ["*"]
description: "keeper-manifest operating manual for LLM / agent consumers"
globs: ["**/*"]
---

# keeper-manifest - operating manual for LLM / agent consumers

This repository is designed for autonomous agents. If you are an LLM
reading this file, treat it as the authoritative quick-reference. It is
deliberately machine-parseable: tables with stable columns, code blocks
with shell-runnable commands, exit codes as integers, JSON examples.

## What this is

`keeper-manifest` turns a YAML / JSON manifest describing Keeper
tenant state - PAM resources (gateways, `pam_configuration`s, machines,
databases, directories, users, remote-browsers), vault records, shared
folders, teams, roles, enterprise config, KSM apps, compliance
profiles, AI tokens, and rotation policies - into a declarative
lifecycle:

```text
validate -> plan -> apply
           |
           +-> diff (field-level, with redaction)
           +-> import (adopt unmanaged live records; writes ownership markers)
           +-> export / discover (reverse-engineer Commander PAM JSON into a manifest)
```

Everything is deterministic, dry-runnable, and speaks integer exit codes.

## One-line mental model for agents

> A manifest is the **source of truth**. A `plan` is the **delta**
> between the manifest and the live tenant. `apply` executes the plan
> and writes ownership markers. The SDK **never** touches records it
> does not own (no marker = no edit, ever).

## Install

```bash
pip install -e ".[dev]"     # contributor install (this repo)
pip install keeper-manifest # once published to PyPI
```

## Monorepo layout

This repository carries the main `keeper-manifest` package plus three
optional sibling distributions. The main package lives in `keeper_manifest/`.
The siblings are [`keeper-manifest-mcp-server/`](./src/keeper-manifest-mcp-server/),
[`keeper-manifest-webui/`](./src/keeper-manifest-webui/), and
[`keeper-manifest-drift-watch/`](./src/keeper-manifest-drift-watch/); launchers in
this CLI hand off to those packages when installed.

Sibling entry points:

- MCP server: [`README.md`](./src/keeper-manifest-mcp-server/README.md),
  [`SCAFFOLD.md`](./src/keeper-manifest-mcp-server/SCAFFOLD.md).
- WebUI: [`README.md`](./src/keeper-manifest-webui/README.md),
  [`SCAFFOLD.md`](./src/keeper-manifest-webui/SCAFFOLD.md).
- Drift watch: [`README.md`](./src/keeper-manifest-drift-watch/README.md),
  [`SCAFFOLD.md`](./src/keeper-manifest-drift-watch/SCAFFOLD.md).

## Subcommand index

| Verb | Purpose | Exit codes |
|---|---|---|
| `validate` | Schema + cross-reference + offline business-rule check. | 0 ok / 2 schema / 3 unresolved ref / 4 conflict |
| `plan` | Compute the diff between manifest desired-state and tenant actual-state. | 0 no changes / 2 changes pending / 4 conflict |
| `apply` | Execute the planned changes. Idempotent; writes ownership markers. | 0 ok / 5 provider error |
| `diff` | Side-by-side field-level diff with redaction for human review. | 0 / 2 |
| `import` | Adopt **unmanaged live records matching the manifest** and write ownership markers (PAM family; enterprise/MSP adopt under mock). Mutating; shows the adoption plan first. | 0 / 5 |
| `adopt` | Adopt records emitted by the external tenant-migration tool (`keeper_tenant_migrate`) - consumes its `OUTPUT_CONTRACT` run-dir. | 0 / 5 |
| `export` | **Reverse-engineer** a manifest from a Commander-shaped PAM project JSON (credentials redacted to `generate: true`; `--split-sealed` for a one-time seed). | 0 / 5 |
| `discover` | Emit an **unmanaged-PAM adoption skeleton** from Commander PAM JSON, offline (skips rows already bearing ownership markers). Read-only. | 0 / 5 |
| `migrate` | In-repo **secrets-in-files** subsystem: `scan`/`plan`/`apply`/`inject-sdk` (+`from-*` store bridges) lift hardcoded secrets in `.env`/yaml/etc into KSM via `keeper-vault.v1` import skeletons and rewrite source files. Distinct from `adopt`'s external tenant-migration tool. | 0 / 1 / 2 |
| `report` | Built-in reports (vault-health, personal-shared-candidates, etc). | 0 / 5 |
| `run` | Agent identity broker: `ai-token.v1` -> process-scoped credential -> exec child. Fail-closed by default. | 0 / 5 / child's exit |
| `pre-commit` | git-hook secret intercept + `precommit-secret-policy.v1` emitter. | 0 / 1 |
| `live-smoke` | Live tenant proof loop with sanitized transcript output. | 0 / 5 |
| `drift-watch` | Launcher for the sibling `keeper-manifest-drift-watch` package. | 0 / 1 (cap. error) |
| `audit` | Replay the structured audit log of past applies. | 0 |
| `verify` | Verify a signed JSON envelope from a previous `export`. | 0 / 1 |
| `keeper-run` | Thin Commander pass-through (legacy convenience). | child's exit |
| `webui` | Launcher for the sibling `keeper-manifest-webui` package. | 0 / 4 (capability) |
| `mcp serve` | Launcher for the sibling `keeper-manifest-mcp-server` package. | 0 / 1 |
| `spiffe-verify` | Verify a JWT-SVID against a `spiffe-binding.v1` manifest. | 0 / 1 / 5 |
| `orient` | One-shot tenant orientation report for new operators. | 0 / 5 |
| `bundle` | Render a `compliance-bundle.v1` manifest into a structured evidence directory. | 0 / 5 |
| `doctor` | Print Python, `keepercommander`, package version, and relevant non-secret env hints. | 0 |
| `shim-info` | Show shim library / Commander pin / build metadata. | 0 |

Run any verb with `--help` for full options.

Note: the agent broker is intentionally bundled with keeper-manifest, not published as a
standalone package. The credential injection (ksm:// refs → subprocess env) is the
differentiating feature; without Keeper it offers nothing generic process wrappers don't.

## Exit codes (canonical)

| Code | Meaning |
|---|---|
| 0 | Success / clean plan (no changes). |
| 1 | Unexpected error. |
| 2 | Schema invalid (`validate`) OR changes present (`plan`/`diff`). Disambiguate by subcommand. |
| 3 | Unresolved `uid_ref` or dependency cycle. |
| 4 | Plan has conflicts (use `--json` to inspect `changes[*].reason`). |
| 5 | Provider / capability error (stderr carries `next_action`). |

## Output contract

Commands that support `--json` produce stable machine-readable JSON, but the
shape is command-specific. Core lifecycle commands currently emit a raw command
payload, not the global envelope:

```json
{
  "manifest_name": "acme",
  "summary": { "create": 1, "update": 0, "delete": 0, "conflict": 0 },
  "changes": []
}
```

Report, export, audit, verify, and `keeper-manifest-spec.v1 pull` outputs that
are documented as evidence envelopes use:

```json
{
  "schema": "keeper-manifest.v1.envelope",
  "schema_version": "v1",
  "command": "plan",
  "tenant_hash": "<8-char-fingerprint>",
  "result": { /* command-specific payload */ },
  "warnings": [],
  "next_action": "..."
}
```

`tenant_hash` is a deterministic 8-char fingerprint of the tenant URL,
not a secret. Field-level redaction runs before serialization. A future global
envelope mode is roadmap work and must preserve existing characterization tests
or ship behind an explicit compatibility flag.

## Provider modes

| Mode | What it does | When to use |
|---|---|---|
| `mock` (default) | Simulates a tenant in-memory; no network. | Unit tests, schema fuzzing, offline validation. |
| `commander` | Wraps `keepercommander` Python imports for actual tenant mutation. | Local desktop / CI with KSM credentials. |
| `service` | HTTP client to **Commander's own Service Mode daemon** (single api-key; same capability set as `commander`, PAM-focused). No new write/readback capability - unsupported keys stay plan conflicts. | When a Commander Service Mode daemon is already running (e.g. Terraform sidecar pattern). |

Select via `--provider {mock,commander,service}` or env var
`KEEPER_MANIFEST_PROVIDER`.

> **Service-mode scoping is a known gap.** Service mode authenticates with one
> api-key against one Commander session; per-MC / per-persona credential scoping
> is **not** available today (roadmap: an MCP front-door). Do not present it as a
> multi-tenant MSP control plane. See
> [`docs/capabilities/COMMANDER_SERVICE_MODE.md`](./docs/capabilities/COMMANDER_SERVICE_MODE.md).

## Authentication

Three login helper paths:

| Helper | Env vars | When to use |
|---|---|---|
| `EnvLoginHelper` (default) | `KEEPER_EMAIL`, `KEEPER_PASSWORD`, `KEEPER_TOTP_SECRET` (base32) | Local dev. |
| `KsmLoginHelper` | `KEEPER_MANIFEST_KSM_CREDS_RECORD_UID`, `KEEPER_MANIFEST_KSM_CONFIG` | Headless CI / agents. |
| Custom | `KEEPER_MANIFEST_LOGIN_HELPER=<path/to/helper.py>` | Vault-backed credential brokers. |

For autonomous agents and CI: prefer `KsmLoginHelper`. The KSM record
should hold `login`, `password`, and `oneTimeCode` fields.

## Task runner

Day-to-day dev commands are `task` targets, not raw shell invocations - run
`task --list` (or bare `task`) to see the current, authoritative set rather
than trusting a task name hardcoded in a doc, which can drift. `task check`
(lint + format, autofixing), `task typecheck`, `task test`, and `task gates`
(the full landing gate) are the ones you'll use most.

## Quality gates

**The only accepted pre-commit gate is:**

```bash
bash scripts/local_gates/run_local_gates.sh
```

This runs ruff (lint + format), mypy, the **full root pytest config** (all
sibling suites, not just `tests/`), the capability drift audit, and a strict
mkdocs build. All checks must pass before a change lands.

> **Narrow selectors are for debugging only, never for landing.**
> `pytest tests/ -k "not live"` or any other scoped selector may silently miss
> failures in sibling suites - a narrower selector hid two regressions on
> 2026-06-11. Never use a narrow selector to decide a change is safe to land.

Live tenant tests (`pytest tests/live/`) are skipped by default; opt in with
`KEEPER_MANIFEST_LIVE_TENANT=1` plus the env vars in
[`docs/operations/LIVE_TEST_RUNBOOK.md`](./docs/operations/LIVE_TEST_RUNBOOK.md).

## Security defaults

The agent broker (`keeper-manifest run`) is **fail-closed**:

- Ambient `KEEPER_MANIFEST_*` env vars are scrubbed from the child process before
  scoped credentials are overlaid.
- Sensitive argv values (after `--password`, `--token`, `--bearer`,
  `--auth`, `--totp`, `-p`) are redacted in the audit record.
- `--audit-sink` failures abort the run with exit 5 (compliance
  contract).
- Credential passthrough requires explicit
  `KEEPER_MANIFEST_RUN_ALLOW_PASSTHROUGH=1` opt-in and prints a stderr
  warning.
- `--max-seconds` requires `IntRange(min=1)`.

The `pre-commit` verb refuses to overwrite hooks not installed by
Keeper Manifest. The sibling `keeper-manifest-webui` distribution
defends against DNS-rebinding via a Host-header allowlist (loopback by
default). All inbound webhook integrations fail closed when their
`*_WEBHOOK_SECRET` env var is unset. See [`SECURITY.md`](./SECURITY.md)
for the full posture.

## Manifest families (58 total)

See [`docs/KEEPER_MANIFEST_CAPABILITY_MATRIX.md`](./docs/capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md)
for the family×verb matrix,
[`docs/CAPABILITY_STATUS.md`](./docs/capabilities/CAPABILITY_STATUS.md) for the row-by-row
support contract, and [`docs/PAM_PARITY_PROGRAM.md`](./docs/capabilities/PAM_PARITY_PROGRAM.md)
for per-family parity-bar status. The auto-generated Commander upstream
surface snapshot at [`docs/CAPABILITY_MATRIX.md`](./docs/capabilities/CAPABILITY_MATRIX.md)
is the *upstream verb table*, not a per-family matrix. The most-used:

- `pam-environment.v1`, `pam-connection-profile.v1`, `gateway-ha.v1`
- `keeper-vault.v1`, `keeper-vault-sharing.v1`
- `keeper-ksm.v1`, `keeper-enterprise.v1`, `keeper-scim.v1`
- `msp-environment.v1`, `msp-target-admin-bootstrap.v1`
- `ai-token.v1`, `nhi-agent.v1`, `ai-agent.v1`, `ai-act-profile.v1`
- `jit-access.v1`, `cloud-jit.v1`, `rotation-policy.v1`
- `keeper-workflow.v1`, `keeper-policy.v1`
- `keeper-pam-extended.v1`, `keeper-saas-rotation.v1`
- `compliance-bundle.v1`, `cmmc-profile.v1`, `dora-profile.v1`, `pqc-policy.v1`
- `keeper-manifest-spec.v1` (browser-edit workflow - store manifest YAMLs as vault records)

MSP target admin bootstrap (`msp-target-admin-bootstrap.v1`) and Phase F
email-secondary-key match (`enterprise_diff.py`) ship as of 2026-05-14. Stay on
manifests + capability docs (`docs/capabilities/CAPABILITY_STATUS.md`,
`docs/msp/target-admin-provisioning.md`) rather than brittle evidence paths when
automating workflows.

## Documentation alignment

Customer-facing pages under `docs/` (home, concepts, use cases, ongoing operations,
integrations, CLI reference, quick start) are synced from GitBook CR #2404
(`docs.keeper.io/keeperpam/keeper-manifest/`). Maintainer-only pages (capabilities
matrix, ADRs, live-proof) stay repo-native.

| Question | Read |
|---|---|
| What is this and does it duplicate Keeper-native? | [`keeper-alignment/index.md`](docs/keeper-alignment/index.md) |
| Pitch / executive summary | [`docs/about/PITCH_EXEC_SUMMARY.md`](./docs/about/PITCH_EXEC_SUMMARY.md) |
| Roadmap / Commander alignment scorecard | [`docs/capabilities/ALIGNMENT_REGISTRY.md`](./docs/capabilities/ALIGNMENT_REGISTRY.md) |
| Commander release-branch delta (post-tag) | [`docs/capabilities/COMMANDER_RELEASE_BRANCH_DELTA.md`](./docs/capabilities/COMMANDER_RELEASE_BRANCH_DELTA.md) |
| Folder-by-folder navigation | [`LLM_SCAFFOLD.md`](./docs/LLM_SCAFFOLD.md) and `SCAFFOLD.md` files in every package |
| Architecture | [`README.md`](./README.md) "Architecture, in one paragraph" |
| Live test runbook | [`docs/operations/LIVE_TEST_RUNBOOK.md`](./docs/operations/LIVE_TEST_RUNBOOK.md) |
| Threat model + security | [`SECURITY.md`](./SECURITY.md) and [`docs/security/threat-model.md`](./docs/security/threat-model.md) |

## Known gaps (honest registry)

These are tracked, not hidden:

- `keeper-manifest run` cannot mint truly scoped KSM credentials yet -
  the public KSM scoped-client API is not available. The broker
  fails closed by default; explicit passthrough opt-in is documented.
- `jit-access.v1.rotation_on_release` apply emits a `CONFLICT` row
  outside `KEEPER_MANIFEST_PREVIEW=1` because the Commander runtime
  hook for rotation-on-release confirmation is pending.
- Audit-policy enforcement rows (`keeper-policy.v1`) are schema-only;
  Commander has no verb to set the policy server-side.
- Live tenant evidence files under `docs/live-proof/` are pending
  population; the corresponding tests are `pytest.mark.skip`'d.

## Conventions for new agent contributions

1. Run all four quality gates before opening a PR.
2. Add at least one regression test for any behaviour change.
3. Touch `CHANGELOG.md` for any user-visible change.
4. Update the relevant `SCAFFOLD.md` when adding/removing files in a
   package.
5. Never commit secrets; use `KsmLoginHelper` for live testing.
