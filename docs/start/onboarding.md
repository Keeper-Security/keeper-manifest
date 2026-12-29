# Onboarding for Keeper Engineers

## Audience

Two readers, same doc: (1) a platform engineer evaluating Keeper Manifest for their team, and (2) a Keeper engineer contributing upstream. Where the paths diverge, callouts say which audience the next paragraph is for.

Repo: `keeper-manifest` / package `keeper-manifest` / import package `keeper_manifest`.

## 30-second Pitch

Keeper Manifest is a Terraform-like declarative engine for Keeper tenant state. Operators
write YAML or JSON manifests, run `keeper-manifest validate`, inspect `keeper-manifest plan`, and then
run `keeper-manifest apply` when the plan is acceptable. The same engine also adopts
existing resources, adopts legacy migration run-dirs, generates reports, and
offers agent-friendly JSON contracts. Safety is centered on ownership markers:
Keeper Manifest only mutates records it proves it owns, and it treats ambiguous or
externally owned state as a conflict.

## Fast Setup

Contributor install is standard Python editable mode:

```bash
cd /path/to/keeper-manifest
python3 -m venv .venv
source .venv/bin/activate
uv sync --extra dev
keeper-manifest doctor
keeper-manifest validate examples/pam-environment/minimal.yaml
```

Live Keeper access is optional and must follow [`testing.md`](../operations/testing.md).

## Repo Layout

Core product files:

```text
keeper_manifest/
  cli/                       Click commands and command-specific adapters
  core/                      Manifest models, schema, graph, diff, planner
  providers/                 Mock, Commander CLI, Commander service providers
  mcp/                       Trusted Keeper Manifest MCP tools inside this repo
  integrations/              Bridges for CSPM, secret scanners, k8s, etc.
  extras/                    Pattern helpers and optional utilities
keeper_manifest/              Main package import root
tests/                       Quality checks and fixtures
docs/                        Product docs, designs, runbooks, release docs
examples/                    Copy-paste manifests
```

Important root files:

```text
CONTRIBUTING.md              Contributor workflow
README.md                    Human overview and CLI command table
CHANGELOG.md                 Release notes
pyproject.toml               Package metadata, dependencies, test config
docs/operations/RELEASING.md            GitHub-only release process
docs/capabilities/COMMANDER.md            Commander version and command surface notes
docs/reference/VALIDATION_STAGES.md    Validation stages and exit-code behavior
docs/glossary.md             Naming conventions and shared terms
```

Related repo:

```text
github.com/Keeper-Security/keeper-manifest-mcp-server    Untrusted / read-only MCP wrappers around Keeper Manifest
```

## Architecture

The core loop is:

```text
manifest -> load -> validate -> graph -> diff -> plan -> apply
```

Main stages:

1. `keeper_manifest.core.manifest` parses YAML/JSON and dispatches to typed models.
2. `keeper_manifest.core.schema` validates packaged JSON Schemas.
3. `keeper_manifest.core.graph` builds dependency order for PAM resources.
4. `keeper_manifest.core.diff` and family-specific diff modules classify change rows.
5. `keeper_manifest.core.planner.Plan` orders changes for safe execution.
6. A provider applies or simulates the plan.

The plan object is the key contract between core and providers. Providers do
not parse manifests directly; they consume typed change rows and return
operator-facing results.

## Providers

Provider role: make desired state comparable to live state, then execute
accepted plan rows.

Primary providers:

```text
MockProvider                  Offline in-memory simulation, default for tests
CommanderCliProvider          Production path via Keeper Commander CLI/Python APIs
CommanderServiceProvider      Commander service-mode REST provider
KsmMockProvider               Offline KSM simulation
CommanderLibraryProvider      Library-provider native library provider, gated
```

Commander surfaces matter most:

- The `keepercommander` compatibility range is declared in `pyproject.toml`.
- Many write paths still use Commander command classes or CLI-compatible argv.
- Service mode exists but is not the default production provider.
- Library-provider native library provider is behind `KEEPER_MANIFEST_LIBRARY_PROVIDER_LIVE=1`; do not promote it
  to the default without an explicit operator decision.

## Adapters

Adapters translate external shapes into Keeper Manifest's manifest/diff world.

Important adapters:

```text
keeper-manifest adopt                     Adopts legacy migration run-dir artifacts
keeper-manifest rehearse-report           Legacy migration rehearsal report surface
keeper-manifest report ...                Read-only Commander reports with redaction
keeper-manifest bundle                    Compliance/evidence bundle builder
keeper-manifest discover                  Finds unmanaged PAM resources and emits adoption skeletons
keeper-manifest export                    Commander-shaped PAM JSON to manifest YAML
keeper_manifest mcp serve                 Trusted MCP server for Keeper Manifest-local tools
```

Legacy migration import path:

```text
run-dir/
  audit.log
  inventory.json
  manifest.csv
  manifest.csv.sha256
  SHA256SUMS.txt
  records_export/ or records-export/
```

Current Keeper Manifest consumer protections:

- audit-chain verification via `AuditChainCorrupt`;
- `manifest.csv.sha256` check before CSV parse;
- `SHA256SUMS.txt` file digest check;
- bounded input artifact reads via `KEEPER_MANIFEST_MAX_ARTIFACT_BYTES`;
- central manifest file size guard via `KEEPER_MANIFEST_MAX_MANIFEST_BYTES`;
- source UID path traversal guard;
- `records_export/` preferred, legacy `records-export/` accepted.

Strict signature path:

- design: `docs/security/require-output-signature.md`;
- flag: `--require-output-signature`;
- sidecar: `SHA256SUMS.txt.minisig`;
- public key: `--signature-pubkey FILE` today, with the KSM record flag present
  as a fail-closed contract;
- default off for v1.0/v1.1 compatibility.

## CLI Surface

Core lifecycle:

```bash
keeper-manifest validate manifest.yaml
keeper-manifest plan manifest.yaml --json
keeper-manifest diff manifest.yaml
keeper-manifest apply manifest.yaml --dry-run
keeper-manifest --provider commander plan --json --out plan.json manifest.yaml
keeper-manifest --provider commander apply --plan plan.json --expected-plan-sha256 <plan_sha256> --auto-approve manifest.yaml
```

Adoption and migration:

```bash
keeper-manifest import manifest.yaml --dry-run
keeper-manifest import manifest.yaml --auto-approve
keeper-manifest adopt run-dir/ --dry-run
keeper-manifest adopt run-dir/ --output manifests/adopted.yaml --dry-run
```

Reports and support tools:

```bash
keeper-manifest discover --input project.json -o discovered.yaml
keeper-manifest bundle manifest.yaml -o evidence/
keeper-manifest audit explain run-dir/audit.log --summary
keeper-manifest doctor
keeper-manifest orient
```

Preview/gated tools:

```bash
KEEPER_MANIFEST_PREVIEW=drift-watch keeper-manifest drift-watch manifests/*.yaml
KEEPER_MANIFEST_LIBRARY_PROVIDER_LIVE=1 keeper-manifest --provider commander plan manifest.yaml
```

Exit codes:

```text
0  success or clean plan
1  generic/unexpected error
2  schema invalid for validate, or changes present for plan/diff
3  reference error or graph cycle
4  conflict
5  capability/provider error
```

Do not change exit-code meanings without a documented compatibility decision.

## End-to-End: Synthetic Fixture

The fastest run-dir to Keeper Manifest smoke path is the committed fixture in this repo:

```bash
cd /path/to/keeper-manifest
uv sync --extra dev
keeper-manifest adopt examples/01-verify-existing-rundir/fixtures/demo-run-dir --dry-run --verbose
```

Expected output includes `audit.log: chain verified`, `sha256 ... all entries
verified`, and `dry-run: 3 record(s) would be adopted`.

Then continue with:

- `examples/02-adopt-manifest/` to render and plan a Keeper Manifest manifest;
- `examples/03-rehearse-vs-apply/` to review the dry-run versus mutation boundary.

Expected behavior:

- `demo-verify` checks `SHA256SUMS.txt`;
- `demo-import` runs `keeper-manifest adopt run-dir/ --dry-run`;
- `demo-plan` uses the mock provider and accepts exit `2` because creates are
  expected against an empty mock tenant.

The synthetic fixture is good for contract shape and regression checks. It is
not a substitute for a real anonymised run-dir.

## End-to-End: Live Tenant Path

Read first:

```text
docs/operations/LIVE_TEST_RUNBOOK.md
docs/start/LOGIN.md
docs/capabilities/COMMANDER.md
```

For legacy migration real-fixture handoff:

```bash
keeper-manifest adopt /path/to/run-dir-rehearsal16 --dry-run
keeper-manifest adopt /path/to/run-dir-rehearsal16 --output /tmp/adopted.yaml --dry-run
keeper-manifest plan /tmp/adopted.yaml
```

Path B status depends on upstream publication of the anonymised D1 fixture. Treat Path B as a planning surface until that fixture ships.

## Verification Conventions

Contributor quality gates live in [`../operations/testing.md`](../operations/testing.md). Keep this onboarding path focused on product commands.

Coverage expectations are tracked by the contributor quality gates in [`testing.md`](../operations/testing.md).

Test layout:

```text
tests/test_cli*.py                 CLI behavior and exit-code contracts
tests/test_*schema*.py             Schema and model validation
tests/test_vault*.py               keeper-vault.v1 diff/apply behavior
tests/test_commander*.py           Commander provider and argv/API shims
tests/test_adopt.py                legacy migration run-dir importer
tests/test_cmd_adopt.py            focused importer hardening helpers
tests/fixtures/adopt_rehearsal     synthetic migration fixture
tests/live/                        opt-in live tenant tests
```

Rules of thumb:

- Add tests close to the behavior under change.
- Use `MockProvider` unless the behavior is specifically Commander integration.
- Live tests must remain opt-in and credentials-aware.
- For security regressions, assert both exit code and operator-facing message.
- Do not skip the `assert_no_apply` invariant in untrusted MCP repos.

## Release Process

Keeper Manifest is GitHub-release distributed, not PyPI-distributed.

Release ritual:

1. Bump `version = "X.Y.Z"` in `pyproject.toml`.
2. Update `CHANGELOG.md` with `## [X.Y.Z] - YYYY-MM-DD`.
3. Run the contributor quality gates, package build, and distribution metadata check.
4. Commit release prep on `main`.
5. Create the GitHub release with `gh release create vX.Y.Z --generate-notes`.
6. Watch the release-assets workflow upload `dist/*`.
7. Install from the tag or wheel in a clean venv.

Rollback: tell consumers to pin the previous tag, document the incident, and do
not reuse the bad version number.

## Security Model

Keeper Manifest assumes three trust tiers:

```text
Offline/mock tier        No Keeper credentials; safe for CI and most tests
Trusted operator tier    Has Commander/KSM credentials; follows live runbooks
Untrusted LLM tier       Read/propose only; no apply path
```

Core safety properties:

- Ownership markers identify Keeper Manifest-managed resources.
- Unmanaged or externally managed resources become conflicts, not mutations.
- Mutating commands require explicit apply flow (for live `--auto-approve`, pass `--plan <file> --expected-plan-sha256 <plan_sha256>`).
- Delete behavior requires explicit gates such as `--allow-delete`.
- Secrets are redacted in renderers and report surfaces.
- Legacy migration run-dir consumption verifies integrity before adoption.

Threat docs and nearby references:

```text
docs/security/AI_CODING_AGENT_SECURITY.md
docs/security/AI_AGENT_THREAT_RESEARCH.md
docs/reference/VALIDATION_STAGES.md
docs/families/VAULT_L1_DESIGN.md
docs/security/require-output-signature.md
```

## Known Limitations

Known limits:

- Commander is the production substrate; Keeper Manifest does not bypass Keeper's zero
  knowledge model or server-side authorization.
- `CommanderLibraryProvider` exists but Library-provider live behavior is gated behind
  `KEEPER_MANIFEST_LIBRARY_PROVIDER_LIVE=1`.
- `keeper-manifest rehearse-report` exposes the JUnit-capable contract; D9 R1 drift report logic
  depends on a real D1 run-dir.
- `keeper-vault.v1` online comparison is best-effort where Commander field
  shapes are lossy, duplicated, or non-scalar.
- Schema-valid family surfaces follow provider or preview gates where Capability Status marks them.
- Live tenant tests require credentials and are not part of default CI.
- Strict signed migration output ships as a fail-closed design gate; use explicit signature verification for signed run-dir evidence.

Environment gates to know:

```text
KEEPER_MANIFEST_PREVIEW
KEEPER_MANIFEST_LIBRARY_PROVIDER_LIVE
KEEPER_CONFIG
KEEPER_MANIFEST_MAX_ARTIFACT_BYTES
KEEPER_MANIFEST_MAX_MANIFEST_BYTES
KEEPER_MANIFEST_REQUIRE_OUTPUT_SIGNATURE
KEEPER_MANIFEST_OUTPUT_CONTRACT_MINISIGN_PUBKEY
```

## Links

Start here:

```text
AGENTS.md
README.md
docs/start/QUICK_START.md
docs/start/snapshot-existing-tenant.md
docs/use-cases/README.md
docs/reference/EXAMPLES.md
docs/capabilities/COMMANDER.md
docs/operations/RELEASING.md
docs/security/require-output-signature.md
```

Cross-repo:

```text
github.com/Keeper-Security/keeper-manifest-mcp-server/README.md   Untrusted MCP wrappers
```

When in doubt, run the offline loop first:

```bash
keeper-manifest validate examples/pam-environment/minimal.yaml
keeper-manifest plan examples/pam-environment/minimal.yaml
```

## See also

- [Quick start](QUICK_START.md) for the shortest CLI path.
- [Customer use cases by persona](../use-cases/README.md) for Keeper-operator narratives grounded in Capability Status honesty.
- [Migration from raw migration tool](../integrations/migration-from-raw-migrate.md) for run-dir intake.
- [Routine verification runbook](../operations/runbooks/01-routine-verification.md) for repeatable operator checks.
