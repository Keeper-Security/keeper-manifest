# Documentation Review - keeper-manifest v0.1.0

Review date: 2026-05-16

Scope checked:

- Key docs: `README.md`, `docs/capabilities/CAPABILITY_STATUS.md`, `docs/capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md`, `docs/capabilities/TOUR.md`, `.internal/LLM_SCAFFOLD.md`.
- Broader docs: programmatically read 156 Markdown files under `docs/` and flagged stale claim patterns.
- Examples: read and validated 137 `examples/**/*.yaml|yml` files with `python3 -m keeper_manifest.cli.main --provider mock validate <file>`.
- Code facts: checked `keeper_manifest/core/schema.py`, `keeper_manifest/cli/main.py`, `keeper_manifest/providers/commander_cli.py`, `keeper_manifest/providers/_commander_mixins/pam_core.py`, and Commander mixin apply methods.

Verification snapshot:

```text
PyPI: python3 -m pip index versions keeper-manifest -> ERROR: No matching distribution found for keeper-manifest
schema.py line count: 559
main.py line count: 2960
commander_cli.py line count: 2032
pytest collect: 3765 tests collected
examples validate: 106 pass / 31 fail
registry families: 52
registry families with packaged schema files present: 26
matrix rows: 51
matrix missing registry family: keeper-manifest-spec.v1
CommanderCliProvider mixins: _TransportMixin, _PamCoreMixin, _VaultMixin, _SharingMixin, _KsmMixin, _MspMixin, _MspTargetAdminBootstrapMixin, _EnterpriseMixin, _RotationMixin, _WorkflowEpmMixin, _KeeperDriveMixin, Provider
```

## Section 1: FACTUAL INACCURACIES

### DOC-001

- File path: `README.md`, `docs/start/INSTALLATION.md`, `docs/start/QUICK_START.md`, `docs/index.md`, `docs/about/PITCH.md`, `.internal/LLM_SCAFFOLD.md`
- Issue type: Inaccuracy
- Current text: `pip install keeper-manifest`
- Correct text / suggested fix: As of 2026-05-16, `keeper-manifest` is not published on PyPI. `python3 -m pip index versions keeper-manifest` returns no matching distribution, and PyPI search does not show the project. Replace public install copy with:

```bash
pip install "git+https://github.com/Keeper-Security/keeper-manifest.git@<tag-or-sha>"
# contributor install
pip install -e ".[dev]"
```

After PyPI publish, restore `pip install keeper-manifest` and state the published version.

### DOC-002

- File path: `README.md:40-41`, `docs/start/QUICK_START.md:40,50,60,70,73,77`, `docs/index.md:76-78`, `docs/reference/EXAMPLES.md:18-20`, many family docs
- Issue type: Inaccuracy
- Current text: `keeper-manifest validate pam-minimal.yaml --provider mock`
- Correct text / suggested fix: `validate` does not accept local `--provider`; the user-requested command fails with `Error: No such option: --provider`. Use global option placement:

```bash
keeper-manifest --provider mock validate pam-minimal.yaml
keeper-manifest --provider mock plan pam-minimal.yaml --json
keeper-manifest --provider mock apply pam-minimal.yaml --auto-approve
```

`plan` and `apply` currently also expose a local `--provider`, but docs should standardize on the global form so every verb is copy-paste safe.

### DOC-003

- File path: `docs/start/QUICK_START.md:18-30`, `docs/index.md:61-71`
- Issue type: Inaccuracy
- Current text:

```yaml
schema: pam-environment.v1
name: acme-quickstart
resources:
  - uid_ref: gw.lab
    resource_type: pamGateway
    title: Quickstart Gateway
  - uid_ref: cfg.lab
    resource_type: pamConfiguration
    title: Quickstart Config
    gateway_uid_ref: gw.lab
```

- Correct text / suggested fix: This snippet fails schema validation because `version` is missing and the PAM schema uses top-level `gateways`, `pam_configurations`, and `resources` with `type`/`pam_configuration_uid_ref`. Replace with a validated minimal manifest:

```yaml
schema: pam-environment.v1
version: "1"
name: acme-quickstart
gateways:
  - uid_ref: gw.lab
    name: Quickstart Gateway
    mode: reference_existing
pam_configurations:
  - uid_ref: cfg.lab
    title: Quickstart Config
    gateway_uid_ref: gw.lab
resources:
  - uid_ref: res.lab
    type: pamMachine
    title: quickstart-host
    pam_configuration_uid_ref: cfg.lab
    host: 10.0.0.10
```

### DOC-004

- File path: `README.md:158`, `docs/capabilities/CAPABILITY_STATUS.md:105`, `docs/capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md:3,155`, `docs/index.md:121`, `docs/architecture/intent-vs-reality.md:7`, `.internal/LLM_SCAFFOLD.md:52,176,221`
- Issue type: Inaccuracy
- Current text: "51 registered families"
- Correct text / suggested fix: Code reports 52 registry keys in `SCHEMA_RESOURCE_BY_FAMILY`. The matrix has 51 rows and omits `keeper-manifest-spec.v1`. More seriously, only 26 registry entries resolve to existing packaged schema files. Pick one definition and publish it:

```text
Registry keys: 52
Packaged runnable schemas: 26
Matrix rows: 51, missing keeper-manifest-spec.v1
```

If the intended customer-facing number is "supported packaged manifest families", do not use raw registry count.

### DOC-005

- File path: `docs/capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md:156-160`, `.internal/LLM_SCAFFOLD.md:241`
- Issue type: Inaccuracy
- Current text: "Partial ... 8" and `.internal/LLM_SCAFFOLD.md` says "Partial ... 7 families"
- Correct text / suggested fix: Parsed matrix rows show:

```text
apply(commander)=yes: 13
partial: 6
rest-only: 5
cli-shim: 2
planned: 25
total matrix rows: 51
```

The summary line says 8, lists 7, while the table contains 6. Recompute the summary from the table or generate this file from code.

### DOC-006

- File path: `docs/capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md`
- Issue type: Inaccuracy
- Current text: Many rows show `validate yes` for families whose schema resource path does not exist.
- Correct text / suggested fix: `validate_manifest()` fails before model load for 26 registry families because the schema file is missing. Examples failing with "packaged schema not found" include `agent-memory-policy.v1`, `agentic-skill-policy.v1`, `ai-act-profile.v1`, `ai-agent.v1`, `cloud-jit.v1`, `cmmc-profile.v1`, `compliance-bundle.v1`, `cspm-remediation.v1`, `db-access-policy.v1`, `dora-profile.v1`, `gateway-ha.v1`, `keeper-epm.v1`, `keeper-integrations-events.v1`, `keeper-integrations-identity.v1`, `keeper-siem.v1`, `keeper-tunnel.v1`, `pqc-policy.v1`, `secret-scanner-bridge.v1`, `slack-approval-gate.v1`, and `spiffe-binding.v1`.

Either add the missing schema files or mark `validate` as `no/missing-schema` until they exist.

### DOC-007

- File path: `examples/`
- Issue type: Inaccuracy
- Current text: Examples are presented as runnable examples.
- Correct text / suggested fix: Bulk validation produced 106 pass / 31 fail. The failures fall into two groups:

```text
Non-manifest YAML: examples/05-mcp-server-local-dev/fixtures/mcp-manifest.yml and examples/msp-demo/compose/*.yml
Missing packaged schema: 27+ manifest examples, including agent_kit, AI policy, compliance, CSPM, DB access, DORA, gateway HA, integrations, SIEM, ITSM, pipeline env, PQC, Slack gate, SPIFFE, trust chain, tunnel
```

Add an examples validation allowlist and an explicit excluded-non-manifest list. Do not let customer examples fail with "report a packaging bug."

### DOC-008

- File path: `docs/capabilities/CAPABILITY_STATUS.md:54`
- Issue type: Misleading
- Current text: "Enforcement rows write correctly; Commander API does not yet return them in plan readback (downstream only, not a drift risk)."
- Correct text / suggested fix: The matrix says the same gap causes perpetual UPDATE until Commander exposes enforcement readback. Replace with:

```text
Enforcement rows write through Commander, but current readback does not expose them. Re-plan can keep reporting UPDATE for enforcement fields. Use --plan-ignore-fields enforcements or treat the row as an acknowledged readback gap until Commander exposes enforcement payloads.
```

### DOC-009

- File path: `docs/capabilities/CAPABILITY_STATUS.md:36`
- Issue type: Misleading
- Current text: "All slices here work with `--provider commander` and re-plan clean on re-apply."
- Correct text / suggested fix: This overclaims. Supported bullets include known readback gaps: enterprise enforcements, rotation/JIT live readback, and possibly write-only PAM fields. Split support into three axes:

```text
apply wired
live apply proven
clean re-plan proven
```

Only call a slice "re-plan clean" when clean readback is actually proven for that slice.

### DOC-010

- File path: `docs/capabilities/CAPABILITY_STATUS.md:72`, `docs/capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md:44,169`
- Issue type: Misleading
- Current text: `CAPABILITY_STATUS` says "PAM connection profiles ... Apply live-proven in lab"; matrix priority list says "Not yet live-proven."
- Correct text / suggested fix: Decide one truth. Code has `apply_connection_profile_m_plan()` wired through `PAMConnectionEditCommand` and DELETE returns noop. If live proof exists, move it out of "pending proof" language and keep the readback caveat. If not, remove "Apply live-proven in lab."

### DOC-011

- File path: `docs/families/ENTERPRISE_WRITE_DESIGN.md:4,50`, `docs/families/TEAMS_ROLES_WRITE_DESIGN.md:4,42-44`, `docs/capabilities/CAPABILITY_STATUS.md:54`
- Issue type: Outdated
- Current text: Family docs say enterprise UPDATE / role-attach are not yet live-proven and teams/roles mutation remains preview-class; status says CREATE and UPDATE are live-proven.
- Correct text / suggested fix: Reconcile public enterprise support. Suggested split:

```text
keeper-enterprise.v1 supported: node create, user create, role attach, selected role fields proven.
Known caveat: enforcement readback can produce repeat UPDATE rows.
Team mutation/readback: state explicitly as supported, preview, or not supported in a separate row.
```

### DOC-012

- File path: `docs/families/EPM_POLICY.md:4,16,39,43,55`
- Issue type: Outdated
- Current text: "upstream-gap for Commander plan/apply", "`apply(commander)` warning", "CLI guards intentionally stop apply"
- Correct text / suggested fix: Current code has `compute_epm_policy_diff` and `apply_epm_policy_plan()` wired through `PedmPolicyAddCommand`, `PedmPolicyEditCommand`, and `PedmPolicyDeleteCommand`. `CAPABILITY_STATUS.md` classifies `epm-policy.v1` as Preview, not Not planned. Replace with:

```text
epm-policy.v1 is preview: schema, plan, mock apply, and Commander apply wiring exist. Live proof requires a PEDM-enabled tenant with enterprise admin. keeper-epm.v1 remains guarded.
```

### DOC-013

- File path: `docs/families/DB_ACCESS_POLICY.md:4,41`, `docs/integrations/CLOUD_JIT_FEDERATION.md`, `docs/integrations/ITSM_APPROVAL_GATE.md`, `docs/integrations/SECRET_SCANNER_BRIDGE.md`, `docs/integrations/SLACK_APPROVAL_GATE.md`, `docs/integrations/AI_INTEGRATION.md`
- Issue type: Outdated
- Current text: Several docs refer to matrix token `warning` for `apply(commander)`.
- Correct text / suggested fix: The current matrix legend uses `planned`, `partial`, `rest-only`, and `cli-shim`; it does not use `warning`. Update affected docs to the current taxonomy. For `db-access-policy.v1`, validation currently fails because the schema file is missing, so the honest status is `missing-schema` or `planned`, not `validate yes`.

### DOC-014

- File path: `.internal/LLM_SCAFFOLD.md:18-23,31,52,86,169-176,221,241`
- Issue type: Outdated
- Current text: default provider is mock; `main.py` is ~5300 lines; schema registry is 51; main suite is 3638+ tests; schema.py is ~800 lines; partial families are 7.
- Correct text / suggested fix:

```text
CLI default provider: commander
keeper_manifest/cli/main.py: 2960 lines
keeper_manifest/core/schema.py: 559 lines
pytest --collect-only -q tests/: 3765 tests collected
registry families: 52
matrix partial rows: 6
```

Make this section generated or remove volatile counts.

### DOC-015

- File path: `.internal/LLM_SCAFFOLD.md:130-132`
- Issue type: Inaccuracy
- Current text: "`_load_plan_context()` ... inspects the `kind:` + `apiVersion:` fields to detect the family."
- Correct text / suggested fix: `resolve_manifest_family()` detects `schema: <family>.v1`, with legacy PAM fallback `version: "1"` plus `name`. Replace `kind/apiVersion` language.

### DOC-016

- File path: `README.md:94`
- Issue type: Inaccuracy
- Current text: "The CLI exposes 38 discrete commands"
- Correct text / suggested fix: Current Click registry has 30 top-level commands and 54 registered command nodes if nested subcommands are counted. Use:

```text
The CLI exposes 30 top-level commands, with nested groups for report, migrate, ksm-ref, audit, and mcp.
```

Or remove the count.

### DOC-017

- File path: `AGENTS.md:127-129`, `docs/integrations/*`, `.internal/LLM_SCAFFOLD.md:18`
- Issue type: Inaccuracy
- Current text: "Select via `--provider {mock,commander,service}` or env var `KEEPER_MANIFEST_PROVIDER`"; many integration docs use `KEEPER_MANIFEST_PROVIDER=mock`.
- Correct text / suggested fix: The root Click option does not declare `envvar="KEEPER_MANIFEST_PROVIDER"` and help remains `[default: commander]` even when that env var is set. Either implement the env var or remove it from docs. Until implemented, use `keeper-manifest --provider mock ...`.

### DOC-018

- File path: `docs/capabilities/TOUR.md`
- Issue type: Misleading
- Current text: YAML snippets are presented as runnable-looking examples but omit required `schema` and often use informal top-level keys, for example `msp:`, `msp_target_admin_bootstrap:`, `keeper_vault:`, and `vault_shares:`.
- Correct text / suggested fix: Either label snippets as fragments or replace them with schema-valid minimal examples from `examples/`. Add one line before snippets:

```text
Fragments below show intent only; copy runnable manifests from the linked examples.
```

Better: use full manifests that pass `keeper-manifest --provider mock validate`.

### DOC-019

- File path: `docs/capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md:142`
- Issue type: Inaccuracy
- Current text: "`cli-shim` ... `apply(mock)` is also impure (external CLI passthrough)."
- Correct text / suggested fix: Rows for `keeper-k8s-eso.v1` and `keeper-terraform.v1` state `apply(mock)` is pure in-memory and does not call `kubectl` or `terraform`. Align the legend:

```text
cli-shim: live/non-mock delivery delegates to an external CLI; apply(mock) is in-memory when the row says so.
```

### DOC-020

- File path: `docs/index.md:121`
- Issue type: Outdated
- Current text: "51 registered family identifiers ... Eight are live-proven..."
- Correct text / suggested fix: Replace with current reconciled counts after DOC-004 is resolved. If using matrix support categories today:

```text
52 registry keys; 51 matrix rows; 13 matrix rows marked apply(commander)=yes; 26 registry keys have packaged schema files present.
```

Do not publish "eight live-proven" beside docs claiming 13 fully supported families.

### DOC-021

- File path: `docs/architecture/intent-vs-reality.md:7,23,30`
- Issue type: Outdated
- Current text: "51 registered manifest families (50 active)" and links such as `docs/KEEPER_MANIFEST_CAPABILITY_MATRIX.md`.
- Correct text / suggested fix: Count is stale; links are wrong because the matrix lives under `docs/capabilities/`. Replace with the same reconciled count language as DOC-004 and fix links:

```markdown
[`docs/capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md`](../capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md)
```

### DOC-022

- File path: `docs/start/LOGIN.md:20`, `.internal/LLM_SCAFFOLD.md:199`, `README.md`
- Issue type: Missing
- Current text: `KEEPER_CONFIG` appears as "path to a Commander config JSON to warm" or "needs KEEPER_CONFIG".
- Correct text / suggested fix: Document the hierarchy clearly:

```text
Live Commander provider can authenticate via EnvLoginHelper (`KEEPER_EMAIL`, `KEEPER_PASSWORD`, `KEEPER_TOTP_SECRET`), KSM helper (`--ksm-creds-record-uid` or helper env vars), or an existing Commander config path (`KEEPER_CONFIG`). `KEEPER_CONFIG` is optional for EnvLoginHelper but useful for persistent-login/device-token reuse.
```

### DOC-023

- File path: `README.md:36-42`, `docs/start/QUICK_START.md`
- Issue type: Missing
- Current text: Quickstart assumes example files are installed after `pip install`.
- Correct text / suggested fix: If installing from PyPI/wheel, example files may not be present in the user's current directory. Use a git clone path or package-data example command:

```bash
git clone https://github.com/Keeper-Security/keeper-manifest.git
cd keeper-manifest
pip install -e ".[dev]"
keeper-manifest --provider mock validate examples/use-cases/pam-administrator/acme-pam-baseline.yaml
```

After PyPI publish, add `keeper-manifest examples copy` or document where package examples are installed.

### DOC-024

- File path: `docs/capabilities/CAPABILITY_STATUS.md`, `docs/capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md`
- Issue type: Missing
- Current text: Difference between "wired" and "live-proven" is only partly defined.
- Correct text / suggested fix: Add a status contract table:

| Term | Required proof | Customer promise |
|---|---|---|
| schema-present | packaged JSON Schema resolves | validation can run |
| wired | code path and unit tests exist | dry-run/mock or guarded live attempt |
| live-proven | transcript/evidence against tenant exists | command executed successfully once |
| clean-replan | post-apply plan returns no actionable drift | idempotent convergence claim |

This prevents "wired" from reading like "production safe."

## Section 2: LUREY STYLE IMPROVEMENTS

### README.md

- What to cut: Cut the first two explanatory sections by about 30%. The "Why this exists" history is useful but too long before the first working command. Move Terraform comparison detail lower.
- Hedging to replace: Replace "with conservative gates so surprises are rare" with "Every change is previewed before apply; destructive changes require explicit flags."
- Summary tables missing: Add a "Start here" table with `Install source`, `Offline command`, `Live command`, `Auth needed`, `Expected exit`.
- Command fix: Make quickstart copy-paste runnable from a clone. State `--provider` global placement once and use it everywhere.
- Peer-CTO tone: Lead with "Keeper Manifest gives Keeper operators a reviewable desired-state loop" and then show the loop. Avoid debating whether it is or is not Terraform in paragraph three.

### docs/capabilities/CAPABILITY_STATUS.md

- What to cut: Cut long capability bullets by 30% and push field-level caveats to family docs.
- Hedging to replace: Replace "awaiting live-tenant proof or Commander verb completion" with exact blockers per row: `missing readback`, `missing delete verb`, `missing schema`, `no Commander writer`, `not live-proven`.
- Summary tables missing: Add a support contract table with columns `family`, `status`, `apply wired`, `live proof`, `clean re-plan`, `known drift`, `next action`.
- Devil's advocate fix: Do not group reports, MCP tools, locks, and credential tiers in the same status taxonomy as manifest families. Put them under "Cross-cutting features."
- Clarity fix: Split "Supported" into "Supported with clean convergence" and "Supported apply with readback caveat."

### docs/capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md

- What to cut: Cut long Notes cells by 30-50%. Keep matrix cells concise; move narratives to family pages.
- Hedging to replace: Replace `planned`, `partial`, `rest-only`, `cli-shim` with machine-verifiable tokens and definitions tied to code/evidence.
- Summary tables missing: Add an auto-generated reconciliation block: `registry count`, `schema files present`, `matrix rows`, `missing rows`, `missing schemas`, `apply methods present`.
- Trust fix: Generate counts from `SCHEMA_RESOURCE_BY_FAMILY` and fail CI if table count diverges.
- Reader fix: Add a "Known perpetual drift" table for enterprise enforcements, connection profiles, Keeper Drive, and rotation/JIT readback gaps.

### docs/capabilities/TOUR.md

- What to cut: Cut inline YAML fragments unless they are full runnable manifests. The tour should route readers, not teach partial schema shapes.
- Hedging to replace: Replace "worth your time today" with "Use these surfaces today" and then put Preview/Gaps in a separate lane.
- Summary tables missing: Add a persona-to-family table: `PAM admin`, `MSP admin`, `KSM owner`, `Identity`, `Compliance`, `AI platform`.
- Runnable examples: Every code block should either be a full manifest that validates or be labeled `fragment`.
- Drift warning: Add short callouts wherever "apply works" does not mean "clean re-plan works."

### .internal/LLM_SCAFFOLD.md

- What to cut: Cut volatile line counts, test counts, and historical status notes by 30%. They rot quickly.
- Hedging to replace: Replace "Reflects state at v0.1.0" with "Generated from commit <sha> on <date>" or remove the claim.
- Summary tables missing: Add a generated facts table at the top with the exact commands used to produce counts.
- Accuracy fix: Correct provider default, family detection, registry count, line counts, test count, and partial-family count.
- Agent usability: Keep the mixin class list because it is accurate; make the apply dispatch path point to `providers/_commander_mixins/pam_core.py`, not `commander_cli.py`.

### Examples

- What to cut: Cut or move non-manifest YAML from validation scope, especially Docker Compose and MCP fixture files. Keep examples/ for customer-copyable manifests or explicitly mark fixtures.
- Hedging to replace: Replace "example" with "validated manifest" only after CI validates it.
- Summary tables missing: Add `examples/README.md` table with `file`, `family`, `validates`, `provider`, `expected plan exit`, `status`.
- Coverage gaps: Add runnable minimal examples for every fully supported family and every preview family that has a wired apply method.
- Risk examples missing: Add explicit "readback gap" examples for enterprise enforcements, connection profiles, Keeper Drive, and rotation/JIT so users do not mistake repeat UPDATE rows for a broken tenant.

### docs/start/QUICK_START.md and docs/index.md

- What to cut: Cut the invented minimal YAML and use a real validated example, or keep only one canonical minimal manifest shared by both docs.
- Hedging to replace: Replace "Exact summaries depend..." with a small expected-output table that states `validate=0`, `plan=2 when creates exist`, `apply mock=0`.
- Summary tables missing: Add `mock vs commander` table with provider placement, credentials, tenant calls, and safe defaults.
- Copy-paste fix: Use `keeper-manifest --provider mock validate ...` everywhere.
- Install fix: Make git clone/editable install the default until PyPI is published.

### Other docs under docs/

- What to cut: Cut repeated support classifications at the top of family docs. Link to one canonical status row instead.
- Hedging to replace: Replace stale tokens like `warning` with current matrix taxonomy, or better, include a generated status badge.
- Summary tables missing: Add a "Source of truth" table in docs that says `Capability Status` is customer promise, `Matrix` is technical surface, `Commander Coverage` is upstream verb inventory.
- Consistency fix: Replace `KEEPER_MANIFEST_PROVIDER=mock` examples unless the env var is implemented.
- Link fix: Sweep old links such as `docs/KEEPER_MANIFEST_CAPABILITY_MATRIX.md` and `docs/CAPABILITY_STATUS.md`; current files live under `docs/capabilities/`.

## Appendix: Missing Schema Families

These registry keys currently fail because `SCHEMA_RESOURCE_BY_FAMILY` points at a non-existent packaged schema path:

```text
agent-memory-policy.v1
agentic-skill-policy.v1
ai-act-profile.v1
ai-agent-trust-chain.v1
ai-agent.v1
cloud-jit.v1
cmmc-profile.v1
compliance-bundle.v1
continuous-evidence-stream.v1
cspm-remediation.v1
db-access-policy.v1
dora-profile.v1
gateway-ha.v1
itsm-approval-gate.v1
keeper-agent-kit.v1
keeper-ai-policy.v1
keeper-epm.v1
keeper-integrations-events.v1
keeper-integrations-identity.v1
keeper-siem.v1
keeper-tunnel.v1
pipeline-ephemeral-environment.v1
pqc-policy.v1
secret-scanner-bridge.v1
slack-approval-gate.v1
spiffe-binding.v1
```

## Appendix: Example Validation Failures

Bulk result:

```text
137 YAML files found under examples/
106 validate successfully with --provider mock
31 fail validation
```

Non-manifest YAML that should be excluded or relocated:

```text
examples/05-mcp-server-local-dev/fixtures/mcp-manifest.yml
examples/msp-demo/compose/gw-healthcare.yml
examples/msp-demo/compose/gw-ot.yml
examples/msp-demo/compose/gw-saas.yml
```

Customer-facing manifests failing because packaged schemas are missing include:

```text
examples/agent_kit/acme-agent-kit.yaml
examples/ai-coding-agents/acme-memory-policy.yaml
examples/ai-coding-agents/acme-skill-policy.yaml
examples/ai-policy/acme-ai-session-policy.yaml
examples/ai_act/acme-ai-act-profile.yaml
examples/ai_agent/smoke-minimal.yaml
examples/cloud-jit/acme-cloud-jit.yaml
examples/cmmc/acme-defense-cmmc-profile.yaml
examples/compliance/compliance-bundle.yaml
examples/compliance/fedramp-high-bundle.yaml
examples/cspm/acme-cspm-remediation.yaml
examples/db_access/acme-db-access-policy.yaml
examples/dora/acme-bank-dora-profile.yaml
examples/epm/acme-keeper-epm.yaml
examples/evidence-stream/acme-evidence-stream.yaml
examples/gateway-ha/acme-gw-cluster.yaml
examples/integrations/acme-events.yaml
examples/integrations/acme-identity.yaml
examples/integrations/acme-siem.yaml
examples/itsm_gate/acme-itsm-approval.yaml
examples/pipeline-envs/acme-pipeline-envs.yaml
examples/pqc/acme-pqc-policy.yaml
examples/secret_scanner/acme-secret-scanner-bridge.yaml
examples/slack_gate/acme-slack-approval.yaml
examples/spiffe/acme-spiffe-binding.yaml
examples/trust-chain/acme-trust-chain.yaml
examples/tunnel/acme-tunnels.yaml
```
