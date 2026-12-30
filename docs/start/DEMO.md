# Keeper Manifest demo, hands-on walkthrough

> Estimated time: 10 minutes.
> Prerequisites: Python 3.11+, pip.
> Optional live steps: a non-production Keeper enterprise test account.

Shortest path from a clean machine to useful `keeper-manifest plan` output. The first path uses the mock provider and does not need Keeper credentials. Optional live steps require a test tenant you control. Stop if actual output materially differs from the examples.

## 5-minute review path

Use this path when the goal is a quick review rather than a full live apply.

```bash
uv sync --extra dev
keeper-manifest doctor
keeper-manifest --provider mock validate examples/use-cases/pam-administrator/acme-pam-baseline.yaml
keeper-manifest --provider mock plan examples/use-cases/pam-administrator/acme-pam-baseline.yaml --json
keeper-manifest --provider mock apply examples/use-cases/pam-administrator/acme-pam-baseline.yaml --dry-run
```

What this proves:

- The CLI imports, Commander dependency is visible, and the package metadata is readable.
- The first-reader PAM example validates and produces a deterministic plan.
- `apply --dry-run` exercises the same plan envelope without tenant mutation.

Optional reviewer checks:

```bash
python3 -m mkdocs build --strict
uv run pytest -q tests/ -k 'not live'
```

Only operators with a disposable test tenant should run live smoke:

```bash
python3 scripts/smoke/smoke.py --dry-run --profile <test-profile> --log-level INFO
python3 scripts/smoke/smoke.py --profile <test-profile> --log-level INFO
```

The sanitized latest live result is [`LIVE_TEST_RESULTS.md`](../capabilities/LIVE_TEST_RESULTS.md): 7/7 PAM scenarios, create -> verify -> NOOP re-plan -> destroy.

## Prerequisites

- Python 3.11 or newer and `pip`.
- Git.
- Optional: a Keeper enterprise test account for live steps.
- Keeper Commander supported by the dependency window in `pyproject.toml`, installed automatically as a Keeper Manifest dependency.
- Optional: KSM config and SSH tunnel config if your PAM test path needs them.

If `plan` exits **2**, that is normal when changes are present. If `validate` exits **3**, or any command exits **4** or **5**, stop and capture the stderr. Do not retry `apply` blindly.

## Getting access credentials

For live steps, use a non-production Keeper account you control. You need:

- Account email and master password.
- The base32 TOTP secret if 2FA is enabled.
- An existing test node `uid_ref` if you run the enterprise-team example.
- Optional KSM config if your workflow resolves KSM references.

If your organization uses a Commander config file, point Commander/Keeper Manifest at that config instead of exporting password variables.

## 1. Install (2 min)

Install from PyPI (or from source while testing an unreleased branch):

```bash
uv tool install --with-executables-from keepercommander keeper-manifest
# Or: pip install keeper-manifest
# Or: pipx install --include-deps keeper-manifest
```

From a source checkout:

```bash
git clone https://github.com/Keeper-Security/keeper-manifest
cd keeper-manifest
uv sync --extra dev  # from git clone
```

Verify the CLI:

```bash
keeper-manifest doctor
```

Expected output: Python, keepercommander, and keeper-manifest rows all show `ok`.

## 2. Authenticate (1 min)

Interactive workstations can log in once via `keeper shell`:

```text
this-device persistent-login on
mkdir -uf my-first-project
ls -l -f
quit
```

Set `KEEPER_DECLARATIVE_FOLDER` to the 22-character folder UID printed by `ls -l -f` for vault/sharing commands. Keeper Manifest autodiscovers `~/.keeper/config.json`; if `keeper shell` saved `config.json` elsewhere, set `KEEPER_CONFIG` (leading `/` on Linux/macOS, drive letter `C:\` or `D:\` on Windows).

For headless/CI runs, use the Commander-compatible environment credential path:

```bash
export KEEPER_EMAIL='<you@example.com>'
export KEEPER_PASSWORD='<master password>'
export KEEPER_TOTP_SECRET='<base32 TOTP secret, if present>'
keeper-manifest doctor
```

Expected output: `KEEPER_EMAIL` is set; `KEEPER_TOTP_SECRET` is set if the test account requires TOTP.

If authentication fails, check that the TOTP value is the base32 secret from the Keeper record, not a six-digit one-time code. If device approval is requested, ask the tenant administrator for the approved Commander config path.

## 3. Snapshot current tenant state (2 min)

Use read-only reports for a quick sanitized snapshot:

```bash
keeper-manifest report vault-health --sanitize-uids --quiet > tenant-vault-health.json
keeper-manifest report team-report --sanitize-uids --quiet > tenant-team-report.json
keeper-manifest report role-report --sanitize-uids --quiet > tenant-role-report.json
```

Expected output: no terminal output, and three non-empty JSON files. A typical sanitised summary contains counts like:

```json
{"status": "ok", "summary": {"records": 1247, "shared_folders": 204, "teams": 7, "roles": 18}}
```

## 4. Make a declarative change and plan it (3 min)

Use an existing test node `uid_ref` from your tenant. The value follows the `node.123456789` pattern.

```bash
TEST_ROOT_NODE_UID_REF='<test node uid_ref>'
cat > test-team.yaml << EOF
schema: keeper-enterprise.v1
nodes:
  - uid_ref: ${TEST_ROOT_NODE_UID_REF}
    name: Root
teams:
  - uid_ref: team.demo-delete-me
    name: Keeper Manifest Demo Team
    node_uid_ref: keeper-enterprise:nodes:${TEST_ROOT_NODE_UID_REF}
    restrict_edit: false
    restrict_share: false
    restrict_view: false
EOF
```

Validate and plan:

```bash
keeper-manifest --provider commander validate test-team.yaml --online
keeper-manifest --provider commander plan test-team.yaml
```

`plan` performs read-only reconciliation against Commander. Against large tenants or MSP graphs the provider still walks the same Enforcement API quotas as apply; Keeper Manifest batches read traffic where Commander allows aggregation so **live plan latency stays proportional to modeled change surface**, not to naive per-record SDK chatter.

Expected output:

```text
ok: keeper-enterprise.v1

Plan: test-team
Action  Type             uid_ref              Title          Keeper UID  Note
noop    enterprise_node  node.123456789       Root           ...         no drift
create  enterprise_team  team.demo-delete-me  Keeper Manifest Demo Team  -

+1 create, ~0 update, -0 delete, !0 conflict, .1 noop
```

Stop if the plan wants to create a new `enterprise_node`. That means the root node `uid_ref` was copied incorrectly.

## 5. Apply it (30 sec)

Only apply if the plan shows the new team and no conflicts:

```bash
keeper-manifest --provider commander plan --json --out plan.json test-team.yaml
keeper-manifest --provider commander apply --plan plan.json --expected-plan-sha256 <plan_sha256> --auto-approve test-team.yaml
```

`apply` routes mutations through Keeper Manifest's Commander execution layer (not loose shell loops): compatible sharing/removal verbs are **coalesced into a single `keeper --batch-mode` stream**, **paced at ~1.1s boundaries** against the platform's **10 mutations / 10 s** burst budget, with **Managed Company session contexts cached** across consecutive operations targeting the same MC. Large manifests therefore scale on **steady-state throughput** instead of spawning **N** independent subprocess-auth cycles.

Expected output:

```text
Plan: test-team
+1 create, ~0 update, -0 delete, !0 conflict, .1 noop

Apply results
Action  uid_ref              Keeper UID  Details
create  team.demo-delete-me  -           team_name=Keeper Manifest Demo Team
```

> **Performance note:** On multi-share or multi-folder applies that stay inside the compatible batch verbs, sustained work after initial authentication commonly sits in **sub-second per-batch in-process** timing on warmed MC context paths - interactive demos should not regress to **multi-second per-row** pacing unless incompatible commands force non-batch fallbacks.

Idempotency check:

```bash
keeper-manifest --provider commander plan test-team.yaml
```

Expected output:

```text
Plan: test-team
+0 create, ~0 update, -0 delete, !0 conflict
```

## 6. Clean up (1 min)

Remove the disposable team through your approved Commander or Admin Console
cleanup process. Do not leave demo users, teams, or roles in a shared test
tenant after the walkthrough.

## 7. Audit trail

For Keeper audit/report visibility after the apply:

```bash
keeper-manifest report security-audit-report --sanitize-uids --quiet > security-audit-after.json
```

Expected output: no terminal output and a non-empty JSON report.

For migration run-directories, Keeper Manifest also explains the signed audit chain:

```bash
keeper-manifest audit explain <run-dir>/audit.log --summary
```

Expected output: `Audit chain: ok` plus event count and first/last event IDs.

## Useful shipped commands (the current release line)

These are current public surfaces. Preview features are labelled and may require optional sibling packages.

### Install the secret-scanning pre-commit hook

```bash
keeper-manifest pre-commit install
```

### Reports and evidence

```bash
keeper-manifest report password-report --sanitize-uids --quiet
keeper-manifest report security-audit-report --sanitize-uids --quiet
keeper-manifest bundle compliance-bundle.yaml --output-dir evidence/
```

### Audit and drift

```bash
keeper-manifest audit explain ./run-dir/audit.log
KEEPER_MANIFEST_PREVIEW=drift-watch keeper-manifest drift-watch manifests/*.yaml --dry-run --once
```

(`drift-watch` runs live without a `--provider` flag; `--once` runs one evaluation pass and exits cleanly instead of looping every 300s.)

## 8. MSP path (optional)

If you are looking at MSP topology, the manifest family is `msp-environment.v1`. The CLI selects MSP by schema:

```bash
keeper-manifest --provider commander validate msp-demo.yaml --online
keeper-manifest --provider commander plan msp-demo.yaml --json
```

Expected output includes managed-company create/update/delete rows and exits **2** when changes are present.

## 9. Boundaries and next surfaces

- PyPI publication is the GA release step. If install fails with "No matching distribution found", use the GitHub fallback above.
- Authentication uses Commander-compatible environment variables or config files in the current release line.
- Enterprise team cleanup/idempotency depends on Commander returning stable team identifiers. If the re-plan is not clean, stop and clean up through your approved admin process.
- PAM surfaces with preview-gated or Commander-only paths remain plan-only until Capability Status marks their live path green.

## 10. Where to go deeper

- [`KEEPER_MANIFEST_CAPABILITY_MATRIX.md`](../capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md), coverage matrix.
- [`COMMANDER.md`](../capabilities/COMMANDER.md), Commander support and gaps.
