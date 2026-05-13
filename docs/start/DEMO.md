# Keeper Manifest demo, hands-on walkthrough for Keeper engineers

This document explains a Keeper Manifest capability, workflow, or maintenance boundary for first-time readers.
> Estimated time: 10 minutes.
> Prerequisites: Python 3.11+, pip, a Keeper enterprise account.
> Lab credentials: see the secure note shared with you via Keeper Vault.

Shortest path from a clean machine to useful `keeper-manifest plan` output against the demo Keeper tenant. Stop if actual output materially differs from the examples.

## Prerequisites

- Python 3.11 or newer and `pip`.
- Git.
- A Keeper enterprise demo account from the secure note.
- Keeper Commander 18.x, installed automatically as a Keeper Manifest dependency.
- Optional: lab `ksm-config.json` and Rocky SSH tunnel config for the PAM path.

If `plan` exits **2**, that is normal when changes are present. If `validate` exits **3**, or any command exits **4** or **5**, stop and capture the stderr. Do not retry `apply` blindly.

## Getting access credentials

The demo lab account is shared into your Keeper Vault as a record called "Keeper Manifest Demo Access". It contains:

- A demo Keeper enterprise account (email and master password).
- The TOTP secret if 2FA is enabled.
- The lab root node `uid_ref` for the team demo.
- The lab `ksm-config.json` for reading lab secrets programmatically (optional).
- The Rocky SSH tunnel config (optional, for the PAM demo path).

To retrieve it: open Keeper Vault web, go to **Shared With Me**, and find "Keeper Manifest Demo Access".

If you prefer a Commander config, a `commander.json` pre-authenticated for the demo MC can be exported on request.

## 1. Install (2 min)

Keeper Manifest is not yet published on PyPI. Install from source until v0.1.0 release:

```bash
git clone https://github.com/Keeper-Security/keeper-manifest
cd keeper-manifest
python3 -m pip install -e ".[dev]"  # from git clone
```

Expected output: `Successfully installed keeper-manifest-0.1.x`

Verify the CLI:

```bash
keeper-manifest doctor
```

Expected output: Python, keepercommander, and keeper-manifest rows all show `ok`.

## 2. Authenticate (1 min)

The intended polished auth command is:

```bash
keeper-manifest auth --account <your-email>
```

Expected demo-wrapper output: authenticated account plus vault sync count, for example `Vault synced. 1,247 records visible.`

The current public beta uses the Commander-compatible credential path instead:

```bash
export KEEPER_EMAIL='<email from Keeper Manifest Demo Access>'
export KEEPER_PASSWORD='<master password from Keeper Manifest Demo Access>'
export KEEPER_TOTP_SECRET='<base32 TOTP secret, if present>'
keeper-manifest doctor
```

Expected output: `KEEPER_EMAIL` is set; `KEEPER_TOTP_SECRET` is set if the demo account requires TOTP.

If authentication fails, check that the TOTP value is the base32 secret from the Keeper record, not a six-digit one-time code. If device approval is requested, request a pre-authenticated `commander.json` from the lab maintainer.

## 3. Snapshot current tenant state (2 min)

The intended one-command snapshot is:

```bash
keeper-manifest state snapshot --out tenant-snapshot.yaml
```

Expected demo-wrapper output: `Snapshot complete`, tenant-scale counts, and `Written to tenant-snapshot.yaml`.

Current public beta equivalent:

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

Use the lab root node `uid_ref` from "Keeper Manifest Demo Access". The value usually looks like `node.123456789`.

```bash
LAB_ROOT_NODE_UID_REF='<lab root node uid_ref from Keeper Manifest Demo Access>'
cat > test-team.yaml << EOF
schema: keeper-enterprise.v1
nodes:
  - uid_ref: ${LAB_ROOT_NODE_UID_REF}
    name: Root
teams:
  - uid_ref: team.demo-delete-me
    name: Keeper Manifest Demo Team
    node_uid_ref: keeper-enterprise:nodes:${LAB_ROOT_NODE_UID_REF}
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
keeper-manifest --provider commander apply test-team.yaml --auto-approve
```

Expected output:

```text
Plan: test-team
+1 create, ~0 update, -0 delete, !0 conflict, .1 noop

Apply results
Action  uid_ref              Keeper UID  Details
create  team.demo-delete-me  -           team_name=Keeper Manifest Demo Team
```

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

If the demo wrapper exposes the destroy UX:

```bash
keeper-manifest plan --destroy test-team.yaml
keeper-manifest apply --destroy test-team.yaml --auto-approve
```

Current public beta cleanup is safer through Commander because enterprise team ownership markers are still being hardened:

```bash
keeper-manifest run enterprise-team --delete "Keeper Manifest Demo Team" --force
```

Expected output: `Deleted team: Keeper Manifest Demo Team`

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

## 8. MSP path (optional)

If you are looking at MSP topology, the manifest family is `msp-environment.v1`. The proposed shortcut is `keeper-manifest plan --msp`. The current CLI selects MSP by schema:

```bash
keeper-manifest --provider commander validate msp-demo.yaml --online
keeper-manifest --provider commander plan msp-demo.yaml --json
```

Expected output includes managed-company create/update/delete rows and exits **2** when changes are present.

## 9. What breaks, and known gaps

- PyPI may not be live yet. If install fails with "No matching distribution found", use the GitHub fallback above.
- `keeper-manifest auth` and `keeper-manifest state snapshot` are the polished demo UX. The current public beta uses Commander environment variables and report commands.
- Enterprise team cleanup/idempotency depends on Commander returning stable team identifiers. If the re-plan is not clean, use the Commander cleanup command above.
- Some PAM surfaces still require Commander today. Gateway creation, some rotation settings, and preview-gated families should be treated as plan-only unless the lab maintainer confirms the live path is green.

## 10. Where to go deeper

- [`KEEPER_MANIFEST_CAPABILITY_MATRIX.md`](../capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md), coverage matrix.
- [`COMMANDER.md`](../capabilities/COMMANDER.md), Commander support and gaps.
