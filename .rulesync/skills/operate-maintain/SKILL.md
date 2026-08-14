---
name: operate-maintain
description: >-
  Operate a keeper-manifest deployment day-to-day and keep the capability
  surface honest: diagnose provider/auth issues, run drift-watch and audit
  replay, and check the capability-tier of a manifest family before touching
  it. Use for anything that isn't a code change - running the CLI against a
  tenant, triaging exit codes, or checking what's actually supported.
targets: ["*"]
---

# Operating and maintaining keeper-manifest

`keeper-manifest` is a lifecycle tool: `validate -> plan -> apply`, with
`diff`, `import`, `export`/`discover` as side paths. Full command index and
exit-code table live in [`AGENTS.md`](../../../AGENTS.md) (generated from
[`.rulesync/rules/overview.md`](../../rules/overview.md) - edit that source,
not the generated file).

## Diagnosing an environment

```bash
keeper-manifest doctor       # Python / keepercommander / package versions, non-secret env hints
keeper-manifest shim-info    # shim library / Commander pin / build metadata
```

Run these first whenever a command misbehaves in an unfamiliar environment
before assuming a code bug.

## Provider modes

| Mode | What it does |
|---|---|
| `mock` (default) | In-memory simulated tenant, no network. |
| `commander` | Wraps `keepercommander` for real tenant mutation. |
| `service` | HTTP client to a running Commander Service Mode daemon (single api-key, PAM-focused, no new write/readback capability). |

Select with `--provider {mock,commander,service}` or
`KEEPER_MANIFEST_PROVIDER`. Service mode is **not** a multi-tenant MSP
control plane - it authenticates one api-key against one Commander session.

## Authentication

Prefer `KsmLoginHelper` (`KEEPER_MANIFEST_KSM_CREDS_RECORD_UID`,
`KEEPER_MANIFEST_KSM_CONFIG`) for headless CI/agent contexts over
`EnvLoginHelper`. Never pass raw credentials on the command line - the agent
broker redacts sensitive argv values after `--password`/`--token`/`--bearer`/
`--auth`/`--totp`/`-p`, but avoid relying on that as your only safeguard.

## Exit codes (triage table)

| Code | Meaning | First move |
|---|---|---|
| 0 | Success / clean plan | - |
| 1 | Unexpected error | Read the traceback; check `doctor` output |
| 2 | Schema invalid (`validate`) or changes pending (`plan`/`diff`) | Disambiguate by subcommand before treating as a failure |
| 3 | Unresolved `uid_ref` / dependency cycle | Check manifest cross-references |
| 4 | Plan conflict | Re-run with `--json`, inspect `changes[*].reason` |
| 5 | Provider/capability error | stderr carries `next_action` - follow it |

## Drift and audit

```bash
keeper-manifest drift-watch --help   # sibling keeper-manifest-drift-watch launcher
keeper-manifest audit                # replay the structured audit log of past applies
keeper-manifest verify <envelope>    # verify a signed JSON envelope from a previous export
```

`drift-watch --auto-apply` and `--require-clean-git` exist - check
`--help` output for the current flag set rather than assuming from memory,
since this surface has changed release to release.

## Checking what's actually supported before touching a family

Never assume a manifest family (58 total) has full CRUD support. Check tier
first:

```bash
python3 scripts/coverage/capability_audit.py
```

| Tier | Meaning |
|---|---|
| Live | Full Commander-backed apply path |
| Partial | Apply path with field limits |
| Schema-only | Validate + mock-plan only, no live apply |

Cross-reference against
[`docs/capabilities/CAPABILITY_STATUS.md`](../../../docs/capabilities/CAPABILITY_STATUS.md)
(row-by-row support contract) and
[`docs/capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md`](../../../docs/capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md)
(family x verb matrix). The auto-generated
[`docs/capabilities/CAPABILITY_MATRIX.md`](../../../docs/capabilities/CAPABILITY_MATRIX.md)
is the *upstream Commander verb table*, not a per-family matrix - don't
confuse the two when answering "does this support X".

## Known gaps (don't relitigate these as bugs)

- `keeper-manifest run` cannot mint truly scoped KSM credentials yet (public
  KSM scoped-client API unavailable) - it fails closed by default.
- `jit-access.v1.rotation_on_release` apply emits `CONFLICT` outside
  `KEEPER_MANIFEST_PREVIEW=1` pending a Commander runtime hook.
- `keeper-policy.v1` audit-policy rows are schema-only; Commander has no
  server-side verb for them yet.
- `docs/live-proof/` evidence files are pending population; the
  corresponding tests are `pytest.mark.skip`'d.

## Security defaults to preserve

- Ambient `KEEPER_MANIFEST_*` env vars are scrubbed from `run`'s child
  process before scoped credentials are overlaid.
- Credential passthrough requires explicit
  `KEEPER_MANIFEST_RUN_ALLOW_PASSTHROUGH=1` and prints a stderr warning - do
  not set this without a documented reason.
- `pre-commit` refuses to overwrite hooks it did not install.
- Inbound webhook integrations fail closed when their `*_WEBHOOK_SECRET` is
  unset.

See [`SECURITY.md`](../../../SECURITY.md) for the full threat model.
