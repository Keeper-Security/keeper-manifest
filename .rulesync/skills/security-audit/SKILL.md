---
name: security-audit
description: >-
  Run a full security audit of keeper-manifest (secrets, dependency/SBOM
  supply chain, bandit/ruff-security lint, threat-model trust boundaries,
  fail-closed defaults) and fix what it finds - not just report it. Use
  whenever asked to do a security review, security audit, pentest pass, or
  to check the project against its own threat model.
targets: ["*"]
---

# Security audit keeper-manifest - and fix it

This skill is for **audit-and-fix**, not audit-and-report. A finding that
ships without a fix (or a documented reason it can't be fixed here) is an
incomplete run. Prefer delegating to the `security-auditor` subagent for the
scan + remediation pass; use this skill directly for smaller, targeted
checks.

## Ground truth to read first

- [`SECURITY.md`](../../../SECURITY.md) - documented security posture
  (fail-closed defaults) and disclosure process.
- [`docs/security/threat-model.md`](../../../docs/security/threat-model.md) -
  STRIDE model, trust boundaries A-F, system assets. Any finding should map
  to a boundary or asset in here; if it doesn't, say so explicitly instead
  of forcing a fit.
- [`docs/SECURITY_RED_TEAM_REPORT.md`](../../../docs/SECURITY_RED_TEAM_REPORT.md)
  and [`docs/SECURITY_BLUE_TEAM_REPORT.md`](../../../docs/SECURITY_BLUE_TEAM_REPORT.md) -
  prior audit findings and mitigations. Check whether a "new" finding is
  actually a known, accepted risk before re-flagging it.
- `pyproject.toml` `[tool.bandit]` and `[tool.ruff.lint]` `ignore` list - many
  security-shaped lint codes (`S603`, `S607`, `S310`, `S108`, `S105`, `S110`,
  `S112`) are already triaged and suppressed with a reason in a comment.
  Re-litigate only if you find a call site that doesn't match the stated
  justification (e.g. an `S603` subprocess call that isn't actually an argv
  list).

## Audit passes

Run all of these; don't stop at the first one that finds nothing.

### 1. Secrets

```bash
uv run detect-secrets scan --baseline .secrets.baseline \
  --exclude-files '\.git' --exclude-files '\.secrets\.baseline' \
  --exclude-files '^audit(/|$)' --exclude-files '^audit2(/|$)'
uv run detect-secrets audit .secrets.baseline --report
```

Mirrors `.github/workflows/secret-scan.yml`. A finding with `is_secret` not
explicitly `false` fails CI - either fix the real secret (rotate + remove +
add to `.gitignore` if it's a local artifact) or run
`detect-secrets audit .secrets.baseline` interactively to mark confirmed
false positives, with a comment explaining why.

### 2. Static analysis

Run `task --list` if any task name below no longer exists.

```bash
task check         # ruff check --fix . && ruff format . (includes the security-relevant S-prefixed rules that aren't suppressed)
uv run bandit -c pyproject.toml -r keeper_manifest src/keeper-manifest-mcp-server src/keeper-manifest-drift-watch src/keeper-manifest-webui
uv run mypy -p keeper_manifest
```

### 3. Dependency / supply chain

```bash
task deptry     # unused/undeclared dependencies
task sbom       # regenerate sbom.json, diff for unexpected new components
```

Check `scripts/sync_upstream.py` history for how the `keepercommander` pin is
tracked - a stale pin with a known CVE is a finding.

### 4. Threat-model conformance

Walk the fail-closed defaults listed in `SECURITY.md` and confirm each still
has a passing regression test, not just a comment claiming it does:

- Run-dir artifact reads refuse symlinks, non-regular files, oversized files.
- Sensitive argv values (`--password`, `--token`, `--bearer`, `--auth`,
  `--totp`, `-p`) are redacted in audit records.
- `keeper-manifest run` strips ambient `KEEPER_MANIFEST_*` env vars before
  scoped credentials are overlaid.
- Audit-sink failures abort with exit code `5`.
- KSM config passthrough requires explicit
  `KEEPER_MANIFEST_RUN_ALLOW_PASSTHROUGH=1`.
- The MCP server dispatches typed tool handlers only - no arbitrary OS
  command execution.
- The WebUI binds to loopback by default; non-loopback requires explicit
  opt-in; bearer auth on exposed sessions.
- Inbound webhooks fail closed when `*_WEBHOOK_SECRET` is unset.

`grep` for the guarding code and its test, not just the doc claim. A
fail-closed default with no test is a finding even if the code looks right
today - it can regress silently.

## Fixing findings

1. Fix in the smallest correct diff - this is a security patch, not a
   refactor. Don't bundle unrelated cleanup into the same change.
2. Add or extend a regression test that fails before the fix and passes
   after. A security fix without a test that would have caught it isn't
   done.
3. Run `task gates` before calling the fix complete - the full gate, not a
   narrower selector.
4. Update `CHANGELOG.md` for any user-visible behavior change (a stricter
   default, a new redaction, a closed gap).
5. If the finding maps to a threat-model boundary, note it in
   `docs/security/threat-model.md` only if the mitigation changes the
   model's claims - don't edit the model for a pure bug fix that doesn't
   change the trust story.
6. If a finding cannot be fixed in this session (needs a Commander API that
   doesn't exist, needs a maintainer decision, needs credential rotation
   only the user can do), say so explicitly and file it as a tracked gap
   rather than silently dropping it - see the "Known gaps" registry pattern
   in `AGENTS.md`.
7. Never commit real secrets while fixing a secrets finding. Rotate first,
   then remove, then add a `.gitignore` entry or `detect-secrets` audit
   annotation.

## Reporting

For each finding: what it is, where (file:line), why it matters (which
threat-model boundary/asset), what was changed to fix it (file:line of the
fix), and the test that now covers it. For anything not fixed, say why and
what would be needed.
