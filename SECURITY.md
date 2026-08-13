# Security Policy

Keeper Manifest manages tenant configuration and can run against live Keeper environments, so security reports should go through a controlled disclosure channel and not a public issue.

## Supported Versions

| Version | Supported |
|---|---|
| `0.1.x` | Yes |

## Reporting a Vulnerability

Email security findings to `security@keepersecurity.com`.

Please include:

- A description of the issue and its impact.
- Steps to reproduce.
- Affected version or commit.
- Any proof-of-concept code, with secrets removed.

Do not open public GitHub issues for security findings.

## Security Posture

Keeper Manifest is designed around fail-closed defaults that are covered by regression tests:

- Run-dir artifact reads refuse symlinks, non-regular files, and oversized files.
- Sensitive arguments and output values are redacted before logger, audit-sink, transcript, or report output.
- `keeper-manifest run` strips ambient Keeper-related environment variables before scoped credentials are overlaid.
- Sensitive argv values following `--password`, `--token`, `--bearer`, `--auth`, `--totp`, and `-p` are redacted in audit records.
- Audit-sink failures abort with exit code `5`.
- Existing KSM config passthrough requires `KEEPER_MANIFEST_RUN_ALLOW_PASSTHROUGH=1`.
- The MCP server dispatches typed tool handlers and does not execute arbitrary OS commands.
- The WebUI binds to loopback by default, requires explicit opt-in for non-loopback binds, and uses bearer auth for exposed sessions.
- Inbound webhook integrations fail closed when their `*_WEBHOOK_SECRET` variable is unset.
- Live-smoke transcripts run through UID fingerprinting and secret-key redaction before write.

## Threat Model

See [`docs/security/threat-model.md`](./docs/security/threat-model.md) for the full threat model.
