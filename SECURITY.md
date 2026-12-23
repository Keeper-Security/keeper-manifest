# Security Policy

Keeper Manifest manages tenant configuration and can run against live Keeper environments, so security reports should go through a controlled disclosure channel and not a public issue.

## Supported Versions

| Version | Supported |
|---|---|
| `1.x` | Yes |
| `< 1.0` | No (pre-GA; upgrade to >= 1.0.0) |

## Reporting a Vulnerability

Report through [GitHub Private Vulnerability Reporting](https://github.com/Keeper-Security/keeper-manifest/security/advisories/new)
or email `security@keepersecurity.com`.

Please include:

- A description of the issue and its impact.
- Steps to reproduce.
- Affected version or commit.
- Any proof-of-concept code, with secrets removed.

Do not open public GitHub issues for security findings.

## Response SLA & Disclosure Process

- Receipt acknowledgement within **2 business days**.
- Initial triage and severity assessment within **5 business days**.
- Coordinated remediation, GitHub Security Advisory (GHSA) publication, and CVE assignment (when applicable) prior to public disclosure.

## Security Posture

Keeper Manifest is designed around fail-closed defaults that are covered by regression tests:

- Run-dir artifact reads refuse symlinks, non-regular files, and oversized files.
- Sensitive arguments and output values are redacted before logger, audit-sink, transcript, or report output.
- `keeper-manifest run` strips ambient Keeper-related environment variables before scoped credentials are overlaid.
- Sensitive argv values following `--password`, `--token`, `--bearer`, `--auth`, `--totp`, and `-p` are redacted in audit records.
- Audit-sink failures abort with exit code `5`.
- Existing KSM config passthrough requires `KEEPER_MANIFEST_RUN_ALLOW_PASSTHROUGH=1`.
- Commander subprocesses run from private temporary directories rather than manifest checkouts; Python module child processes use safe-path mode.
- An AST-visible execution/import sink inventory is checked in CI as a review tripwire. It detects surface changes; it does not prove that all execution paths or vulnerabilities have been found.
- Custom Python login helpers must be selected by an absolute path outside the current Git worktree.
- CLI `plan` and `apply` do not execute Terraform workspace code unless `--allow-terraform-execution` is supplied; the `TerraformProvider` API likewise requires `allow_execution=True`.
- Kubernetes kubeconfig `exec` plugins and the Terraform bridge module's Python/CLI executable selectors are executable operator configuration. Never source them from an unreviewed pull request or a PR-writable path; the Terraform-first module is distinct from the CLI/API Terraform execution opt-in.
- The MCP server dispatches typed tool handlers and does not execute arbitrary OS commands.
- Inbound webhook integrations fail closed when their `*_WEBHOOK_SECRET` variable is unset.
- Live-smoke transcripts run through UID fingerprinting and secret-key redaction before write.

## Threat Model

See [`docs/security/threat-model.md`](./docs/security/threat-model.md) for the full threat model, including the **Adversarial same-tenant user** STRIDE matrix and the 5-point invariant checklist for LLM security scans.

Minor and major (`X.Y.0`) releases are also subject to the mandatory pre-release security review and external pentest sign-off gate defined in [`docs/operations/RELEASING.md`](./docs/operations/RELEASING.md).
