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

- Live (non-mock) `keeper-manifest apply --auto-approve` requires a prepared plan artifact (`--plan <file>`) verified by an external canonical SHA-256 digest (`--expected-plan-sha256 <64-hex>`) or an in-process verified `PreparedPlan` (`src/keeper_manifest/cli/_apply/flow.py:200`). Non-dry-run `migrate apply` similarly requires an external `--expected-plan-sha256` digest.
- `panic-revoke` is disabled and always exits `1`; YAML annotations did not revoke live credentials. Use `keeper pam action rotate -r <UID>` or `keeper enterprise-user --lock <email>`.
- `secret_scanner_bridge` `auto_rotate` fails closed with `rotation_unsupported` in both live and dry-run modes (`C300`, `src/keeper_manifest/integrations/secret_scanner_bridge.py:433`); immediate rotation requires `keeper pam action rotate -r <UID>`.
- Executable resolution checks ownership/permissions on Unix (supporting macOS Homebrew `/opt/homebrew`, `/usr/local`, and `/Library/Frameworks/Python.framework` `0775` `wheel`/`admin` groups, `uv tool`, `pipx`, `.venv`, explicit `KEEPER_BIN` pins, and off-`PATH` active-venv sibling resolution). On Windows, `C292` runs a fail-closed `icacls.exe` DACL check (`src/keeper_manifest/core/safe_subprocess.py:343`); validation against normal Windows Server installs is still pending.
- Known scope limits:
  - `C315` (Kubernetes ESO pre-existing target `Secret`, `src/keeper_manifest/providers/k8s_eso_provider.py:842`): mitigated at provider precheck level only; full protection against concurrent multi-writer races requires cluster RBAC and admission policies.
  - `398` (Kubernetes ESO duplicate-target `ExternalSecret` on `1.1.3`/`8-hex` → `24-hex` upgrade): `plan`, `_verify_pre_apply_state`, and immediate pre-`kubectl create` checks scan all live `ExternalSecret`s in the target namespace for the same effective `spec.target.name` (defaulting empty `spec.target.name` to `metadata.name`) and fail closed with the conflicting native UID/name even when the target `Secret` is absent. The admitted post-precheck Kubernetes multi-writer race still requires cluster RBAC and admission policies.
  - `C328` (structural SCIM: `scim_node`, `scim_role`, `scim_team`, `scim_user`): converges cleanly on replan via content-verified enterprise sidecar binding (`585bd8bc`). Unbound pre-existing live objects still refuse silent adoption.
  - Write-verification boundary & shared verb/flag schema (`042`/`043 #4`/`046 A.7`): 16 production modules route mutations through `execute_verified_write` (`src/keeper_manifest/providers/_gateway/executor.py`), and `src/keeper_manifest/providers/_gateway/vault_argv_schema.py` is the single typed per-verb flag schema shared by both argv builders (`_commander_cli_builders.py`) and the vault gateway (`vault_effects.py`) covering all 10 `ALLOWED_VAULT_MUTATION_VERBS`. Remaining non-migrated surfaces (`keeper_drive.py`, `CommanderSpecBackend.{create_record,delete_record}`, and `_vault_folders.py` structural helpers) are tracked as follow-up.
  - Terraform `--allow-terraform-execution` (`C317`) binds workspace HCL, `.terraform/environment`, and effective `TF_*`/cloud environment variables and applies a saved plan file, but still executes reviewed provider/module code without sandboxing.
  - Root-pinned `dir_fd`/`O_NOFOLLOW` reads protect migration inputs (`C325`), strict 22-char UIDs and validated staging drafts protect unresolved K8s aliases (`C321`), SHA-256-suffixed `ExternalSecret` names with `allow_retarget=False` prevent collisions (`C331`), single-resource K8s CREATE/UPDATE with live store verification avoids partial multi-doc overwrites (`C329`), `pam workflow read` verifies inline workflow approvers (`C320`), timezone validation rejects unsupported values (`C322`), primary ID vs display alias namespaces stay separated (`C330`), plan intent binding checks retry compatibility (`C327`), gateway leases bind payload/argv/session/immutable-marker (`C350`), and batch mutations require exact 1:1 `RS_SUCCESS` entries (`C358`/`C360`).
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
