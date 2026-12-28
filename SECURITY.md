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
- Inbound webhook integrations fail closed when their `*_WEBHOOK_SECRET` variable is unset.
- Live-smoke transcripts run through UID fingerprinting and secret-key redaction before write.
- **Saved-plan fingerprint binding (breaking change):** Live non-mock `apply --auto-approve` (without `--dry-run`) requires `--plan <path>` (from `plan --out <path>`) and `--expected-plan-sha256 <64-hex>`, verifying canonical `plan_sha256`, `manifest_sha256`, schema, manifest name, `allow_delete`, changes, and `terraform_workspace_digest` before prompting or mutating. Symlinked or oversized saved plan files are refused. Saved-plan approval hashes the **canonicalized pre-credential document**, so accepted field aliases (`hostname`→`host`, `gateway_uid`→`gateway_uid_ref`, `pam_config_uid_ref`→`pam_configuration_uid_ref`) round-trip through `plan --out` and approved `apply`. When credential references (`*_ksm_ref` / `*_env_ref`) are present, `preflight_saved_plan_binding` rejects tampered or mismatched saved plans before resolving secrets from KSM, and `verify_saved_plan_binding` binds the pre-credential semantic `approval_plan` and `password_ksm_ref` identity against the same live snapshot, writing zero secret bytes to saved plans or logs.
- **Write gate, session binding, and 1:1 batch verification:** `km-provider` enforces typed linear leases (`WriteLease`, `CreateLease`, `BatchWriteLease`), shared-folder state-revision prechecks, active session tenant/MC scope binding (`verify_active_session_scope`), and exact 1:1 `RS_SUCCESS`/UID verification on batched `delete_batch`, `create_batch_detailed`, and `trash_restore` results before recording any success or UID mapping.
- **Kubernetes ESO & secret-name hardening:** Strict 22-character canonical `keeper_uid_ref` validation; deterministic 24-hex (96-bit) SHA-256 bridge names (`k8s_eso_bridge_name`: sanitized prefix truncated to `<=34` chars, `<prefix>-<24-hex>-ksm` or `secret-<24-hex>-ksm`, `<=63` chars total, matching Python) preventing truncation, punctuation, and 32-bit birthday collisions with `allow_retarget=False`; single-resource K8s apply followed by store verification; and forged-label prechecks on CREATE/UPDATE. **Upgrade guidance:** Existing 1.1.3 / 8-hex `ExternalSecret` objects are never auto-deleted or silently renamed; pin legacy `external_secrets[].name` values explicitly before regenerating manifests to avoid conflicts or duplication. **Residual limit:** Forged-label protection is mitigated at precheck only — cluster RBAC and admission policies are required for full TOCTOU race closure against concurrent Secret mutation.
- **Terraform workspace integrity:** `compute_terraform_workspace_digest` digests workspace HCL/module files, `.terraform/environment`, and cloud-relevant environment variables (rejecting symlinks) and verifies the digest before apply.
- **SCIM structural parity:** Unbound, wrong-parent, or ambiguous SCIM rows produce `Conflict` rather than blind updates.
- **URL & `spiffe://` redaction:** `redact_str` and `format_url_origin` scrub bearer tokens, userinfo, query strings, fragments, and opaque path segments from HTTP(S) and `spiffe://` URIs.
- **Offline/mock-only `km-mcp`:** The standalone Rust MCP server (`crates/km-mcp`) runs strictly offline against `km-mock`; the discovery broker was removed.
- **Subprocess exec trust & macOS parity:** `kpr_proto_workflows` reuses `km_core::boundaries::exec` (single source of truth for untrusted root collection and file/ancestor checks). On macOS (`cfg(target_os = "macos")`), `/Library/Frameworks/Python.framework`, `/opt/homebrew`, and `/usr/local` allow owner `0`/euid with group `0` (`wheel`) or `80` (`admin`) and never allow world-writable modes. **Open holds & verification status:** Non-Unix Windows DACL executable trust checking remains pending Windows Server validation. Verified offline on Rust `1.93.1` with `cargo clippy --locked --workspace --all-targets -- -D warnings` (zero warnings) and `cargo test --offline --locked --workspace`; live Keeper, Kubernetes, and Terraform applies have not yet been executed against this Rust build.
- **`panic-revoke` behavior:** Annotates the target manifest with a `# PANIC-REVOKE (...)` YAML comment (preserving strict schema validation without injecting unknown keys) and emits a redacted revoke proposal JSON; it does not directly revoke live credentials in Keeper.

## Threat Model

See [`docs/security/threat-model.md`](./docs/security/threat-model.md) for the full threat model.
