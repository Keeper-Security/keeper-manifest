"""Static descriptor data for the keeper-migrate shim.

``migrate_subset`` marks verbs that an upstream ``keeper-migrate`` wrapper
would expose as subcommands. ``standalone_only`` marks utilities advertised
for direct Keeper Manifest consumers only.
"""

from __future__ import annotations

from typing import Any

SHIM_CONTRACT_VERSION = "1.0"
OUTPUT_CONTRACT_VERSIONS_SUPPORTED = ["1.0", "1.1", "1.2-draft"]
SIGNATURE_BACKENDS = ["minisign"]
SUPPORTED_VERBS = [
    "adopt",
    "plan",
    "apply",
    "diff",
    "report",
    "audit_explain",
    "verify",
]


def _verb(
    name: str,
    cli: str,
    library: str,
    inputs: list[str],
    outputs: list[str],
    click_params: list[str],
    *,
    idempotent: bool,
    session: bool,
    mode: str,
    migrate_subset: bool = True,
    standalone_only: bool = False,
    deprecated_aliases: list[str] | None = None,
) -> dict[str, Any]:
    return {
        "name": name,
        "signature": cli,
        "cli_signature": cli,
        "library_signature": library,
        "contract_inputs": inputs,
        "contract_outputs": outputs,
        "click_params": click_params,
        "is_idempotent": idempotent,
        "requires_keeper_session": session,
        "keeper_session_mode": mode,
        "migrate_subset": migrate_subset,
        "standalone_only": standalone_only,
        "deprecated_aliases": list(deprecated_aliases or []),
    }


VERB_DESCRIPTORS: dict[str, dict[str, Any]] = {
    "adopt": _verb(
        "adopt",
        "keeper-manifest adopt RUN_DIR [--output FILE] [--dry-run]",
        "keeper_manifest.shim.adopt(run_dir: Path, ...) -> ImportResult",
        ["legacy migration run-dir", "OUTPUT_CONTRACT artifacts"],
        ["Keeper Manifest manifest YAML", "ownership marker adoption report"],
        [
            "run_dir",
            "output",
            "dry_run",
            "auto_approve",
            "skip_audit_verify",
            "skip_sha256",
            "allow_unsigned_artifacts",
            "suspect_threshold",
            "verbose",
            "require_output_signature",
            "signature_pubkey",
            "signature_pubkey_keeper_record",
            "commander_config",
        ],
        idempotent=True,
        session=True,
        mode="required only when dry_run is false or Keeper pubkey lookup is used",
        deprecated_aliases=[],
    ),
    "plan": _verb(
        "plan",
        "keeper-manifest plan MANIFEST [--include PATH ...] [--json] [--allow-delete] [--explain] [--state-from PRE] [--context NAME=VALUE] [--provider mock|commander|service] [--notify-webhook URL] [--dry-run] [--allow-terraform-execution] [--folder-uid UID]",
        "keeper_manifest.shim.plan(target_state: Path, ...) -> Plan",
        ["Keeper Manifest manifest path"],
        ["keeper_manifest.core.planner.Plan"],
        [
            "manifest_path",
            "include_paths",
            "allow_delete",
            "explain",
            "as_json",
            "output_format",
            "provider_override",
            "state_from",
            "context_overrides",
            "notify_webhook",
            "dry_run",
            "allow_terraform_execution",
            "plan_out",
            "folder_uid_override",
        ],
        idempotent=True,
        session=True,
        mode="required for commander/service providers; mock stays offline",
    ),
    "apply": _verb(
        "apply",
        "keeper-manifest apply MANIFEST [--include PATH ...] [--dry-run] [--allow-delete] [--auto-approve] [--allow-plaintext-credentials] [--state-from PRE] [--context NAME=VALUE] [--ack-sealed] [--allow-terraform-execution] [--allow-empty-delete] [--folder-uid UID]",
        "keeper_manifest.shim.apply(plan: Plan | Path, ...) -> ApplyResult",
        ["Keeper Manifest plan object or manifest path"],
        ["apply outcome text", "exit code"],
        [
            "manifest_path",
            "include_paths",
            "allow_delete",
            "auto_approve",
            "dry_run",
            "allow_terraform_execution",
            "allow_plaintext_credentials",
            "provider_override",
            "state_from",
            "context_overrides",
            "ack_sealed",
            "reconcile_journal",
            "as_json",
            "plan_file",
            "expected_plan_sha256",
            "max_deletes",
            "allow_empty_delete",
            "folder_uid_override",
        ],
        idempotent=False,
        session=True,
        mode="required for non-mock providers and real mutations",
    ),
    "diff": _verb(
        "diff",
        "keeper-manifest diff MANIFEST [--allow-delete] [--context NAME=VALUE] [--state-from PRE] [--allow-terraform-execution] [--provider mock|commander|service] [--folder-uid UID]",
        "keeper_manifest.shim.diff(manifest_path: Path, ...) -> ShimCommandResult",
        ["Keeper Manifest manifest path"],
        ["field-level diff text", "exit code"],
        [
            "manifest_path",
            "allow_delete",
            "context_overrides",
            "state_from",
            "allow_terraform_execution",
            "provider_override",
            "folder_uid_override",
        ],
        idempotent=True,
        session=True,
        mode="required for commander/service providers; mock stays offline",
    ),
    "report": _verb(
        "report",
        "keeper-manifest report REPORT_NAME [ARGS]...",
        "keeper_manifest.shim.report(command: str, report_args: Sequence[str] = (), ...) -> ShimCommandResult",
        ["Keeper Manifest report name", "report option arguments"],
        ["captured report stdout/stderr", "exit code"],
        ["provider_override"],
        idempotent=True,
        session=True,
        mode="required for Commander-backed reports; mock reports stay offline",
    ),
    "verify": _verb(
        "verify",
        "keeper-manifest verify RUN_DIR [--strict] [--require-output-signature]",
        "keeper_manifest.shim.verify(run_dir: Path, ...) -> VerifyResult",
        ["legacy migration run-dir"],
        ["integrity verification table", "exit code"],
        [
            "run_dir",
            "strict",
            "require_output_signature",
            "signature_pubkey",
            "signature_pubkey_keeper_record",
        ],
        idempotent=True,
        session=False,
        mode="offline unless Keeper pubkey lookup is requested",
        migrate_subset=False,
        standalone_only=True,
    ),
    "audit_explain": _verb(
        "audit_explain",
        "keeper-manifest audit explain AUDIT_LOG [--summary]",
        "keeper_manifest.shim.audit_explain(audit_log: Path, ...) -> AuditExplanation",
        ["legacy migration audit.log"],
        ["audit chain explanation", "operation counts"],
        ["audit_log", "summary"],
        idempotent=True,
        session=False,
        mode="offline",
        deprecated_aliases=[],
    ),
}


def build_descriptor(
    keeper_manifest_version: str, output_contract_version: str | None = None
) -> dict[str, Any]:
    """Build the JSON-serializable shim descriptor."""

    if (
        output_contract_version is not None
        and output_contract_version not in OUTPUT_CONTRACT_VERSIONS_SUPPORTED
    ):
        supported = ", ".join(OUTPUT_CONTRACT_VERSIONS_SUPPORTED)
        raise ValueError(
            f"unsupported output contract version {output_contract_version!r}; "
            f"supported: {supported}"
        )
    return {
        "shim_contract_version": SHIM_CONTRACT_VERSION,
        "keeper_manifest_version": keeper_manifest_version,
        "supported_verbs": list(SUPPORTED_VERBS),
        "verbs": {key: dict(value) for key, value in VERB_DESCRIPTORS.items()},
        "output_contract_versions_supported": list(OUTPUT_CONTRACT_VERSIONS_SUPPORTED),
        "negotiated_output_contract_version": output_contract_version or "1.1",
        "signature_backends": list(SIGNATURE_BACKENDS),
    }
