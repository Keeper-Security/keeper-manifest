"""Proposal tools - offline mock plans only, never applied."""

from __future__ import annotations

from typing import Any

from keeper_manifest_mcp_server.mock_provider import MockProvider, plan_yaml
from keeper_manifest_mcp_server.paths import (
    manifest_max_bytes,
    read_safe_manifest_text,
    workspace_root,
)
from keeper_manifest_mcp_server.providers_gate import validate_mcp_int, validate_mcp_string
from keeper_manifest_mcp_server.receipt import build_receipt
from keeper_manifest_mcp_server.redact import (
    extract_manifest_secrets_checked,
    format_malformed_manifest_message,
    scrub_value_with_secrets,
)
from keeper_manifest_mcp_server.safety import tool_response


def propose_rotation(
    record_uid: str,
    reason: str,
    manifest_path: str | None = None,
) -> dict[str, Any]:
    """Return a rotation plan and unsigned receipt."""

    def _run() -> dict[str, Any]:
        checked_uid = validate_mcp_string(record_uid, field="record_uid")
        checked_reason = validate_mcp_string(reason, field="reason")
        checked_path = validate_mcp_string(manifest_path, field="manifest_path", allow_none=True)
        assert checked_uid is not None and checked_reason is not None
        inputs: dict[str, Any] = {"record_uid": checked_uid, "reason": checked_reason}
        if checked_path is not None:
            inputs["manifest_path"] = checked_path
        provider = MockProvider.from_path(checked_path)
        result: dict[str, Any] = scrub_value_with_secrets(
            _plan_result(
                "keeper-manifest.propose_rotation",
                inputs,
                provider.propose_rotation(record_uid=checked_uid, reason=checked_reason),
                extra_secrets=provider.manifest_secrets,
            ),
            provider.manifest_secrets,
        )
        return result

    return tool_response(_run)


def propose_revoke(
    principal_uid: str,
    reason: str,
    manifest_path: str | None = None,
) -> dict[str, Any]:
    """Return a revoke plan and unsigned receipt."""

    def _run() -> dict[str, Any]:
        checked_uid = validate_mcp_string(principal_uid, field="principal_uid")
        checked_reason = validate_mcp_string(reason, field="reason")
        checked_path = validate_mcp_string(manifest_path, field="manifest_path", allow_none=True)
        assert checked_uid is not None and checked_reason is not None
        inputs: dict[str, Any] = {"principal_uid": checked_uid, "reason": checked_reason}
        if checked_path is not None:
            inputs["manifest_path"] = checked_path
        provider = MockProvider.from_path(checked_path)
        result: dict[str, Any] = scrub_value_with_secrets(
            _plan_result(
                "keeper-manifest.propose_revoke",
                inputs,
                provider.propose_revoke(principal_uid=checked_uid, reason=checked_reason),
                extra_secrets=provider.manifest_secrets,
            ),
            provider.manifest_secrets,
        )
        return result

    return tool_response(_run)


def propose_offboard(
    principal_uid: str,
    manifest_path: str | None = None,
) -> dict[str, Any]:
    """Return a cascading offboard plan and unsigned receipt."""

    def _run() -> dict[str, Any]:
        checked_uid = validate_mcp_string(principal_uid, field="principal_uid")
        checked_path = validate_mcp_string(manifest_path, field="manifest_path", allow_none=True)
        assert checked_uid is not None
        return _offboard_result(checked_uid, manifest_path=checked_path)

    return tool_response(_run)


def _plan_result(
    tool: str,
    inputs: dict[str, Any],
    plan: dict[str, Any],
    *,
    extra_secrets: tuple[str, ...] = (),
) -> dict[str, Any]:
    scrubbed_inputs: dict[str, Any] = scrub_value_with_secrets(inputs, extra_secrets)
    scrubbed_plan: dict[str, Any] = scrub_value_with_secrets(plan, extra_secrets)
    return {
        "plan": plan_yaml(scrubbed_plan),
        "plan_object": scrubbed_plan,
        "receipt": build_receipt(tool=tool, inputs=scrubbed_inputs, plan=scrubbed_plan),
        "mock_provider_only": True,
        "applied": False,
    }


def _offboard_result(
    principal_uid: str,
    *,
    manifest_path: str | None = None,
) -> dict[str, Any]:
    provider = MockProvider.from_path(manifest_path)
    plan = provider.propose_offboard(principal_uid=principal_uid)
    inputs: dict[str, Any] = {"principal_uid": principal_uid}
    if manifest_path is not None:
        inputs["manifest_path"] = manifest_path
    scrubbed_inputs: dict[str, Any] = scrub_value_with_secrets(inputs, provider.manifest_secrets)
    scrubbed_plan: dict[str, Any] = scrub_value_with_secrets(plan, provider.manifest_secrets)
    plan_text = plan_yaml(scrubbed_plan)
    result: dict[str, Any] = scrub_value_with_secrets(
        {
            "plan": plan_text,
            "cascading_plan": plan_text,
            "plan_object": scrubbed_plan,
            "receipt": build_receipt(
                tool="keeper-manifest.propose_offboard",
                inputs=scrubbed_inputs,
                plan=scrubbed_plan,
            ),
            "mock_provider_only": True,
            "applied": False,
        },
        provider.manifest_secrets,
    )
    return result


def propose_keeper_ss_migration(
    findings_path: str,
    *,
    app_name: str = "my-app",
    require_liveness_verified: bool = True,
) -> dict[str, Any]:
    """Read-only MCP proposal helper: ingest Keeper Secrets Scanner (`ss`) SARIF/JSON into Vault + bridge YAML."""
    from keeper_manifest.migrate.from_keeper_ss import (  # noqa: PLC0415
        build_secret_scanner_bridge_manifest,
        load_keeper_ss_findings,
    )
    from keeper_manifest.migrate.plan import build_plan  # noqa: PLC0415

    def _run() -> dict[str, Any]:
        checked_path = validate_mcp_string(findings_path, field="findings_path")
        checked_app = validate_mcp_string(app_name, field="app_name")
        if checked_path is None or checked_app is None:
            raise ValueError("findings_path and app_name are required")
        if not isinstance(require_liveness_verified, bool):
            raise ValueError("require_liveness_verified must be a boolean")
        p, findings_text = read_safe_manifest_text(checked_path, allowed_suffixes={".sarif", ".json"})
        extraction = extract_manifest_secrets_checked(findings_text, suffix=p.suffix)
        extra_secrets = extraction.secrets if extraction.parsed_ok else ()
        allowed_root = workspace_root()
        candidates, bridge_meta = load_keeper_ss_findings(
            p,
            source_root=p.parent,
            require_liveness_verified=require_liveness_verified,
            allowed_root=allowed_root,
            max_bytes=manifest_max_bytes(),
            allow_external_sources=allowed_root is None,
            findings_text=findings_text,
        )
        mig_plan = build_plan(candidates, p.parent, app_name=checked_app, include_file_plans=False)
        bridge_manifest = build_secret_scanner_bridge_manifest(
            bridge_meta,
            name=f"{checked_app}-keeper-ss-bridge",
            findings_file=str(p),
            require_liveness_verified=require_liveness_verified,
        )
        plan_obj = {
            "total_findings": mig_plan.total_credentials,
            "unique_keys": mig_plan.unique_keys,
            "vault_manifest": mig_plan.vault_manifest,
            "bridge_manifest": bridge_manifest,
            "uid_map": mig_plan.uid_map,
        }
        result: dict[str, Any] = scrub_value_with_secrets(
            _plan_result(
                "keeper-manifest.propose_keeper_ss_migration",
                {"findings_path": checked_path, "app_name": checked_app},
                plan_obj,
                extra_secrets=extra_secrets,
            ),
            extra_secrets,
        )
        return result

    return tool_response(_run)


def propose_cyberark_import(
    pvwa_host: str,
    *,
    username: str = "admin",
    folder: str = "",
    safes: str = "",
) -> dict[str, Any]:
    """Read-only MCP proposal helper: preview Commander 18.1.9 `pam project cyberark-import` kwargs."""
    from keeper_manifest.migrate.from_cyberark import build_cyberark_import_kwargs  # noqa: PLC0415

    def _run() -> dict[str, Any]:
        checked_host = validate_mcp_string(pvwa_host, field="pvwa_host")
        checked_user = validate_mcp_string(username, field="username")
        if isinstance(folder, bool) or not isinstance(folder, str):
            raise ValueError("invalid folder: must be a string")
        checked_folder = validate_mcp_string(folder, field="folder") if folder != "" else ""
        if isinstance(safes, bool) or not isinstance(safes, str):
            raise ValueError("invalid safes: must be a string")
        checked_safes = validate_mcp_string(safes, field="safes") if safes != "" else ""
        if checked_host is None or checked_user is None:
            raise ValueError("pvwa_host and username are required")
        kwargs = build_cyberark_import_kwargs(
            server=checked_host,
            username=checked_user,
            shared_folder=checked_folder or None,
            safe_filter=checked_safes or None,
            dry_run=True,
        )
        plan_obj = {
            "delegated_command": "keepercommander.commands.pam_import.cyberark_import.CyberArkPAMImportCommand",
            "action": "cyberark-import",
            "kwargs": kwargs,
        }
        return _plan_result(
            "keeper-manifest.propose_cyberark_import",
            {"pvwa_host": checked_host, "folder": checked_folder, "safes": checked_safes},
            plan_obj,
        )

    return tool_response(_run)


def nhi_audit(
    manifest_path: str = "",
    *,
    tier_limit: int = 0,
) -> dict[str, Any]:
    """Audit NHIs offline; an explicit workspace manifest_path is required."""
    from keeper_manifest.cli._report.nhi_audit import run_nhi_audit_report  # noqa: PLC0415
    from keeper_manifest.core.manifest import read_manifest_document_string  # noqa: PLC0415

    def _run() -> dict[str, Any]:
        checked = validate_mcp_string(manifest_path, field="manifest_path")
        assert checked is not None
        checked_limit = validate_mcp_int(tier_limit, field="tier_limit")
        path, text = read_safe_manifest_text(checked)
        extraction = extract_manifest_secrets_checked(text, suffix=path.suffix)
        if not extraction.parsed_ok:
            raise ValueError(format_malformed_manifest_message(extraction))
        document = read_manifest_document_string(text, suffix=path.suffix)
        effective_limit = checked_limit if checked_limit > 0 else None
        report = run_nhi_audit_report(
            provider=None,
            manifest_documents=[(f"manifest:{path.name}", document)],
            tier_limit=effective_limit,
        )
        result: dict[str, Any] = scrub_value_with_secrets(
            _plan_result(
                "keeper-manifest.nhi_audit",
                {"manifest_path": manifest_path, "tier_limit": tier_limit},
                report,
                extra_secrets=extraction.secrets,
            ),
            extraction.secrets,
        )
        return result

    return tool_response(_run)
