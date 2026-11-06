"""Proposal tools - offline mock plans only, never applied."""

from __future__ import annotations

from typing import Any

from keeper_manifest_mcp_server.mock_provider import MockProvider, plan_yaml
from keeper_manifest_mcp_server.providers_gate import validate_mcp_string
from keeper_manifest_mcp_server.receipt import build_receipt
from keeper_manifest_mcp_server.safety import tool_response


def propose_rotation(record_uid: str, reason: str) -> dict[str, Any]:
    """Return a rotation plan and unsigned receipt."""

    def _run() -> dict[str, Any]:
        checked_uid = validate_mcp_string(record_uid, field="record_uid")
        checked_reason = validate_mcp_string(reason, field="reason")
        assert checked_uid is not None and checked_reason is not None
        inputs = {"record_uid": checked_uid, "reason": checked_reason}
        return _plan_result(
            "keeper-manifest.propose_rotation",
            inputs,
            MockProvider.from_path().propose_rotation(record_uid=checked_uid, reason=checked_reason),
        )

    return tool_response(_run)


def propose_revoke(principal_uid: str, reason: str) -> dict[str, Any]:
    """Return a revoke plan and unsigned receipt."""

    def _run() -> dict[str, Any]:
        checked_uid = validate_mcp_string(principal_uid, field="principal_uid")
        checked_reason = validate_mcp_string(reason, field="reason")
        assert checked_uid is not None and checked_reason is not None
        inputs = {"principal_uid": checked_uid, "reason": checked_reason}
        return _plan_result(
            "keeper-manifest.propose_revoke",
            inputs,
            MockProvider.from_path().propose_revoke(principal_uid=checked_uid, reason=checked_reason),
        )

    return tool_response(_run)


def propose_offboard(principal_uid: str) -> dict[str, Any]:
    """Return a cascading offboard plan and unsigned receipt."""

    def _run() -> dict[str, Any]:
        checked_uid = validate_mcp_string(principal_uid, field="principal_uid")
        assert checked_uid is not None
        return _offboard_result(checked_uid)

    return tool_response(_run)


def _plan_result(tool: str, inputs: dict[str, Any], plan: dict[str, Any]) -> dict[str, Any]:
    return {
        "plan": plan_yaml(plan),
        "plan_object": plan,
        "receipt": build_receipt(tool=tool, inputs=inputs, plan=plan),
        "mock_provider_only": True,
        "applied": False,
    }


def _offboard_result(principal_uid: str) -> dict[str, Any]:
    plan = MockProvider.from_path().propose_offboard(principal_uid=principal_uid)
    plan_text = plan_yaml(plan)
    return {
        "plan": plan_text,
        "cascading_plan": plan_text,
        "plan_object": plan,
        "receipt": build_receipt(
            tool="keeper-manifest.propose_offboard",
            inputs={"principal_uid": principal_uid},
            plan=plan,
        ),
        "mock_provider_only": True,
        "applied": False,
    }


def propose_keeper_ss_migration(
    findings_path: str,
    *,
    app_name: str = "my-app",
    require_liveness_verified: bool = True,
) -> dict[str, Any]:
    """Read-only MCP proposal helper: ingest Keeper Secrets Scanner (`ss`) SARIF/JSON into Vault + bridge YAML."""
    from pathlib import Path  # noqa: PLC0415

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
        p = Path(checked_path)
        candidates, bridge_meta = load_keeper_ss_findings(
            p,
            source_root=p.parent,
            require_liveness_verified=require_liveness_verified,
        )
        mig_plan = build_plan(candidates, p.parent, app_name=checked_app)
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
        return _plan_result(
            "keeper-manifest.propose_keeper_ss_migration",
            {"findings_path": checked_path, "app_name": checked_app},
            plan_obj,
        )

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
        if checked_host is None:
            raise ValueError("pvwa_host is required")
        kwargs = build_cyberark_import_kwargs(
            server=checked_host,
            username=username,
            shared_folder=folder or None,
            safe_filter=safes or None,
            dry_run=True,
        )
        plan_obj = {
            "delegated_command": "keepercommander.commands.pam_import.commands.PAMProjectCommand",
            "action": "cyberark-import",
            "kwargs": kwargs,
        }
        return _plan_result(
            "keeper-manifest.propose_cyberark_import",
            {"pvwa_host": checked_host, "folder": folder, "safes": safes},
            plan_obj,
        )

    return tool_response(_run)


def nhi_audit(
    manifest_path: str = "",
    *,
    tier_limit: int = 0,
) -> dict[str, Any]:
    """Read-only MCP tool: audit Non-Human Identities (NHIs) for count, tier compliance, and license optimization."""
    from pathlib import Path  # noqa: PLC0415

    from keeper_manifest.cli._report.nhi_audit import run_nhi_audit_report  # noqa: PLC0415

    def _run() -> dict[str, Any]:
        paths: list[Path] = []
        if manifest_path:
            checked = validate_mcp_string(manifest_path, field="manifest_path")
            if checked:
                paths.append(Path(checked))
        effective_limit = tier_limit if tier_limit > 0 else None
        report = run_nhi_audit_report(
            provider=None,
            manifest_paths=paths,
            tier_limit=effective_limit,
        )
        return _plan_result(
            "keeper-manifest.nhi_audit",
            {"manifest_path": manifest_path, "tier_limit": tier_limit},
            report,
        )

    return tool_response(_run)

