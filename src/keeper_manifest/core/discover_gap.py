"""Discover-method readback gap classification for CommanderCliProvider."""

from __future__ import annotations

import inspect
import textwrap
from pathlib import Path
from typing import Any

_LIVE_CALL_MARKERS = (
    "_get_keeper_params",
    "_params_ref",
    "_with_keeper_session_refresh",
    "importlib.import_module",
    "_ensure_keepercommander",
    "PAMGatewayAction",
    "PAMRotation",
    "PAMAction",
    "PAMTunnel",
    "ScimList",
    "WorkflowRead",
    "AuditAlert",
    "EnterpriseRole",
    "enterprise_api_keys",
    "PAMGateway",
)

# Normalized discover method name -> manifest family identifier.
# Built from SCHEMA_RESOURCE_BY_FAMILY names by stripping the '.v1' suffix and
# replacing '-' with '_'; extras are listed explicitly.
_DISCOVER_METHOD_FAMILY_OVERRIDES: dict[str, str] = {
    "discover_ai_agent": "ai-agent.v1",
    "discover_nhi": "nhi-agent.v1",
    "discover_jit": "jit-access.v1",
    "discover_jit_access": "jit-access.v1",
    "discover_compliance_m": "compliance-bundle.v1",
    "discover_evidence_stream": "continuous-evidence-stream.v1",
    "discover_cmmc": "cmmc-profile.v1",
    "discover_dora": "dora-profile.v1",
    "discover_epm_policies": "keeper-epm.v1",
    "discover_epm_policy": "epm-policy.v1",
    "discover_policies": "keeper-policy.v1",
    "discover_policy": "keeper-policy.v1",
    "discover_saas_rotation": "keeper-saas-rotation.v1",
    "discover_secrets_sync": "keeper-secrets-sync.v1",  # pragma: allowlist secret
    "discover_email_configs": "keeper-email.v1",
    "discover_scim_endpoints": "keeper-scim.v1",
    "discover_rotation_policies": "rotation-policy.v1",
    "discover_rotation_schedules": "rotation-policy.v1",
    "discover_tunnel_configs": "keeper-tunnel.v1",
    "discover_tunnel_m": "keeper-tunnel.v1",
    "discover_gateway_ha": "gateway-ha.v1",
    "discover_siem_alerts": "keeper-siem.v1",
    "discover_pam_extended": "keeper-pam-extended.v1",
    "discover_governance_transfer": "keeper-enterprise.v1",
    "discover_enterprise": "keeper-enterprise.v1",
    "discover_enterprise_for_target_mc": "keeper-enterprise.v1",
    "discover_privileged_access": "keeper-privileged-access.v1",
    "discover_workflow_gates": "workflow-gate.v1",
    "discover_workflows": "keeper-workflow.v1",
    "discover_connection_profile_m": "pam-connection-profile.v1",
    "discover_managed_companies": "msp-environment.v1",
    "discover_msp": "msp-environment.v1",
    "discover_msp_target_admin_bootstrap": "msp-target-admin-bootstrap.v1",
    "discover_target_admin_bootstrap_users": "msp-target-admin-bootstrap.v1",
    "discover_ksm_state": "keeper-ksm.v1",
    "discover_ksm_apps": "keeper-ksm.v1",
    "discover_keeper_drive": "keeper-drive.v1",
    "discover_keeper_drive_m": "keeper-drive.v1",
    "discover_enterprise_api_keys": "keeper-enterprise-api-key.v1",  # pragma: allowlist secret
    "discover_events_configuration": "keeper-integrations-events.v1",
    "discover_identity_configuration": "keeper-integrations-identity.v1",
    "discover_device_approval": "device-approval.v1",
    "discover_automators": "keeper-automator.v1",
    "discover_ai_policy": "keeper-ai-policy.v1",
    "discover_cloud_jit": "cloud-jit.v1",
    "discover_itsm_gate": "itsm-approval-gate.v1",
    "discover_slack_gate": "slack-approval-gate.v1",
    "discover_db_access": "db-access-policy.v1",
    "discover_pipeline_env": "pipeline-ephemeral-environment.v1",
    "discover_mcp_binding": "mcp-secrets-binding.v1",
    "discover_spiffe": "spiffe-binding.v1",
    "discover_agent_kit_m": "keeper-agent-kit.v1",
    "discover_agent_memory_policy": "agent-memory-policy.v1",
    "discover_agentic_skill_policy": "agentic-skill-policy.v1",
    "discover_ai_act": "ai-act-profile.v1",
    "discover_ai_token": "ai-token.v1",  # nosec B105
    "discover_cspm": "cspm-remediation.v1",
    "discover_mcp_allowlist": "mcp-server-allowlist.v1",
    "discover_pqc": "pqc-policy.v1",
    "discover_secret_scanner": "secret-scanner-bridge.v1",  # nosec B105  # pragma: allowlist secret
    "discover_trust_chain": "ai-agent-trust-chain.v1",
}


def _classify_discover_method(method: Any) -> str:
    """Return 'live', 'stub', or 'not-implemented' for a discover_* method.

    Classification rules (checked in order):
    1. Source contains ``raise NotImplementedError`` -> *not-implemented*.
    2. Source (with docstring stripped) contains a recognised live-call marker
       (Commander session access, importlib, specific Commander verbs) -> *live*.
    3. Remaining body is only ``return {}`` / ``return []`` / ``pass`` lines
       -> *stub*.
    4. Default -> *unknown*: routing or arbitrary Python is not live readback proof.
    """
    try:
        raw = inspect.getsource(method)
    except (OSError, TypeError):
        return "unknown"

    if "raise NotImplementedError" in raw:
        return "not-implemented"

    # Strip the def line + dedent so we can parse the body cleanly.
    dedented = textwrap.dedent(raw)
    lines = dedented.splitlines()

    # Remove the function signature line(s) and docstring.
    body_lines: list[str] = []
    in_docstring = False
    past_signature = False
    for line in lines:
        stripped = line.strip()
        if not past_signature:
            if stripped.startswith("def "):
                past_signature = True
            continue
        if stripped.startswith('"""') or stripped.startswith("'''"):
            quote = stripped[:3]
            # single-line docstring ends on same line
            if stripped.count(quote) >= 2 and len(stripped) > 3:
                continue
            in_docstring = not in_docstring
            continue
        if in_docstring:
            continue
        if not stripped or stripped.startswith("#"):
            continue
        body_lines.append(stripped)

    # Check for live-call markers in the non-docstring body.
    body_text = "\n".join(body_lines)
    for marker in _LIVE_CALL_MARKERS:
        if marker in body_text:
            return "live"

    # Stub: every remaining line is just a trivial placeholder.
    stub_line_patterns = frozenset(
        {
            "return {}",
            "return []",
            "pass",
            "_ = manifest_source",
            "_ = mc_params",
            "...",
        }
    )
    if all(line in stub_line_patterns for line in body_lines):
        return "stub"

    return "unknown"


def _format_method_source_file(method: Any) -> str:
    """Resolve a stable, relative .py path for both repo checkouts and wheels."""
    try:
        method_path = Path(inspect.getfile(method)).resolve()
    except (OSError, TypeError):
        return "<unknown>"
    pkg_root = Path(__file__).resolve().parents[1]
    src_parent = pkg_root.parent
    repo_candidate = src_parent.parent
    if (
        src_parent.name == "src"
        and (repo_candidate / "pyproject.toml").is_file()
        and method_path.is_relative_to(repo_candidate)
    ):
        return method_path.relative_to(repo_candidate).as_posix()
    if method_path.is_relative_to(src_parent):
        return method_path.relative_to(src_parent).as_posix()
    return method_path.name if method_path.suffix == ".py" else "<unknown>"


def build_discover_gap_report() -> list[dict[str, Any]]:
    """Return a list of rows describing every ``discover_*`` method on
    ``CommanderCliProvider``.

    Each row has:
    ``method``
        The method name (e.g. ``discover_jit``).
    ``family``
        The manifest family this method serves (e.g. ``jit-access.v1``), or
        ``"unknown"`` when no mapping is registered.
    ``status``
        One of ``"stub"``, ``"live"``, ``"not-implemented"``, or ``"unknown"``.
    ``source_file``
        The file where the method is defined (relative to repo or site-packages).
    """
    from keeper_manifest.providers.commander_cli import CommanderCliProvider  # noqa: PLC0415

    rows: list[dict[str, Any]] = []
    for name, method in sorted(
        inspect.getmembers(CommanderCliProvider, predicate=inspect.isfunction)
    ):
        if not name.startswith("discover_"):
            continue
        src_file = _format_method_source_file(method)
        family = _DISCOVER_METHOD_FAMILY_OVERRIDES.get(name, "unknown")
        status = _classify_discover_method(method)
        rows.append(
            {
                "method": name,
                "family": family,
                "status": status,
                "source_file": src_file,
            }
        )
    return rows
