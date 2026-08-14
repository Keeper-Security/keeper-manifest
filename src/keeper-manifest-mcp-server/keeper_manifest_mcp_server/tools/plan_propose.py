"""Proposal tools - offline mock plans only, never applied."""

from __future__ import annotations

from typing import Any

from keeper_manifest_mcp_server.mock_provider import MockProvider, plan_yaml
from keeper_manifest_mcp_server.receipt import build_receipt
from keeper_manifest_mcp_server.safety import tool_response


def propose_rotation(record_uid: str, reason: str) -> dict[str, Any]:
    """Return a rotation plan and unsigned receipt."""
    inputs = {"record_uid": record_uid, "reason": reason}
    return tool_response(
        lambda: _plan_result(
            "keeper-manifest.propose_rotation",
            inputs,
            MockProvider.from_path().propose_rotation(record_uid=record_uid, reason=reason),
        )
    )


def propose_revoke(principal_uid: str, reason: str) -> dict[str, Any]:
    """Return a revoke plan and unsigned receipt."""
    inputs = {"principal_uid": principal_uid, "reason": reason}
    return tool_response(
        lambda: _plan_result(
            "keeper-manifest.propose_revoke",
            inputs,
            MockProvider.from_path().propose_revoke(principal_uid=principal_uid, reason=reason),
        )
    )


def propose_offboard(principal_uid: str) -> dict[str, Any]:
    """Return a cascading offboard plan and unsigned receipt."""
    return tool_response(lambda: _offboard_result(principal_uid))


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
