"""MCP protocol compliance tests."""

from __future__ import annotations

import asyncio
import json
import subprocess
import sys

from keeper_manifest_mcp_server.safety import APPLY_BLOCKED
from keeper_manifest_mcp_server.server import app, list_tool_metadata

EXPECTED_TOOLS = {
    # Wave 1 - original 9 tools
    "keeper-manifest.list_records",
    "keeper-manifest.inspect_record",
    "keeper-manifest.list_principals",
    "keeper-manifest.blast_radius",
    "keeper-manifest.refusal_explain",
    "keeper-manifest.propose_rotation",
    "keeper-manifest.propose_revoke",
    "keeper-manifest.propose_offboard",
    "keeper-manifest.policy_check",
    # Wave 2 - 5 native km_* tools (DD dispatch)
    "keeper-manifest.validate_manifest",
    "keeper-manifest.plan_manifest",
    "keeper-manifest.apply_manifest_dry",
    "keeper-manifest.list_families",
    "keeper-manifest.describe_family",
    # Wave 3 - Commander 18.1.9 & NHI governance tools
    "keeper-manifest.propose_keeper_ss_migration",
    "keeper-manifest.propose_cyberark_import",
    "keeper-manifest.nhi_audit",
}


def test_apply_blocked_constant_is_true() -> None:
    """Safety contract: APPLY_BLOCKED is hard-wired True."""
    assert APPLY_BLOCKED is True


def test_server_exposes_nine_tools() -> None:
    """Name preserved for history; now validates 17 tools (9 Wave-1 + 5 Wave-2 DD + 3 Wave-3)."""
    metadata = asyncio.run(list_tool_metadata())
    assert metadata["name"] == "keeper-manifest-mcp"
    assert metadata["version"] in ("0.1.0", "0.2.0")
    assert {tool["name"] for tool in metadata["tools"]} == EXPECTED_TOOLS
    assert len(metadata["tools"]) == 17
    assert all(tool["mutation"] is False for tool in metadata["tools"])
    assert all(tool["redaction_applied"] is True for tool in metadata["tools"])


def test_fastmcp_tool_shapes_are_json_rpc_compatible() -> None:
    tools = asyncio.run(app.list_tools())
    names = {tool.name for tool in tools}
    # Must have at least 9 tools (production target: 14 after Wave-2)
    assert len(names) >= 9
    assert names == EXPECTED_TOOLS
    for tool in tools:
        assert tool.inputSchema["type"] == "object"
        assert getattr(tool.annotations, "destructiveHint", False) is False


def test_test_list_tools_cli_outputs_json() -> None:
    result = subprocess.run(
        [sys.executable, "-m", "keeper_manifest_mcp_server.server", "--test-list-tools"],
        check=True,
        capture_output=True,
        text=True,
    )
    payload = json.loads(result.stdout)
    assert payload["name"] == "keeper-manifest-mcp"
    assert {tool["name"] for tool in payload["tools"]} == EXPECTED_TOOLS
