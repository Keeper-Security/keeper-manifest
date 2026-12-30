"""MCP protocol compliance tests."""

from __future__ import annotations

import asyncio
import json
import subprocess
import sys
from importlib.metadata import version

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
    assert metadata["version"] == version("keeper-manifest-mcp-server")
    if hasattr(app, "_mcp_server") and hasattr(app._mcp_server, "create_initialization_options"):
        init_opts = app._mcp_server.create_initialization_options()
        assert init_opts.server_version == metadata["version"]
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


def test_protocol_schemas_and_sdk_isolation_preserved_before_and_after_cancellation(
    tmp_path,
    monkeypatch,
) -> None:
    import os
    import time

    import pytest

    from keeper_manifest_mcp_server.server import create_server

    assert APPLY_BLOCKED is True
    assert "keepercommander" not in sys.modules

    pkg_root = tmp_path / "fake_proto_site"
    km_dir = pkg_root / "keeper_manifest"
    km_dir.mkdir(parents=True)
    (km_dir / "__init__.py").write_text("", encoding="utf-8")
    (km_dir / "cli.py").write_text(
        "import os, pathlib, time\n"
        f"pathlib.Path({str(tmp_path / 'child.pid')!r}).write_text(str(os.getpid()))\n"
        "time.sleep(1.3)\n",
        encoding="utf-8",
    )
    ws_dir = tmp_path / "ws"
    ws_dir.mkdir()
    mf = ws_dir / "manifest.yaml"
    mf.write_text("schema: keeper-vault.v1\nrecords: []\n", encoding="utf-8")

    existing_pp = os.environ.get("PYTHONPATH", "")
    monkeypatch.setenv("PYTHONPATH", f"{pkg_root}{os.pathsep}{existing_pp}" if existing_pp else str(pkg_root))
    monkeypatch.setenv("PYTHONDONTWRITEBYTECODE", "1")
    monkeypatch.setenv("KEEPER_MANIFEST_WORKSPACE_ROOT", str(ws_dir))

    server = create_server()
    before_tools = sorted(asyncio.run(server.list_tools()), key=lambda t: t.name)
    assert {t.name for t in before_tools} == EXPECTED_TOOLS
    before_snapshot = [(t.name, t.description, t.inputSchema) for t in before_tools]

    async def _cancel_then_call() -> tuple[float, object]:
        started = time.monotonic()
        task = asyncio.create_task(server.call_tool("keeper-manifest.validate_manifest", {"manifest_path": str(mf)}))
        for _ in range(25):
            if (tmp_path / "child.pid").exists():
                break
            await asyncio.sleep(0.02)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        elapsed = time.monotonic() - started
        healthy = await server.call_tool("keeper-manifest.list_families", {})
        return elapsed, healthy

    try:
        elapsed, healthy = asyncio.run(_cancel_then_call())
        assert elapsed < 0.9, f"cancellation did not preempt running child (elapsed={elapsed:.2f}s)"
        assert "keeper-vault.v1" in str(healthy) and "pam-environment.v1" in str(healthy)
        assert APPLY_BLOCKED is True
        assert "keepercommander" not in sys.modules
        after_tools = sorted(asyncio.run(server.list_tools()), key=lambda t: t.name)
        after_snapshot = [(t.name, t.description, t.inputSchema) for t in after_tools]
        assert after_snapshot == before_snapshot
    finally:
        pid_file = tmp_path / "child.pid"
        if pid_file.exists():
            import signal

            pid = int(pid_file.read_text().strip() or "-1")
            if pid > 1 and pid != os.getpid():
                try:
                    os.kill(pid, getattr(signal, "SIGKILL", signal.SIGTERM))
                except OSError:
                    pass
