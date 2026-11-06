"""FastMCP app entrypoint for the offline Keeper Manifest-MCP server."""

from __future__ import annotations

import argparse
import asyncio
import json
from typing import Any

try:  # pragma: no cover - exercised when the official SDK is installed
    from mcp.server.fastmcp import FastMCP
    from mcp.types import ToolAnnotations
except Exception:  # pragma: no cover - fallback for network-blocked installs
    FastMCP = None  # type: ignore[assignment, misc]
    ToolAnnotations = None  # type: ignore[assignment, misc]

from keeper_manifest_mcp_server import __version__
from keeper_manifest_mcp_server.redact import redact
from keeper_manifest_mcp_server.safety import assert_no_apply
from keeper_manifest_mcp_server.tools.blast_radius import blast_radius
from keeper_manifest_mcp_server.tools.km_apply_dry import km_apply_dry
from keeper_manifest_mcp_server.tools.km_describe_family import km_describe_family
from keeper_manifest_mcp_server.tools.km_list_families import km_list_families
from keeper_manifest_mcp_server.tools.km_plan import km_plan
from keeper_manifest_mcp_server.tools.km_validate import km_validate
from keeper_manifest_mcp_server.tools.manifest_inspect import inspect_record, list_principals, list_records
from keeper_manifest_mcp_server.tools.plan_propose import (
    nhi_audit,
    propose_cyberark_import,
    propose_keeper_ss_migration,
    propose_offboard,
    propose_revoke,
    propose_rotation,
)
from keeper_manifest_mcp_server.tools.refusal_explain import policy_check, refusal_explain

SERVER_NAME = "keeper-manifest-mcp"
SERVER_DESCRIPTION = "Keeper Manifest declarative credential manifest - read + propose, never apply"

TOOL_SPECS = [
    ("keeper-manifest.list_records", list_records, "List manifest records without exposing secret values."),
    ("keeper-manifest.inspect_record", inspect_record, "Inspect one manifest record with redacted fields."),
    ("keeper-manifest.list_principals", list_principals, "List principals and grant counts."),
    ("keeper-manifest.blast_radius", blast_radius, "Show principals and records affected by one record."),
    ("keeper-manifest.refusal_explain", refusal_explain, "Explain refusal-pack failures for a manifest."),
    ("keeper-manifest.propose_rotation", propose_rotation, "Return a rotation plan and unsigned receipt."),
    ("keeper-manifest.propose_revoke", propose_revoke, "Return a revoke plan and unsigned receipt."),
    ("keeper-manifest.propose_offboard", propose_offboard, "Return an offboard plan and unsigned receipt."),
    ("keeper-manifest.policy_check", policy_check, "Run aggregate offline policy checks."),
    # Wave 2 - native km_* tools (DD dispatch)
    ("keeper-manifest.validate_manifest", km_validate, "Validate a keeper-manifest YAML file (read-only)."),
    ("keeper-manifest.plan_manifest", km_plan, "Run keeper-manifest plan against a YAML file (read-only)."),
    ("keeper-manifest.apply_manifest_dry", km_apply_dry, "Dry-run apply - shows proposed changes, never mutates."),
    ("keeper-manifest.list_families", km_list_families, "List all 58 registered manifest family IDs."),
    (
        "keeper-manifest.describe_family",
        km_describe_family,
        "Describe a manifest family: schema, example, description.",
    ),
    (
        "keeper-manifest.propose_keeper_ss_migration",
        propose_keeper_ss_migration,
        "Ingest Keeper Secrets Scanner (ss) SARIF/JSON into Vault + secret-scanner-bridge.v1 plan.",
    ),
    (
        "keeper-manifest.propose_cyberark_import",
        propose_cyberark_import,
        "Preview Commander 18.1.9 pam project cyberark-import plan and kwargs.",
    ),
    (
        "keeper-manifest.nhi_audit",
        nhi_audit,
        "Audit Non-Human Identities (NHIs) for total counts, tier compliance, and license optimization.",
    ),
]


class FastMCPStub:
    """Small fallback that mirrors the test API if the SDK cannot be installed."""

    def __init__(self, name: str, instructions: str | None = None) -> None:
        self.name = name
        self.instructions = instructions
        self._tools: dict[str, Any] = {}

    def tool(self, *, name: str, description: str, annotations: Any = None, meta: Any = None) -> Any:
        def _register(func: Any) -> Any:
            self._tools[name] = {
                "name": name,
                "description": description,
                "annotations": annotations,
                "meta": meta or {},
                "func": func,
                "inputSchema": {"type": "object"},
            }
            return func

        return _register

    async def list_tools(self) -> list[Any]:
        return [type("Tool", (), item) for item in self._tools.values()]

    async def call_tool(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        return self._tools[name]["func"](**arguments)

    def run(self, transport: str = "stdio") -> None:
        raise RuntimeError("mcp SDK is not installed; stub cannot run stdio transport")


def create_server() -> Any:
    """Create the FastMCP server and register all nine tools."""
    assert_no_apply()
    server_cls = FastMCP if FastMCP is not None else FastMCPStub
    server = server_cls(SERVER_NAME, instructions=SERVER_DESCRIPTION)
    annotations = _annotations()
    for name, func, description in TOOL_SPECS:
        decorator = server.tool(
            name=name,
            description=description,
            annotations=annotations,
            meta={"mutation": False, "redaction_applied": True},
        )
        decorator(func)  # type: ignore[arg-type]
    return server


def _annotations() -> Any:
    if ToolAnnotations is None:
        return {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True}
    return ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True)


_app = None


def get_app():
    global _app
    if _app is None:
        _app = create_server()
    return _app


app = get_app()


async def list_tool_metadata() -> dict[str, Any]:
    """Return server metadata and registered tools for tests and demos."""
    tools = await app.list_tools()
    rows = []
    for tool in tools:
        rows.append(
            {
                "name": tool.name,
                "description": getattr(tool, "description", ""),
                "inputSchema": getattr(tool, "inputSchema", {}),
                "mutation": False,
                "redaction_applied": True,
            }
        )
    return {
        "name": SERVER_NAME,
        "version": __version__,
        "description": SERVER_DESCRIPTION,
        "tools": sorted(rows, key=lambda row: row["name"]),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="keeper-manifest-mcp-server")
    parser.add_argument("--test-list-tools", action="store_true", help="print tool metadata and exit")
    args = parser.parse_args(argv)
    if args.test_list_tools:
        print(json.dumps(redact(asyncio.run(list_tool_metadata())), indent=2, sort_keys=True))
        return 0
    get_app().run(transport="stdio")
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
