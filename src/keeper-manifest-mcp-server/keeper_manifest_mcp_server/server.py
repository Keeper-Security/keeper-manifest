"""FastMCP app entrypoint for the offline Keeper Manifest-MCP server."""

from __future__ import annotations

import argparse
import asyncio
import concurrent.futures
import contextvars
import functools
import inspect
import json
import sys
import threading
import typing
from typing import Any

import anyio
from keeper_manifest.core.resource_limits import (
    ensure_payload_within_limit,
    json_loads_limited,
    positive_int_env,
    validate_structural_depth,
)

try:  # pragma: no cover - exercised when the official SDK is installed
    from mcp.server.fastmcp import FastMCP
    from mcp.types import ToolAnnotations
except Exception:  # pragma: no cover - fallback for network-blocked installs
    FastMCP = None  # type: ignore[assignment, misc]
    ToolAnnotations = None  # type: ignore[assignment, misc]

from keeper_manifest.core.safe_text import safe_text

from keeper_manifest_mcp_server import __version__
from keeper_manifest_mcp_server.providers_gate import _CURRENT_CANCEL_EVENT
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
        "Audit Non-Human Identities offline from an explicit workspace manifest_path; report counts, tier compliance, and license optimization.",
    ),
]


def _validate_tool_arguments(arguments: dict[str, Any]) -> None:
    validate_structural_depth(
        arguments,
        max_depth=positive_int_env("KEEPER_MANIFEST_MCP_MAX_ARGUMENT_DEPTH", 32),
        label="MCP arguments",
        limit_name="KEEPER_MANIFEST_MCP_MAX_ARGUMENT_DEPTH",
    )
    ensure_payload_within_limit(
        json.dumps(arguments),
        max_bytes=positive_int_env("KEEPER_MANIFEST_MCP_MAX_ARGUMENT_BYTES", 262144),
        label="MCP arguments",
        limit_name="KEEPER_MANIFEST_MCP_MAX_ARGUMENT_BYTES",
    )


class _BoundedStdin(anyio.AsyncFile[str]):
    """SDK stdin adapter: read a bounded binary line before decoding/parsing."""

    def __init__(self) -> None:
        super().__init__(sys.stdin)

    async def __anext__(self) -> str:
        line = await self.readline()
        if not line:
            raise StopAsyncIteration
        return line

    async def readline(self, size: int = -1) -> str:
        from mcp import types

        limit = positive_int_env("KEEPER_MANIFEST_MCP_MAX_FRAME_BYTES", 1048576)
        raw = await anyio.to_thread.run_sync(lambda: sys.stdin.buffer.readline(limit + 2))
        if not raw:
            return ""
        payload = raw[:-1] if raw.endswith(b"\n") else raw
        if payload.endswith(b"\r"):
            payload = payload[:-1]
        try:
            ensure_payload_within_limit(
                payload, max_bytes=limit, label="MCP frame", limit_name="KEEPER_MANIFEST_MCP_MAX_FRAME_BYTES"
            )
            text = payload.decode("utf-8")
            json_loads_limited(
                text,
                max_bytes=limit,
                max_depth=positive_int_env("KEEPER_MANIFEST_MCP_MAX_FRAME_DEPTH", 64),
                label="MCP frame",
                byte_limit_name="KEEPER_MANIFEST_MCP_MAX_FRAME_BYTES",
                depth_limit_name="KEEPER_MANIFEST_MCP_MAX_FRAME_DEPTH",
            )
            types.JSONRPCMessage.model_validate_json(text)
        except Exception:
            # Do not forward Pydantic/JSON error objects containing raw input.
            raise RuntimeError("MCP input rejected: invalid or oversized frame") from None
        return text + "\n"


def _dedup_sanitized_key(base: Any, existing: dict[Any, Any]) -> Any:
    if base not in existing:
        return base
    suffix = 2
    while f"{base} ({suffix})" in existing:
        suffix += 1
    return f"{base} ({suffix})"


def _sanitize_structured_value(value: Any) -> Any:
    """Recursively strip ANSI/BiDi control characters from MCP response payloads."""
    if isinstance(value, dict):
        sanitized: dict[Any, Any] = {}
        for key, item in value.items():
            clean_key = safe_text(key, mode="plain", allow_newlines=False) if isinstance(key, str) else key
            out_key = _dedup_sanitized_key(clean_key, sanitized)
            sanitized[out_key] = _sanitize_structured_value(item)
        return sanitized
    if isinstance(value, list):
        return [_sanitize_structured_value(item) for item in value]
    if isinstance(value, tuple):
        return tuple(_sanitize_structured_value(item) for item in value)
    if isinstance(value, str):
        return safe_text(value, mode="plain", allow_newlines=True)
    # FastMCP CallToolResult / TextContent Pydantic models.
    model_copy = getattr(value, "model_copy", None)
    if callable(model_copy):
        updates: dict[str, Any] = {}
        if hasattr(value, "text") and isinstance(value.text, str):
            updates["text"] = safe_text(value.text, mode="plain", allow_newlines=True)
        if hasattr(value, "content") and value.content is not None:
            updates["content"] = _sanitize_structured_value(value.content)
        if hasattr(value, "structuredContent") and value.structuredContent is not None:
            updates["structuredContent"] = _sanitize_structured_value(value.structuredContent)
        if updates:
            return model_copy(update=updates)
    return value


if FastMCP is not None:

    class GuardedFastMCP(FastMCP):
        """Guard the public tool boundary without changing registered schemas."""

        async def call_tool(self, name: str, arguments: dict[str, Any]) -> Any:
            from mcp.server.fastmcp.exceptions import ToolError

            try:
                _validate_tool_arguments(arguments)
                result = await super().call_tool(name, arguments)
                return _sanitize_structured_value(result)
            except Exception:
                # Framework validation includes repr(input); no input echoes.
                raise ToolError("MCP tool input or execution rejected") from None

        async def run_stdio_async(self) -> None:
            from mcp.server.stdio import stdio_server

            # Same SDK session runner as FastMCP.run_stdio_async, supplying its
            # supported stdin adapter instead of the SDK's unbounded readline.
            async with stdio_server(stdin=_BoundedStdin()) as (read_stream, write_stream):
                await self._mcp_server.run(read_stream, write_stream, self._mcp_server.create_initialization_options())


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
        _validate_tool_arguments(arguments)
        try:
            res = self._tools[name]["func"](**arguments)
            if inspect.isawaitable(res):
                return _sanitize_structured_value(await res)
            return _sanitize_structured_value(res)
        except Exception:
            raise RuntimeError("MCP tool input or execution rejected") from None

    def run(self, transport: str = "stdio") -> None:
        raise RuntimeError("mcp SDK is not installed; stub cannot run stdio transport")


_MCP_TOOL_EXECUTOR = concurrent.futures.ThreadPoolExecutor(
    max_workers=32,
    thread_name_prefix="km-mcp-tool",
)


def _consume_future_exception(fut: Any) -> None:
    if fut.cancelled():
        return
    try:
        fut.exception()
    except BaseException:  # noqa: BLE001
        pass


def _wrap_sync_tool_async(func: Any) -> Any:
    """Offload synchronous tool execution onto a worker thread with cooperative cancellation."""
    if inspect.iscoroutinefunction(func):
        return func
    hints = typing.get_type_hints(func)
    orig_sig = inspect.signature(func)

    @functools.wraps(func)
    async def _async_tool(*args: Any, **kwargs: Any) -> Any:
        assert_no_apply()
        cancel_event = threading.Event()
        ctx = contextvars.copy_context()
        loop = asyncio.get_running_loop()
        worker_done = asyncio.Event()

        def _invoke_sync() -> Any:
            token = _CURRENT_CANCEL_EVENT.set(cancel_event)
            try:
                result = func(*args, **kwargs)
                assert_no_apply()
                return result
            finally:
                _CURRENT_CANCEL_EVENT.reset(token)

        def _thread_entry() -> Any:
            try:
                return ctx.run(_invoke_sync)
            finally:
                try:
                    loop.call_soon_threadsafe(worker_done.set)
                except RuntimeError:
                    pass

        cf_fut = _MCP_TOOL_EXECUTOR.submit(_thread_entry)
        cf_fut.add_done_callback(_consume_future_exception)
        async_fut = asyncio.wrap_future(cf_fut, loop=loop)
        async_fut.add_done_callback(_consume_future_exception)
        try:
            return await async_fut
        except asyncio.CancelledError:
            cancel_event.set()
            if not cf_fut.cancelled() and not cf_fut.cancel():
                await asyncio.shield(worker_done.wait())
            assert_no_apply()
            raise

    _async_tool.__annotations__ = dict(hints)
    _async_tool.__signature__ = orig_sig.replace(  # type: ignore[attr-defined]
        parameters=[
            param.replace(annotation=hints.get(param.name, param.annotation)) for param in orig_sig.parameters.values()
        ],
        return_annotation=hints.get("return", orig_sig.return_annotation),
    )
    return _async_tool


def create_server() -> Any:
    """Create the FastMCP server and register the current tool registry."""
    assert_no_apply()
    server_cls = GuardedFastMCP if FastMCP is not None else FastMCPStub
    server = server_cls(SERVER_NAME, instructions=SERVER_DESCRIPTION)
    if hasattr(server, "_mcp_server") and hasattr(server._mcp_server, "version"):
        server._mcp_server.version = __version__
    annotations = _annotations()
    for name, func, description in TOOL_SPECS:
        decorator = server.tool(
            name=name,
            description=description,
            annotations=annotations,
            meta={"mutation": False, "redaction_applied": True, "untrusted_data": True},
        )
        decorator(_wrap_sync_tool_async(func))  # type: ignore[arg-type]
    return server


def _annotations() -> Any:
    if ToolAnnotations is None:
        return {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True}
    return ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True)


_app = None


def get_app() -> Any:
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
    parser = argparse.ArgumentParser(prog="keeper-manifest-mcp-server", allow_abbrev=False)
    parser.add_argument("--test-list-tools", action="store_true", help="print tool metadata and exit")
    args = parser.parse_args(argv)
    if args.test_list_tools:
        print(json.dumps(redact(asyncio.run(list_tool_metadata())), indent=2, sort_keys=True))
        return 0
    get_app().run(transport="stdio")
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
