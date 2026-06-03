"""Shared test helpers for keeper-manifest-mcp-server tests."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import yaml

from keeper_manifest_mcp_server.server import app


def call_tool(name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    result = asyncio.run(app.call_tool(name, arguments))
    if isinstance(result, dict):
        return result
    if isinstance(result, tuple) and len(result) == 2 and isinstance(result[1], dict):
        return result[1]
    if isinstance(result, list) and result and hasattr(result[0], "text"):
        return json.loads(result[0].text)
    raise AssertionError(f"unexpected tool result: {result!r}")


def write_manifest(path: Path, data: dict[str, Any]) -> Path:
    path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
    return path
