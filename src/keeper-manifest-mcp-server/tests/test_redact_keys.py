"""Tests for MCP dict-key sanitization and untrusted-data metadata."""

from __future__ import annotations

import asyncio

from keeper_manifest_mcp_server.redact import REDACTION, redact
from keeper_manifest_mcp_server.server import app


def test_redact_sanitizes_dict_keys_without_silent_collision() -> None:
    payload = {
        "k\x1b[31m": "first",
        "k": "second",
        "pass\x1b[31mword": "hunter2",
        "bidi\u202ename": "val\x1b[32m",
    }
    out = redact(payload)
    for k in out:
        assert "\x1b" not in k
        assert "\u202e" not in k
    # Both colliding keys must survive with distinct sanitized names.
    assert set(out.values()) >= {"first", "second", REDACTION, "val"}
    assert len(out) == 4


def test_tools_declare_untrusted_data_meta() -> None:
    tools = asyncio.run(app.list_tools())
    assert len(tools) > 0
    for tool in tools:
        meta = getattr(tool, "meta", None) or {}
        assert meta.get("untrusted_data") is True, f"{tool.name} missing meta.untrusted_data=True"
