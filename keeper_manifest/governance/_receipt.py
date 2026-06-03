"""Unsigned receipt builder for governance proposals.

Mirrors keeper-manifest-mcp-server/keeper_manifest_mcp_server/receipt.py
but lives in the core governance package so CLI and MCP paths share it.
"""

from __future__ import annotations

import hashlib
import json
import time
from typing import Any


def build_receipt(tool: str, inputs: dict[str, Any]) -> dict[str, Any]:
    """Build an unsigned SCITT-style audit receipt.

    Returns a dict with sha256, timestamp_utc, tool, inputs,
    signed_by_server: false, applied: false.
    """
    payload = json.dumps({"tool": tool, "inputs": inputs}, sort_keys=True)
    sha256 = hashlib.sha256(payload.encode()).hexdigest()
    return {
        "sha256": sha256,
        "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "tool": tool,
        "inputs": inputs,
        "signed_by_server": False,
        "applied": False,
    }
