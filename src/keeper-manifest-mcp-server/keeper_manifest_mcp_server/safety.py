"""Safety checks that keep the MCP server read/propose-only."""

from __future__ import annotations

import sys
from collections.abc import Callable
from typing import Any

from keeper_manifest_mcp_server.redact import (
    format_malformed_manifest_error,
    is_untrusted_parse_error,
    redact,
    redact_text,
)

# Hard-wired: this server is READ+PROPOSE ONLY. apply is never called.
APPLY_BLOCKED: bool = True

FORBIDDEN_MODULE_PREFIXES = ("keepercommander",)


def assert_no_apply() -> None:
    """Fail if a live tenant mutation module has been loaded.

    This guard only covers the MCP server parent process; subprocess provider
    selection is enforced inside individual tool entry points.
    """
    if APPLY_BLOCKED:
        loaded = sorted(
            name for name in sys.modules if name == "keepercommander" or name.startswith("keepercommander.")
        )
        if loaded:
            raise RuntimeError(f"MCP server is read/propose-only; live module loaded: {loaded[0]}")


def check_apply_blocked() -> dict[str, Any]:
    """Return error response when apply is attempted."""
    return {
        "error": "apply blocked - use keeper-manifest CLI directly",
        "apply_blocked": True,
        "redacted": True,
    }


def tool_response(factory: Callable[[], dict[str, Any]]) -> dict[str, Any]:
    """Run a tool with safety and redaction at the output boundary."""
    assert_no_apply()
    try:
        result = factory()
    except Exception as exc:  # pragma: no cover - defensive boundary
        if is_untrusted_parse_error(exc):
            return {
                "status": "error",
                "error": format_malformed_manifest_error(exc),
                "redacted": True,
            }
        return {"status": "error", "error": redact_text(str(exc)), "redacted": True}
    assert_no_apply()
    if isinstance(result, dict):
        result.setdefault("redacted", True)
    return redact(result)
