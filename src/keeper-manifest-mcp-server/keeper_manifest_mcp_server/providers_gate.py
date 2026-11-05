"""Shared provider and manifest-path gates for MCP tool wrappers."""

from __future__ import annotations

import os
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from keeper_manifest.core.resource_limits import positive_int_env

from keeper_manifest_mcp_server.paths import resolve_safe_manifest_path

_SAFE_PROVIDERS = {"mock"}
_LIVE_PROVIDERS = {"commander", "service"}
_LIVE_PROVIDER_TRUE_VALUES = {"1"}
_LIVE_PROVIDER_OPT_IN = "KEEPER_MANIFEST_MCP_ALLOW_LIVE_PROVIDERS"
_TIMEOUT = positive_int_env("KEEPER_MANIFEST_MCP_SUBPROCESS_TIMEOUT_SECONDS", 60)
_OUTPUT_BYTES = 8 * 1024 * 1024


def run_cli_bounded(cmd: list[str]) -> subprocess.CompletedProcess[str]:
    """Run a CLI child without buffering attacker-controlled output in RAM."""
    with tempfile.TemporaryFile() as stdout_file, tempfile.TemporaryFile() as stderr_file:
        result = subprocess.run(
            cmd,
            stdout=stdout_file,
            stderr=stderr_file,
            stdin=subprocess.DEVNULL,
            timeout=_TIMEOUT,
            check=False,
        )

        def read_output(handle: Any, label: str) -> str:
            handle.flush()
            handle.seek(0, os.SEEK_END)
            if handle.tell() > _OUTPUT_BYTES:
                raise ValueError(f"MCP CLI {label} exceeded {_OUTPUT_BYTES} bytes")
            handle.seek(0)
            return handle.read(_OUTPUT_BYTES + 1).decode("utf-8", errors="replace")

        return subprocess.CompletedProcess(
            cmd,
            result.returncode,
            read_output(stdout_file, "stdout"),
            read_output(stderr_file, "stderr"),
        )


_MAX_MCP_STRING_LEN = 256


def validate_mcp_string(
    value: Any,
    *,
    field: str,
    max_len: int = _MAX_MCP_STRING_LEN,
    allow_none: bool = False,
) -> str | None:
    """Validate an MCP string parameter against type, emptiness, length, and control chars."""
    if value is None:
        if allow_none:
            return None
        raise ValueError(f"invalid {field}: must be a non-empty string")
    if isinstance(value, bool) or not isinstance(value, str):
        raise ValueError(f"invalid {field}: must be a string")
    if not value or not value.strip():
        raise ValueError(f"invalid {field}: must be a non-empty string")
    if len(value) > max_len:
        raise ValueError(f"invalid {field}: exceeds maximum length ({max_len})")
    if any(
        ord(ch) < 32 or ord(ch) == 127 or ch in {"\u0085", "\u2028", "\u2029"}
        for ch in value
    ):
        raise ValueError(f"invalid {field}: contains control characters")
    return value


def validate_mcp_int(value: Any, *, field: str) -> int:
    """Validate an MCP integer parameter, rejecting booleans and non-integers."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"invalid {field}: must be an integer")
    return value


def _normalize_provider(provider: Any) -> Any:
    if provider is None:
        return "mock"
    if isinstance(provider, str):
        stripped = provider.strip()
        return stripped if stripped else ""
    return provider


def _allowed_providers() -> set[str]:
    allowed = set(_SAFE_PROVIDERS)
    if os.environ.get(_LIVE_PROVIDER_OPT_IN, "").strip().lower() in _LIVE_PROVIDER_TRUE_VALUES:
        allowed.update(_LIVE_PROVIDERS)
    return allowed


def _provider_error(provider: Any) -> dict[str, Any] | None:
    try:
        validated = validate_mcp_string(provider, field="provider")
    except ValueError as exc:
        return {"error": str(exc), "redacted": True}
    assert validated is not None
    normalized = validated.strip()
    if normalized in _allowed_providers():
        return None
    return {
        "error": (
            f"provider '{normalized}' not allowed; set {_LIVE_PROVIDER_OPT_IN}=1 to enable live providers"
        ),
        "redacted": True,
    }


check_provider_allowed = _provider_error


def _resolve_manifest_path(manifest_path: Any, **extra: Any) -> tuple[Path, dict[str, Any] | None]:
    try:
        return resolve_safe_manifest_path(manifest_path), None
    except ValueError as exc:
        fallback = Path(manifest_path) if isinstance(manifest_path, (str, Path)) else Path(".")
        return fallback, {
            "error": str(exc),
            "manifest_path": "[redacted]",
            "redacted": True,
            **extra,
        }
