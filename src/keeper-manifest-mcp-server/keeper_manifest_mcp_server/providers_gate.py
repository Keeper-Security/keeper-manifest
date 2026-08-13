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


def _normalize_provider(provider: str | None) -> str:
    return (provider or "mock").strip() or "mock"


def _allowed_providers() -> set[str]:
    allowed = set(_SAFE_PROVIDERS)
    if os.environ.get(_LIVE_PROVIDER_OPT_IN, "").strip().lower() in _LIVE_PROVIDER_TRUE_VALUES:
        allowed.update(_LIVE_PROVIDERS)
    return allowed


def _provider_error(provider: str) -> dict[str, str] | None:
    if provider in _allowed_providers():
        return None
    return {"error": (f"provider '{provider}' not allowed; set {_LIVE_PROVIDER_OPT_IN}=1 to enable live providers")}


def _resolve_manifest_path(manifest_path: str, **extra: Any) -> tuple[Path, dict[str, Any] | None]:
    try:
        return resolve_safe_manifest_path(manifest_path), None
    except ValueError as exc:
        return Path(manifest_path), {"error": str(exc), "manifest_path": "[redacted]", "redacted": True, **extra}
