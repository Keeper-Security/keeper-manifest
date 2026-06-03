from __future__ import annotations

from pathlib import Path
from typing import Any

from keeper_manifest.core.resource_limits import (
    ensure_payload_within_limit,
    json_loads_limited,
    positive_int_env,
    read_text_limited,
)

DEFAULT_SYNC_UPSTREAM_MAX_FILE_BYTES = 5 * 1024 * 1024
DEFAULT_SYNC_UPSTREAM_MAX_JSON_DEPTH = 64
DEFAULT_SYNC_UPSTREAM_GIT_TIMEOUT_SECONDS = 30


def _sync_max_file_bytes() -> int:
    return positive_int_env(
        "KEEPER_MANIFEST_SYNC_UPSTREAM_MAX_FILE_BYTES", DEFAULT_SYNC_UPSTREAM_MAX_FILE_BYTES
    )


def _sync_max_json_depth() -> int:
    return positive_int_env(
        "KEEPER_MANIFEST_SYNC_UPSTREAM_MAX_JSON_DEPTH", DEFAULT_SYNC_UPSTREAM_MAX_JSON_DEPTH
    )


def _sync_git_timeout_seconds() -> int:
    return positive_int_env(
        "KEEPER_MANIFEST_SYNC_UPSTREAM_GIT_TIMEOUT_SECONDS",
        DEFAULT_SYNC_UPSTREAM_GIT_TIMEOUT_SECONDS,
    )


def _read_sync_text(path: Path, *, label: str) -> str:
    return read_text_limited(
        path,
        max_bytes=_sync_max_file_bytes(),
        label=label,
        limit_name="KEEPER_MANIFEST_SYNC_UPSTREAM_MAX_FILE_BYTES",
    )


def _ensure_sync_text_within_limit(value: str, *, label: str) -> None:
    ensure_payload_within_limit(
        value,
        max_bytes=_sync_max_file_bytes(),
        label=label,
        limit_name="KEEPER_MANIFEST_SYNC_UPSTREAM_MAX_FILE_BYTES",
    )


def _json_loads_sync(raw: str | bytes | bytearray, *, label: str) -> Any:
    return json_loads_limited(
        raw,
        max_bytes=_sync_max_file_bytes(),
        max_depth=_sync_max_json_depth(),
        label=label,
        byte_limit_name="KEEPER_MANIFEST_SYNC_UPSTREAM_MAX_FILE_BYTES",
        depth_limit_name="KEEPER_MANIFEST_SYNC_UPSTREAM_MAX_JSON_DEPTH",
    )
