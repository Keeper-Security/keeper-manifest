"""Backward-compatibility shim for :mod:`keeper_manifest.core.boundaries.env_export`."""

from __future__ import annotations

from keeper_manifest.core.boundaries.env_export import (
    BLOCKED_EXPORT_ENV_NAMES,
    BLOCKED_EXPORT_ENV_PREFIXES,
    POSIX_ENV_NAME_RE,
    _normalize_for_policy,
    validate_export_var_name,
)

__all__ = [
    "BLOCKED_EXPORT_ENV_NAMES",
    "BLOCKED_EXPORT_ENV_PREFIXES",
    "POSIX_ENV_NAME_RE",
    "_normalize_for_policy",
    "validate_export_var_name",
]
