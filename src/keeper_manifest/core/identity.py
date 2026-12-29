"""Backward-compatibility shim for :mod:`keeper_manifest.core.boundaries.identity`."""

from __future__ import annotations

from keeper_manifest.core.boundaries.identity import (
    _default_error,
    index_unique_by_key,
    select_unique_by_key,
)

__all__ = [
    "_default_error",
    "index_unique_by_key",
    "select_unique_by_key",
]
