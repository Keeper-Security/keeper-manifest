"""Manifest loader validation helpers."""

from __future__ import annotations

import logging
import os
from collections.abc import Mapping, Sequence
from typing import Any

from keeper_manifest.core.errors import ManifestError
from keeper_manifest.core.schema import PAM_FAMILY, _strip_pam_model_only_schema_extensions

DEFAULT_MAX_PARSE_DEPTH = 64
_LOG = logging.getLogger(__name__)


def _max_parse_depth() -> int:
    raw = os.environ.get("KEEPER_MANIFEST_MAX_PARSE_DEPTH")
    if raw is None:
        return DEFAULT_MAX_PARSE_DEPTH
    try:
        value = int(raw)
    except ValueError as exc:
        raise ManifestError(
            reason="KEEPER_MANIFEST_MAX_PARSE_DEPTH must be an integer",
            next_action="set KEEPER_MANIFEST_MAX_PARSE_DEPTH to a positive integer",
        ) from exc
    if value <= 0:
        raise ManifestError(
            reason="KEEPER_MANIFEST_MAX_PARSE_DEPTH must be greater than 0",
            next_action="set KEEPER_MANIFEST_MAX_PARSE_DEPTH to a positive integer",
        )
    return value


def _structural_depth(value: Any) -> int:
    if isinstance(value, Mapping):
        if not value:
            return 1
        return 1 + max(_structural_depth(item) for item in value.values())
    if isinstance(value, Sequence) and not isinstance(value, (str, bytes, bytearray)):
        if not value:
            return 1
        return 1 + max(_structural_depth(item) for item in value)
    return 0


def _validate_parse_depth(value: Any) -> None:
    max_depth = _max_parse_depth()
    depth = _structural_depth(value)
    if depth > max_depth:
        _LOG.info(
            "manifest.resource_limit.applied",
            extra={
                "event": "manifest.resource_limit.applied",
                "limit": "KEEPER_MANIFEST_MAX_PARSE_DEPTH",
                "value": max_depth,
                "depth": depth,
            },
        )
        raise ManifestError(
            reason=f"manifest parse depth {depth} exceeds KEEPER_MANIFEST_MAX_PARSE_DEPTH={max_depth}",
            next_action="reduce nesting or raise KEEPER_MANIFEST_MAX_PARSE_DEPTH explicitly",
        )


def _validation_document_for_load(document: dict[str, Any]) -> dict[str, Any]:
    schema = document.get("schema")
    is_legacy_pam = schema is None and document.get("version") == "1"
    if schema == PAM_FAMILY or is_legacy_pam:
        return _strip_pam_model_only_schema_extensions(document)
    return document
