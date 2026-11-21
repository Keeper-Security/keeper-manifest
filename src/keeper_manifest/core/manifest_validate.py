"""Manifest loader validation helpers."""

from __future__ import annotations

import logging
import os
from collections.abc import Mapping, Sequence
from typing import Any

from keeper_manifest.core.errors import ManifestError, SchemaError
from keeper_manifest.core.resource_limits import ResourceLimitError, structural_depth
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


def _structural_depth(value: Any, *, max_nodes: int = 100_000) -> int:
    if max_nodes == 100_000:
        try:
            return structural_depth(value)
        except ResourceLimitError as exc:
            if "cyclic" in str(exc).lower():
                raise SchemaError(
                    reason="YAML parse failed: cyclic structured input is not supported"
                ) from exc
            raise ManifestError(
                reason="manifest structural traversal exceeds the resource limit",
                next_action="reduce YAML alias expansion or manifest breadth",
            ) from exc

    memo: dict[int, int] = {}
    active: set[int] = set()
    stack: list[tuple[Any, bool]] = [(value, False)]

    def is_container(item: Any) -> bool:
        return isinstance(item, Mapping) or (
            isinstance(item, Sequence) and not isinstance(item, (str, bytes, bytearray))
        )

    while stack:
        current, finished = stack.pop()
        if not is_container(current) or id(current) in memo:
            continue
        identity = id(current)
        children = current.values() if isinstance(current, Mapping) else current
        if finished:
            memo[identity] = 1 + max(
                (memo[id(item)] for item in children if is_container(item)), default=0
            )
            active.remove(identity)
            continue
        if identity in active:
            raise SchemaError(reason="YAML parse failed: cyclic structured input is not supported")
        active.add(identity)
        if len(active) + len(memo) > max_nodes:
            raise ManifestError(
                reason="manifest structural traversal exceeds the resource limit",
                next_action="reduce YAML alias expansion or manifest breadth",
            )
        stack.append((current, True))
        stack.extend((item, False) for item in children if is_container(item))
    return memo.get(id(value), 0)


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
