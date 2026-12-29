"""Single-owner untrusted input parser, audit-chain verifier, and plan-digest boundary."""

from __future__ import annotations

import hashlib
import json
import os
from collections.abc import Mapping
from dataclasses import asdict
from pathlib import Path
from typing import Any

from keeper_manifest.core.boundaries import fs
from keeper_manifest.core.boundaries.fs import TypedRoot
from keeper_manifest.core.boundaries.net import (
    format_url_origin,
    require_safe_url,
    safe_urlopen,
    validate_outbound_url,
)
from keeper_manifest.core.planner import PreparedPlan
from keeper_manifest.core.resource_limits import (
    ResourceLimitError,
    json_loads_limited,
    yaml_loads_limited,
)

DEFAULT_MAX_BYTES = 20 * 1024 * 1024
DEFAULT_MAX_DEPTH = 64


def parse_yaml_bounded(
    raw: str | bytes | bytearray,
    *,
    max_bytes: int = DEFAULT_MAX_BYTES,
    max_depth: int = DEFAULT_MAX_DEPTH,
    label: str = "YAML input",
) -> Any:
    """Parse YAML under byte, alias, depth, and duplicate-key limits."""
    return yaml_loads_limited(
        raw,
        max_bytes=max_bytes,
        max_depth=max_depth,
        label=label,
        byte_limit_name="KEEPER_MANIFEST_MAX_MANIFEST_BYTES",
        depth_limit_name="KEEPER_MANIFEST_MAX_YAML_DEPTH",
    )


def read_yaml_bounded(
    root: TypedRoot,
    rel_path: str | os.PathLike[str],
    *,
    max_bytes: int = DEFAULT_MAX_BYTES,
    max_depth: int = DEFAULT_MAX_DEPTH,
    label: str = "YAML file",
) -> Any:
    """Read a regular file beneath *root* and parse YAML under bounded limits."""
    text = fs.read_text(
        root,
        rel_path,
        max_bytes=max_bytes,
        label=label,
        limit_name="KEEPER_MANIFEST_MAX_MANIFEST_BYTES",
    )
    return parse_yaml_bounded(text, max_bytes=max_bytes, max_depth=max_depth, label=label)


def parse_json_bounded(
    raw: str | bytes | bytearray,
    *,
    max_bytes: int = DEFAULT_MAX_BYTES,
    max_depth: int = DEFAULT_MAX_DEPTH,
    label: str = "JSON input",
) -> Any:
    """Parse JSON under byte and structural-depth limits."""
    return json_loads_limited(
        raw,
        max_bytes=max_bytes,
        max_depth=max_depth,
        label=label,
        byte_limit_name="KEEPER_MANIFEST_MAX_JSON_BYTES",
        depth_limit_name="KEEPER_MANIFEST_MAX_JSON_DEPTH",
    )


def read_json_bounded(
    root: TypedRoot,
    rel_path: str | os.PathLike[str],
    *,
    max_bytes: int = DEFAULT_MAX_BYTES,
    max_depth: int = DEFAULT_MAX_DEPTH,
    label: str = "JSON file",
) -> Any:
    """Read a regular file beneath *root* and parse JSON under bounded limits."""
    text = fs.read_text(
        root,
        rel_path,
        max_bytes=max_bytes,
        label=label,
        limit_name="KEEPER_MANIFEST_MAX_JSON_BYTES",
    )
    return parse_json_bounded(text, max_bytes=max_bytes, max_depth=max_depth, label=label)


def verify_audit_chain_file(root: TypedRoot, rel_path: str | os.PathLike[str]) -> None:
    """Verify a legacy audit.log SHA-256 hash chain read strictly beneath *root*."""
    from keeper_manifest.cli.audit_chain import (
        DEFAULT_MAX_ARTIFACT_BYTES,
        verify_audit_log_text,
    )

    text = fs.read_text(
        root,
        rel_path,
        max_bytes=DEFAULT_MAX_ARTIFACT_BYTES,
        label="audit.log",
        limit_name="KEEPER_MANIFEST_MAX_ARTIFACT_BYTES",
    )
    verify_audit_log_text(text, log_path=Path(root.display_path(rel_path)))


def _reject_floats(value: Any, *, path: str = "$") -> None:
    """Recursively reject all float values (including NaN/Infinity) for canonical hashing."""
    if isinstance(value, float):
        raise ValueError(f"canonical plan JSON forbids float value at {path}")
    if isinstance(value, Mapping):
        for key, item in value.items():
            _reject_floats(item, path=f"{path}.{key}")
    elif isinstance(value, (list, tuple)):
        for idx, item in enumerate(value):
            _reject_floats(item, path=f"{path}[{idx}]")


def _validate_sha256_hex(value: object, *, label: str) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{label} must be a 64-character hex digest string")
    normalized = value.strip().lower()
    if len(normalized) != 64 or not all(ch in "0123456789abcdef" for ch in normalized):
        raise ValueError(f"{label} must be a 64-character hex digest string")
    return normalized


def _validate_plan_authority(
    payload: Mapping[str, Any],
    *,
    expected_tenant_id: str | None = None,
    expected_mc_context_id: str | None = None,
    max_deletes_override: int | None = None,
) -> int:
    if not payload.get("format_version"):
        raise ValueError("prepared plan missing mandatory 'format_version'")
    _validate_sha256_hex(payload.get("manifest_sha256"), label="prepared plan manifest_sha256")
    tenant_id = payload.get("tenant_id")
    if not isinstance(tenant_id, str) or not tenant_id.strip():
        raise ValueError("prepared plan missing mandatory non-empty 'tenant_id'")
    if "mc_context_id" not in payload:
        raise ValueError("prepared plan missing mandatory 'mc_context_id' key")
    mc_context_id = payload.get("mc_context_id")
    if mc_context_id is not None and not isinstance(mc_context_id, str):
        raise ValueError("prepared plan 'mc_context_id' must be a string or null")
    plan_max_deletes = payload.get("max_deletes")
    if (
        isinstance(plan_max_deletes, bool)
        or not isinstance(plan_max_deletes, int)
        or plan_max_deletes < 0
    ):
        raise ValueError("prepared plan 'max_deletes' must be a non-negative integer")
    operations = payload.get("operations")
    if not isinstance(operations, list):
        raise ValueError("prepared plan missing mandatory 'operations' list")
    if "steps" in payload and payload.get("steps") != operations:
        raise ValueError("prepared plan 'steps' does not match 'operations'")
    delete_count = 0
    for idx, op in enumerate(operations):
        if not isinstance(op, Mapping):
            raise ValueError(f"prepared plan operations[{idx}] must be an object")
        kind = op.get("kind")
        if kind == "delete":
            delete_count += 1
        if kind in {"update", "delete"}:
            rev = op.get("revision")
            has_rev = (isinstance(rev, str) and bool(rev.strip())) or (
                isinstance(rev, int) and not isinstance(rev, bool)
            )
            precond = op.get("preconditions")
            has_precond = (isinstance(precond, list) and len(precond) > 0) or (
                isinstance(op.get("precondition"), str) and bool(op["precondition"].strip())
            )
            if not (has_rev or has_precond):
                raise ValueError(
                    f"prepared plan operations[{idx}] ({kind}) requires a revision or precondition"
                )
    if delete_count > plan_max_deletes:
        raise ValueError(
            f"prepared plan delete_count={delete_count} exceeds plan max_deletes={plan_max_deletes}"
        )
    if max_deletes_override is not None and delete_count > max_deletes_override:
        raise ValueError(
            f"prepared plan delete_count={delete_count} exceeds max_deletes={max_deletes_override}"
        )
    if expected_tenant_id is not None and tenant_id != expected_tenant_id:
        raise ValueError("prepared plan tenant_id does not match expected tenant")
    if expected_mc_context_id is not None and mc_context_id != expected_mc_context_id:
        raise ValueError("prepared plan mc_context_id does not match expected MC context")
    return delete_count


def compute_canonical_sha256(
    payload: Mapping[str, Any], *, exclude_keys: frozenset[str] = frozenset()
) -> str:
    """Compute canonical compact sorted-key UTF-8 JSON SHA-256 digest (rejecting all floats)."""
    filtered = {k: v for k, v in payload.items() if k not in exclude_keys}
    _reject_floats(filtered)
    canonical = json.dumps(
        filtered,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def prepared_plan_operations(prepared: PreparedPlan) -> list[dict[str, Any]]:
    """Return the canonical serialized operations list for *prepared*."""
    return [
        {
            "uid_ref": step.uid_ref,
            "keeper_uid": step.keeper_uid,
            "kind": step.kind.value,
            "resource_type": step.resource_type,
            "title": step.title,
            "step_digest": step.step_digest,
            "revision": step.revision,
            "preconditions": list(step.preconditions),
        }
        for step in prepared.steps
    ]


def serialize_prepared_plan(
    prepared: PreparedPlan,
    *,
    tenant_id: str | None = None,
    mc_context_id: str | None = None,
    max_deletes: int | None = None,
    manifest_sha256: str | None = None,
) -> tuple[str, str]:
    """Serialize a :class:`PreparedPlan` with mandatory authority metadata and return ``(json_text, sha256_digest)``."""
    resolved_tenant = tenant_id
    resolved_mc = mc_context_id
    if resolved_tenant is None and prepared.context is not None:
        resolved_tenant = getattr(prepared.context, "tenant_id", None) or getattr(
            prepared.context, "provider", None
        )
    if resolved_mc is None and prepared.context is not None:
        resolved_mc = getattr(prepared.context, "mc_context_id", None)
    resolved_manifest_sha = manifest_sha256 or prepared.intent_digest
    operations = prepared_plan_operations(prepared)
    delete_count = sum(1 for step in prepared.steps if step.kind.value == "delete")
    resolved_max_deletes = 0 if max_deletes is None else max_deletes
    payload: dict[str, Any] = {
        "schema": "keeper-manifest.prepared-plan.v1",
        "format_version": 1,
        "manifest_name": prepared.manifest_name,
        "manifest_sha256": resolved_manifest_sha,
        "intent_digest": prepared.intent_digest,
        "origin_digest": prepared.origin_digest,
        "tenant_id": resolved_tenant,
        "mc_context_id": resolved_mc,
        "max_deletes": resolved_max_deletes,
        "allow_delete": prepared.allow_delete,
        "requires_allow_delete": prepared.requires_allow_delete,
        "observation_status": prepared.observation_status,
        "unmet_preconditions": list(prepared.unmet_preconditions),
        "noops": list(prepared.noops),
        "conflicts": list(prepared.conflicts),
        "context": asdict(prepared.context) if prepared.context is not None else None,
        "delete_count": delete_count,
        "operations": operations,
    }
    _reject_floats(payload)
    _validate_plan_authority(payload)
    digest = compute_canonical_sha256(payload)
    text = json.dumps(payload, sort_keys=True, indent=2, ensure_ascii=False, allow_nan=False) + "\n"
    return text, digest


def write_prepared_plan(
    root: TypedRoot,
    rel_path: str | os.PathLike[str],
    prepared: PreparedPlan,
    *,
    tenant_id: str | None = None,
    mc_context_id: str | None = None,
    max_deletes: int | None = None,
    manifest_sha256: str | None = None,
) -> tuple[Path, str]:
    """Write a prepared plan atomically (0600) and return ``(written_path, sha256_digest)``."""
    text, digest = serialize_prepared_plan(
        prepared,
        tenant_id=tenant_id,
        mc_context_id=mc_context_id,
        max_deletes=max_deletes,
        manifest_sha256=manifest_sha256,
    )
    written = fs.write_text_atomic(root, rel_path, text, mode=0o600, label="prepared plan")
    return written, digest


def verify_prepared_plan_file(
    root: TypedRoot,
    rel_path: str | os.PathLike[str],
    *,
    expected_sha256: str,
    expected_tenant_id: str,
    expected_intent_digest: str | None = None,
    expected_origin_digest: str | None = None,
    expected_manifest_sha256: str | None = None,
    expected_operations: list[dict[str, Any]] | None = None,
    expected_mc_context_id: str | None = None,
    max_deletes: int | None = None,
) -> dict[str, Any]:
    """Load and verify a prepared plan artifact against an external approval digest.

    Never trusts an embedded self-hash: *expected_sha256* and *expected_tenant_id*
    must be supplied by the caller. Rejects all floats, requires mandatory
    authority fields, and enforces delete caps unconditionally.
    """
    if not isinstance(expected_tenant_id, str) or not expected_tenant_id.strip():
        raise ValueError("expected_tenant_id must be a non-empty string")
    normalized_expected = _validate_sha256_hex(expected_sha256, label="expected_sha256")
    payload = read_json_bounded(root, rel_path, label="prepared plan")
    if not isinstance(payload, dict):
        raise ValueError("prepared plan must be a JSON object")
    _reject_floats(payload)
    if payload.get("schema") != "keeper-manifest.prepared-plan.v1":
        raise ValueError("prepared plan has unexpected schema")
    actual = compute_canonical_sha256(payload)
    if actual != normalized_expected:
        raise ValueError(
            f"prepared plan digest mismatch: expected {normalized_expected}, got {actual}"
        )
    if (
        expected_intent_digest is not None
        and payload.get("intent_digest") != expected_intent_digest
    ):
        raise ValueError("prepared plan intent_digest drifted from current plan")
    if (
        expected_origin_digest is not None
        and payload.get("origin_digest") != expected_origin_digest
    ):
        raise ValueError("prepared plan origin_digest drifted from current plan")
    if (
        expected_manifest_sha256 is not None
        and payload.get("manifest_sha256") != expected_manifest_sha256
    ):
        raise ValueError("prepared plan manifest_sha256 drifted from current manifest")
    if expected_operations is not None and payload.get("operations") != expected_operations:
        raise ValueError("prepared plan operations drifted from current plan")
    _validate_plan_authority(
        payload,
        expected_tenant_id=expected_tenant_id,
        expected_mc_context_id=expected_mc_context_id,
        max_deletes_override=max_deletes,
    )
    return payload


def open_run_journal(
    root: TypedRoot,
    rel_path: str | os.PathLike[str],
    source_digest: str,
    *,
    source_inputs: Any = None,
    scope_key: str | None = None,
    scope_context: dict[str, Any] | None = None,
) -> Any:
    """Open a durable apply :class:`RunJournal` pinned strictly beneath *root*."""
    from keeper_manifest.core.checkpoint import RunJournal

    checked = fs._require_root(root)
    rel = checked._validate_rel(rel_path, check_repo_policy=False)
    if not rel.parts:
        raise ValueError("run journal path must name a file, not the root directory")
    return RunJournal.open_in_root(
        checked,
        rel,
        source_digest,
        source_inputs=source_inputs,
        scope_key=scope_key,
        scope_context=scope_context,
    )


__all__ = [
    "DEFAULT_MAX_BYTES",
    "DEFAULT_MAX_DEPTH",
    "ResourceLimitError",
    "compute_canonical_sha256",
    "format_url_origin",
    "open_run_journal",
    "parse_json_bounded",
    "parse_yaml_bounded",
    "prepared_plan_operations",
    "read_json_bounded",
    "read_yaml_bounded",
    "require_safe_url",
    "safe_urlopen",
    "serialize_prepared_plan",
    "validate_outbound_url",
    "verify_audit_chain_file",
    "verify_prepared_plan_file",
    "write_prepared_plan",
]
