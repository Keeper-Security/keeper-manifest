"""Private file output, staged bundle publication, and redacted receipt helpers."""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Mapping
from collections.abc import Set as AbstractSet
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath
from typing import Any

from keeper_manifest.core.boundaries import fs
from keeper_manifest.core.path_guard import (
    _FORBIDDEN_REPO_WRITE_FILENAMES_NORM,
    _FORBIDDEN_REPO_WRITE_SEGMENTS_NORM,
    atomic_write_text,
    is_windows_unsafe_path_name,
    normalize_path_name,
    unsafe_segment_spelling_reason,
)
from keeper_manifest.core.redact import (
    REDACTED,
    extract_structured_secrets,
    redact_command_output,
    scrub_diagnostic_context,
)
from keeper_manifest.core.resource_limits import (
    json_loads_limited,
    yaml_safe_load_unique,
)
from keeper_manifest.core.schema import validate_manifest

RECEIPT_FILENAME = "migration-receipt.json"
RECEIPT_SCHEMA = "keeper-migration-receipt.v1"

_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f\u0085\u2028\u2029]")
_PREFIXED_SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{20,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
    re.compile(r"\bsk_(?:live|test)_[0-9a-zA-Z_]{16,}\b"),
    re.compile(r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_\-]{20,}\b"),
    re.compile(r"\bxox[baprs]-[0-9a-zA-Z\-]{10,}\b"),
    re.compile(r"\bglpat-[0-9a-zA-Z_\-]{16,}\b"),
    re.compile(r"\bSG\.[0-9a-zA-Z\-_]{16,}\.[0-9a-zA-Z\-_]{16,}\b"),
    re.compile(r"\b(?:hvs\.|s\.)[A-Za-z0-9]{16,}\b"),
    re.compile(r"\bnpm_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bpypi-[A-Za-z0-9_\-]{20,}\b"),
    re.compile(r"\bdckr_pat_[A-Za-z0-9_\-]{20,}\b"),
    re.compile(r"\bdp\.st\.[A-Za-z0-9]{20,}\b"),
    re.compile(r"\blin_api_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\btskey-[A-Za-z0-9\-]{20,}\b"),
    re.compile(r"\bAGE-SECRET-KEY-[A-Z0-9]{20,}\b"),
    re.compile(r"\bAIza[A-Za-z0-9_\-]{30,}\b"),
)


def contains_prefixed_secret_token(text: str) -> bool:
    """Return True when *text* contains an unambiguous prefixed credential token."""
    return any(pattern.search(text) is not None for pattern in _PREFIXED_SECRET_PATTERNS)


def scrub_migration_text(
    text: str,
    *,
    command: Iterable[str] | str | None = None,
    extra_secrets: Iterable[str | None] | None = None,
) -> str:
    """Scrub structured/CLI credential material and prefixed scanner tokens from text."""
    cmd_seq = list(command) if command is not None and not isinstance(command, str) else command
    scrubbed = redact_command_output(cmd_seq, text, extra_secrets=extra_secrets or ())
    for pattern in _PREFIXED_SECRET_PATTERNS:
        scrubbed = pattern.sub(REDACTED, scrubbed)
    return scrubbed


def scrub_migration_payload(
    value: Any,
    *,
    command: Iterable[str] | str | None = None,
    extra_secrets: Iterable[str | None] = (),
) -> Any:
    """Recursively scrub structured dictionaries/lists and embedded token strings."""
    discovered = extract_structured_secrets(value)
    combined_secrets = [*extra_secrets, *discovered]
    cmd_seq = list(command) if command is not None and not isinstance(command, str) else command
    scrubbed = scrub_diagnostic_context(value, command=cmd_seq, extra_secrets=combined_secrets)

    def _scrub_tokens(node: Any) -> Any:
        if isinstance(node, dict):
            return {k: _scrub_tokens(v) for k, v in node.items()}
        if isinstance(node, list):
            return [_scrub_tokens(item) for item in node]
        if isinstance(node, tuple):
            return tuple(_scrub_tokens(item) for item in node)
        if isinstance(node, str):
            return scrub_migration_text(node, command=cmd_seq, extra_secrets=combined_secrets)
        return node

    return _scrub_tokens(scrubbed)


def reject_symlink_path(path: Path, *, check_children: bool = False) -> Path:
    """Reject symlinked paths or parent segments BEFORE calling .resolve()."""
    return fs.reject_symlink_path(path, check_children=check_children, label="migration")


def write_private_text(path: Path, content: str) -> None:
    """Atomically write a private migration artifact."""
    reject_symlink_path(path)
    atomic_write_text(path, content, mode=0o600)


def _validate_relative_artifact_key(raw_key: str) -> PurePosixPath:
    if not isinstance(raw_key, str) or not raw_key.strip():
        raise ValueError("staged artifact path must be a non-empty relative string")
    if _CONTROL_CHARS_RE.search(raw_key):
        raise ValueError("staged artifact path contains control characters")
    normalized = raw_key.replace("\\", "/")
    if len(normalized) >= 2 and normalized[0].isalpha() and normalized[1] == ":":
        raise ValueError(f"staged artifact path must be relative: {raw_key!r}")
    rel_posix = PurePosixPath(normalized)
    if rel_posix.is_absolute() or normalized.startswith("/"):
        raise ValueError(f"staged artifact path must be relative: {raw_key!r}")
    parts = rel_posix.parts
    if not parts or any(part in {"", ".", ".."} for part in parts):
        raise ValueError(f"staged artifact path contains invalid segment: {raw_key!r}")
    for part in parts:
        unsafe_win = is_windows_unsafe_path_name(part)
        if unsafe_win is not None:
            raise ValueError(f"staged artifact path: {unsafe_win}")
        unsafe_spelling = unsafe_segment_spelling_reason(part)
        if unsafe_spelling is not None:
            raise ValueError(f"staged artifact path: {unsafe_spelling}")
    for part in parts[:-1]:
        if part.startswith(".") or normalize_path_name(part).startswith("."):
            raise ValueError(f"staged artifact path may not target hidden directories: {raw_key!r}")
        if normalize_path_name(part) in _FORBIDDEN_REPO_WRITE_SEGMENTS_NORM:
            raise ValueError(
                f"staged artifact path targets forbidden directory {part!r}: {raw_key!r}"
            )
    if normalize_path_name(parts[-1]) in _FORBIDDEN_REPO_WRITE_FILENAMES_NORM:
        raise ValueError(
            f"staged artifact path targets forbidden filename {parts[-1]!r}: {raw_key!r}"
        )
    if rel_posix.as_posix() == RECEIPT_FILENAME:
        raise ValueError(f"{RECEIPT_FILENAME} is reserved for the staged publisher")
    return rel_posix


def _validate_rewrite_plan_json(raw_text: str) -> None:
    from keeper_manifest.migrate.rewriter import _validate_file_plans_shape  # noqa: PLC0415

    parsed = json_loads_limited(
        raw_text,
        max_bytes=5 * 1024 * 1024,
        max_depth=64,
        label="rewrite-plan.json",
        byte_limit_name="KEEPER_MANIFEST_MAX_REWRITE_PLAN_BYTES",
        depth_limit_name="KEEPER_MANIFEST_MAX_PARSE_DEPTH",
    )
    if not isinstance(parsed, dict):
        raise ValueError("rewrite-plan.json must be a JSON object")
    uid_map = parsed.get("uid_map")
    if not isinstance(uid_map, dict):
        raise ValueError("rewrite-plan.json must contain a uid_map object")
    _validate_file_plans_shape(parsed.get("file_plans"))


def _validate_staged_artifact(rel_posix: PurePosixPath, raw_text: str) -> str | None:
    rel_str = rel_posix.as_posix()
    if rel_str == "rewrite-plan.json":
        _validate_rewrite_plan_json(raw_text)
        return None
    if rel_str == "uid-map.yaml":
        loaded_map = yaml_safe_load_unique(raw_text)
        if loaded_map is not None and not isinstance(loaded_map, dict):
            raise ValueError("uid-map.yaml must parse to a mapping")
        return None
    suffix = rel_posix.suffix.lower()
    if suffix not in {".yaml", ".yml", ".json"}:
        return None
    mandatory_manifest = rel_str in {
        "vault-import.yaml",
        "vault-folders.yaml",
        "secret-scanner-bridge.yaml",
        "pam-environment.yaml",
    }
    parsed = yaml_safe_load_unique(raw_text)
    if mandatory_manifest:
        if not isinstance(parsed, dict):
            raise ValueError(f"{rel_str} must be a valid Keeper Manifest mapping")
        return validate_manifest(parsed)
    if isinstance(parsed, dict) and isinstance(parsed.get("schema"), str):
        return validate_manifest(parsed)
    return None


def publish_migration_bundle(
    output_dir: Path,
    artifacts: Mapping[str, str],
    *,
    converter: str,
    record_count: int = 0,
    requires_plaintext_consent: bool = False,
    allow_plaintext: bool = False,
    executable_paths: AbstractSet[str] = frozenset(),
) -> dict[str, Any]:
    """Stage, schema-validate, and atomically publish migration artifacts + 0o600 receipt."""
    if requires_plaintext_consent and not allow_plaintext:
        raise ValueError(
            "refusing to write plaintext migration artifacts; rerun with "
            "--allow-plaintext-output after reviewing the destination"
        )
    if not artifacts:
        raise ValueError("cannot publish an empty migration artifact bundle")

    normalized_items: list[tuple[PurePosixPath, str, int]] = []
    seen_paths: set[str] = set()
    for raw_key, content in artifacts.items():
        if not isinstance(content, str):
            raise ValueError(f"artifact content for {raw_key!r} must be a string")
        rel_posix = _validate_relative_artifact_key(raw_key)
        posix_str = rel_posix.as_posix()
        if posix_str in seen_paths:
            raise ValueError(f"duplicate staged artifact path: {posix_str}")
        seen_paths.add(posix_str)
        file_mode = (
            0o700 if (posix_str in executable_paths or rel_posix.suffix.lower() == ".sh") else 0o600
        )
        normalized_items.append((rel_posix, content, file_mode))

    safe_converter = (
        re.sub(r"[^a-zA-Z0-9_.-]+", "-", scrub_migration_text(str(converter)).strip()).strip("-")
        or "migrate"
    )

    def _build_receipt(receipt_artifacts: list[dict[str, Any]]) -> tuple[dict[str, Any], str]:
        receipt_doc: dict[str, Any] = {
            "schema": RECEIPT_SCHEMA,
            "converter": safe_converter,
            "status": "published",
            "created_at": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "redacted": True,
            "record_count": max(0, int(record_count)),
            "artifact_count": len(receipt_artifacts),
            "counts": {
                "records": max(0, int(record_count)),
                "artifacts": len(receipt_artifacts),
            },
            "artifacts": receipt_artifacts,
        }
        return receipt_doc, json.dumps(receipt_doc, indent=2) + "\n"

    return fs.publish_staged_bundle(
        output_dir,
        normalized_items,
        receipt_filename=RECEIPT_FILENAME,
        build_receipt=_build_receipt,
        validate_artifact=_validate_staged_artifact,
        stage_prefix=".km-migrate-stage-",
        backup_prefix=".km-migrate-backup-",
        max_file_bytes=10 * 1024 * 1024,
        limit_name="KEEPER_MANIFEST_MIGRATE_MAX_FILE_BYTES",
        label="migration output",
    )
