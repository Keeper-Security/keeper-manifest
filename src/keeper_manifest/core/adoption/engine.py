"""``keeper-manifest adopt`` - adopt legacy migrated records under Keeper Manifest ownership.

Consumes a legacy run-dir (OUTPUT_CONTRACT.md v1.0) and either reports the
adoption plan or writes ``keeper_declarative_manager`` ownership markers on the
matched target records via the Commander SDK.

Run-dir layout expected::

    <run-dir>/
    ├── inventory.json
    ├── manifest.csv
    ├── records_export/          # <source_uid>.json per record (v1.x)
    ├── audit.log                # or records_export/audit.log
    └── SHA256SUMS.txt
"""

from __future__ import annotations

import csv
import json
import logging
import os
import re
import sys
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml
from rich.console import Console

from keeper_manifest._obs import get_logger
from keeper_manifest.core.adoption.integrity import (
    _artifact_is_dir,
    _max_manifest_csv_rows,
    _read_json_artifact,
    _read_text_artifact,
    _safe_open,
    artifact_exists,
    artifact_path,
)
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.metadata import (
    MARKER_FIELD_LABEL,
    decode_marker,
    encode_marker,
    is_accepted_manager,
    is_ownership_marker_label,
    serialize_marker,
)
from keeper_manifest.core.record_type_aliases import RECORD_TYPE_ALIASES as _aliases
from keeper_manifest.core.safe_text import safe_rich_text
from keeper_manifest.core.vault_models import (
    _VAULT_PAM_CANONICAL_BY_LOWER,
    VAULT_SUPPORTED_RECORD_TYPES,
)

EXIT_OK = 0
EXIT_GENERIC = 1
EXIT_FORMAT = 2
EXIT_CAPABILITY = 5
DEFAULT_MAX_ARTIFACT_BYTES = 100 * 1024 * 1024
DEFAULT_MAX_ARTIFACT_DEPTH = 64
DEFAULT_MAX_MANIFEST_CSV_ROWS = 1000000
DEFAULT_MAX_SIGNATURE_PUBKEY_BYTES = 16 * 1024
DEFAULT_COMMANDER_SERVER_ALLOWLIST = (
    "keepersecurity.com",
    "keepersecurity.eu",
    "keepersecurity.com.au",
    "govcloud.keepersecurity.us",
)
_LOG = get_logger(__name__)
_SOURCE_UID_PATTERN = re.compile("^[A-Za-z0-9_-]{1,64}$")
_SHA256SUMS_PATH_PATTERN = re.compile("^[A-Za-z0-9_./-]+$")


def _validate_source_uid(source_uid: str) -> str:
    """Validate that source_uid contains only safe characters.

    Rejects path traversal attempts (../, /), null bytes, length > 64,
    and any non-[A-Za-z0-9_-] characters.

    Returns the validated source_uid (unchanged on success).
    Raises ImportError on any violation.
    """
    if not isinstance(source_uid, str):
        raise ImportError(f"source_uid must be string, got {type(source_uid).__name__}")
    if not _SOURCE_UID_PATTERN.match(source_uid):
        raise ImportError(
            f"source_uid {source_uid[:32]!r} contains invalid characters (allowed: [A-Za-z0-9_-]{{1,64}}); rejecting to prevent path traversal"
        )
    return source_uid


def _safe_export_path(records_export_dir: Path, source_uid: str) -> Path:
    """Build the records-export path with traversal-resistance.

    Validates source_uid and confinement. Captured operations retain the
    logical name; standalone reads resolve it to prevent symlink escape.
    """
    validated = _validate_source_uid(source_uid)
    candidate = artifact_path(records_export_dir / f"{validated}.json")
    base = artifact_path(records_export_dir)
    if not candidate.is_relative_to(base):
        raise ImportError(
            f"refusing path traversal: {validated!r} resolves outside records-export dir"
        )
    return candidate


_SUPPORTED_CONTRACT_VERSIONS = {"1.0", "1.1"}
_DEFAULT_CONTRACT_VERSION = "1.0"
_SUPPORTED_INVENTORY_SCHEMA_VERSIONS = frozenset({"1.0", "1.1"})
_RECORDS_EXPORT_DIR_NAMES = ("records_export", "records-export")
_REQUIRED_SHA256SUM_FILES = frozenset({"inventory.json", "manifest.csv", "records_import.json"})
_RECORD_TYPE_CACHE: dict[str, list[dict[str, Any]]] = {}
_COMMANDER_SESSION: Any = None


def _has_ownership_marker(record_export: dict[str, Any]) -> bool:
    for field in record_export.get("custom") or []:
        if is_ownership_marker_label(field.get("label")):
            return True
    return False


def _read_suspect_marker(export_path: Path, suspect_threshold: int) -> bool:
    """Read suspect marker from records-export JSON.

    Fail-CLOSED on parse errors: any unreadable / corrupt JSON marker is
    treated as suspect=True. This prevents an attacker from bypassing
    the marker by appending one trailing byte to corrupt parsing.

    If --suspect-threshold is 0 (no records allowed suspect) and parse
    fails, raise a hard ImportError instead of silently passing.
    """
    try:
        data = _read_json_artifact(export_path)
        return bool(data.get("suspect", False)) or _has_ownership_marker(data)
    except (OSError, json.JSONDecodeError, ImportError) as e:
        if suspect_threshold == 0:
            raise ImportError(
                f"records-export JSON {export_path.name} unreadable ({type(e).__name__}); --suspect-threshold=0 forbids any suspect records, refusing to proceed"
            ) from e
        logging.warning(
            "records-export JSON %s unreadable (%s); treating as suspect=True (fail-closed)",
            export_path.name,
            type(e).__name__,
        )
        return True


def _parse_manifest_csv(csv_path: Path) -> list[dict[str, str]]:
    with _safe_open(csv_path, newline="", encoding="utf-8") as fh:

        def content_lines() -> Iterator[str]:
            header_seen = False
            for line in fh:
                if not header_seen:
                    if not line.strip() or line.lstrip().startswith("#"):
                        continue
                    header_seen = True
                yield line

        reader = csv.DictReader(content_lines())
        rows: list[dict[str, str]] = []
        max_rows = _max_manifest_csv_rows()
        for index, row in enumerate(reader, start=1):
            if index > max_rows:
                _LOG.info(
                    "adopt_import.resource_limit.applied",
                    extra={
                        "event": "adopt_import.resource_limit.applied",
                        "limit": "KEEPER_MANIFEST_MAX_MANIFEST_CSV_ROWS",
                        "value": max_rows,
                        "rows": index,
                    },
                )
                raise ImportError(
                    f"manifest.csv row count exceeds KEEPER_MANIFEST_MAX_MANIFEST_CSV_ROWS={max_rows}"
                )
            rows.append(row)
        return rows


def _records_export_dirname(run_dir: Path) -> str | None:
    """Return the migration per-record export dirname when one is present."""
    canonical, deprecated = _RECORDS_EXPORT_DIR_NAMES
    canonical_exists = _artifact_is_dir(run_dir / canonical)
    deprecated_exists = _artifact_is_dir(run_dir / deprecated)
    if canonical_exists:
        if deprecated_exists:
            _LOG.warning(
                "both %s/ and %s/ exist; using canonical %s/",
                canonical,
                deprecated,
                canonical,
                extra={
                    "event": "adopt_import.records_export_dir.both_present",
                    "canonical": canonical,
                    "deprecated": deprecated,
                    "selected": canonical,
                },
            )
        return canonical
    if deprecated_exists:
        _LOG.warning(
            "%s/ is deprecated; use canonical %s/",
            deprecated,
            canonical,
            extra={
                "event": "adopt_import.records_export_dir.deprecated",
                "canonical": canonical,
                "deprecated": deprecated,
                "selected": deprecated,
            },
        )
        return deprecated
    return None


def _records_export_dir(run_dir: Path) -> Path:
    """Return the migration per-record export dir, accepting legacy spelling."""
    dirname = _records_export_dirname(run_dir)
    return run_dir / (dirname or _RECORDS_EXPORT_DIR_NAMES[0])


def _build_inventory_lookup(inv_path: Path) -> dict[str, dict[str, Any]]:
    if not inv_path.exists():
        raise ImportError(
            "inventory.json missing - cannot build entity lookup. Refusing to consume run-dir without inventory."
        )
    try:
        data = _read_json_artifact(inv_path)
    except (OSError, ImportError) as e:
        raise ImportError(
            f"inventory.json unreadable: {type(e).__name__}. Refusing to consume."
        ) from e
    except json.JSONDecodeError as e:
        raise ImportError(
            f"inventory.json malformed: {type(e).__name__}. Refusing to consume."
        ) from e
    if not isinstance(data, dict):
        raise ImportError("inventory.json must contain a JSON object")
    lookup: dict[str, dict[str, Any]] = {}
    entities = data.get("entities", {})
    if not isinstance(entities, dict):
        raise ImportError("inventory.json entities must contain a JSON object")
    for _collection, items in entities.items():
        if not isinstance(items, list):
            continue
        for item in items:
            if not isinstance(item, dict):
                continue
            uid = item.get("uid") or item.get("target_uid") or item.get("record_uid")
            if uid:
                lookup[str(uid)] = item
    return lookup


@dataclass
class _AdoptionRow:
    source_uid: str
    target_uid: str
    title: str
    record_type: str
    suspect: bool


def _collect_rows(
    manifest_rows: list[dict[str, str]],
    records_export_dir: Path,
    verbose: bool,
    console: Console,
    suspect_threshold: int = 0,
) -> tuple[list[_AdoptionRow], int, int]:
    """Return (paired_rows, unpaired_count, skipped_count)."""
    paired: list[_AdoptionRow] = []
    unpaired_count = 0
    skipped_count = 0
    for row in manifest_rows:
        if not isinstance(row, dict):
            raise ImportError("manifest.csv row must be a mapping")
        status = (row.get("status") or "").strip()
        target_uid = (row.get("target_uid") or "").strip()
        source_uid = (row.get("source_uid") or "").strip()
        title = (row.get("title") or "").strip()
        record_type = (row.get("type") or "").strip()
        if status != "paired" or not target_uid:
            if status in ("unpaired", "ambiguous"):
                unpaired_count += 1
            else:
                skipped_count += 1
            if verbose:
                console.print(
                    f"  skip [{safe_rich_text(status)}]: "
                    f"{safe_rich_text(source_uid or '(no source_uid)')}"
                )
            continue
        export_path = _safe_export_path(records_export_dir, source_uid)
        if not source_uid or not artifact_exists(export_path):
            unpaired_count += 1
            if verbose:
                console.print(
                    "  [yellow]unpaired:[/] "
                    f"{safe_rich_text(source_uid or '(missing source_uid)')} "
                    "has no per-record export"
                )
            continue
        suspect = False
        suspect = _read_suspect_marker(export_path, suspect_threshold)
        if suspect and verbose:
            console.print(
                f"  [yellow]suspect:[/] {safe_rich_text(source_uid)} flagged by records-export"
            )
        paired.append(
            _AdoptionRow(
                source_uid=source_uid,
                target_uid=target_uid,
                title=title,
                record_type=record_type,
                suspect=suspect,
            )
        )
    return (paired, unpaired_count, skipped_count)


def _normalise_record_type(raw: str) -> tuple[str, bool]:
    """Map migration / Commander type names to Keeper Manifest canonical names.

    Returns ``(canonical_type, is_custom)`` where ``is_custom`` is ``True``
    for any type not in ``VAULT_SUPPORTED_RECORD_TYPES``.

    Known aliases are resolved; unknown types pass through unchanged and are
    flagged as custom.  An ``[blue]info:[/]`` message is printed to stderr -
    custom types are expected for admin-defined vaults, not an error condition.
    """
    raw_stripped = (raw or "").strip()
    if not raw_stripped:
        return ("login", False)
    pam = _VAULT_PAM_CANONICAL_BY_LOWER.get(raw_stripped.lower())
    if pam is not None:
        return (pam, False)
    result = _aliases.get(raw_stripped, raw_stripped)
    is_custom = result not in VAULT_SUPPORTED_RECORD_TYPES
    if is_custom:
        from rich.console import Console

        from keeper_manifest.core.boundaries import output as km_output

        km_output.emit_rich_segments(
            [
                ("info:", "blue"),
                (
                    f" custom record type {raw!r} - manifest entry will be generated with empty fields; review and add field definitions",
                    None,
                ),
            ],
            console=Console(stderr=True),
        )
    return (result, is_custom)


def _open_commander_session(config_path: str) -> Any:
    """Open or reuse a Commander session, with non-interactive guard.

    Refusing api.login() in non-interactive contexts where session_token is empty,
    to avoid empty-stdin lockout risk.
    """
    global _COMMANDER_SESSION
    if _COMMANDER_SESSION is not None:
        return _COMMANDER_SESSION
    from keeper_manifest.providers._commander_facade import (
        keeper_api_module,
        keeper_params_class,
    )

    _api = keeper_api_module()
    KeeperParams = keeper_params_class()

    params = KeeperParams(config_filename=config_path)
    token = getattr(params, "session_token", "") or ""
    if not token and (not sys.stdin.isatty()):
        raise RuntimeError(
            "No valid session token + non-interactive context - refusing _api.login() to avoid empty-stdin lockout. Run keeper login interactively first to populate session_token."
        )
    _api.login(params)
    _api.sync_down(params, record_types=True)
    _COMMANDER_SESSION = params
    return params


def _resolve_from_record_type_cache(
    params: Any, type_name: str, stderr_console: Console
) -> list[dict[str, Any]]:
    cache = getattr(params, "record_type_cache", {}) or {}
    type_info = cache.get(type_name)
    if type_info is None:
        from keeper_manifest.core.boundaries import output as km_output

        km_output.emit_rich_segments(
            [
                ("warn:", "yellow"),
                (
                    f" custom type {type_name!r} not found in record_type_cache - leaving fields empty",
                    None,
                ),
            ],
            console=stderr_console,
        )
        return []
    raw_fields = getattr(type_info, "fields", None) or []
    result: list[dict[str, Any]] = []
    for f in raw_fields:
        field_type = getattr(f, "field_type", None) or getattr(f, "type", None)
        label = getattr(f, "label", None)
        if field_type:
            entry: dict[str, Any] = {"type": str(field_type)}
            if label:
                entry["label"] = str(label)
            result.append(entry)
    return result


def _fetch_custom_type_fields(config_path: Path, type_name: str) -> list[dict[str, Any]]:
    """Resolve fields for a custom record type via Commander record_type_cache.

    Cached by type_name; opens Commander session once per process.
    Raises RuntimeError when Commander dependency is present but the fetch fails
    (other than ImportError - missing keepercommander yields [] plus warn).
    """
    if type_name in _RECORD_TYPE_CACHE:
        return _RECORD_TYPE_CACHE[type_name]
    stderr_console = Console(stderr=True)
    cmd_adopt_mod = sys.modules.get("keeper_manifest.cli.cmd_adopt")
    open_session = getattr(cmd_adopt_mod, "_open_commander_session", _open_commander_session)
    try:
        params = open_session(str(config_path))
        fields = _resolve_from_record_type_cache(params, type_name, stderr_console)
    except Exception as exc:
        if isinstance(exc, ImportError) or (
            isinstance(exc, CapabilityError) and isinstance(exc.__cause__, ImportError)
        ):
            from keeper_manifest.core.boundaries import output as km_output

            km_output.emit_rich_segments(
                [
                    ("warn:", "yellow"),
                    (
                        f" keepercommander not installed - cannot resolve custom type fields: {type(exc).__name__}",
                        None,
                    ),
                ],
                console=stderr_console,
            )
            return []
        raise RuntimeError(
            f"failed to fetch custom type fields from Commander: {type(exc).__name__}"
        ) from exc
    _RECORD_TYPE_CACHE[type_name] = fields
    return fields


def _commander_server_allowlist() -> set[str]:
    raw = os.environ.get("KEEPER_MANIFEST_COMMANDER_SERVER_ALLOWLIST")
    if raw is None:
        return set(DEFAULT_COMMANDER_SERVER_ALLOWLIST)
    return {item.strip().lower() for item in raw.split(",") if item.strip()}


def _validate_commander_config(config_path: Path) -> dict[str, Any]:
    from keeper_manifest.core.resource_limits import (  # noqa: PLC0415
        ResourceLimitError,
        json_loads_limited,
    )

    try:
        data = json_loads_limited(
            _read_text_artifact(config_path),
            max_bytes=1 * 1024 * 1024,
            max_depth=64,
            label="commander config",
            byte_limit_name="KEEPER_MANIFEST_MAX_CONFIG_BYTES",
            depth_limit_name="KEEPER_MANIFEST_MAX_PARSE_DEPTH",
        )
    except json.JSONDecodeError as e:
        raise ImportError(f"--commander-config has invalid JSON: {type(e).__name__}") from e
    except ResourceLimitError as e:
        if isinstance(e.__cause__, json.JSONDecodeError):
            raise ImportError(
                f"--commander-config has invalid JSON: {type(e.__cause__).__name__}"
            ) from e
        raise ImportError(f"--commander-config unreadable: {type(e).__name__}") from e
    except (OSError, ImportError) as e:
        raise ImportError(f"--commander-config unreadable: {type(e).__name__}") from e
    if not isinstance(data, dict):
        raise ImportError("--commander-config must contain a JSON object")
    server = str(data.get("server", "") or "").strip().lower()
    if not server:
        return data
    allowlist = _commander_server_allowlist()
    if server not in allowlist:
        raise ImportError(
            f"--commander-config server {server!r} is not allowed (allowed: {sorted(allowlist)})"
        )
    return data


def _build_manifest_yaml(
    paired: list[_AdoptionRow], manifest_name: str, commander_config: Path | None = None
) -> str:
    if not paired:
        return "schema: keeper-vault.v1\nrecords: []\n"
    header = "schema: keeper-vault.v1\nrecords:\n"
    record_blocks: list[str] = []
    for row in paired:
        normalised_type, is_custom = _normalise_record_type(row.record_type)
        entry: dict[str, Any] = {
            "uid_ref": f"adopt.{row.record_type}.{row.source_uid}",
            "type": normalised_type,
            "title": row.title,
            "keeper_uid": row.target_uid,
        }
        if is_custom:
            if commander_config is not None:
                fields = _fetch_custom_type_fields(commander_config, normalised_type)
            else:
                fields = []
            entry["fields"] = fields
        block = yaml.safe_dump([entry], sort_keys=False, allow_unicode=True)
        if is_custom:
            block = (
                "# custom record type - Keeper Manifest has no field schema for this type\n" + block
            )
        record_blocks.append(block)
    return header + "".join(record_blocks)


def _find_write_anchor(path: Path) -> Path | None:
    """Return the enclosing cwd or git-repo root for *path*, if any."""
    candidate = path.expanduser().absolute()
    cwd = Path.cwd().absolute()
    try:
        candidate.relative_to(cwd)
        return cwd
    except ValueError:
        pass
    for parent in candidate.parents:
        if (parent / ".git").exists():
            return parent
    return None


def _write_output_manifest(output: Path, content: str, console: Console) -> bool:
    from keeper_manifest.core.path_guard import (
        atomic_write_text,
        is_symlink_or_junction,
        reject_symlink_ancestors,
        validate_repo_write_target,
    )

    try:
        raw_out = output.expanduser()
        if is_symlink_or_junction(raw_out) or is_symlink_or_junction(raw_out.absolute().parent):
            console.print("[red]error:[/] refusing to write manifest YAML through a symlink")
            return False
        anchor = _find_write_anchor(raw_out)
        if anchor is not None:
            reject_symlink_ancestors(raw_out, anchor, label="adopt output manifest")
            rel = raw_out.absolute().relative_to(anchor) if raw_out.is_absolute() else raw_out
            validate_repo_write_target(rel, label="adopt output manifest")
            atomic_write_text(raw_out, content, mode=0o600, root=anchor)
        else:
            atomic_write_text(raw_out, content, mode=0o600, label="adopt output manifest")
    except (OSError, ValueError) as exc:
        from keeper_manifest.core.boundaries import output as km_output

        km_output.emit_rich_segments(
            [("error:", "red"), (f" cannot write manifest YAML: {type(exc).__name__}", None)],
            console=console,
        )
        return False
    return True


def _write_markers(
    paired: list[_AdoptionRow], manifest_name: str, console: Console, verbose: bool
) -> list[dict[str, Any]]:
    """Write ownership markers only after proving native target-record ownership.

    Returns a list of outcome dicts (uid, keeper_uid, status, reason).
    """
    try:
        from keeper_manifest.providers.commander_cli import CommanderCliProvider
    except ImportError as exc:
        from keeper_manifest.core.boundaries import output as km_output

        km_output.emit_rich_segments(
            [("error:", "red"), (f" commander provider unavailable: {type(exc).__name__}", None)],
            console=console,
        )
        sys.exit(EXIT_CAPABILITY)
    provider = CommanderCliProvider()
    outcomes: list[dict[str, Any]] = []
    for row in paired:
        marker = encode_marker(
            uid_ref=f"adopt.{row.record_type}.{row.source_uid}",
            manifest=manifest_name,
            resource_type=row.record_type or "login",
            applied_by="adopt/import",
        )
        try:

            def write_owned_marker() -> None:
                from keeper_manifest.providers._commander_facade import (
                    keeper_api_module,
                    keeper_record_management_module,
                    keeper_vault_module,
                )
                from keeper_manifest.providers._write_leases import require_verified_owner_flag

                api = keeper_api_module()
                record_management = keeper_record_management_module()
                vault = keeper_vault_module()

                params = provider._get_keeper_params()
                api.sync_down(params)
                owners = getattr(params, "record_owner_cache", None)
                # A signed migration artifact, edit access, or matching account UID
                # is not owner proof. Sync-down's native flag is scoped to this login.
                if not require_verified_owner_flag(owners, row.target_uid):
                    raise CapabilityError(
                        reason="adoption target native ownership cannot be proven",
                        next_action="use a record owned by the authenticated Keeper account",
                    )
                record = vault.KeeperRecord.load(params, row.target_uid)
                if not isinstance(record, vault.TypedRecord) or record.record_uid != row.target_uid:
                    raise CapabilityError(
                        reason="adoption target is not the requested native TypedRecord",
                        next_action="verify the target UID and record type before adopting",
                    )
                payload = serialize_marker(marker)
                marker_matches = [
                    field for field in record.custom if is_ownership_marker_label(field.label)
                ]
                if len(marker_matches) > 1:
                    raise CapabilityError(
                        reason=(
                            f"adoption target {row.target_uid} has {len(marker_matches)} "
                            "matching ownership marker fields"
                        ),
                        next_action="remove duplicate ownership marker fields before adopting",
                    )
                existing = marker_matches[0] if marker_matches else None
                if existing is not None:
                    raw_items = (
                        existing.value if isinstance(existing.value, list) else [existing.value]
                    )
                    non_empty = [item for item in raw_items if item not in (None, "", [])]
                    if len(non_empty) > 1:
                        raise CapabilityError(
                            reason=(
                                f"adoption target {row.target_uid} has {len(non_empty)} "
                                "ownership marker values"
                            ),
                            next_action=(
                                "remove or reconcile duplicate ownership marker values before "
                                "adopting"
                            ),
                        )
                    for raw_existing in non_empty:
                        decoded = decode_marker(
                            raw_existing
                            if isinstance(raw_existing, (str, dict))
                            else str(raw_existing)
                        )
                        if (
                            not isinstance(decoded, Mapping)
                            or not is_accepted_manager(decoded.get("manager"))
                            or str(decoded.get("manifest") or "") != manifest_name
                        ):
                            raise CapabilityError(
                                reason=(
                                    f"adoption target {row.target_uid} already carries an "
                                    "ownership marker for a different manager or manifest"
                                ),
                                next_action=(
                                    "remove or reconcile the existing ownership marker before "
                                    "adopting"
                                ),
                            )
                    existing.type = "text"
                    existing.label = MARKER_FIELD_LABEL
                    existing.value = [payload]
                else:
                    record.custom.append(
                        vault.TypedField.new_field("text", payload, MARKER_FIELD_LABEL)
                    )
                record_management.update_record(params, record)
                api.sync_down(params)

            # Recheck ownership inside every attempt, including after re-login.
            # The generic marker helper retries internally without this guard.
            provider._with_keeper_session_refresh(write_owned_marker)
            outcomes.append(
                {
                    "source_uid": row.source_uid,
                    "target_uid": row.target_uid,
                    "title": row.title,
                    "status": "adopted",
                }
            )
            if verbose:
                console.print(
                    f"  [green]adopted:[/] {safe_rich_text(row.title)} → "
                    f"{safe_rich_text(row.target_uid)}"
                )
        except Exception as exc:
            outcomes.append(
                {
                    "source_uid": row.source_uid,
                    "target_uid": row.target_uid,
                    "title": row.title,
                    "status": "error",
                    "reason": type(exc).__name__,
                }
            )
            from keeper_manifest.core.boundaries import output as km_output

            km_output.emit_rich_segments(
                [
                    ("  ", None),
                    ("error:", "red"),
                    (
                        f" {safe_rich_text(row.title)} ({safe_rich_text(row.target_uid)}): "
                        f"{type(exc).__name__}",
                        None,
                    ),
                ],
                console=console,
            )
    return outcomes
