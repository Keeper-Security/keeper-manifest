"""Private file output, staged bundle publication, and redacted receipt helpers."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import stat
import tempfile
from collections.abc import Iterable, Mapping
from collections.abc import Set as AbstractSet
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath
from typing import Any

import yaml

from keeper_manifest.core.path_guard import atomic_write_text
from keeper_manifest.core.redact import (
    REDACTED,
    extract_structured_secrets,
    redact_command_output,
    scrub_diagnostic_context,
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


_OS_ROOT_ALIAS_NAMES = frozenset({"tmp", "var", "etc"})


def _is_canonical_os_root_alias(candidate: Path) -> bool:
    """Return True when *candidate* is a canonical macOS root alias (/tmp, /var, /etc)."""
    if candidate.parent != Path("/") or candidate.name not in _OS_ROOT_ALIAS_NAMES:
        return False
    expected_target = Path("/private") / candidate.name
    try:
        link_dest = candidate.parent / os.readlink(candidate)
        return (
            link_dest == expected_target
            and not expected_target.is_symlink()
            and candidate.resolve(strict=True) == expected_target
        )
    except OSError:
        return False


def reject_symlink_path(path: Path, *, check_children: bool = False) -> Path:
    """Reject symlinked paths or parent segments BEFORE calling .resolve()."""
    raw_value = os.fspath(path)
    if "\x00" in raw_value:
        raise ValueError("migration path contains a NUL byte")
    expanded = Path(raw_value).expanduser()
    if expanded.is_symlink():
        raise ValueError(f"refusing symlinked migration path: {expanded}")
    for candidate in expanded.parents:
        if candidate.is_symlink() and not _is_canonical_os_root_alias(candidate):
            raise ValueError(f"refusing symlinked migration path: {candidate}")
    if check_children and expanded.exists():
        if not expanded.is_dir():
            raise ValueError(f"migration output path is not a directory: {expanded}")
        for root, dirs, names in os.walk(expanded, followlinks=False):
            root_path = Path(root)
            for entry_name in (*dirs, *names):
                child = root_path / entry_name
                if child.is_symlink():
                    raise ValueError(f"refusing symlink inside migration output directory: {child}")
    return expanded


def prepare_plaintext_output(output_dir: Path, *, allow_plaintext: bool) -> None:
    """Require explicit consent and private directory permissions for secret output."""
    if not allow_plaintext:
        raise ValueError(
            "refusing to write plaintext migration artifacts; rerun with "
            "--allow-plaintext-output after reviewing the destination"
        )
    expanded = reject_symlink_path(output_dir, check_children=True)
    expanded.mkdir(parents=True, exist_ok=True, mode=0o700)
    expanded.chmod(0o700)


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
    rel_posix = PurePosixPath(normalized)
    if rel_posix.is_absolute() or normalized.startswith("/"):
        raise ValueError(f"staged artifact path must be relative: {raw_key!r}")
    parts = rel_posix.parts
    if not parts or any(part in {"", ".", ".."} for part in parts):
        raise ValueError(f"staged artifact path contains invalid segment: {raw_key!r}")
    if any(part.startswith(".") for part in parts[:-1]):
        raise ValueError(f"staged artifact path may not target hidden directories: {raw_key!r}")
    if rel_posix.as_posix() == RECEIPT_FILENAME:
        raise ValueError(f"{RECEIPT_FILENAME} is reserved for the staged publisher")
    return rel_posix


def _write_staged_file(path: Path, content: str, *, mode: int) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(path, flags, mode)
    try:
        if hasattr(os, "fchmod"):  # absent on native Windows; mode is POSIX-only
            os.fchmod(fd, mode)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
    except BaseException:
        try:
            os.close(fd)
        except OSError:
            pass
        raise


def _validate_rewrite_plan_json(raw_text: str) -> None:
    from keeper_manifest.migrate.rewriter import _validate_file_plans_shape  # noqa: PLC0415

    try:
        parsed = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"rewrite-plan.json is not valid JSON: {exc}") from exc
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
        loaded_map = yaml.safe_load(raw_text)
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
    parsed = yaml.safe_load(raw_text)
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

    target_dir = reject_symlink_path(output_dir, check_children=True)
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

    parent_dir = target_dir.parent if str(target_dir.parent) != "" else Path(".")
    reject_symlink_path(target_dir)
    parent_dir.mkdir(parents=True, exist_ok=True)
    reject_symlink_path(target_dir)

    stage_dir = Path(tempfile.mkdtemp(prefix=".km-migrate-stage-", dir=str(parent_dir)))
    stage_dir.chmod(0o700)
    try:
        receipt_artifacts: list[dict[str, Any]] = []
        for rel_posix, content, file_mode in normalized_items:
            staged_path = stage_dir.joinpath(*rel_posix.parts)
            for parent in reversed(staged_path.parents):
                if parent == stage_dir or stage_dir not in parent.parents and parent != stage_dir:
                    continue
                parent.mkdir(exist_ok=True, mode=0o700)
                parent.chmod(0o700)
            if staged_path.parent != stage_dir:
                staged_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
                curr = staged_path.parent
                while curr != stage_dir and stage_dir in curr.parents:
                    curr.chmod(0o700)
                    curr = curr.parent
            _write_staged_file(staged_path, content, mode=file_mode)
            detected_schema = _validate_staged_artifact(rel_posix, content)
            raw_bytes = staged_path.read_bytes()
            receipt_artifacts.append(
                {
                    "path": rel_posix.as_posix(),
                    "sha256": hashlib.sha256(raw_bytes).hexdigest(),
                    "bytes": len(raw_bytes),
                    "schema": detected_schema,
                    "mode": f"{file_mode:04o}",
                }
            )

        safe_converter = (
            re.sub(r"[^a-zA-Z0-9_.-]+", "-", scrub_migration_text(str(converter)).strip()).strip(
                "-"
            )
            or "migrate"
        )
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
        receipt_text = json.dumps(receipt_doc, indent=2) + "\n"
        _write_staged_file(stage_dir / RECEIPT_FILENAME, receipt_text, mode=0o600)

        reject_symlink_path(target_dir, check_children=True)
        if not target_dir.exists():
            stage_dir.chmod(0o700)
            os.replace(stage_dir, target_dir)
            target_dir.chmod(0o700)
            return receipt_doc

        backup_dir = Path(tempfile.mkdtemp(prefix=".km-migrate-backup-", dir=str(parent_dir)))
        backup_dir.chmod(0o700)
        prev_mode = stat.S_IMODE(target_dir.lstat().st_mode)
        target_dir.chmod(0o700)

        backed_up: list[tuple[Path, Path]] = []
        created_files: list[Path] = []
        created_dirs: list[Path] = []
        commit_order: list[PurePosixPath] = [item[0] for item in normalized_items]
        commit_order.append(PurePosixPath(RECEIPT_FILENAME))

        try:
            for rel_posix in commit_order:
                src_file = stage_dir.joinpath(*rel_posix.parts)
                dst_file = target_dir.joinpath(*rel_posix.parts)
                if dst_file.parent != target_dir:
                    missing_parents: list[Path] = []
                    probe = dst_file.parent
                    while probe != target_dir:
                        if probe.is_symlink():
                            raise ValueError(
                                f"refusing symlink inside migration output directory: {probe}"
                            )
                        if not probe.exists():
                            missing_parents.append(probe)
                        probe = probe.parent
                    for new_dir in reversed(missing_parents):
                        new_dir.mkdir(mode=0o700)
                        new_dir.chmod(0o700)
                        created_dirs.append(new_dir)
                if dst_file.is_symlink():
                    raise ValueError(
                        f"refusing symlink inside migration output directory: {dst_file}"
                    )
                if dst_file.exists():
                    if dst_file.is_dir():
                        raise ValueError(
                            f"cannot overwrite directory with migration file: {dst_file}"
                        )
                    bak_file = backup_dir.joinpath(*rel_posix.parts)
                    bak_file.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
                    os.replace(dst_file, bak_file)
                    backed_up.append((dst_file, bak_file))
                else:
                    created_files.append(dst_file)
                os.replace(src_file, dst_file)
        except BaseException as commit_exc:
            for new_file in reversed(created_files):
                try:
                    new_file.unlink(missing_ok=True)
                except OSError:
                    pass
            restore_failures: list[str] = []
            for dst_file, bak_file in reversed(backed_up):
                try:
                    if bak_file.exists():
                        os.replace(bak_file, dst_file)
                except OSError as restore_exc:
                    restore_failures.append(f"{dst_file} (backup: {bak_file}: {restore_exc})")
            for new_dir in reversed(created_dirs):
                try:
                    new_dir.rmdir()
                except OSError:
                    pass
            try:
                target_dir.chmod(prev_mode or 0o700)
            except OSError:
                pass
            if not restore_failures:
                shutil.rmtree(backup_dir, ignore_errors=True)
                raise
            shutil.rmtree(stage_dir, ignore_errors=True)
            raise OSError(
                f"{commit_exc}; automatic rollback incomplete — recoverable backups preserved "
                f"in {backup_dir}: {', '.join(restore_failures)}"
            ) from commit_exc

        shutil.rmtree(backup_dir, ignore_errors=True)
        shutil.rmtree(stage_dir, ignore_errors=True)
        target_dir.chmod(0o700)
        return receipt_doc
    except BaseException:
        if stage_dir.exists():
            shutil.rmtree(stage_dir, ignore_errors=True)
        raise
