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

import errno
import hashlib
import json
import logging
import os
import re
import stat
import sys
from pathlib import Path, PurePosixPath
from typing import IO, Any, cast

from rich.console import Console

from keeper_manifest._obs import get_logger
from keeper_manifest.cli.audit_chain import (
    verify_audit_log,
)
from keeper_manifest.core.resource_limits import (
    ResourceLimitError,
    json_loads_limited,
    positive_int_env,
    read_text_limited,
)
from keeper_manifest.security.keeper_pubkey import (
    KeeperSessionRequired,
    fetch_minisign_pubkey_from_keeper,
)
from keeper_manifest.security.minisign import MinisignVerificationError, verify_sha256sums_signature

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


def _max_artifact_bytes() -> int:
    raw = os.environ.get("KEEPER_MANIFEST_MAX_ARTIFACT_BYTES")
    if raw is None:
        return DEFAULT_MAX_ARTIFACT_BYTES
    try:
        value = int(raw)
    except ValueError as exc:
        raise ImportError("KEEPER_MANIFEST_MAX_ARTIFACT_BYTES must be an integer") from exc
    if value <= 0:
        raise ImportError("KEEPER_MANIFEST_MAX_ARTIFACT_BYTES must be greater than 0")
    return value


def _max_manifest_csv_rows() -> int:
    raw = os.environ.get("KEEPER_MANIFEST_MAX_MANIFEST_CSV_ROWS")
    if raw is None:
        return DEFAULT_MAX_MANIFEST_CSV_ROWS
    try:
        value = int(raw)
    except ValueError as exc:
        raise ImportError("KEEPER_MANIFEST_MAX_MANIFEST_CSV_ROWS must be an integer") from exc
    if value <= 0:
        raise ImportError("KEEPER_MANIFEST_MAX_MANIFEST_CSV_ROWS must be greater than 0")
    return value


def _max_artifact_depth() -> int:
    try:
        return positive_int_env("KEEPER_MANIFEST_MAX_ARTIFACT_DEPTH", DEFAULT_MAX_ARTIFACT_DEPTH)
    except ResourceLimitError as exc:
        raise ImportError(str(exc)) from exc


def _max_signature_pubkey_bytes() -> int:
    try:
        return positive_int_env(
            "KEEPER_MANIFEST_SIGNATURE_PUBKEY_MAX_BYTES", DEFAULT_MAX_SIGNATURE_PUBKEY_BYTES
        )
    except ResourceLimitError as exc:
        raise ImportError(str(exc)) from exc


def _safe_open(
    path: Path, mode: str = "r", *, encoding: str | None = "utf-8", newline: str | None = None
) -> IO[Any]:
    """Open an input artifact after symlink, mode, and size checks."""
    if not set(mode) & {"r", "+"}:
        raise ValueError("_safe_open is only for reading existing input artifacts")
    try:
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(path, flags)
    except OSError as exc:
        if exc.errno in {errno.ELOOP, errno.EMLINK}:
            raise ImportError(f"{path.name} is a symlink; refusing to read input artifact") from exc
        raise ImportError(f"{path.name} unreadable: {type(exc).__name__}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ImportError(f"{path.name} is not a regular file; refusing to read input artifact")
        if st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            logging.warning(
                "input artifact %s is group/world-writable; continuing with warning", path
            )
        max_bytes = _max_artifact_bytes()
        if st.st_size > max_bytes:
            raise ImportError(
                f"{path.name} is {st.st_size} bytes, exceeding KEEPER_MANIFEST_MAX_ARTIFACT_BYTES={max_bytes}"
            )
    except Exception:
        os.close(fd)
        raise
    if "b" in mode:
        return open(fd, mode, closefd=True)
    return open(fd, mode, encoding=encoding, newline=newline, closefd=True)


def _read_json_artifact(path: Path) -> Any:
    raw = _read_text_artifact(path)
    try:
        return json_loads_limited(
            raw,
            max_bytes=_max_artifact_bytes(),
            max_depth=_max_artifact_depth(),
            label=path.name,
            byte_limit_name="KEEPER_MANIFEST_MAX_ARTIFACT_BYTES",
            depth_limit_name="KEEPER_MANIFEST_MAX_ARTIFACT_DEPTH",
        )
    except ResourceLimitError as exc:
        raise ImportError(str(exc)) from exc


def _read_text_artifact(path: Path) -> str:
    with _safe_open(path, "r", encoding="utf-8") as fh:
        return cast(str, fh.read())


def _read_bytes_artifact(path: Path) -> bytes:
    with _safe_open(path, "rb", encoding=None) as fh:
        return cast(bytes, fh.read())


_SUPPORTED_CONTRACT_VERSIONS = {"1.0", "1.1"}
_DEFAULT_CONTRACT_VERSION = "1.0"
_SUPPORTED_INVENTORY_SCHEMA_VERSIONS = frozenset({"1.0", "1.1"})
_RECORDS_EXPORT_DIR_NAMES = ("records_export", "records-export")
_REQUIRED_SHA256SUM_FILES = frozenset({"inventory.json", "manifest.csv", "records_import.json"})
_RECORD_TYPE_CACHE: dict[str, list[dict[str, Any]]] = {}
_COMMANDER_SESSION: Any = None


def _check_inventory_schema_version(inv: dict[str, Any], console: Console) -> None:
    """OUTPUT_CONTRACT §6: inspect inventory.json schema_version."""
    sv = inv.get("schema_version")
    if sv is None:
        console.print(
            "[yellow]warn:[/] inventory.json missing schema_version field - artifact schema inspection incomplete (OUTPUT_CONTRACT §6)"
        )
        return
    if sv not in _SUPPORTED_INVENTORY_SCHEMA_VERSIONS:
        raise ImportError(
            f"inventory.json schema_version {sv!r} is not supported (expected one of {sorted(_SUPPORTED_INVENTORY_SCHEMA_VERSIONS)})"
        )


def _check_contract_version(run_dir: Path, console: Console) -> None:
    """Inspect _contract_version + schema_version in inventory.json.

    Requires a readable inventory.json (integrity must be verified upstream).
    Defaults to v1.0 contract if _contract_version absent (per OUTPUT_CONTRACT §2).
    Aborts with EXIT_FORMAT if _contract_version is present but unsupported.
    """
    inventory_path = run_dir / "inventory.json"
    if not inventory_path.exists():
        raise ImportError(
            "inventory.json missing - cannot verify contract version. Refusing to consume run-dir without integrity check."
        )
    try:
        data = _read_json_artifact(inventory_path)
    except json.JSONDecodeError as e:
        raise ImportError(
            f"inventory.json malformed: {type(e).__name__}. Refusing to consume."
        ) from e
    _check_inventory_schema_version(data, console)
    version = data.get("_contract_version", _DEFAULT_CONTRACT_VERSION)
    if version not in _SUPPORTED_CONTRACT_VERSIONS:
        console.print(
            f"[red]abort:[/] OUTPUT_CONTRACT version [bold]{version}[/] is not supported by this version of Keeper Manifest (supports: {sorted(_SUPPORTED_CONTRACT_VERSIONS)}). Upgrade keeper-manifest to consume this run-dir."
        )
        sys.exit(EXIT_FORMAT)
    if version != _DEFAULT_CONTRACT_VERSION:
        console.print(f"[dim]info:[/] OUTPUT_CONTRACT {version} detected (supported)")


def _verify_audit_log(log_path: Path) -> None:
    """Raises AuditChainCorrupt on any integrity failure."""
    verify_audit_log(log_path)


def _sanitize_artifact_path(file_path: str) -> str | None:
    """Return a checksum artifact path, or None when a known-safe skip applies."""
    if file_path.startswith("/"):
        raise ImportError(f"SHA256SUMS path {file_path!r} is absolute; refusing to read")
    if ".." in file_path:
        raise ImportError(f"SHA256SUMS path {file_path!r} contains '..'; refusing to read")
    if _SHA256SUMS_PATH_PATTERN.fullmatch(file_path):
        return file_path
    basename = PurePosixPath(file_path).name
    if " " in basename:
        logging.warning(
            "skipping SHA256SUMS path %r (unsupported characters in basename)", file_path
        )
        return None
    raise ImportError(
        f"SHA256SUMS path {file_path!r} contains unsupported characters; refusing to read"
    )


def _validate_sha256sum_path(
    run_dir: Path, file_path: str, *, sha_parent: Path | None = None
) -> Path:
    if file_path.startswith("/"):
        raise ImportError(f"SHA256SUMS path {file_path!r} is absolute; refusing to read")
    if ".." in file_path:
        raise ImportError(f"SHA256SUMS path {file_path!r} contains '..'; refusing to read")
    if not _SHA256SUMS_PATH_PATTERN.fullmatch(file_path):
        raise ImportError(
            f"SHA256SUMS path {file_path!r} contains unsupported characters; refusing to read"
        )
    base_dir = sha_parent or run_dir
    resolved_run_dir = run_dir.resolve()
    resolved_path = (base_dir / file_path).resolve()
    if not resolved_path.is_relative_to(resolved_run_dir):
        raise ImportError(
            f"SHA256SUMS path {file_path!r} resolves outside run-dir; refusing to read"
        )
    if resolved_path.exists() or "/" in file_path:
        return resolved_path
    for dirname in _RECORDS_EXPORT_DIR_NAMES:
        fallback = (base_dir / dirname / file_path).resolve()
        if fallback.is_relative_to(resolved_run_dir) and fallback.exists():
            return fallback
    return resolved_path


def _iter_sha256sum_entries(run_dir: Path, sha_file: Path) -> list[tuple[str, str, Path]]:
    try:
        lines = _read_text_artifact(sha_file).splitlines()
    except OSError as exc:
        raise ImportError(f"cannot read SHA256SUMS.txt: {type(exc).__name__}") from exc
    entries: list[tuple[str, str, Path]] = []
    for line in lines:
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 1)
        if len(parts) != 2:
            continue
        expected_hash, file_path = parts
        file_path = file_path.lstrip("*")
        sanitized_path = _sanitize_artifact_path(file_path)
        if sanitized_path is None:
            continue
        file_path = sanitized_path
        abs_path = _validate_sha256sum_path(run_dir, file_path, sha_parent=sha_file.parent)
        entries.append((expected_hash, file_path, abs_path))
    return entries


def _sha256_python_fallback(
    run_dir: Path,
    sha_file: Path,
    console: Console,
    entries: list[tuple[str, str, Path]] | None = None,
) -> bool:
    try:
        resolved_entries = (
            entries if entries is not None else _iter_sha256sum_entries(run_dir, sha_file)
        )
    except ImportError as exc:
        console.print(f"[red]error:[/] {exc}")
        return False
    failures: list[str] = []
    for expected_hash, file_path, abs_path in resolved_entries:
        if not abs_path.exists():
            failures.append(f"{file_path}: file not found")
            continue
        try:
            actual = hashlib.sha256(_read_bytes_artifact(abs_path)).hexdigest()
        except ImportError as exc:
            failures.append(f"{file_path}: {exc}")
            continue
        if actual != expected_hash:
            failures.append(f"{file_path}: hash mismatch (expected {expected_hash[:12]}…)")
    if failures:
        for msg in failures:
            console.print(f"[red]sha256 fail:[/] {msg}")
        return False
    return True


def _verify_manifest_csv_sidecar(run_dir: Path, console: Console, verbose: bool) -> bool:
    """Check manifest.csv.sha256 sidecar (migration tool v1.1+). Returns True if ok or absent."""
    sidecar = run_dir / "manifest.csv.sha256"
    csv_path = run_dir / "manifest.csv"
    if not sidecar.exists():
        if verbose:
            console.print(
                "[dim]manifest.csv.sha256 sidecar absent - pre-v1.1 migration tool, skipping sidecar check[/dim]"
            )
        return True
    try:
        stored_line = _read_text_artifact(sidecar).strip()
        stored_digest = stored_line.split()[0]
    except (ImportError, OSError, IndexError) as exc:
        console.print(f"[red]error:[/] cannot read manifest.csv.sha256: {type(exc).__name__}")
        return False
    try:
        live_digest = hashlib.sha256(_read_bytes_artifact(csv_path)).hexdigest()
    except ImportError as exc:
        console.print(f"[red]error:[/] cannot read manifest.csv: {exc}")
        return False
    if live_digest != stored_digest:
        console.print(
            f"[red]error:[/] manifest.csv.sha256 mismatch - stored={stored_digest[:12]}… live={live_digest[:12]}… manifest.csv may have been tampered with after the migration tool wrote it"
        )
        return False
    if verbose:
        console.print(f"[green]manifest.csv.sha256:[/] {stored_digest[:16]}… ✓")
    return True


def _verify_sha256sums(
    run_dir: Path,
    console: Console,
    verbose: bool,
    dry_run: bool = False,
    allow_unsigned_artifacts: bool = False,
) -> bool:
    sha_file = run_dir / "SHA256SUMS.txt"
    if not sha_file.exists():
        if allow_unsigned_artifacts:
            console.print(
                "[yellow]warn:[/] SHA256SUMS.txt not found - skipping file integrity check"
            )
            return True
        else:
            console.print(
                "[red]error:[/] SHA256SUMS.txt not found! Fail closed on missing integrity file. Pass --allow-unsigned-artifacts to override."
            )
            return False
    try:
        entries = _iter_sha256sum_entries(run_dir, sha_file)
    except ImportError as exc:
        console.print(f"[red]error:[/] {exc}")
        return False
    entry_paths = {file_path for _expected_hash, file_path, _abs_path in entries}
    missing = sorted(_REQUIRED_SHA256SUM_FILES - entry_paths)
    if missing:
        console.print(
            "[red]sha256 fail:[/] SHA256SUMS.txt missing required row(s): " + ", ".join(missing)
        )
        return False
    ok = _sha256_python_fallback(run_dir, sha_file, console, entries)
    if ok and verbose:
        console.print("[green]sha256 (python fallback):[/] all entries verified")
    return ok


def _load_signature_pubkey(
    signature_pubkey: Path | None, signature_pubkey_keeper_record: str | None
) -> str:
    if signature_pubkey is not None:
        try:
            return read_text_limited(
                signature_pubkey,
                max_bytes=_max_signature_pubkey_bytes(),
                label="--signature-pubkey",
                limit_name="KEEPER_MANIFEST_SIGNATURE_PUBKEY_MAX_BYTES",
            ).strip()
        except ResourceLimitError as exc:
            raise ImportError(f"--signature-pubkey unreadable: {exc}") from exc
    if signature_pubkey_keeper_record:
        try:
            return fetch_minisign_pubkey_from_keeper(signature_pubkey_keeper_record, None)
        except KeeperSessionRequired as exc:
            raise ImportError(str(exc)) from exc
    raise ImportError(
        "--require-output-signature needs --signature-pubkey FILE or --signature-pubkey-keeper-record UID"
    )


def _verify_output_signature(
    run_dir: Path,
    console: Console,
    *,
    signature_pubkey: Path | None,
    signature_pubkey_keeper_record: str | None,
    verbose: bool,
) -> None:
    try:
        pubkey = _load_signature_pubkey(signature_pubkey, signature_pubkey_keeper_record)
        result = verify_sha256sums_signature(run_dir, pubkey)
    except MinisignVerificationError as exc:
        console.print(f"[red]signature error:[/] {exc.code}: {exc}")
        sys.exit(EXIT_CAPABILITY)
    except ImportError as exc:
        console.print(f"[red]signature error:[/] {exc}")
        sys.exit(EXIT_CAPABILITY)
    if verbose:
        console.print(f"[green]output signature:[/] verified by {result.key_identifier}")


def _sha256sum_path_matches(file_path: str, expected: str) -> bool:
    normalized = file_path.strip()
    while normalized.startswith("./"):
        normalized = normalized[2:]
    return normalized == expected


def _verify_signed_inventory_hash(run_dir: Path, console: Console) -> bool:
    sha_file = run_dir / "SHA256SUMS.txt"
    try:
        entries = _iter_sha256sum_entries(run_dir, sha_file)
    except ImportError as exc:
        console.print(f"[red]signature error:[/] {exc}")
        return False
    for expected_hash, file_path, abs_path in entries:
        if not _sha256sum_path_matches(file_path, "inventory.json"):
            continue
        if not abs_path.exists():
            console.print(
                "[red]signature error:[/] signed SHA256SUMS.txt lists missing inventory.json"
            )
            return False
        try:
            actual = hashlib.sha256(_read_bytes_artifact(abs_path)).hexdigest()
        except ImportError as exc:
            console.print(f"[red]signature error:[/] cannot read signed inventory.json: {exc}")
            return False
        if actual != expected_hash:
            console.print(
                f"[red]signature error:[/] inventory.json hash mismatch under signed SHA256SUMS.txt (expected {expected_hash[:12]}…, got {actual[:12]}…)"
            )
            return False
        return True
    console.print("[red]signature error:[/] signed SHA256SUMS.txt must cover inventory.json")
    return False
