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
import io
import json
import logging
import os
import re
import stat
import sys
import tempfile
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field, replace
from functools import wraps
from pathlib import Path
from types import MappingProxyType
from typing import IO, Any, cast

from rich.console import Console

from keeper_manifest._obs import get_logger
from keeper_manifest.core.boundaries import fs as km_fs
from keeper_manifest.core.boundaries import output as km_output
from keeper_manifest.core.path_guard import ensure_private_dir
from keeper_manifest.core.resource_limits import (
    CheckedInput,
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
_SHA256SUMS_PATH_PATTERN = re.compile("^[A-Za-z0-9_./ -]+$")


@dataclass(frozen=True)
class VerifiedArtifactSet:
    """Confined immutable bytes and their verification status for one command."""

    root: Path
    inputs: Mapping[Path, CheckedInput]
    digests: Mapping[Path, str]
    verified_paths: frozenset[Path] = frozenset()
    signed: bool = False
    require_coverage: bool = False
    external_paths: frozenset[Path] = frozenset()
    logical_paths: Mapping[Path, Path] = field(default_factory=lambda: MappingProxyType({}))
    export_directories: frozenset[Path] = frozenset()

    def read(self, path: Path) -> bytes:
        canonical = self.logical_paths.get(Path(os.path.abspath(path)))
        if (
            canonical is None
            or canonical not in self.inputs
            or (not canonical.is_relative_to(self.root) and canonical not in self.external_paths)
        ):
            raise ImportError(
                f"{path.name} missing from captured input artifacts; refusing to read"
            )
        return self.inputs[canonical].raw


_ARTIFACTS: ContextVar[VerifiedArtifactSet | None] = ContextVar("verified_artifacts", default=None)


def artifact_path(path: Path) -> Path:
    """Keep captured logical names independent of later filesystem aliases."""
    return Path(os.path.abspath(path)) if _ARTIFACTS.get() is not None else path.resolve()


def artifact_exists(path: Path) -> bool:
    artifacts = _ARTIFACTS.get()
    if artifacts is not None:
        return artifact_path(path) in artifacts.logical_paths
    return path.is_file()


def _artifact_is_dir(path: Path) -> bool:
    artifacts = _ARTIFACTS.get()
    if artifacts is not None:
        return artifact_path(path) in artifacts.export_directories
    return path.is_dir()


@contextmanager
def _artifact_operation(
    run_dir: Path,
    *,
    require_coverage: bool,
    use_checksums: bool,
    verify_audit: bool,
    external_paths: tuple[Path, ...] = (),
) -> Iterator[None]:
    root = run_dir.resolve()
    captured: dict[Path, CheckedInput] = {}
    logical_paths: dict[Path, Path] = {}
    directories: set[Path] = set()
    for dirname in _RECORDS_EXPORT_DIR_NAMES:
        directory = run_dir / dirname
        if directory.is_dir():
            directories.update((Path(os.path.abspath(directory)), root / dirname))
    export_directories = frozenset(directories)
    external = frozenset(path.resolve() for path in external_paths)
    total = 0
    token = _ARTIFACTS.set(None)

    def capture(path: Path) -> None:
        nonlocal total
        canonical = path.resolve()
        if path.is_symlink():
            raise ImportError(f"{path.name} is a symlink; refusing to read input artifact")
        logical_paths[Path(os.path.abspath(path))] = canonical
        logical_paths[canonical] = canonical
        if canonical in captured:
            return
        if not canonical.is_relative_to(root) and canonical not in external:
            raise ImportError(f"{path.name} resolves outside run-dir; refusing to read")
        with _safe_open(path, "rb", encoding=None) as handle:
            raw = handle.read(_max_artifact_bytes() + 1)
        total += len(raw)
        if total > _max_artifact_bytes() or len(captured) >= 100_000:
            raise ImportError(
                "captured artifacts exceed KEEPER_MANIFEST_MAX_ARTIFACT_BYTES or document budget"
            )
        captured[canonical] = CheckedInput(raw)

    def snapshot() -> VerifiedArtifactSet:
        return VerifiedArtifactSet(
            root,
            MappingProxyType(dict(captured)),
            MappingProxyType(
                {path: hashlib.sha256(value.raw).hexdigest() for path, value in captured.items()}
            ),
            require_coverage=require_coverage,
            external_paths=external,
            logical_paths=MappingProxyType(dict(logical_paths)),
            export_directories=export_directories,
        )

    try:
        for path in external_paths:
            capture(path)
        names = ["manifest.csv", "inventory.json"]
        if use_checksums:
            names.extend(
                (
                    "SHA256SUMS.txt",
                    "SHA256SUMS.txt.minisig",
                    "manifest.csv.sha256",
                    "records_import.json",
                )
            )
        if verify_audit:
            names.extend(("audit.log", "records_export/audit.log"))
        for name in names:
            path = run_dir / name
            if path.exists():
                capture(path)
        sha_file = run_dir / "SHA256SUMS.txt"
        if use_checksums and sha_file.exists():
            _ARTIFACTS.set(snapshot())
            entries = _iter_sha256sum_entries(run_dir, sha_file)
            _ARTIFACTS.set(None)
            for _hash, _name, path in entries:
                if path.exists():
                    capture(path)
        for dirname in _RECORDS_EXPORT_DIR_NAMES:
            for path in (run_dir / dirname).glob("*.json"):
                capture(path)
        _ARTIFACTS.set(snapshot())
        yield
    finally:
        _ARTIFACTS.reset(token)
        captured.clear()
        logical_paths.clear()


def verified_artifact_operation(func: Callable[..., Any]) -> Callable[..., Any]:
    """Keep legacy command/helper signatures while binding their input reads."""

    @wraps(func)
    def wrapped(*args: Any, **kwargs: Any) -> Any:
        run_dir = Path(kwargs["run_dir"] if "run_dir" in kwargs else args[0])
        config = kwargs.get("commander_config")
        try:
            with _artifact_operation(
                run_dir,
                require_coverage=bool(
                    kwargs.get("strict") or kwargs.get("require_output_signature")
                ),
                use_checksums=not kwargs.get("skip_sha256", False),
                verify_audit=not kwargs.get("skip_audit_verify", False),
                external_paths=(Path(config),) if config is not None else (),
            ):
                return func(*args, **kwargs)
        except ImportError as exc:
            from keeper_manifest.core.safe_text import safe_rich_text  # noqa: PLC0415

            Console().print(f"[red]error:[/] {safe_rich_text(exc)}", soft_wrap=True)
            raise SystemExit(EXIT_CAPABILITY) from exc

    return wrapped


def _protected_relpath(artifacts: VerifiedArtifactSet, path: Path) -> Path:
    canonical = artifacts.logical_paths.get(Path(os.path.abspath(path)))
    if canonical is not None and canonical.is_relative_to(artifacts.root):
        rel = canonical.relative_to(artifacts.root)
    else:
        rel = Path(path.name)
    if not rel.parts or rel.is_absolute() or any(part in {"", ".", ".."} for part in rel.parts):
        raise ImportError(f"unsafe protected artifact path: {rel!s}")
    return rel


def _write_protected_artifact(protected: Path, rel: Path, raw: bytes) -> None:
    with km_fs.OperatorOutputRoot(protected, label="protected artifacts") as root:
        km_fs.write_bytes_atomic(root, rel, raw, mode=0o600, label="protected artifacts")


@contextmanager
def _protected_artifacts(paths: tuple[Path, ...]) -> Iterator[Path | None]:
    artifacts = _ARTIFACTS.get()
    if artifacts is None:
        yield None
        return
    with tempfile.TemporaryDirectory(prefix=".km-verified-") as directory:
        protected = ensure_private_dir(Path(directory))
        seen: set[Path] = set()
        for path in paths:
            rel = _protected_relpath(artifacts, path)
            if rel in seen:
                raise ImportError(f"duplicate protected artifact path: {rel!s}")
            seen.add(rel)
            raw = artifacts.read(path)
            _write_protected_artifact(protected, rel, raw)
        yield protected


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
    artifacts = _ARTIFACTS.get()
    if artifacts is not None:
        raw = artifacts.read(path)
        if "b" in mode:
            return io.BytesIO(raw)
        return io.StringIO(raw.decode(encoding or "utf-8"), newline=newline)
    abs_path = path.expanduser()
    if not abs_path.is_absolute():
        abs_path = Path.cwd() / abs_path
    max_bytes = _max_artifact_bytes()
    try:
        with km_fs.WorkspaceRoot(abs_path.parent, label=path.name) as root:
            raw, st = km_fs.read_bytes_with_stat(
                root,
                abs_path.name,
                max_bytes=max_bytes,
                nonblock=True,
                label=path.name,
                limit_name="KEEPER_MANIFEST_MAX_ARTIFACT_BYTES",
            )
    except km_fs.ResourceLimitError as exc:
        raise ImportError(
            f"{path.name} is oversized, exceeding KEEPER_MANIFEST_MAX_ARTIFACT_BYTES={max_bytes}"
        ) from exc
    except ValueError as exc:
        msg = str(exc).lower()
        if "symlink" in msg:
            raise ImportError(f"{path.name} is a symlink; refusing to read input artifact") from exc
        if "regular file" in msg:
            raise ImportError(
                f"{path.name} is not a regular file; refusing to read input artifact"
            ) from exc
        raise ImportError(f"{path.name} unreadable: {type(exc).__name__}") from exc
    except OSError as exc:
        if exc.errno in {errno.ELOOP, errno.EMLINK}:
            raise ImportError(f"{path.name} is a symlink; refusing to read input artifact") from exc
        raise ImportError(f"{path.name} unreadable: {type(exc).__name__}") from exc
    if st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        logging.warning("input artifact %s is group/world-writable; continuing with warning", path)
    if "b" in mode:
        return io.BytesIO(raw)
    return io.StringIO(raw.decode(encoding or "utf-8"), newline=newline)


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


def _artifact_present(path: Path) -> bool:
    artifacts = _ARTIFACTS.get()
    if artifacts is not None:
        abs_path = Path(os.path.abspath(path))
        canonical = artifacts.logical_paths.get(abs_path)
        if canonical is not None and canonical in artifacts.inputs:
            return True
        if abs_path in artifacts.inputs:
            return True
        try:
            if path.resolve() in artifacts.inputs:
                return True
        except OSError:
            pass
        return False
    return path.exists()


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
        km_output.emit_rich_segments(
            [
                ("abort: ", "red"),
                ("OUTPUT_CONTRACT version ", None),
                (str(version), "bold"),
                (
                    f" is not supported by this version of Keeper Manifest (supports: {sorted(_SUPPORTED_CONTRACT_VERSIONS)}). Upgrade keeper-manifest to consume this run-dir.",
                    None,
                ),
            ],
            console=console,
        )
        sys.exit(EXIT_FORMAT)
    if version != _DEFAULT_CONTRACT_VERSION:
        km_output.emit_rich_segments(
            [("info: ", "dim"), (f"OUTPUT_CONTRACT {version} detected (supported)", None)],
            console=console,
        )


def _verify_audit_log(log_path: Path) -> None:
    """Raises AuditChainCorrupt on any integrity failure."""
    verify_audit_log(log_path)


def verify_audit_log(log_path: Path) -> None:
    """Keep the patchable boundary without importing the CLI during module boot."""
    from keeper_manifest.cli.audit_chain import verify_audit_log as verify

    artifacts = _ARTIFACTS.get()
    with _protected_artifacts((log_path,)) as protected:
        target = (
            protected / _protected_relpath(artifacts, log_path)
            if protected is not None and artifacts is not None
            else log_path
        )
        verify(target)


def _sanitize_artifact_path(file_path: str) -> str | None:
    """Return a safe checksum artifact path; malformed rows never disappear."""
    if file_path.startswith("/"):
        raise ImportError(f"SHA256SUMS path {file_path!r} is absolute; refusing to read")
    if ".." in file_path:
        raise ImportError(f"SHA256SUMS path {file_path!r} contains '..'; refusing to read")
    if _SHA256SUMS_PATH_PATTERN.fullmatch(file_path):
        return file_path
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
    seen: set[Path] = set()
    for line in lines:
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 1)
        if len(parts) != 2 or re.fullmatch(r"[A-Fa-f0-9]{64}", parts[0]) is None:
            raise ImportError("SHA256SUMS contains a malformed checksum row")
        expected_hash, file_path = parts
        file_path = file_path.lstrip("*")
        sanitized_path = _sanitize_artifact_path(file_path)
        if sanitized_path is None:
            continue
        file_path = sanitized_path
        abs_path = _validate_sha256sum_path(run_dir, file_path, sha_parent=sha_file.parent)
        if abs_path in seen:
            raise ImportError(f"SHA256SUMS contains duplicate artifact row: {file_path}")
        seen.add(abs_path)
        entries.append((expected_hash.lower(), file_path, abs_path))
    return entries


def _status_glyph(glyph: str, fallback: str, *, console: Console | None = None) -> str:
    """Return *glyph* when the target stream can encode it, otherwise ASCII *fallback*."""
    stream = console.file if console is not None else sys.stdout
    encoding = (
        getattr(stream, "encoding", None)
        or (console.encoding if console is not None else None)
        or getattr(sys.stdout, "encoding", None)
        or "ascii"
    )
    try:
        glyph.encode(encoding, errors="strict")
    except (UnicodeEncodeError, LookupError):
        return fallback
    return glyph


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
        km_output.emit_rich_segments([("error: ", "red"), (str(exc), None)], console=console)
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
            ellipsis = _status_glyph("…", "...", console=console)
            failures.append(f"{file_path}: hash mismatch (expected {expected_hash[:12]}{ellipsis})")
    if failures:
        for msg in failures:
            km_output.emit_rich_segments(
                [("sha256 fail: ", "red"), (msg, None)],
                console=console,
            )
        return False
    return True


def _verify_manifest_csv_sidecar(run_dir: Path, console: Console, verbose: bool) -> bool:
    """Check manifest.csv.sha256 sidecar (migration tool v1.1+). Returns True if ok or absent."""
    sidecar = run_dir / "manifest.csv.sha256"
    csv_path = run_dir / "manifest.csv"
    if not _artifact_present(sidecar):
        if verbose:
            console.print(
                "[dim]manifest.csv.sha256 sidecar absent - pre-v1.1 migration tool, skipping sidecar check[/dim]"
            )
        return True
    try:
        stored_line = _read_text_artifact(sidecar).strip()
        stored_digest = stored_line.split()[0]
    except (ImportError, OSError, IndexError) as exc:
        km_output.emit_rich_segments(
            [("error: ", "red"), (f"cannot read manifest.csv.sha256: {type(exc).__name__}", None)],
            console=console,
        )
        return False
    try:
        live_digest = hashlib.sha256(_read_bytes_artifact(csv_path)).hexdigest()
    except ImportError as exc:
        km_output.emit_rich_segments(
            [("error: ", "red"), (f"cannot read manifest.csv: {exc}", None)],
            console=console,
        )
        return False
    if live_digest != stored_digest:
        ellipsis = _status_glyph("…", "...", console=console)
        km_output.emit_rich_segments(
            [
                ("error: ", "red"),
                (
                    f"manifest.csv.sha256 mismatch - stored={stored_digest[:12]}{ellipsis} live={live_digest[:12]}{ellipsis} manifest.csv may have been tampered with after the migration tool wrote it",
                    None,
                ),
            ],
            console=console,
        )
        return False
    if verbose:
        ellipsis = _status_glyph("…", "...", console=console)
        ok_glyph = _status_glyph("✓", "[OK]", console=console)
        km_output.emit_rich_segments(
            [
                ("manifest.csv.sha256: ", "green"),
                (f"{stored_digest[:16]}{ellipsis} {ok_glyph}", None),
            ],
            console=console,
        )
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
        km_output.emit_rich_segments([("error: ", "red"), (str(exc), None)], console=console)
        return False
    entry_paths = {file_path for _expected_hash, file_path, _abs_path in entries}
    missing = sorted(_REQUIRED_SHA256SUM_FILES - entry_paths)
    if missing:
        km_output.emit_rich_segments(
            [
                ("sha256 fail: ", "red"),
                ("SHA256SUMS.txt missing required row(s): " + ", ".join(missing), None),
            ],
            console=console,
        )
        return False
    covered = {path.resolve() for _hash, _name, path in entries}
    uncovered_exports = []
    artifacts_snapshot = _ARTIFACTS.get()
    if artifacts_snapshot is not None:
        export_roots = {(run_dir / dirname).resolve() for dirname in _RECORDS_EXPORT_DIR_NAMES}
        run_root = run_dir.resolve()
        for candidate in artifacts_snapshot.inputs:
            resolved = candidate.resolve()
            if (
                resolved.suffix == ".json"
                and resolved.parent in export_roots
                and (not resolved.is_relative_to(run_root) or resolved not in covered)
            ):
                uncovered_exports.append(
                    str(resolved.relative_to(run_root))
                    if resolved.is_relative_to(run_root)
                    else str(resolved)
                )
    else:
        for dirname in _RECORDS_EXPORT_DIR_NAMES:
            directory = run_dir / dirname
            if directory.is_dir():
                for path in directory.glob("*.json"):
                    resolved = path.resolve()
                    if not resolved.is_relative_to(run_dir.resolve()) or resolved not in covered:
                        uncovered_exports.append(str(path.relative_to(run_dir)))
    if uncovered_exports:
        km_output.emit_rich_segments(
            [
                ("sha256 fail: ", "red"),
                (
                    "per-record exports missing checksum coverage: "
                    + ", ".join(sorted(uncovered_exports)),
                    None,
                ),
            ],
            console=console,
        )
        return False
    ok = _sha256_python_fallback(run_dir, sha_file, console, entries)
    artifacts = _ARTIFACTS.get()
    if ok and artifacts is not None:
        verified = frozenset(path.resolve() for _hash, _name, path in entries)
        if artifacts.require_coverage:
            consumed = (
                set(artifacts.inputs)
                - artifacts.external_paths
                - {
                    (run_dir / "SHA256SUMS.txt").resolve(),
                    (run_dir / "SHA256SUMS.txt.minisig").resolve(),
                }
            )
            uncovered = consumed - verified
            if uncovered:
                km_output.emit_rich_segments(
                    [
                        ("sha256 fail: ", "red"),
                        (
                            "consumed artifacts missing checksum coverage: "
                            + ", ".join(sorted(path.name for path in uncovered)),
                            None,
                        ),
                    ],
                    console=console,
                )
                return False
        _ARTIFACTS.set(replace(artifacts, verified_paths=verified))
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
        with _protected_artifacts(
            (run_dir / "SHA256SUMS.txt", run_dir / "SHA256SUMS.txt.minisig")
        ) as protected:
            result = verify_sha256sums_signature(
                protected if protected is not None else run_dir, pubkey
            )
        artifacts = _ARTIFACTS.get()
        if artifacts is not None:
            _ARTIFACTS.set(replace(artifacts, signed=True))
    except MinisignVerificationError as exc:
        km_output.emit_rich_segments(
            [("signature error: ", "red"), (f"{exc.code}: {exc}", None)],
            console=console,
        )
        sys.exit(EXIT_CAPABILITY)
    except ImportError as exc:
        km_output.emit_rich_segments(
            [("signature error: ", "red"), (str(exc), None)],
            console=console,
        )
        sys.exit(EXIT_CAPABILITY)
    if verbose:
        km_output.emit_rich_segments(
            [("output signature: ", "green"), (f"verified by {result.key_identifier}", None)],
            console=console,
        )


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
        km_output.emit_rich_segments(
            [("signature error: ", "red"), (str(exc), None)],
            console=console,
        )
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
            km_output.emit_rich_segments(
                [("signature error: ", "red"), (f"cannot read signed inventory.json: {exc}", None)],
                console=console,
            )
            return False
        if actual != expected_hash:
            ellipsis = _status_glyph("…", "...", console=console)
            km_output.emit_rich_segments(
                [
                    ("signature error: ", "red"),
                    (
                        f"inventory.json hash mismatch under signed SHA256SUMS.txt (expected {expected_hash[:12]}{ellipsis}, got {actual[:12]}{ellipsis})",
                        None,
                    ),
                ],
                console=console,
            )
            return False
        return True
    console.print("[red]signature error:[/] signed SHA256SUMS.txt must cover inventory.json")
    return False
