"""Fail-closed helpers for paths supplied by manifests or remote callers."""

from __future__ import annotations

import os
import tempfile
from pathlib import Path

_WINDOWS_RESERVED_DEVICE_NAMES = frozenset(
    {
        "CON",
        "PRN",
        "AUX",
        "NUL",
        "CONIN$",
        "CONOUT$",
        *(f"COM{i}" for i in range(1, 10)),
        *(f"LPT{i}" for i in range(1, 10)),
    }
)


def is_windows_unsafe_path_name(path: str | os.PathLike[str]) -> str | None:
    """Return a refusal reason if *path* names a Windows reserved device or NTFS ADS."""
    raw = os.fspath(path)
    # Use the trailing path component across both POSIX and Windows separators.
    tail = raw.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1]
    if not tail:
        return None
    # NTFS alternate data streams (e.g., file.txt:stream) embed ':' in the filename.
    # Ignore pure Windows drive prefixes like "C:".
    if ":" in tail and not (len(tail) == 2 and tail[0].isalpha() and tail[1] == ":"):
        return f"alternate data stream syntax refused: {tail!r}"
    stem = tail.split(".", 1)[0].strip().upper()
    if stem in _WINDOWS_RESERVED_DEVICE_NAMES:
        return f"reserved Windows device name refused: {tail!r}"
    return None


def is_symlink_or_junction(path: Path) -> bool:
    """Return True if *path* is a symlink or (on Windows) an NTFS junction."""
    if path.is_symlink():
        return True
    is_junction = getattr(path, "is_junction", None)
    return bool(is_junction()) if callable(is_junction) else False


def confined_path(raw: str | os.PathLike[str], root: Path, *, label: str) -> Path:
    """Return *raw* resolved beneath *root*; reject absolute/traversal paths."""
    value = os.fspath(raw)
    if "\x00" in value:
        raise ValueError(f"{label} contains a NUL byte")
    candidate = Path(value)
    if candidate.is_absolute():
        raise ValueError(f"{label} must be relative to the workspace")
    root = root.expanduser().resolve()
    resolved = (root / candidate).resolve(strict=False)
    try:
        resolved.relative_to(root)
    except ValueError as exc:
        raise ValueError(f"{label} escapes the workspace") from exc
    return resolved


def atomic_write_text(path: Path, content: str, *, mode: int = 0o600) -> None:
    """Write text through a unique same-directory temporary file."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent)
    temporary_path = Path(temporary)
    try:
        if hasattr(os, "fchmod"):  # absent on native Windows; mode is POSIX-only
            os.fchmod(fd, mode)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary_path, path)
    except BaseException:
        try:
            temporary_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise
