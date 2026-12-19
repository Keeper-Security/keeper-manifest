"""Fail-closed helpers for paths supplied by manifests or remote callers."""

from __future__ import annotations

import os
import tempfile
from pathlib import Path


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
