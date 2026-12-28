"""Compliance bundle shim API."""

from __future__ import annotations

import os
import sys
import unicodedata
from collections.abc import Callable
from pathlib import Path
from typing import Any

from keeper_manifest.core.path_guard import (
    confined_path,
    is_symlink_or_junction,
    reject_forbidden_segments,
)
from keeper_manifest.shim._runtime import _as_path, _optional_path
from keeper_manifest.shim._types import Bundle


def _normalize_segment(name: str) -> str:
    return unicodedata.normalize("NFKC", name).casefold()


_FORBIDDEN_BUNDLE_SEGMENTS_RAW: tuple[str, ...] = (
    ".git",
    ".github",
    ".githooks",
    ".husky",
    ".vscode",
    ".idea",
    ".venv",
    "venv",
    "node_modules",
    "site-packages",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".tox",
    ".terraform",
    ".direnv",
    ".aws",
    ".ssh",
    ".gnupg",
    ".keeper",
)
_FORBIDDEN_BUNDLE_SEGMENTS: frozenset[str] = frozenset(
    _normalize_segment(seg) for seg in _FORBIDDEN_BUNDLE_SEGMENTS_RAW
)
# macOS top-level system symlinks pointing into /private/* (never used for temp creation).
_MACOS_SYSTEM_SYMLINKS: frozenset[Path] = (
    frozenset({Path("/var"), Path("/tmp"), Path("/etc")})  # nosec B108
    if sys.platform == "darwin"
    else frozenset()
)

_BundleManifest = dict[str, Any]
_LoadBundleManifest = Callable[[str], _BundleManifest]
_BundleHeaderLines = Callable[[_BundleManifest, str], list[str]]
_BundleDryRunLines = Callable[[list[Any]], list[str]]
_BundleGenerator = Callable[[_BundleManifest, str], tuple[int, Path]]


def _load_bundle_helpers() -> tuple[
    _LoadBundleManifest,
    _BundleHeaderLines,
    _BundleDryRunLines,
    _BundleGenerator,
]:
    from keeper_manifest.cli.cmd_bundle import (
        _bundle_header_lines,
        _dry_run_lines,
        _generate_bundle,
        _load_bundle_manifest,
    )

    return _load_bundle_manifest, _bundle_header_lines, _dry_run_lines, _generate_bundle


def _reject_forbidden_segments(parts: tuple[str, ...], *, label: str) -> None:
    reject_forbidden_segments(
        parts,
        label=label,
        forbidden_segments=_FORBIDDEN_BUNDLE_SEGMENTS,
        allow_dotdot=True,
    )


def _reject_samefile_protected(path: Path, *, label: str, stop_at: Path | None = None) -> None:
    current = path
    resolved_stop = stop_at.resolve(strict=False) if stop_at is not None else None
    while True:
        if resolved_stop is not None and current.resolve(strict=False) == resolved_stop:
            break
        parent = current.parent
        if parent == current:
            break
        if current not in _MACOS_SYSTEM_SYMLINKS and current.exists():
            for protected_name in _FORBIDDEN_BUNDLE_SEGMENTS_RAW:
                protected_path = parent / protected_name
                if not protected_path.exists():
                    continue
                try:
                    if os.path.samefile(current, protected_path):
                        raise ValueError(
                            f"{label} resolves to the same file as forbidden path {protected_name!r}"
                        )
                except OSError:
                    continue
        current = parent


def _reject_symlink_chain(path: Path, *, label: str, stop_at: Path | None = None) -> None:
    current = path
    resolved_stop = stop_at.resolve(strict=False) if stop_at is not None else None
    while True:
        if resolved_stop is not None and current.resolve(strict=False) == resolved_stop:
            break
        if current not in _MACOS_SYSTEM_SYMLINKS and is_symlink_or_junction(current):
            raise ValueError(f"{label} must not traverse symlink or junction: {current}")
        parent = current.parent
        if parent == current:
            break
        current = parent


def _bundle_output_dir(
    data: dict[str, Any], output_dir: str | Path | None, *, base_dir: Path | None = None
) -> Path:
    explicit = _optional_path(output_dir)
    if explicit is not None:
        raw_explicit = os.fspath(explicit)
        if "\x00" in raw_explicit:
            raise ValueError("bundle output_dir contains a NUL byte")
        candidate = explicit if explicit.is_absolute() else (Path.cwd() / explicit)
        # Check symlink chain BEFORE normpath so `link/../escaped` is rejected immediately.
        _reject_symlink_chain(candidate, label="bundle output_dir")
        normalized = Path(os.path.normpath(candidate))
        _reject_symlink_chain(normalized, label="bundle output_dir")
        resolved_cwd = Path.cwd().resolve(strict=False)
        resolved_base = (base_dir or Path.cwd()).expanduser().resolve(strict=False)
        resolved_norm = normalized.resolve(strict=False)
        if resolved_norm in (resolved_cwd, resolved_base):
            raise ValueError(
                "bundle output_dir must not resolve to the manifest/workspace root ('.')"
            )
        _reject_forbidden_segments(normalized.parts, label="bundle output_dir")
        _reject_samefile_protected(normalized, label="bundle output_dir")
        return normalized
    raw = str(data.get("output_dir", "compliance-evidence/"))
    if "\x00" in raw:
        raise ValueError("bundle output_dir contains a NUL byte")
    raw_path = Path(raw)
    if raw_path.is_absolute():
        raise ValueError("bundle output_dir must be relative to the workspace")
    _reject_forbidden_segments(raw_path.parts, label="bundle output_dir")
    effective_base = base_dir or Path.cwd()
    resolved_base = effective_base.expanduser().resolve(strict=False)
    _reject_symlink_chain(
        resolved_base / raw_path, label="bundle output_dir", stop_at=resolved_base
    )
    resolved = confined_path(raw, resolved_base, label="bundle output_dir")
    if resolved == resolved_base:
        raise ValueError("bundle output_dir must not resolve to the manifest/workspace root ('.')")
    _reject_forbidden_segments(resolved.relative_to(resolved_base).parts, label="bundle output_dir")
    _reject_samefile_protected(resolved, label="bundle output_dir", stop_at=resolved_base)
    return resolved


def _bundle_controls(data: dict[str, Any]) -> list[Any]:
    controls = data.get("controls", [])
    if not isinstance(controls, list):
        raise ValueError("controls must be a list")
    return controls


def bundle(
    manifest_path: str | Path,
    *,
    output_dir: str | Path | None = None,
    dry_run: bool = False,
) -> Bundle:
    """Generate or preview a compliance evidence bundle."""
    load_manifest, header_lines, dry_run_lines, generate_bundle = _load_bundle_helpers()
    manifest = _as_path(manifest_path)
    data = load_manifest(str(manifest))
    resolved_output = _bundle_output_dir(data, output_dir, base_dir=manifest.parent)
    controls = _bundle_controls(data)
    lines = header_lines(data, str(resolved_output))
    if dry_run:
        lines.extend(dry_run_lines(controls))
        return Bundle(0, manifest, resolved_output, None, True, "\n".join(lines) + "\n")
    errors, index_path = generate_bundle(data, str(resolved_output))
    lines.extend(
        [
            f"Bundle index: {index_path}",
            f"Complete. {len(controls) - errors}/{len(controls)} controls OK.",
        ]
    )
    return Bundle(
        0 if errors == 0 else 1,
        manifest,
        resolved_output,
        index_path,
        False,
        "\n".join(lines) + "\n",
    )
