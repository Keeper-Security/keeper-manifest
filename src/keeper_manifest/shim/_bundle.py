"""Compliance bundle shim API."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Any

from keeper_manifest.core.path_guard import confined_path
from keeper_manifest.shim._runtime import _as_path, _optional_path
from keeper_manifest.shim._types import Bundle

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


def _bundle_output_dir(
    data: dict[str, Any], output_dir: str | Path | None, *, base_dir: Path | None = None
) -> Path:
    explicit = _optional_path(output_dir)
    if explicit is not None:
        return explicit
    raw = str(data.get("output_dir", "compliance-evidence/"))
    return confined_path(raw, base_dir or Path.cwd(), label="bundle output_dir")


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
