"""Manifest source preparation helpers for CLI commands."""

from __future__ import annotations

import atexit
import json
import tempfile
from collections.abc import Mapping
from pathlib import Path
from types import ModuleType
from typing import Any

import click
import yaml

from keeper_manifest.core.boundaries import fs as km_fs
from keeper_manifest.core.manifest_loader import manifest_input_operation


def clear_merged_manifest_context(ctx: click.Context) -> None:
    if ctx.obj is None:
        ctx.obj = {}
    for key in (
        "_manifest_include_paths",
        "_manifest_workdir",
        "_merged_manifest_base_path",
        "_merged_manifest_document",
        "_merged_lock_intents",
    ):
        ctx.obj.pop(key, None)


def write_manifest_document_tmp(document: Mapping[str, Any], *, suffix: str) -> Path:
    suffix = suffix if suffix in {".yaml", ".yml", ".json"} else ".yaml"
    tmp_dir = Path(tempfile.mkdtemp(prefix="km-merged-"))
    name = f"manifest{suffix}"
    try:
        if suffix == ".json":
            content = json.dumps(dict(document), indent=2)
        else:
            content = yaml.safe_dump(dict(document), sort_keys=False, allow_unicode=True)
        with km_fs.OperatorOutputRoot(tmp_dir, label="merged-manifest-tmp") as root:
            tmp = km_fs.write_text_atomic(root, name, content, mode=0o600, label="merged manifest")
    except BaseException:
        km_fs.rmtree_no_follow(tmp_dir, ignore_errors=True)
        raise

    def _cleanup(dir_path: Path = tmp_dir, file_path: Path = tmp) -> None:
        try:
            with km_fs.WorkspaceRoot(dir_path, label="merged-manifest-tmp") as cleanup_root:
                km_fs.unlink_if_exists(cleanup_root, file_path.name, label="merged manifest")
        except (FileNotFoundError, ValueError):
            pass
        try:
            km_fs.rmdir_if_empty_no_follow(dir_path, label="merged-manifest-tmp")
        except (OSError, ValueError):
            pass

    atexit.register(_cleanup)
    ctx = click.get_current_context(silent=True)
    if ctx is not None:
        ctx.call_on_close(_cleanup)
    return tmp


def prepare_manifest_source(
    runtime: ModuleType,
    ctx: click.Context,
    manifest_path: Path | None,
    include_paths: tuple[Path, ...],
    *,
    materialize: bool = False,
) -> tuple[Path, Path, Path | None]:
    """Resolve a single manifest path or merged ``--include`` paths for plan/apply."""
    if ctx.obj is None:
        ctx.obj = {}
    runtime._clear_merged_manifest_context(ctx)
    if include_paths:
        if manifest_path is not None:
            raise click.UsageError("use either MANIFEST_PATH or --include, not both")
        paths = tuple(include_paths)
    elif manifest_path is not None:
        ctx.obj["_manifest_workdir"] = manifest_path.parent
        return manifest_path, manifest_path.parent, None
    else:
        raise click.UsageError("missing MANIFEST_PATH or at least one --include")

    with manifest_input_operation():
        document, lock_intents = runtime.read_and_merge_manifest_documents_with_locks(paths)
        raw_document = runtime.merge_manifest_documents(paths) if materialize else None
    base_path = paths[0]
    ctx.obj["_manifest_include_paths"] = paths
    ctx.obj["_manifest_workdir"] = base_path.parent
    if materialize:
        assert raw_document is not None
        temp_path = runtime._write_manifest_document_tmp(
            raw_document,
            suffix=base_path.suffix or ".yaml",
        )
        ctx.obj["_merged_manifest_base_path"] = base_path
        return temp_path, base_path.parent, temp_path

    ctx.obj["_merged_manifest_base_path"] = base_path
    ctx.obj["_merged_manifest_document"] = document
    ctx.obj["_merged_lock_intents"] = lock_intents
    return base_path, base_path.parent, None
