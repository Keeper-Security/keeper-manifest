"""Manifest source preparation helpers for CLI commands."""

from __future__ import annotations

import atexit
import json
import os
import tempfile
from collections.abc import Mapping
from pathlib import Path
from types import ModuleType
from typing import Any

import click
import yaml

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
    fd, tmp_path = tempfile.mkstemp(
        prefix=".km-merged-",
        suffix=suffix,
        dir=tempfile.gettempdir(),
    )
    tmp = Path(tmp_path)
    os.chmod(tmp, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        if suffix == ".json":
            json.dump(dict(document), handle, indent=2)
        else:
            yaml.safe_dump(dict(document), handle, sort_keys=False, allow_unicode=True)
    atexit.register(tmp.unlink, missing_ok=True)
    ctx = click.get_current_context(silent=True)
    if ctx is not None:
        ctx.call_on_close(lambda path=tmp: path.unlink(missing_ok=True))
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
        return temp_path, base_path.parent, temp_path

    ctx.obj["_merged_manifest_base_path"] = base_path
    ctx.obj["_merged_manifest_document"] = document
    ctx.obj["_merged_lock_intents"] = lock_intents
    return base_path, base_path.parent, None
