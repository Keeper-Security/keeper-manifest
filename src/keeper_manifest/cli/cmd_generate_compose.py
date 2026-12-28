"""Generate Docker Compose secret injection artifacts."""

from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Any

import click
import yaml

from keeper_manifest.cli.cmd_env import collect_env_mappings
from keeper_manifest.core.boundaries import env_export as km_env_export
from keeper_manifest.core.boundaries import output as km_output
from keeper_manifest.core.path_guard import (
    FORBIDDEN_REPO_WRITE_FILENAMES,
    FORBIDDEN_REPO_WRITE_SEGMENTS,
    atomic_write_text,
    is_symlink_or_junction,
    normalize_path_name,
    reject_symlink_ancestors,
    validate_repo_write_target,
)
from keeper_manifest.core.resource_limits import (
    ResourceLimitError,
    positive_int_env,
    read_json_file_limited,
    read_yaml_file_limited,
)

EXIT_CAPABILITY = 5
_SUPPORTED_COMPOSE_PROVIDERS: frozenset[str] = frozenset({"mock", "commander"})
_DEFAULT_MAX_MANIFEST_BYTES = 20 * 1024 * 1024
_DEFAULT_MAX_MANIFEST_DEPTH = 64


def _prepare_compose_write(target: Path, *, label: str) -> Path | None:
    raw = os.fspath(target)
    if not raw or raw.startswith("-"):
        raise ValueError(f"unsafe {label} path refused: {target!r}")
    cwd = Path.cwd()
    cwd_abs = cwd.absolute()
    cwd_res = cwd.resolve()
    if not target.is_absolute():
        validate_repo_write_target(target, label=label)
        reject_symlink_ancestors(target, cwd, label=label)
        if is_symlink_or_junction(target) or is_symlink_or_junction(target.parent):
            raise ValueError(f"refusing to write symlink path: {target}")
        return cwd
    target_abs = target.absolute()
    resolved = target.resolve(strict=False)
    if target_abs.is_relative_to(cwd_abs) or resolved.is_relative_to(cwd_res):
        rel = (
            target_abs.relative_to(cwd_abs)
            if target_abs.is_relative_to(cwd_abs)
            else resolved.relative_to(cwd_res)
        )
        validate_repo_write_target(rel, label=label)
        reject_symlink_ancestors(target, cwd, label=label)
        if is_symlink_or_junction(target) or is_symlink_or_junction(target.parent):
            raise ValueError(f"refusing to write symlink path: {target}")
        return cwd
    for part in (*target.parts, *resolved.parts):
        if normalize_path_name(part) in {
            normalize_path_name(s) for s in FORBIDDEN_REPO_WRITE_SEGMENTS
        }:
            raise ValueError(f"{label} targets forbidden directory {part!r}: {target}")
    if normalize_path_name(target.name) in {
        normalize_path_name(s) for s in FORBIDDEN_REPO_WRITE_FILENAMES
    }:
        raise ValueError(f"{label} targets forbidden filename {target.name!r}: {target}")
    if is_symlink_or_junction(target) or is_symlink_or_junction(target.parent):
        raise ValueError(f"refusing to write symlink path: {target}")
    return None


@click.command("generate-compose")
@click.pass_context
@click.option(
    "--manifest",
    "manifest_path",
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    required=True,
)
@click.option("--service", default="app", show_default=True, help="Compose service name.")
@click.option(
    "--provider",
    type=click.Choice(["mock", "commander"], case_sensitive=False),
    default=None,
    help="Provider for generated keeper-manifest env invocation (default: inherit root --provider or mock).",
)
@click.option(
    "--reveal/--no-reveal",
    default=False,
    show_default=True,
    help="Pass --reveal to keeper-manifest env in generated inject-secrets.sh.",
)
@click.option(
    "--output",
    "output_path",
    type=click.Path(path_type=Path),
    default=Path("docker-compose.override.yml"),
    show_default=True,
)
def generate_compose(
    ctx: click.Context,
    manifest_path: Path,
    service: str,
    provider: str | None,
    reveal: bool,
    output_path: Path,
) -> None:
    """Generate docker-compose.override.yml and inject-secrets.sh."""
    manifest = _load_manifest(manifest_path)
    env_vars = sorted({mapping.var_name for mapping in collect_env_mappings(manifest)})
    try:
        for var_name in env_vars:
            km_env_export.validate_export_var_name(var_name, context="generate-compose")
    except ValueError as exc:
        raise click.UsageError(str(exc)) from exc
    content = {
        "services": {
            service: {
                "environment": {name: f"${{{name}}}" for name in env_vars},
            }
        }
    }

    obj = ctx.obj if isinstance(ctx.obj, dict) else {}
    raw_provider = (provider or str(obj.get("provider") or "") or "mock").strip()
    effective_provider = raw_provider.lower()
    if effective_provider not in _SUPPORTED_COMPOSE_PROVIDERS:
        msg = (
            f"generate-compose does not support provider {raw_provider!r}; "
            "choose 'commander' or 'mock'"
        )
        km_output.emit_err(f"error: {msg}")
        sys.exit(EXIT_CAPABILITY)

    script = output_path.parent / "inject-secrets.sh"
    try:
        out_root = _prepare_compose_write(output_path, label="generate-compose output")
        script_root = _prepare_compose_write(script, label="generate-compose script")
        atomic_write_text(
            output_path,
            "# Generated by keeper-manifest - gitignore this file\n"
            + yaml.safe_dump(content, sort_keys=False),
            mode=0o600,
            root=out_root,
        )
        eval_line = km_env_export.render_keeper_manifest_env_eval(
            provider=effective_provider,
            manifest_path=str(manifest_path),
            reveal=reveal,
        )
        atomic_write_text(
            script,
            "#!/usr/bin/env bash\n"
            "set -euo pipefail\n"
            "# Review and run with `bash inject-secrets.sh` (or `chmod +x` after inspection).\n"
            "# Pass --reveal when generating (or append --reveal below) to export live secret values.\n"
            f"{eval_line}\n"
            'docker compose up "$@"\n',
            mode=0o600,
            root=script_root,
        )
    except (OSError, ValueError) as exc:
        raise click.ClickException(str(exc)) from exc
    km_output.emit_terminal(f"wrote {output_path}")
    km_output.emit_terminal(f"wrote {script}")


def _load_manifest(path: Path) -> dict[str, Any]:
    try:
        max_bytes = positive_int_env(
            "KEEPER_MANIFEST_MAX_MANIFEST_BYTES", _DEFAULT_MAX_MANIFEST_BYTES
        )
        max_depth = positive_int_env("KEEPER_MANIFEST_MAX_PARSE_DEPTH", _DEFAULT_MAX_MANIFEST_DEPTH)
        if path.suffix == ".json":
            data = read_json_file_limited(
                path,
                max_bytes=max_bytes,
                max_depth=max_depth,
                label=str(path),
                byte_limit_name="KEEPER_MANIFEST_MAX_MANIFEST_BYTES",
                depth_limit_name="KEEPER_MANIFEST_MAX_PARSE_DEPTH",
            )
        else:
            data = read_yaml_file_limited(
                path,
                max_bytes=max_bytes,
                max_depth=max_depth,
                label=str(path),
                byte_limit_name="KEEPER_MANIFEST_MAX_MANIFEST_BYTES",
                depth_limit_name="KEEPER_MANIFEST_MAX_PARSE_DEPTH",
            )
    except (OSError, ResourceLimitError, UnicodeDecodeError) as exc:
        raise click.ClickException(f"failed to load manifest: {exc}") from exc
    if not isinstance(data, dict):
        raise click.ClickException("manifest must be a YAML/JSON mapping")
    return data
