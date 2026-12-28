"""Generate Kubernetes ExternalSecret resources for Keeper ESO."""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any

import click
import yaml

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

_DEFAULT_MAX_MANIFEST_BYTES = 20 * 1024 * 1024
_DEFAULT_MAX_MANIFEST_DEPTH = 64


@click.command("generate-k8s-externalsecret")
@click.option(
    "--manifest",
    "manifest_path",
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    required=True,
)
@click.option("--store-name", default="keeper-secret-store", show_default=True)
@click.option("--namespace", default="default", show_default=True)
@click.option("--refresh-interval", default="1h", show_default=True)
@click.option(
    "--output",
    "output_path",
    type=click.Path(path_type=Path),
    default=Path("externalsecret.yaml"),
    show_default=True,
)
def generate_k8s_externalsecret(
    manifest_path: Path,
    store_name: str,
    namespace: str,
    refresh_interval: str,
    output_path: Path,
) -> None:
    """Generate an ExternalSecret CRD mapping Keeper record fields."""
    manifest = _load_manifest(manifest_path)
    try:
        data = _external_secret_data(manifest)
    except ValueError as exc:
        raise click.ClickException(str(exc)) from exc
    external_secret = {
        "apiVersion": "external-secrets.io/v1beta1",
        "kind": "ExternalSecret",
        "metadata": {"name": "my-app-secrets", "namespace": namespace},
        "spec": {
            "refreshInterval": refresh_interval,
            "secretStoreRef": {"name": store_name, "kind": "ClusterSecretStore"},
            "target": {"name": "my-app-secrets"},
            "data": data,
        },
    }
    try:
        raw_out = os.fspath(output_path)
        if not raw_out or raw_out.startswith("-"):
            raise ValueError(f"unsafe output path refused: {output_path!r}")
        cwd = Path.cwd()
        cwd_abs = cwd.absolute()
        cwd_res = cwd.resolve()
        root_for_write: Path | None = None
        if not output_path.is_absolute():
            validate_repo_write_target(output_path, label="generate-k8s output")
            reject_symlink_ancestors(output_path, cwd, label="generate-k8s output")
            root_for_write = cwd
        else:
            out_abs = output_path.absolute()
            resolved_out = output_path.resolve(strict=False)
            if out_abs.is_relative_to(cwd_abs) or resolved_out.is_relative_to(cwd_res):
                rel = (
                    out_abs.relative_to(cwd_abs)
                    if out_abs.is_relative_to(cwd_abs)
                    else resolved_out.relative_to(cwd_res)
                )
                validate_repo_write_target(rel, label="generate-k8s output")
                reject_symlink_ancestors(output_path, cwd, label="generate-k8s output")
                root_for_write = cwd
            else:
                for part in (*output_path.parts, *resolved_out.parts):
                    if normalize_path_name(part) in {
                        normalize_path_name(s) for s in FORBIDDEN_REPO_WRITE_SEGMENTS
                    }:
                        raise ValueError(
                            f"generate-k8s output targets forbidden directory {part!r}: {output_path}"
                        )
                if normalize_path_name(output_path.name) in {
                    normalize_path_name(s) for s in FORBIDDEN_REPO_WRITE_FILENAMES
                }:
                    raise ValueError(
                        f"generate-k8s output targets forbidden filename {output_path.name!r}: {output_path}"
                    )
        if is_symlink_or_junction(output_path) or is_symlink_or_junction(output_path.parent):
            raise ValueError(f"refusing to write symlink path: {output_path}")
        atomic_write_text(
            output_path,
            yaml.safe_dump(external_secret, sort_keys=False),
            mode=0o600,
            root=root_for_write,
        )
    except (OSError, ValueError) as exc:
        raise click.ClickException(str(exc)) from exc
    from keeper_manifest.core.boundaries import output as km_output  # noqa: PLC0415

    km_output.emit_terminal(f"wrote {output_path}")


def _external_secret_data(manifest: dict[str, Any]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    seen_keys: set[str] = set()
    for record in manifest.get("records", []):
        if not isinstance(record, dict):
            continue
        remote_key = record.get("keeper_uid")
        if (
            not isinstance(remote_key, str)
            or re.fullmatch(r"[A-Za-z0-9_-]{21}[AQgw]", remote_key) is None
        ):
            raise ValueError(
                "each ExternalSecret record requires an explicit native keeper_uid "
                "(canonical base64url-encoded 16-byte UID); uid_ref/title lookup is not supported"
            )
        for field in [*record.get("fields", []), *record.get("custom", [])]:
            if not isinstance(field, dict):
                continue
            secret_key = _secret_key(record, field)
            if not secret_key:
                continue
            if secret_key in seen_keys:
                raise ValueError(f"duplicate ExternalSecret target key {secret_key!r}")
            seen_keys.add(secret_key)
            rows.append(
                {
                    "secretKey": secret_key,
                    "remoteRef": {
                        "key": remote_key,
                        "property": str(field.get("type") or "value"),
                    },
                }
            )
    return sorted(rows, key=lambda row: str(row["secretKey"]))


def _secret_key(record: dict[str, Any], field: dict[str, Any]) -> str:
    for key in ("env_var", "var_name", "name"):
        value = field.get(key)
        if isinstance(value, str) and value.strip():
            return _normalise_env_name(value)
    label = field.get("label")
    if isinstance(label, str) and label.strip():
        return _normalise_env_name(label)
    title = record.get("title") or record.get("uid_ref") or "keeper_secret"
    field_type = field.get("type") or "value"
    return _normalise_env_name(f"{title}_{field_type}")


def _normalise_env_name(value: str) -> str:
    clean = re.sub(r"[^A-Za-z0-9]+", "_", value).strip("_").upper()
    return clean or "KEEPER_SECRET"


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
