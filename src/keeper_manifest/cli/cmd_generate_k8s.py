"""Generate Kubernetes ExternalSecret resources for Keeper ESO."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import click
import yaml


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
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(yaml.safe_dump(external_secret, sort_keys=False), encoding="utf-8")
    click.echo(f"wrote {output_path}")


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
    text = path.read_text(encoding="utf-8")
    if path.suffix == ".json":
        data = json.loads(text)
    else:
        data = yaml.safe_load(text)
    if not isinstance(data, dict):
        raise click.ClickException("manifest must be a YAML/JSON mapping")
    return data
