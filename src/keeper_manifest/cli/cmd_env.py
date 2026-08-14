"""``keeper-manifest env`` command."""

from __future__ import annotations

import json
import re
import shlex
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import click
import yaml

from keeper_manifest.core.credential_refs import CredentialResolver, parse_ref
from keeper_manifest.core.redact import redact

EXIT_OK = 0
EXIT_GENERIC = 1

_REF_KEYS = ("password_ksm_ref", "value_ksm_ref")


@dataclass(frozen=True)
class EnvMapping:
    var_name: str
    ref_key: str
    notation: str
    path: str


@click.command("env")
@click.option(
    "--manifest",
    "manifest_path",
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    default=None,
)
@click.option("--reveal", is_flag=True, default=False, help="Print resolved secret values.")
@click.option(
    "--export", "export_shell", is_flag=True, default=False, help="Emit shell export syntax."
)
@click.pass_context
def env_cmd(
    ctx: click.Context,
    manifest_path: Path | None,
    reveal: bool,
    export_shell: bool,
) -> None:
    """Print KSM-backed environment mappings for a manifest."""
    try:
        manifest = _load_manifest(manifest_path)
        mappings = collect_env_mappings(manifest)
        provider = str((ctx.obj or {}).get("provider") or "mock")
        if reveal:
            click.echo("WARNING: --reveal prints sensitive values")
        for mapping in mappings:
            value = _value_for_mapping(mapping, provider=provider, reveal=reveal)
            if export_shell:
                click.echo(f"export {mapping.var_name}={shlex.quote(value)}")
            else:
                click.echo(f"{mapping.var_name}={value}")
    except Exception as exc:  # noqa: BLE001
        click.echo(f"error: {redact(str(exc))}", err=True)
        sys.exit(EXIT_GENERIC)
    sys.exit(EXIT_OK)


def collect_env_mappings(manifest: dict[str, Any]) -> list[EnvMapping]:
    mappings: list[EnvMapping] = []
    _collect_node(manifest, "", mappings, parent_key="")
    return sorted(mappings, key=lambda row: row.var_name)


def resolve_ksm_value(notation: str) -> str:
    return str(CredentialResolver().resolve(parse_ref(notation)))


def _value_for_mapping(mapping: EnvMapping, *, provider: str, reveal: bool) -> str:
    if not reveal:
        return "********"
    if provider == "commander":
        return resolve_ksm_value(mapping.notation)
    uid = mapping.notation.split(":", 1)[0]
    return f"<mock:{uid}>"


def _collect_node(node: Any, path: str, mappings: list[EnvMapping], *, parent_key: str) -> None:
    if isinstance(node, dict):
        for ref_key in _REF_KEYS:
            if ref_key not in node:
                continue
            notation = str(node.get(ref_key) or "")
            if not notation.strip():
                continue
            mappings.append(
                EnvMapping(
                    var_name=_var_name_for(node, path=path, parent_key=parent_key, ref_key=ref_key),
                    ref_key=ref_key,
                    notation=notation,
                    path=f"{path}.{ref_key}" if path else ref_key,
                )
            )
        for key, value in node.items():
            if key in _REF_KEYS:
                continue
            child_path = f"{path}.{key}" if path else str(key)
            _collect_node(value, child_path, mappings, parent_key=str(key))
    elif isinstance(node, list):
        for index, item in enumerate(node):
            _collect_node(item, f"{path}[{index}]", mappings, parent_key=parent_key)


def _var_name_for(node: dict[str, Any], *, path: str, parent_key: str, ref_key: str) -> str:
    for key in ("env_var", "var_name", "name"):
        value = node.get(key)
        if isinstance(value, str) and value.strip():
            return _normalise_env_name(value)
    if parent_key and _looks_like_env_name(parent_key):
        return parent_key
    tail = path.rsplit(".", 1)[-1].split("[", 1)[0]
    if tail and _looks_like_env_name(tail):
        return tail
    target = "password" if ref_key == "password_ksm_ref" else "value"
    return _normalise_env_name(f"{tail}_{target}" if tail else target)


def _normalise_env_name(value: str) -> str:
    clean = re.sub(r"[^A-Za-z0-9]+", "_", value).strip("_").upper()
    return clean or "KSM_VALUE"


def _looks_like_env_name(value: str) -> bool:
    return bool(re.fullmatch(r"[A-Z][A-Z0-9_]*", value))


def _load_manifest(manifest_path: Path | None) -> dict[str, Any]:
    path = manifest_path or _find_manifest_with_refs(Path("."))
    if path is None:
        return {}
    text = path.read_text(encoding="utf-8")
    if path.suffix == ".json":
        data = json.loads(text)
    else:
        data = yaml.safe_load(text)
    if not isinstance(data, dict):
        raise ValueError("manifest must be a YAML/JSON mapping")
    return data


def _find_manifest_with_refs(root: Path) -> Path | None:
    for path in sorted([*root.glob("*.yaml"), *root.glob("*.yml"), *root.glob("*.json")]):
        try:
            text = path.read_text(encoding="utf-8")
        except OSError:
            continue
        if any(key in text for key in _REF_KEYS):
            return path
    return None


__all__ = [
    "EnvMapping",
    "collect_env_mappings",
    "env_cmd",
    "resolve_ksm_value",
]
