"""``keeper-manifest env`` command."""

from __future__ import annotations

import re
import sys
import unicodedata
from contextvars import ContextVar
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import click

from keeper_manifest.core.boundaries import env_export as km_env_export
from keeper_manifest.core.boundaries import output as km_output
from keeper_manifest.core.credential_refs import (
    CredentialResolver,
    ResolutionPolicy,
    credential_resolution_operation,
    parse_ref,
    validate_credential_notations,
)
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.manifest_loader import merge_manifest_documents

EXIT_OK = 0
EXIT_GENERIC = 1
EXIT_CAPABILITY = 5

_REF_KEYS = (
    "password_ksm_ref",
    "value_ksm_ref",
    "private_key_ksm_ref",
    "private_pem_key_ksm_ref",
    "passphrase_ksm_ref",
)
_SUPPORTED_ENV_PROVIDERS: frozenset[str] = frozenset({"mock", "commander"})
_ENV_RESOLVER: ContextVar[CredentialResolver | None] = ContextVar("env_resolver", default=None)


def _validate_export_var_name(name: str) -> None:
    try:
        km_env_export.validate_export_var_name(name, context="env export")
    except ValueError as exc:
        raise click.UsageError(str(exc)) from exc


@dataclass(frozen=True)
class EnvMapping:
    var_name: str
    ref_key: str
    notation: str
    path: str


def _resolve_env_manifest_path(
    positional_manifest: Path | None,
    manifest_option: Path | None,
) -> Path | None:
    if positional_manifest is not None and manifest_option is not None:
        if positional_manifest.resolve() != manifest_option.resolve():
            raise click.UsageError(
                f"conflicting manifest paths: positional '{positional_manifest}' and "
                f"--manifest '{manifest_option}'; specify only one"
            )
        return positional_manifest
    return positional_manifest if positional_manifest is not None else manifest_option


@click.command("env")
@click.argument(
    "positional_manifest",
    metavar="[MANIFEST]",
    required=False,
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    default=None,
)
@click.option(
    "--manifest",
    "manifest_option",
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    default=None,
    help="Path to a manifest file (alternative to positional MANIFEST argument).",
)
@click.option("--reveal", is_flag=True, default=False, help="Print resolved secret values.")
@click.option(
    "--export", "export_shell", is_flag=True, default=False, help="Emit shell export syntax."
)
@click.pass_context
def env_cmd(
    ctx: click.Context,
    positional_manifest: Path | None,
    manifest_option: Path | None,
    reveal: bool,
    export_shell: bool,
) -> None:
    """Print KSM-backed environment mappings for a manifest."""
    manifest_path = _resolve_env_manifest_path(positional_manifest, manifest_option)
    if reveal:
        if manifest_path is None:
            raise click.UsageError("--reveal requires an explicit [MANIFEST] or --manifest path")
        from keeper_manifest.core.path_guard import is_symlink_or_junction  # noqa: PLC0415

        if is_symlink_or_junction(manifest_path):
            raise click.UsageError(f"refusing --reveal on symlinked manifest path: {manifest_path}")
    try:
        provider = _validate_env_provider(str((ctx.obj or {}).get("provider") or "mock"))
        manifest = _load_manifest(manifest_path)
        mappings = collect_env_mappings(manifest)
        if export_shell:
            for mapping in mappings:
                _validate_export_var_name(mapping.var_name)
        if reveal:
            click.echo("WARNING: --reveal prints sensitive values", err=True)
        if reveal and provider == "commander":
            policy = ResolutionPolicy(purpose="env-reveal", allowed_sources=frozenset({"ksm"}))
            notations = [mapping.notation for mapping in mappings]
            validate_credential_notations(notations, policy)
            if resolve_ksm_value is _DEFAULT_RESOLVE_KSM_VALUE:
                resolver = CredentialResolver()
                with credential_resolution_operation(resolver, notations, policy=policy):
                    token = _ENV_RESOLVER.set(resolver)
                    try:
                        values = [
                            _value_for_mapping(mapping, provider=provider, reveal=reveal)
                            for mapping in mappings
                        ]
                    finally:
                        _ENV_RESOLVER.reset(token)
            else:
                values = [
                    _value_for_mapping(mapping, provider=provider, reveal=reveal)
                    for mapping in mappings
                ]
        else:
            values = [
                _value_for_mapping(mapping, provider=provider, reveal=reveal)
                for mapping in mappings
            ]
        for mapping, value in zip(mappings, values):
            if export_shell:
                km_output.emit_terminal_raw(
                    km_env_export.render_posix_export_line(
                        mapping.var_name, value, context="env export"
                    ),
                    redact_secrets=False,
                )
            else:
                # When reveal=False the value is the literal "********" mask (which redact()
                # would collapse to "***"); when reveal=True the operator explicitly opted in.
                km_output.emit_terminal(f"{mapping.var_name}={value}", redact_secrets=False)
    except CapabilityError as exc:
        km_output.emit_err(f"error: {exc}")
        sys.exit(EXIT_CAPABILITY)
    except Exception as exc:  # noqa: BLE001
        km_output.emit_err(f"error: {exc}")
        sys.exit(EXIT_GENERIC)
    sys.exit(EXIT_OK)


def _validate_env_provider(provider: str) -> str:
    provider_norm = (provider or "").strip().lower()
    if provider_norm not in _SUPPORTED_ENV_PROVIDERS:
        raise CapabilityError(
            reason=(
                f"env does not support provider {provider!r}; choose 'commander' for live KSM "
                "secret resolution or 'mock' for placeholders"
            ),
            next_action="rerun with --provider commander or --provider mock",
        )
    return provider_norm


def collect_env_mappings(manifest: dict[str, Any]) -> list[EnvMapping]:
    mappings: list[EnvMapping] = []
    _collect_node(manifest, "", mappings, parent_key="")
    return sorted(mappings, key=lambda row: row.var_name)


def resolve_ksm_value(notation: str) -> str:
    resolver = _ENV_RESOLVER.get() or CredentialResolver()
    return str(resolver.resolve(parse_ref(notation)))


_DEFAULT_RESOLVE_KSM_VALUE = resolve_ksm_value


def _value_for_mapping(mapping: EnvMapping, *, provider: str, reveal: bool) -> str:
    provider_norm = _validate_env_provider(provider)
    if not reveal:
        return "********"
    if provider_norm == "commander":
        return resolve_ksm_value(mapping.notation)
    uid = mapping.notation.split(":", 1)[0]
    return f"<mock:{uid}>"


def _collect_node(node: Any, path: str, mappings: list[EnvMapping], *, parent_key: str) -> None:
    if isinstance(node, dict):
        for ref_key in _REF_KEYS:
            if ref_key not in node:
                continue
            notation = node[ref_key]
            parse_ref(notation)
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


_REF_KEY_SUFFIX: dict[str, str] = {
    "password_ksm_ref": "password",  # nosec B105  # pragma: allowlist secret
    "value_ksm_ref": "value",
    "private_key_ksm_ref": "private_key",  # pragma: allowlist secret
    "private_pem_key_ksm_ref": "private_key",  # pragma: allowlist secret
    "passphrase_ksm_ref": "passphrase",  # nosec B105  # pragma: allowlist secret
}


def _var_name_for(node: dict[str, Any], *, path: str, parent_key: str, ref_key: str) -> str:
    for key in ("env_var", "var_name", "name"):
        value = node.get(key)
        if isinstance(value, str) and value.strip():
            if key in ("env_var", "var_name") and (
                not value.isascii()
                or value != value.strip()
                or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value)
            ):
                return value
            return _normalise_env_name(value)
    if parent_key and _looks_like_env_name(parent_key):
        return parent_key
    tail = path.rsplit(".", 1)[-1].split("[", 1)[0]
    if tail and _looks_like_env_name(tail):
        return tail
    target = _REF_KEY_SUFFIX.get(ref_key, "value")
    uid_ref = node.get("uid_ref")
    if isinstance(uid_ref, str) and uid_ref.strip():
        return _normalise_env_name(f"{uid_ref}_{target}")
    return _normalise_env_name(f"{tail}_{target}" if tail else target)


def _normalise_env_name(value: str) -> str:
    normalized = unicodedata.normalize("NFKC", value)
    clean = re.sub(r"[^A-Za-z0-9]+", "_", normalized).strip("_").upper()
    return clean or "KSM_VALUE"


def _looks_like_env_name(value: str) -> bool:
    return bool(re.fullmatch(r"[A-Z][A-Z0-9_]*", value))


def _load_manifest(manifest_path: Path | None) -> dict[str, Any]:
    path = manifest_path or _find_manifest_with_refs(Path("."))
    if path is None:
        return {}
    data = merge_manifest_documents((path,))
    if not isinstance(data, dict):
        raise ValueError("manifest must be a YAML/JSON mapping")
    return data


def _find_manifest_with_refs(root: Path) -> Path | None:
    matches: list[Path] = []
    for path in sorted([*root.glob("*.yaml"), *root.glob("*.yml"), *root.glob("*.json")]):
        document = merge_manifest_documents((path,))
        if collect_env_mappings(document):
            matches.append(path)
    if len(matches) > 1:
        names = ", ".join(p.name for p in matches)
        raise click.UsageError(
            f"multiple manifests contain credential references ({names}); specify --manifest explicitly"
        )
    return matches[0] if matches else None


__all__ = [
    "EnvMapping",
    "collect_env_mappings",
    "env_cmd",
    "resolve_ksm_value",
]
