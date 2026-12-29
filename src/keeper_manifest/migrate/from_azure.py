"""Azure Key Vault / App Configuration bridge for keeper-manifest migrate."""

from __future__ import annotations

import hashlib
import json
import re
import warnings
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import click
import yaml

from keeper_manifest.core import CapabilityError
from keeper_manifest.core.boundaries.net import require_safe_url
from keeper_manifest.core.boundaries.output import emit_terminal, emit_terminal_fields
from keeper_manifest.core.errors import ManifestError
from keeper_manifest.core.schema import validate_manifest
from keeper_manifest.migrate.output import (
    publish_migration_bundle,
    reject_symlink_path,
    scrub_migration_text,
)

# Azure Key Vault / Managed HSM public endpoints across clouds (commercial, US Gov,
# China, Germany). Restricting the host keeps a valid-looking https URL from
# pointing the credentialed client at an unrelated server.
_AZURE_VAULT_SUFFIXES = (
    ".vault.azure.net",
    ".vault.azure.cn",
    ".vault.usgovcloudapi.net",
    ".vault.microsoftazure.de",
    ".managedhsm.azure.net",
)

_PASTE_UID = "PASTE_UID_HERE"


@dataclass(frozen=True)
class AzureSecret:
    source: str
    name: str
    value: str | None
    content_type: str | None
    id: str | None


def discover_azure_secrets(vault_url: str, *, dry_run: bool = False) -> list[AzureSecret]:
    """Discover secrets from Azure Key Vault using DefaultAzureCredential."""
    try:
        from azure.identity import DefaultAzureCredential  # noqa: PLC0415
        from azure.keyvault.secrets import SecretClient  # noqa: PLC0415
    except ImportError as exc:
        raise CapabilityError(
            "azure-keyvault-secrets and azure-identity required: "
            "pip install azure-keyvault-secrets azure-identity"
        ) from exc

    # The Vault importer guards its URL (`from_vault.py`); this sibling did not.
    # `DefaultAzureCredential` attaches a bearer token to the request, so an
    # attacker-named host would receive an AAD access token.
    try:
        require_safe_url(
            vault_url,
            context="Azure Key Vault URL",
            allowed_schemes=frozenset({"https"}),
            allow_private_targets=False,
        )
    except ValueError as exc:
        raise CapabilityError(f"unsafe Azure Key Vault URL: {exc}") from exc
    if not (urlparse(vault_url).hostname or "").lower().endswith(_AZURE_VAULT_SUFFIXES):
        raise CapabilityError(
            f"Azure Key Vault URL host must be an Azure Key Vault endpoint: {vault_url!r}"
        )

    client = SecretClient(vault_url=vault_url, credential=DefaultAzureCredential())
    secrets: list[AzureSecret] = []
    for props in client.list_properties_of_secrets():
        name = str(props.name)
        if getattr(props, "enabled", True) is False:
            warnings.warn(
                f"Skipping disabled Azure secret {name!r}; inventory is incomplete",
                UserWarning,
                stacklevel=2,
            )
            continue
        if dry_run:
            secrets.append(
                AzureSecret(
                    vault_url,
                    name,
                    None,
                    getattr(props, "content_type", None),
                    str(getattr(props, "id", "") or ""),
                )
            )
            continue
        try:
            secret = client.get_secret(name)
        except Exception as exc:
            status = getattr(exc, "status_code", None)
            if status in {403, 404, 409, 410}:
                warnings.warn(
                    f"Skipping unavailable Azure secret {name!r} (HTTP {status}); inventory is incomplete",
                    UserWarning,
                    stacklevel=2,
                )
                continue
            raise CapabilityError(
                reason=f"Azure secret read failed for {name!r} ({type(exc).__name__})"
            ) from None
        content_type = getattr(props, "content_type", None)
        if content_type is None:
            content_type = getattr(getattr(secret, "properties", None), "content_type", None)
        secrets.append(
            AzureSecret(
                source=vault_url,
                name=name,
                value=secret.value,
                content_type=content_type,
                id=str(getattr(secret, "id", "") or ""),
            )
        )
    return secrets


def write_azure_migration(
    secrets: list[AzureSecret], output_dir: Path, *, allow_plaintext: bool = False
) -> None:
    """Write vault manifest, UID map template, guide, and receipt for Azure secrets."""
    if any(secret.value is None for secret in secrets):
        raise ValueError("metadata-only Azure inventory cannot be written as a secret migration")
    if not allow_plaintext:
        raise ValueError(
            "refusing to write plaintext migration artifacts; rerun with "
            "--allow-plaintext-output after reviewing the destination"
        )
    reject_symlink_path(output_dir, check_children=True)
    manifest = _build_manifest(secrets)
    validate_manifest(manifest)
    records = manifest["records"]
    uid_map = {record["uid_ref"]: _PASTE_UID for record in records}
    artifacts = {
        "vault-import.yaml": (
            "# Generated by keeper-manifest migrate from-azure\n"
            + yaml.safe_dump(manifest, sort_keys=False)
        ),
        "uid-map.yaml": (
            "# Replace PASTE_UID_HERE after applying vault-import.yaml.\n"
            + yaml.safe_dump(uid_map, sort_keys=True)
        ),
        "MIGRATION-GUIDE.md": _guide(len(secrets)),
    }
    publish_migration_bundle(
        output_dir,
        artifacts,
        converter="from-azure",
        record_count=len(records),
        requires_plaintext_consent=True,
        allow_plaintext=allow_plaintext,
    )


@click.command("from-azure")
@click.option(
    "--vault-url",
    required=True,
    help="Azure Key Vault URL, e.g. https://myvault.vault.azure.net/.",
)
@click.option(
    "--output",
    "-o",
    "output_dir",
    type=click.Path(path_type=Path),
    default=Path("./ksm-migration"),
    show_default=True,
)
@click.option("--dry-run", is_flag=True, help="Discover and print without writing files.")
@click.option(
    "--allow-plaintext-output", is_flag=True, help="Allow writing value-bearing artifacts."
)
def from_azure_cmd(
    vault_url: str, output_dir: Path, allow_plaintext_output: bool, dry_run: bool
) -> None:
    """Generate keeper-vault.v1 artifacts from Azure Key Vault."""
    try:
        secrets = discover_azure_secrets(vault_url, dry_run=dry_run)
    except CapabilityError as exc:
        raise click.ClickException(str(exc)) from exc

    if dry_run:
        for secret, uid_ref in zip(secrets, _resolve_uid_refs(secrets), strict=True):
            emit_terminal_fields((uid_ref, secret.source, secret.name))
        return

    try:
        write_azure_migration(secrets, output_dir, allow_plaintext=allow_plaintext_output)
    except (ValueError, ManifestError, OSError) as exc:
        raise click.ClickException(scrub_migration_text(str(exc))) from exc
    emit_terminal(f"wrote {output_dir}")


def _resolve_uid_refs(secrets: list[AzureSecret]) -> list[str]:
    bases = [_uid_ref(secret) for secret in secrets]
    base_counts = Counter(bases)
    seen_seeds: Counter[str] = Counter()
    resolved: list[str] = []
    for secret, base in zip(secrets, bases, strict=True):
        raw_seed = f"{secret.source}\0{secret.id or ''}\0{secret.name}"
        occ = seen_seeds[raw_seed]
        seen_seeds[raw_seed] += 1
        if base_counts[base] == 1 and len(base) <= 128:
            resolved.append(base)
            continue
        seed = raw_seed if occ == 0 else f"{raw_seed}#{occ}"
        suffix = hashlib.sha256(seed.encode("utf-8")).hexdigest()[:12]
        max_prefix_len = 128 - 1 - len(suffix)
        prefix = base[:max_prefix_len].rstrip("._:-") or "azure"
        resolved.append(f"{prefix}.{suffix}")
    return resolved


def _build_manifest(secrets: list[AzureSecret]) -> dict[str, Any]:
    uid_refs = _resolve_uid_refs(secrets)
    records: list[dict[str, Any]] = []
    for secret, uid_ref in zip(secrets, uid_refs, strict=True):
        rec = _record_for_secret(secret)
        if uid_ref != _uid_ref(secret):
            rec = {**rec, "uid_ref": uid_ref}
        records.append(rec)
    return {
        "schema": "keeper-vault.v1",
        "records": records,
    }


def _record_for_secret(secret: AzureSecret, *, uid_ref: str | None = None) -> dict[str, Any]:
    fields = [_field(_field_type_for_name(secret.name), secret.value, label=None)]
    custom: list[dict[str, Any]] = []
    if secret.content_type:
        custom.append({"type": "text", "label": "content_type", "value": [secret.content_type]})
    if secret.id:
        custom.append({"type": "url", "label": "azure_secret_id", "value": [secret.id]})
    record: dict[str, Any] = {
        "uid_ref": uid_ref or _uid_ref(secret),
        "type": "login",
        "title": f"Azure Key Vault: {secret.name}",
        "fields": fields,
    }
    if custom:
        record["custom"] = custom
    return record


def _field(field_type: str, value: Any, *, label: str | None) -> dict[str, Any]:
    field: dict[str, Any] = {"type": field_type}
    if label:
        field["label"] = label
    if value is None:
        raise ValueError("secret value is missing or metadata-only; refusing credential generation")
    field["value"] = [_stringify_value(value)]
    return field


def _field_type_for_name(name: str) -> str:
    lowered = name.lower()
    if lowered in {"username", "user", "login"} or lowered.endswith("_username"):
        return "login"
    if "password" in lowered or "passwd" in lowered:
        return "password"
    if "url" in lowered or "uri" in lowered or "endpoint" in lowered:
        return "url"
    if "email" in lowered:
        return "email"
    if "token" in lowered or "secret" in lowered or "key" in lowered:
        return "secret"
    return "password"


def _uid_ref(secret: AzureSecret) -> str:
    return ".".join(["azure", *_slug_segments(secret.name)])


def _slug_segments(value: str) -> list[str]:
    parts = [part for part in value.strip("/").split("/") if part]
    return [_slug(part) for part in parts] or ["secret"]


def _slug(value: str) -> str:
    return re.sub(r"[^a-zA-Z0-9_.-]+", "_", value.strip()).strip("_").lower() or "secret"


def _stringify_value(value: Any) -> str:
    if isinstance(value, str):
        return value
    return json.dumps(value, sort_keys=True)


def _guide(count: int) -> str:
    return (
        "# Azure Key Vault Keeper Migration Guide\n\n"
        f"Discovered {count} Azure Key Vault secret(s).\n\n"
        "1. Review `vault-import.yaml` locally.\n"
        "2. Run `keeper-manifest apply vault-import.yaml`.\n"
        "3. Replace `PASTE_UID_HERE` values in `uid-map.yaml`.\n"
        "4. Update workloads to read Keeper-backed references.\n\n"
        "Generated manifests may contain secret values. Keep this directory out of git.\n"
    )
