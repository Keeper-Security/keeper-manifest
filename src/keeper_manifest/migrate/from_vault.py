"""HashiCorp Vault KV bridge for ``keeper-manifest migrate``."""

from __future__ import annotations

import hashlib
import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import click
import requests
import yaml

from keeper_manifest.core.boundaries.net import _is_localhost, require_safe_url, safe_urlopen
from keeper_manifest.core.boundaries.output import emit_terminal, emit_terminal_fields
from keeper_manifest.core.errors import ManifestError
from keeper_manifest.core.field_names import (
    canonical_collision_key,
    has_disallowed_field_label_char,
)
from keeper_manifest.core.metadata import is_reserved_system_label
from keeper_manifest.core.resource_limits import json_loads_limited, positive_int_env
from keeper_manifest.core.safe_text import safe_text
from keeper_manifest.core.schema import validate_manifest
from keeper_manifest.migrate.output import (
    publish_migration_bundle,
    reject_symlink_path,
    scrub_migration_text,
)

_PASTE_UID = "PASTE_UID_HERE"
_DEFAULT_MAX_VAULT_RESPONSE_BYTES = 16 * 1024 * 1024
_DEFAULT_MAX_VAULT_JSON_DEPTH = 64


@dataclass(frozen=True)
class VaultSecret:
    """One Vault KV secret path and its key/value payload."""

    path: str
    values: dict[str, Any]


class VaultHttpClient:
    """Small requests-backed Vault KV v1/v2 client."""

    def __init__(self, address: str, token: str, *, kv_version: int = 2, timeout: int = 10) -> None:
        parsed_address = urllib.parse.urlparse(address.rstrip("/"))
        is_loopback = _is_localhost(parsed_address.hostname or "")
        self.address = require_safe_url(
            address.rstrip("/"),
            context="Vault address",
            allow_http=is_loopback,
            allow_localhost=True,
            allow_private_targets=True,
        )
        self.kv_version = kv_version
        self.timeout = timeout
        self._token = token
        # Kept for attribute compatibility; outbound HTTP routes through core.boundaries.net.safe_urlopen.
        self.session: Any = SimpleNamespace(trust_env=False)

    def _get_json(self, url: str) -> Any:
        max_bytes = positive_int_env(
            "KEEPER_MANIFEST_VAULT_MAX_RESPONSE_BYTES", _DEFAULT_MAX_VAULT_RESPONSE_BYTES
        )
        req = urllib.request.Request(
            url,
            headers={"X-Vault-Token": self._token},
            method="GET",
        )
        with safe_urlopen(
            req,
            timeout=self.timeout,
            allow_http=True,
            allow_localhost=True,
            allow_private_targets=True,
            max_response_bytes=max_bytes + 1,
        ) as response:
            raw = response.read(max_bytes + 1)
        if len(raw) > max_bytes:
            raise ValueError("Vault response exceeds KEEPER_MANIFEST_VAULT_MAX_RESPONSE_BYTES")
        max_depth = positive_int_env(
            "KEEPER_MANIFEST_VAULT_MAX_JSON_DEPTH", _DEFAULT_MAX_VAULT_JSON_DEPTH
        )
        return json_loads_limited(
            raw.decode("utf-8"),
            max_bytes=max_bytes,
            max_depth=max_depth,
            label="Vault response",
            byte_limit_name="KEEPER_MANIFEST_VAULT_MAX_RESPONSE_BYTES",
            depth_limit_name="KEEPER_MANIFEST_VAULT_MAX_JSON_DEPTH",
        )

    def list(self, path: str) -> list[str]:
        payload = self._get_json(f"{self._list_url(path)}?list=true")
        data = payload.get("data") if isinstance(payload, dict) else {}
        keys = data.get("keys") if isinstance(data, dict) else []
        return [str(key) for key in keys or []]

    def read(self, path: str) -> dict[str, Any]:
        payload = self._get_json(self._read_url(path))
        if self.kv_version == 2:
            data = payload.get("data") if isinstance(payload, dict) else {}
            nested = data.get("data") if isinstance(data, dict) else {}
            return dict(nested) if isinstance(nested, dict) else {}
        data = payload.get("data") if isinstance(payload, dict) else {}
        return dict(data) if isinstance(data, dict) else {}

    def _list_url(self, path: str) -> str:
        mount, rest = _split_mount_quoted(path)
        if self.kv_version == 2:
            suffix = f"/{rest}" if rest else ""
            return f"{self.address}/v1/{mount}/metadata{suffix}"
        suffix = f"/{rest}" if rest else ""
        return f"{self.address}/v1/{mount}{suffix}"

    def _read_url(self, path: str) -> str:
        mount, rest = _split_mount_quoted(path)
        if self.kv_version == 2:
            suffix = f"/{rest}" if rest else ""
            return f"{self.address}/v1/{mount}/data{suffix}"
        suffix = f"/{rest}" if rest else ""
        return f"{self.address}/v1/{mount}{suffix}"


def _vault_list_recursive(client: VaultHttpClient, path: str) -> list[str]:
    """List Vault paths with explicit cycle, depth, request, and item bounds."""
    base = path.strip("/")
    out: list[str] = []
    stack: list[tuple[str, int]] = [(base, 0)]
    visited: set[str] = set()
    max_requests = positive_int_env("KEEPER_MANIFEST_MAX_VAULT_LIST_REQUESTS", 10_000)
    max_items = positive_int_env("KEEPER_MANIFEST_MAX_VAULT_ITEMS", 10_000)
    max_depth = positive_int_env("KEEPER_MANIFEST_MAX_VAULT_DEPTH", 64)
    requests = 0
    while stack:
        current, depth = stack.pop()
        if current in visited:
            continue
        visited.add(current)
        if depth > max_depth:
            raise ValueError("Vault folder depth exceeds KEEPER_MANIFEST_MAX_VAULT_DEPTH")
        requests += 1
        if requests > max_requests:
            raise ValueError("Vault listing exceeds KEEPER_MANIFEST_MAX_VAULT_LIST_REQUESTS")
        keys = client.list(current)
        if len(keys) > max_items:
            raise ValueError("Vault listing response exceeds KEEPER_MANIFEST_MAX_VAULT_ITEMS")
        for key in keys:
            is_dir = key.endswith("/")
            cleaned_key = key[:-1] if is_dir else key
            _validate_vault_segments(cleaned_key)
            if is_dir:
                stack.append((f"{current}/{cleaned_key}", depth + 1))
            else:
                out.append(f"{current}/{cleaned_key}")
                if len(out) > max_items:
                    raise ValueError("Vault discovery exceeds KEEPER_MANIFEST_MAX_VAULT_ITEMS")
    return out


def discover_vault_secrets(
    address: str,
    token: str,
    path: str,
    *,
    kv_version: int = 2,
) -> list[VaultSecret]:
    client = VaultHttpClient(address, token, kv_version=kv_version)
    return [
        VaultSecret(secret_path, client.read(secret_path))
        for secret_path in _vault_list_recursive(client, path)
    ]


def write_vault_migration(
    secrets: list[VaultSecret], output_dir: Path, *, allow_plaintext: bool = False
) -> None:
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
            "# Generated by keeper-manifest migrate from-vault\n"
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
        converter="from-vault",
        record_count=len(records),
        requires_plaintext_consent=True,
        allow_plaintext=allow_plaintext,
    )


@click.command("from-vault")
@click.option("--address", default=None, help="Vault address. Defaults to VAULT_ADDR.")
@click.option("--token", default=None, help="Vault token. Defaults to VAULT_TOKEN.")
@click.option("--path", "vault_path", default="secret/", show_default=True)
@click.option("--kv-version", type=click.Choice(["1", "2"]), default="2", show_default=True)
@click.option(
    "--output",
    "output_dir",
    type=click.Path(path_type=Path),
    default=Path("./ksm-migration-vault"),
    show_default=True,
)
@click.option("--dry-run", is_flag=True, help="Discover and print without writing files.")
@click.option(
    "--allow-plaintext-output", is_flag=True, help="Allow writing value-bearing artifacts."
)
@click.option("--mock", is_flag=True, help="Use embedded mock data.")
def from_vault_cmd(
    address: str | None,
    token: str | None,
    vault_path: str,
    kv_version: str,
    output_dir: Path,
    dry_run: bool,
    allow_plaintext_output: bool,
    mock: bool,
) -> None:
    """Generate keeper-vault.v1 artifacts from HashiCorp Vault KV."""
    if mock:
        secrets = _mock_vault_secrets()
    else:
        resolved_address = address or os.environ.get("VAULT_ADDR")
        resolved_token = token or os.environ.get("VAULT_TOKEN")
        if not resolved_address:
            raise click.ClickException("--address or VAULT_ADDR is required")
        if not resolved_token:
            raise click.ClickException("--token or VAULT_TOKEN is required")
        try:
            secrets = discover_vault_secrets(
                resolved_address,
                resolved_token,
                vault_path,
                kv_version=int(kv_version),
            )
        except (requests.RequestException, urllib.error.URLError, ValueError, OSError) as exc:
            safe_msg = scrub_migration_text(
                str(exc),
                extra_secrets=[resolved_token] if resolved_token else None,
            )
            raise click.ClickException(f"Vault discovery failed: {safe_msg}") from None

    if dry_run:
        uid_refs = _resolve_uid_refs(secrets)
        for secret, uid_ref in zip(secrets, uid_refs, strict=True):
            safe_uid_ref = safe_text(uid_ref, mode="plain")
            safe_path = safe_text(secret.path, mode="plain")
            emit_terminal_fields((safe_uid_ref, safe_path, f"{len(secret.values)} field(s)"))
        return

    try:
        write_vault_migration(secrets, output_dir, allow_plaintext=allow_plaintext_output)
    except (ValueError, ManifestError, OSError) as exc:
        raise click.ClickException(scrub_migration_text(str(exc))) from exc
    emit_terminal(f"wrote {output_dir}")


def _build_manifest(secrets: list[VaultSecret]) -> dict[str, Any]:
    uid_refs = _resolve_uid_refs(secrets)
    return {
        "schema": "keeper-vault.v1",
        "records": [
            _record_for_secret(secret, uid_ref=uid_ref)
            for secret, uid_ref in zip(secrets, uid_refs, strict=True)
        ],
    }


def _resolve_field_labels(keys: list[str]) -> list[str]:
    """Return deterministic, schema-valid field labels unique by canonical collision key."""
    ckeys = [canonical_collision_key(k) for k in keys]
    ckey_counts = Counter(ck for ck in ckeys if ck)
    seen_raw: Counter[str] = Counter()
    used_ckeys: set[str] = set()
    resolved: list[str] = []

    for raw_key, ckey in zip(keys, ckeys, strict=True):
        occ = seen_raw[raw_key]
        seen_raw[raw_key] += 1
        needs_suffix = (
            not ckey
            or ckey_counts[ckey] > 1
            or is_reserved_system_label(raw_key)
            or has_disallowed_field_label_char(raw_key)
            or ckey in used_ckeys
        )
        if not needs_suffix:
            resolved.append(raw_key)
            used_ckeys.add(ckey)
            continue

        clean_base = "".join(
            ch for ch in raw_key if not has_disallowed_field_label_char(ch)
        ).strip()
        if (
            not clean_base
            or not canonical_collision_key(clean_base)
            or is_reserved_system_label(clean_base)
        ):
            clean_base = "field"
        attempt = occ
        while True:
            seed = raw_key if attempt == 0 else f"{raw_key}#{attempt}"
            suffix = hashlib.sha256(seed.encode("utf-8")).hexdigest()[:12]
            candidate = f"{clean_base}_{suffix}"
            cand_ckey = canonical_collision_key(candidate)
            if (
                cand_ckey
                and cand_ckey not in used_ckeys
                and not is_reserved_system_label(candidate)
            ):
                resolved.append(candidate)
                used_ckeys.add(cand_ckey)
                break
            attempt += 1
    return resolved


def _record_for_secret(secret: VaultSecret, *, uid_ref: str | None = None) -> dict[str, Any]:
    fields: list[dict[str, Any]] = []
    custom: list[dict[str, Any]] = []
    items = list(secret.values.items())
    raw_keys = [str(k) for k, _ in items]
    labels = _resolve_field_labels(raw_keys)
    for (key, value), label in zip(items, labels, strict=True):
        _append_key_value(fields, custom, str(key), value, label=label)
    record: dict[str, Any] = {
        "uid_ref": uid_ref or _uid_ref(secret.path),
        "type": "login",
        "title": f"Vault {secret.path}",
        "fields": fields or [{"type": "password", "generate": True}],
    }
    if custom:
        record["custom"] = custom
    return record


def _append_key_value(
    fields: list[dict[str, Any]],
    custom: list[dict[str, Any]],
    key: str,
    value: Any,
    *,
    label: str | None = None,
) -> None:
    field_type = _field_type_for_name(key)
    field = {"type": field_type, "label": label or key, "value": [_stringify_value(value)]}
    if field_type in {"login", "password", "url", "email", "secret"}:
        fields.append(field)
    else:
        custom.append(field)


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
    return "text"


def _uid_ref(path: str) -> str:
    return ".".join(["vault", *[_slug(part) for part in path.strip("/").split("/") if part]])


def _resolve_uid_refs(secrets: list[VaultSecret]) -> list[str]:
    """Build schema-valid ``uid_ref`` values, disambiguating normalized collisions."""
    bases = [_uid_ref(secret.path) for secret in secrets]
    base_counts = Counter(bases)
    seen_paths: Counter[str] = Counter()
    resolved: list[str] = []
    for secret, base in zip(secrets, bases, strict=True):
        occ = seen_paths[secret.path]
        seen_paths[secret.path] += 1
        if base_counts[base] == 1 and len(base) <= 128:
            resolved.append(base)
            continue
        seed = secret.path if occ == 0 else f"{secret.path}#{occ}"
        suffix = hashlib.sha256(seed.encode("utf-8")).hexdigest()[:12]
        max_prefix_len = 128 - 1 - len(suffix)
        prefix = base[:max_prefix_len].rstrip("._:-") or "vault"
        resolved.append(f"{prefix}.{suffix}")
    return resolved


_FORBIDDEN_VAULT_SEG_CHARS = frozenset("\\?#%")


def _validate_vault_segments(path: str) -> list[str]:
    if not path:
        raise ValueError("Vault path segment must not be empty")
    segments = path.split("/")
    for seg in segments:
        if not seg or seg in {".", ".."}:
            raise ValueError(f"invalid Vault path segment: {seg!r}")
        if any(ch in _FORBIDDEN_VAULT_SEG_CHARS or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in seg):
            raise ValueError(f"invalid character in Vault path segment: {seg!r}")
    return segments


def _split_mount_quoted(path: str) -> tuple[str, str]:
    clean = path.strip("/")
    if not clean:
        return "secret", ""
    segments = [urllib.parse.quote(seg, safe="") for seg in _validate_vault_segments(clean)]
    if len(segments) == 1:
        return segments[0], ""
    return segments[0], "/".join(segments[1:])


def _slug(value: str) -> str:
    return re.sub(r"[^a-zA-Z0-9_.-]+", "_", value.strip()).strip("_").lower() or "secret"


def _stringify_value(value: Any) -> str:
    if isinstance(value, str):
        return value
    return json.dumps(value, sort_keys=True)


def _guide(count: int) -> str:
    return (
        "# HashiCorp Vault Keeper Migration Guide\n\n"
        f"Discovered {count} Vault secret path(s).\n\n"
        "1. Review `vault-import.yaml` locally.\n"
        "2. Run `keeper-manifest apply vault-import.yaml`.\n"
        "3. Replace `PASTE_UID_HERE` values in `uid-map.yaml`.\n"
        "4. Update apps to read Keeper-backed references.\n\n"
        "Generated manifests may contain secret values. Keep this directory out of git.\n"
    )


def _mock_vault_secrets() -> list[VaultSecret]:
    return [
        VaultSecret("secret/myapp/database", {"username": "app", "password": "mock-password"}),  # nosec B105
        VaultSecret("secret/myapp/api", {"api_key": "mock-api-key"}),
    ]
