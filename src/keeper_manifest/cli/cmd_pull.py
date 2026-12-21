"""``keeper-manifest pull`` - read manifests back from the Keeper Vault.

Operator narrative: you applied a ``keeper-manifest-spec.v1`` manifest
(one record per YAML body, stored in the Keeper Vault), then someone
opened the Web Vault UI and edited the YAML in place. Run

::

    keeper-manifest pull path/to/specs.yaml

and this command will:

1. Validate the local ``specs.yaml`` against the
   ``keeper-manifest-spec.v1`` schema.
2. Ask the provider for the live records keyed by ``uid_ref``.
3. For each spec entry, compare the local ``sha256`` against the live
   one. WARN-log drift (intentional edit) but do not fail.
4. If the spec entry declares a ``source_path``, write the live YAML
   body back to that path (use ``--no-write`` to skip the file-write
   step).
5. Emit a JSON envelope to stdout so MCP / automation consumers can
   round-trip without parsing rich output.

The default provider is ``mock``; for live tenant pulls supply
``--provider commander``.
"""

from __future__ import annotations

import json
import os
import sys
import tempfile
from pathlib import Path
from typing import Any

import click

from keeper_manifest.core.errors import CapabilityError, ManifestError, SchemaError
from keeper_manifest.core.manifest import load_declarative_manifest
from keeper_manifest.core.models_keeper_manifest_spec import (
    KEEPER_MANIFEST_SPEC_FAMILY,
    KeeperManifestSpecManifestV1,
    resolve_source_path,
)
from keeper_manifest.core.redact import redact
from keeper_manifest.core.resource_limits import yaml_loads_limited
from keeper_manifest.core.sealed import find_credential_values
from keeper_manifest.providers.keeper_manifest_spec_provider import (
    KeeperManifestSpecProvider,
    make_mock_provider,
)

EXIT_OK = 0
EXIT_GENERIC = 1
EXIT_SCHEMA = 2
EXIT_CAPABILITY = 5


def _parse_pulled_yaml(raw_yaml: str, *, label: str) -> Any:
    return yaml_loads_limited(
        raw_yaml.encode("utf-8"),
        max_bytes=2 * 1024 * 1024,
        max_depth=32,
        label=label,
        byte_limit_name="KEEPER_MANIFEST_MAX_BYTES",
        depth_limit_name="KEEPER_MANIFEST_MAX_DEPTH",
    )


def _redact_yaml_entry(row: dict[str, Any]) -> dict[str, Any]:
    """Return a JSON-safe copy of a pull entry without raw plaintext secret YAML."""
    sanitized = dict(row)
    raw_yaml = sanitized.get("manifest_yaml")
    if isinstance(raw_yaml, str) and raw_yaml.strip():
        try:
            parsed = _parse_pulled_yaml(raw_yaml, label="pulled manifest_yaml")
        except Exception:
            sanitized["manifest_yaml"] = "***redacted***"
        else:
            if isinstance(parsed, dict) and find_credential_values(parsed):
                sanitized["manifest_yaml"] = "***redacted***"
            else:
                sanitized["manifest_yaml"] = redact(raw_yaml)
    return sanitized


def _load_commander_params_for_pull() -> Any:
    """Build an authenticated Commander session lazily for ``pull --provider commander``."""
    from keeper_manifest.providers.commander_cli import CommanderCliProvider

    effective_folder = os.environ.get("KEEPER_DECLARATIVE_FOLDER", "").strip()
    cli = CommanderCliProvider(folder_uid=effective_folder)
    return cli._get_keeper_params()


@click.command("pull")
@click.argument("manifest_path", type=click.Path(exists=True, path_type=Path, dir_okay=False))
@click.option(
    "--provider",
    "provider_name",
    type=click.Choice(["mock", "commander"], case_sensitive=False),
    default="mock",
    show_default=True,
    help="Provider used to read live records. `commander` requires a logged-in session.",
)
@click.option(
    "--no-write",
    is_flag=True,
    default=False,
    help="Do not write live YAML back to source_path; just emit the JSON envelope.",
)
@click.option(
    "--json",
    "as_json",
    is_flag=True,
    default=False,
    help="Emit a stable JSON envelope on stdout (default: rich table summary).",
)
@click.option(
    "--allow-plaintext-credentials",
    is_flag=True,
    default=False,
    help="Allow writing pulled YAML that contains unsealed plaintext credential values.",
)
def pull_cmd(
    manifest_path: Path,
    provider_name: str,
    no_write: bool,
    as_json: bool,
    allow_plaintext_credentials: bool,
) -> None:
    """Read manifests stored as Keeper vault records back to disk."""
    try:
        manifest = load_declarative_manifest(manifest_path)
    except (SchemaError, ManifestError) as exc:
        click.echo(f"schema error: {exc}", err=True)
        sys.exit(EXIT_SCHEMA)

    if not isinstance(manifest, KeeperManifestSpecManifestV1):
        click.echo(f"manifest is not a {KEEPER_MANIFEST_SPEC_FAMILY} manifest", err=True)
        sys.exit(EXIT_SCHEMA)

    if provider_name == "mock":
        provider = make_mock_provider(manifest_name=manifest.name)
    else:
        try:
            effective_folder = os.environ.get("KEEPER_DECLARATIVE_FOLDER", "").strip() or None
            provider = KeeperManifestSpecProvider.from_commander(
                manifest_name=manifest.name,
                keeper_params_factory=_load_commander_params_for_pull,
                folder_uid=effective_folder,
            )
        except CapabilityError as exc:
            click.echo(f"capability error: {redact(str(exc))}", err=True)
            if getattr(exc, "next_action", None):
                click.echo(f"next action: {redact(str(exc.next_action))}", err=True)
            sys.exit(EXIT_CAPABILITY)

    try:
        results = provider.pull(manifest)
    except CapabilityError as exc:
        click.echo(f"capability error: {redact(str(exc))}", err=True)
        if getattr(exc, "next_action", None):
            click.echo(f"next action: {redact(str(exc.next_action))}", err=True)
        sys.exit(EXIT_CAPABILITY)

    written: list[dict[str, str]] = []
    env_pull_root = os.environ.get("KEEPER_MANIFEST_PULL_ROOT", "").strip()
    pull_root = Path(env_pull_root).resolve() if env_pull_root else manifest_path.resolve().parent
    pending: list[tuple[dict[str, Any], Path]] = []
    for row in results:
        source_path = row.get("source_path")
        if not source_path or row.get("missing_in_vault"):
            continue
        try:
            target = resolve_source_path(str(source_path), pull_root)
        except ValueError as exc:
            raise click.ClickException(f"refusing source_path for {row['uid_ref']}: {exc}") from exc
        pending.append((row, target))
    if not no_write:
        for row, target in pending:
            raw_yaml = str(row.get("manifest_yaml") or "")
            if raw_yaml.strip() and not allow_plaintext_credentials:
                try:
                    parsed = _parse_pulled_yaml(
                        raw_yaml,
                        label=f"pulled manifest_yaml ({row['uid_ref']})",
                    )
                except Exception as exc:
                    raise click.ClickException(
                        f"refusing pulled YAML for {row['uid_ref']}: failed YAML validation ({exc})"
                    ) from exc
                if isinstance(parsed, dict):
                    findings = find_credential_values(parsed)
                    if findings:
                        raise click.ClickException(
                            f"refusing pulled YAML for {row['uid_ref']}: contains "
                            f"{len(findings)} plaintext credential field(s); "
                            "pass --allow-plaintext-credentials to override"
                        )
            target.parent.mkdir(parents=True, exist_ok=True)
            # Re-check after creating directories, then replace a private
            # temporary file in the same directory to avoid partial writes.
            target = resolve_source_path(str(target.relative_to(pull_root)), pull_root)
            with tempfile.NamedTemporaryFile(
                mode="w",
                encoding="utf-8",
                dir=target.parent,
                prefix=f".{target.name}.",
                delete=False,
            ) as handle:
                temp_path = Path(handle.name)
                handle.write(raw_yaml)
            os.chmod(temp_path, 0o600)
            os.replace(temp_path, target)
            written.append({"uid_ref": row["uid_ref"], "path": str(target)})

    envelope_entries = [_redact_yaml_entry(row) for row in results]
    envelope = {
        "schema": "keeper-manifest.v1.envelope",
        "schema_version": "v1",
        "command": "pull",
        "result": {
            "family": KEEPER_MANIFEST_SPEC_FAMILY,
            "manifest_name": manifest.name,
            "entries": envelope_entries,
            "files_written": written,
        },
        "warnings": [
            f"uid_ref {row['uid_ref']} drift: live SHA does not match manifest"
            for row in results
            if row.get("drift")
        ],
        "next_action": (
            "review drift entries above; re-apply the manifest to push your local "
            "version back, or commit the live YAML to make the operator's vault "
            "edit canonical"
        )
        if any(row.get("drift") for row in results)
        else "",
    }

    if as_json:
        click.echo(json.dumps(envelope, indent=2, sort_keys=False))
    else:
        click.echo(f"pulled {len(results)} spec record(s) from provider={provider_name}")
        for row in results:
            marker = "DRIFT" if row.get("drift") else "MATCH"
            click.echo(f"  {marker} {row['uid_ref']} → {row.get('source_path') or '<no path>'}")
        if written:
            click.echo(f"wrote {len(written)} file(s) to disk")
        if not written and not no_write:
            click.echo("no files written (no source_path on any entry)")

    sys.exit(EXIT_OK)
