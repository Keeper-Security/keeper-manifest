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
from keeper_manifest.providers.keeper_manifest_spec_provider import (
    KeeperManifestSpecProvider,
    make_mock_provider,
)

EXIT_OK = 0
EXIT_GENERIC = 1
EXIT_SCHEMA = 2
EXIT_CAPABILITY = 5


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
def pull_cmd(
    manifest_path: Path,
    provider_name: str,
    no_write: bool,
    as_json: bool,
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
            provider = KeeperManifestSpecProvider.from_commander(
                manifest_name=manifest.name,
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
                handle.write(str(row["manifest_yaml"]))
            os.replace(temp_path, target)
            written.append({"uid_ref": row["uid_ref"], "path": str(target)})

    envelope = {
        "schema": "keeper-manifest.v1.envelope",
        "schema_version": "v1",
        "command": "pull",
        "result": {
            "family": KEEPER_MANIFEST_SPEC_FAMILY,
            "manifest_name": manifest.name,
            "entries": results,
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
