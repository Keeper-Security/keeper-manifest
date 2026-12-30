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

import os
import sys
from pathlib import Path
from typing import Any

import click

from keeper_manifest.core.boundaries import fs as km_fs
from keeper_manifest.core.boundaries import output as km_output
from keeper_manifest.core.domains.spec.models_keeper_manifest_spec import (
    KEEPER_MANIFEST_SPEC_FAMILY,
    KeeperManifestSpecManifestV1,
    resolve_source_path,
)
from keeper_manifest.core.errors import CapabilityError, ManifestError, SchemaError
from keeper_manifest.core.manifest import load_declarative_manifest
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


def _write_pulled_yaml_dirfd(pull_root: Path, rel_path: Path, raw_yaml: str) -> Path:
    """Write *raw_yaml* under *pull_root*/*rel_path* strictly via ``core.boundaries.fs``."""
    if os.name != "nt" and not km_fs._dir_fd_available():
        raise ValueError("dir_fd atomic confinement is unavailable on this platform")
    ws_root = km_fs.WorkspaceRoot(pull_root)
    try:
        target = resolve_source_path(str(rel_path), ws_root.path)
        rel_target = target.relative_to(ws_root.path)
        return km_fs.write_text_atomic(
            ws_root,
            rel_target,
            raw_yaml,
            mode=0o600,
            label="pulled manifest",
        )
    finally:
        ws_root.close()


def _write_pulled_yaml(pull_root: Path, target: Path, raw_yaml: str) -> Path:
    return _write_pulled_yaml_dirfd(pull_root, target.relative_to(pull_root), raw_yaml)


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
        km_output.emit_err(f"schema error: {exc}")
        sys.exit(EXIT_SCHEMA)

    if not isinstance(manifest, KeeperManifestSpecManifestV1):
        km_output.emit_err(f"manifest is not a {KEEPER_MANIFEST_SPEC_FAMILY} manifest")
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
            km_output.emit_err(f"capability error: {exc}")
            if getattr(exc, "next_action", None):
                km_output.emit_err(f"next action: {exc.next_action}")
            sys.exit(EXIT_CAPABILITY)

    try:
        results = provider.pull(manifest)
    except CapabilityError as exc:
        km_output.emit_err(f"capability error: {exc}")
        if getattr(exc, "next_action", None):
            km_output.emit_err(f"next action: {exc.next_action}")
        sys.exit(EXIT_CAPABILITY)

    written: list[dict[str, str]] = []
    env_pull_root = os.environ.get("KEEPER_MANIFEST_PULL_ROOT", "").strip()
    if env_pull_root:
        from keeper_manifest.core.path_guard import is_symlink_or_junction  # noqa: PLC0415

        raw_pull_root = Path(os.path.abspath(Path(env_pull_root).expanduser()))
        # macOS system symlinks to /private/*; never used for temp file creation.
        _macos_sys_symlinks = (
            {Path("/var"), Path("/tmp"), Path("/etc")}  # nosec B108
            if sys.platform == "darwin"
            else set()
        )
        for candidate_dir in (raw_pull_root, *raw_pull_root.parents):
            if candidate_dir in _macos_sys_symlinks:
                continue
            if is_symlink_or_junction(candidate_dir):
                raise click.ClickException(
                    "refusing symlink or junction for KEEPER_MANIFEST_PULL_ROOT"
                )
        pull_root = raw_pull_root.resolve()
    else:
        pull_root = manifest_path.resolve().parent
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
            try:
                target = _write_pulled_yaml(pull_root, target, raw_yaml)
            except (OSError, ValueError) as exc:
                raise click.ClickException(
                    f"refusing source_path write for {row['uid_ref']}: {exc}"
                ) from exc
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
        km_output.emit_json(envelope, indent=2, sort_keys=False)
    else:
        km_output.emit_terminal(
            f"pulled {len(results)} spec record(s) from provider={provider_name}"
        )
        for row in results:
            marker = "DRIFT" if row.get("drift") else "MATCH"
            km_output.emit_terminal(
                f"  {marker} {row['uid_ref']} -> {row.get('source_path') or '<no path>'}"
            )
        if written:
            km_output.emit_terminal(f"wrote {len(written)} file(s) to disk")
        if not written and not no_write:
            click.echo("no files written (no source_path on any entry)")

    sys.exit(EXIT_OK)
