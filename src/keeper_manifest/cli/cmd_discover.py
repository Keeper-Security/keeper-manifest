"""keeper-manifest discover - find unmanaged PAM resources and generate manifest stubs."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import click
import yaml

from keeper_manifest.core.child_cwd import child_env_for_private_cwd, private_child_cwd
from keeper_manifest.core.resource_limits import (
    ResourceLimitError,
    json_loads_limited,
    positive_int_env,
    read_yaml_file_limited,
)
from keeper_manifest.core.safe_text import safe_text

KEEPER_PAM_LIST_TIMEOUT_SECONDS = 30
DEFAULT_DISCOVER_COMMANDER_STDOUT_MAX_BYTES = 5 * 1024 * 1024
DEFAULT_DISCOVER_JSON_DEPTH = 64
DEFAULT_DISCOVER_MANAGED_MANIFEST_MAX_BYTES = 20 * 1024 * 1024


def _discover_commander_stdout_max_bytes() -> int:
    return positive_int_env(
        "KEEPER_MANIFEST_DISCOVER_COMMANDER_STDOUT_MAX_BYTES",
        DEFAULT_DISCOVER_COMMANDER_STDOUT_MAX_BYTES,
    )


def _discover_json_depth() -> int:
    return positive_int_env("KEEPER_MANIFEST_DISCOVER_JSON_DEPTH", DEFAULT_DISCOVER_JSON_DEPTH)


def _discover_managed_manifest_max_bytes() -> int:
    return positive_int_env(
        "KEEPER_MANIFEST_DISCOVER_MANAGED_MANIFEST_MAX_BYTES",
        DEFAULT_DISCOVER_MANAGED_MANIFEST_MAX_BYTES,
    )


def _run_pam_list(resource_type: str, *, owned_only: bool = False) -> list[dict]:
    """Run 'keeper pam <type> list --json' and return parsed records."""
    try:
        from keeper_manifest.providers.commander_version import supports_export_owned_only

        keeper_exe = shutil.which("keeper")
        if not keeper_exe:
            return []
        keeper_exe = os.path.abspath(keeper_exe)
        cmd = [keeper_exe, "pam", resource_type, "list", "--json"]
        if owned_only and supports_export_owned_only():
            cmd.append("--owned-only")

        with private_child_cwd() as cwd:
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=KEEPER_PAM_LIST_TIMEOUT_SECONDS,
                check=False,
                cwd=cwd,
                env=child_env_for_private_cwd(),
            )
        if result.returncode != 0:
            return []
        parsed = json_loads_limited(
            result.stdout or "[]",
            max_bytes=_discover_commander_stdout_max_bytes(),
            max_depth=_discover_json_depth(),
            label="keeper pam list stdout",
            byte_limit_name="KEEPER_MANIFEST_DISCOVER_COMMANDER_STDOUT_MAX_BYTES",
            depth_limit_name="KEEPER_MANIFEST_DISCOVER_JSON_DEPTH",
        )
        if not isinstance(parsed, list):
            return []
        return [item for item in parsed if isinstance(item, dict)]
    except (
        subprocess.TimeoutExpired,
        json.JSONDecodeError,
        FileNotFoundError,
        ResourceLimitError,
    ):
        return []


def _extract_managed_uids(manifest_path: str) -> set[str]:
    """Return set of Keeper UIDs already managed by the manifest."""
    try:
        data = read_yaml_file_limited(
            Path(manifest_path),
            max_bytes=_discover_managed_manifest_max_bytes(),
            max_depth=_discover_json_depth(),
            label="managed manifest",
            byte_limit_name="KEEPER_MANIFEST_DISCOVER_MANAGED_MANIFEST_MAX_BYTES",
            depth_limit_name="KEEPER_MANIFEST_DISCOVER_JSON_DEPTH",
        )
        if not isinstance(data, dict):
            return set()
        managed = set()
        for section in (
            "gateways",
            "pam_configurations",
            "resources",
            "machines",
            "databases",
            "directories",
            "remote_browsers",
        ):
            for item in data.get(section, []):
                if uid := item.get("keeper_uid"):
                    managed.add(uid)
        return managed
    except Exception:  # noqa: BLE001 - intentional broad catch: best-effort managed marker scan
        return set()


def _generate_stub(record: dict, resource_type: str) -> dict:
    """Generate a minimal Keeper Manifest manifest stub for an unmanaged resource."""
    uid = record.get("uid") or record.get("record_uid", "")
    title = record.get("title") or record.get("name", uid)
    return {
        "uid_ref": f"discovered.{uid[:8].lower()}",
        "title": title,
        "keeper_uid": uid,
        "# next_action": "review and adopt this resource with: keeper-manifest import <manifest>",
    }


def _resource_type_list(resource_types: str) -> list[str]:
    return [item.strip() for item in resource_types.split(",")]


def _discover_unmanaged_stubs(
    resource_types: list[str],
    managed_uids: set[str],
    *,
    owned_only: bool = False,
) -> tuple[list[dict], list[dict]]:
    all_discovered: list[dict] = []
    unmanaged_stubs: list[dict] = []

    for rtype in resource_types:
        if owned_only:
            records = _run_pam_list(rtype, owned_only=True)
        else:
            records = _run_pam_list(rtype)
        click.echo(f"  {rtype}: {len(records)} found in Commander")
        for rec in records:
            uid = rec.get("uid") or rec.get("record_uid", "")
            all_discovered.append({"uid": uid, "type": rtype, "title": rec.get("title", "")})
            if uid and uid not in managed_uids:
                stub = _generate_stub(rec, rtype)
                stub["resource_type"] = rtype
                unmanaged_stubs.append(stub)
    return all_discovered, unmanaged_stubs


def _discovery_output_manifest(unmanaged_stubs: list[dict]) -> dict:
    return {
        "schema": "pam-environment.v1",
        "name": "discovered-unmanaged",
        "version": "1",
        "# NOTE": "Auto-generated by 'keeper-manifest discover'. Review and adopt via 'keeper-manifest import'.",
        "resources": unmanaged_stubs,
    }


def _serialize_discovery_output(output_manifest: dict, *, emit_json: bool) -> str:
    if emit_json:
        return json.dumps(output_manifest, indent=2)
    return yaml.dump(output_manifest, default_flow_style=False, sort_keys=False)


@click.command("discover")
@click.argument("manifest_path", required=False, default=None)
@click.option("--output", "-o", default=None, help="Write discovered stubs to this YAML file")
@click.option(
    "--resource-types",
    default="machine,database,directory",
    show_default=True,
    help="Comma-separated PAM resource types to scan",
)
@click.option(
    "--owned-only",
    is_flag=True,
    default=False,
    help="Filter Commander discovery to owned records only",
)
@click.option(
    "--json",
    "emit_json",
    is_flag=True,
    default=False,
    help="Emit JSON instead of YAML",
)
def cmd_discover(
    manifest_path: str | None,
    output: str | None,
    resource_types: str,
    owned_only: bool,
    emit_json: bool,
) -> None:
    """Discover unmanaged PAM resources and generate manifest stubs.

    Queries Commander for all PAM resources, compares against MANIFEST_PATH
    (if provided), and outputs stubs for unmanaged resources.

    \b
    Exit codes:
      0 = no unmanaged resources found
      2 = unmanaged resources found (stubs written)
      1 = error
    """
    managed_uids: set[str] = set()
    if manifest_path:
        managed_uids = _extract_managed_uids(manifest_path)
        click.echo(
            f"Manifest: {safe_text(manifest_path, mode='plain')} ({len(managed_uids)} managed UIDs)"
        )

    types = _resource_type_list(resource_types)
    all_discovered, unmanaged_stubs = _discover_unmanaged_stubs(
        types, managed_uids, owned_only=owned_only
    )

    click.echo(f"\nTotal discovered: {len(all_discovered)}")
    click.echo(f"Unmanaged: {len(unmanaged_stubs)}")

    if not unmanaged_stubs:
        click.echo("All discovered resources are managed. Clean.")
        sys.exit(0)

    output_manifest = _discovery_output_manifest(unmanaged_stubs)
    serialized = _serialize_discovery_output(output_manifest, emit_json=emit_json)

    if output:
        out_path = Path(output)
        if out_path.is_symlink():
            raise click.ClickException(f"refusing to overwrite symlink output path: {out_path}")
        out_path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(
            prefix=f".{out_path.name}.", suffix=".tmp", dir=out_path.parent
        )
        tmp_path = Path(tmp_name)
        try:
            if hasattr(os, "fchmod"):
                os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(serialized)
                handle.flush()
                os.fsync(handle.fileno())
            if not hasattr(os, "fchmod"):
                os.chmod(tmp_path, 0o600)
            os.replace(tmp_path, out_path)
        finally:
            tmp_path.unlink(missing_ok=True)
        click.echo(f"\nStubs written to: {safe_text(out_path, mode='plain')}")
    else:
        click.echo("\n--- Discovered manifest stubs ---")
        click.echo(serialized)

    sys.exit(2)  # exit 2 = unmanaged resources found
