"""``keeper-manifest orphan-detect`` command."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any

import click

from keeper_manifest.cli._report import runner as keeper_runner
from keeper_manifest.core.boundaries import output as km_output
from keeper_manifest.core.redact import redact
from keeper_manifest.core.resource_limits import (
    positive_int_env,
    read_json_file_limited,
    read_yaml_file_limited,
)

_DEFAULT_MAX_MANIFEST_BYTES = 20 * 1024 * 1024
_DEFAULT_MAX_MANIFEST_DEPTH = 64

EXIT_OK = 0
EXIT_GENERIC = 1

_REFERENCE_KEYS = {
    "uid_ref",
    "uid_refs",
    "keeper_uid",
    "keeper_uids",
    "keeper_uid_ref",
    "record_uid",
    "resource_uid",
}


@click.command("orphan-detect")
@click.option(
    "--format",
    "output_format",
    type=click.Choice(["text", "json"]),
    default="text",
    show_default=True,
)
@click.option(
    "--manifest-dir",
    type=click.Path(file_okay=False, dir_okay=True, path_type=Path),
    default=Path("."),
    show_default=True,
    help="Directory to scan for manifest YAML files.",
)
@click.option(
    "--resource-type",
    type=click.Choice(["vault", "pam", "enterprise", "all"]),
    default="all",
    show_default=True,
)
def orphan_detect_cmd(output_format: str, manifest_dir: Path, resource_type: str) -> None:
    """Find live resources not referenced by local manifests."""
    try:
        referenced = collect_manifest_refs(manifest_dir)
        live = discover_live_resources(resource_type)
        orphans = find_orphans(live, referenced, resource_type=resource_type)
    except Exception as exc:  # noqa: BLE001
        km_output.emit_err(f"error: {redact(str(exc))}")
        sys.exit(EXIT_GENERIC)

    grouped = _group_orphans(orphans)
    payload = {"count": len(orphans), "orphans": grouped}
    if output_format == "json":
        km_output.emit_json(payload, indent=2)
    else:
        _render_text(grouped)
    sys.exit(EXIT_OK)


def collect_manifest_refs(root: Path) -> set[str]:
    refs: set[str] = set()
    if not root.exists():
        return refs
    paths = sorted([*root.rglob("*.yaml"), *root.rglob("*.yml"), *root.rglob("*.json")])
    for path in paths:
        doc = _read_manifest(path)
        if not isinstance(doc, dict):
            continue
        schema = str(doc.get("schema") or "")
        if not (schema.startswith("keeper-") or schema.startswith("pam-")):
            continue
        _collect_refs_from_node(doc, refs)
    return refs


def discover_live_resources(resource_type: str) -> list[dict[str, Any]]:
    """Best-effort live resource discovery.

    Tests monkeypatch this seam. Production uses Commander JSON where available.
    """
    commands: list[tuple[str, list[str]]] = []
    if resource_type in {"vault", "all"}:
        commands.append(("vault", ["ls", "--format", "json"]))
    if resource_type in {"pam", "all"}:
        commands.extend(
            [
                ("pam", ["pam", "gateway", "list", "--format", "json"]),
                ("pam", ["pam", "project", "list", "--format", "json"]),
            ]
        )
    rows: list[dict[str, Any]] = []
    for family, argv in commands:
        try:
            payload = _run_commander_json(argv)
        except Exception:  # noqa: BLE001
            continue
        for row in _coerce_list(payload):
            if isinstance(row, dict):
                rows.append(_normalise_live_row(row, default_type=family))
    return rows


def find_orphans(
    live_resources: list[dict[str, Any]],
    referenced: set[str],
    *,
    resource_type: str,
) -> list[dict[str, Any]]:
    orphans: list[dict[str, Any]] = []
    for row in live_resources:
        normalised = _normalise_live_row(
            row, default_type=str(row.get("resource_type") or "unknown")
        )
        rtype = normalised["resource_type"]
        if resource_type != "all" and rtype != resource_type:
            continue
        uid = normalised["uid"]
        uid_ref = str(row.get("uid_ref") or row.get("uidRef") or "")
        if uid in referenced or (uid_ref and uid_ref in referenced):
            continue
        orphans.append(normalised)
    return sorted(orphans, key=lambda item: (item["resource_type"], item["name"], item["uid"]))


def _render_text(grouped: dict[str, list[dict[str, Any]]]) -> None:
    if not any(grouped.values()):
        click.echo("No orphans found")
        return

    for rtype in sorted(grouped):
        rows = grouped[rtype]
        if not rows:
            continue
        km_output.emit_terminal(f"{rtype}:")
        for row in rows:
            km_output.emit_terminal(
                f"  {row['uid']} | {row['name']} | safe_to_delete={row['safe_to_delete']}"
            )


def _group_orphans(orphans: list[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    grouped: dict[str, list[dict[str, Any]]] = {}
    for row in orphans:
        grouped.setdefault(row["resource_type"], []).append(row)
    return grouped


def _normalise_live_row(row: dict[str, Any], *, default_type: str) -> dict[str, Any]:
    uid = _first_text(row, ("uid", "keeper_uid", "record_uid", "resource_uid", "recordUid"))
    name = _first_text(row, ("name", "title", "record_title", "resource_name")) or uid
    rtype = _resource_family(str(row.get("resource_type") or row.get("type") or default_type))
    active_sessions = bool(row.get("active_sessions") or row.get("activeSessions"))
    return {
        "uid": uid,
        "name": name,
        "resource_type": rtype,
        "safe_to_delete": "NO" if active_sessions else "YES",
    }


def _resource_family(value: str) -> str:
    low = value.lower()
    if "pam" in low or low in {"gateway", "project", "database", "machine"}:
        return "pam"
    if "enterprise" in low:
        return "enterprise"
    return "vault" if low in {"record", "vault", "login", "shared_folder"} else low


def _collect_refs_from_node(node: Any, refs: set[str]) -> None:
    if isinstance(node, dict):
        for key, value in node.items():
            if key in _REFERENCE_KEYS:
                _add_ref_value(value, refs)
            _collect_refs_from_node(value, refs)
    elif isinstance(node, list):
        for item in node:
            _collect_refs_from_node(item, refs)


def _add_ref_value(value: Any, refs: set[str]) -> None:
    if isinstance(value, str):
        if value.strip():
            refs.add(value.strip())
    elif isinstance(value, list):
        for item in value:
            _add_ref_value(item, refs)
    elif isinstance(value, dict):
        for item in value.values():
            _add_ref_value(item, refs)


def _read_manifest(path: Path) -> Any:
    max_bytes = positive_int_env("KEEPER_MANIFEST_MAX_MANIFEST_BYTES", _DEFAULT_MAX_MANIFEST_BYTES)
    max_depth = positive_int_env("KEEPER_MANIFEST_MAX_PARSE_DEPTH", _DEFAULT_MAX_MANIFEST_DEPTH)
    try:
        if path.suffix == ".json":
            return read_json_file_limited(
                path,
                max_bytes=max_bytes,
                max_depth=max_depth,
                label=str(path),
                byte_limit_name="KEEPER_MANIFEST_MAX_MANIFEST_BYTES",
                depth_limit_name="KEEPER_MANIFEST_MAX_PARSE_DEPTH",
            )
        return read_yaml_file_limited(
            path,
            max_bytes=max_bytes,
            max_depth=max_depth,
            label=str(path),
            byte_limit_name="KEEPER_MANIFEST_MAX_MANIFEST_BYTES",
            depth_limit_name="KEEPER_MANIFEST_MAX_PARSE_DEPTH",
        )
    except UnicodeDecodeError:
        return None


def _run_commander_json(argv: list[str]) -> Any:
    raw = keeper_runner.run_keeper_batch(
        argv,
        keeper_bin=os.environ.get("KEEPER_BIN"),
        config_file=os.environ.get("KEEPER_CONFIG"),
        password=os.environ.get("KEEPER_PASSWORD"),
    )
    return json.loads(keeper_runner.extract_json_array_stdout(raw) or "[]")


def _coerce_list(payload: Any) -> list[Any]:
    if isinstance(payload, list):
        return payload
    if isinstance(payload, dict):
        for key in ("rows", "records", "resources", "data", "result"):
            value = payload.get(key)
            if isinstance(value, list):
                return value
        return [payload]
    return []


def _first_text(row: dict[str, Any], keys: tuple[str, ...]) -> str:
    for key in keys:
        value = row.get(key)
        if value not in (None, ""):
            return str(value)
    return ""


__all__ = [
    "collect_manifest_refs",
    "discover_live_resources",
    "find_orphans",
    "orphan_detect_cmd",
]
