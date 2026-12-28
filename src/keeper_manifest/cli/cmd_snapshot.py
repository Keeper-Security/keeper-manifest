"""keeper-manifest snapshot - compliance evidence snapshot with multi-format output.

Runs ``discover`` against all wired families (via commander), aggregates the
results, and emits a single evidence bundle in JSON, YAML, or SARIF format
suitable for SIEM ingestion or audit toolchains.

SARIF 2.1.0 output maps unmanaged resources to ``result`` entries so that CI
pipelines and SIEM connectors can process them as code-scan findings.

Exit codes:
  0 = snapshot generated, zero unmanaged resources
  2 = snapshot generated, unmanaged resources found
  1 = error
"""

from __future__ import annotations

import json
import os
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import click
import yaml

import keeper_manifest
from keeper_manifest.core.boundaries import output as km_output
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.metadata import MARKER_VERSION, is_accepted_manager
from keeper_manifest.core.path_guard import (
    FORBIDDEN_REPO_WRITE_FILENAMES,
    FORBIDDEN_REPO_WRITE_SEGMENTS,
    atomic_write_text,
    expand_macos_root_alias,
    is_symlink_or_junction,
    normalize_path_name,
    reject_symlink_ancestors,
    validate_repo_write_target,
)
from keeper_manifest.core.sbom import build_cyclonedx_bom, build_spdx_document

_RESOURCE_TYPES = ("machine", "database", "directory", "remote_browser")
_SARIF_SCHEMA = (
    "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json"
)
_SARIF_RULE_ID = "KM001"
_SARIF_RULE_NAME = "UnmanagedPamResource"


# ---------------------------------------------------------------------------
# Discover helpers
# ---------------------------------------------------------------------------


def _snapshot_rows() -> list[Any]:
    """Discover once through the same explicitly configured provider as plan."""
    from pathlib import Path

    from keeper_manifest.cli.main import _make_provider

    ctx = click.get_current_context(silent=True)
    if ctx is None:
        raise CapabilityError(reason="snapshot discovery requires a configured CLI context")
    return list(_make_provider(ctx, Path("snapshot.yaml")).discover())


def _resource_kind(value: str) -> str:
    return {
        "pamMachine": "machine",
        "pamDatabase": "database",
        "pamDirectory": "directory",
        "pamRemoteBrowser": "remote_browser",
    }.get(value, value)


def _unmanaged_rows(
    rows: list[Any], resource_types: tuple[str, ...]
) -> dict[str, list[dict[str, Any]]]:
    by_type: dict[str, list[dict[str, Any]]] = {}
    for row in rows:
        marker = row.marker or {}
        if (
            is_accepted_manager(marker.get("manager"))
            and str(marker.get("version")) == MARKER_VERSION
        ):
            continue
        kind = _resource_kind(row.resource_type)
        if kind in resource_types:
            # Snapshot evidence never includes value-bearing record payloads.
            by_type.setdefault(kind, []).append({"uid": row.keeper_uid, "title": row.title})
    return by_type


def _run_discover(resource_type: str, *, timeout: int = 8) -> list[dict[str, Any]]:
    """Discover unmanaged rows using provider scope; failures remain visible."""
    return _unmanaged_rows(_snapshot_rows(), (resource_type,)).get(resource_type, [])


def _collect_unmanaged(resource_types: tuple[str, ...]) -> dict[str, list[dict[str, Any]]]:
    return _unmanaged_rows(_snapshot_rows(), resource_types)


# ---------------------------------------------------------------------------
# Metadata
# ---------------------------------------------------------------------------


def _family_count() -> int:
    try:
        from keeper_manifest.core.schema import SCHEMA_RESOURCE_BY_FAMILY

        return len(SCHEMA_RESOURCE_BY_FAMILY)
    except Exception:  # noqa: BLE001 - intentional broad catch: family registry fallback
        return 0


def _build_metadata(tenant: str | None) -> dict[str, Any]:
    return {
        "keeper_manifest_version": keeper_manifest.__version__,
        "family_count": _family_count(),
        "timestamp": datetime.now(UTC).isoformat(),
        "tenant": tenant or "",
    }


# ---------------------------------------------------------------------------
# Bundle builders
# ---------------------------------------------------------------------------


def build_snapshot_bundle(
    unmanaged: dict[str, list[dict[str, Any]]],
    metadata: dict[str, Any],
) -> dict[str, Any]:
    total = sum(len(v) for v in unmanaged.values())
    return {
        "schema": "compliance-snapshot.v1",
        "metadata": metadata,
        "summary": {
            "resource_types_scanned": len(unmanaged),
            "total_unmanaged": total,
        },
        "unmanaged_resources": unmanaged,
    }


def _sarif_results(unmanaged: dict[str, list[dict[str, Any]]]) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    for rtype, records in unmanaged.items():
        for rec in records:
            uid = rec.get("uid") or rec.get("record_uid", "")
            title = rec.get("title") or rec.get("name", uid)
            results.append(
                {
                    "ruleId": _SARIF_RULE_ID,
                    "message": {
                        "text": (f"Unmanaged PAM resource: {title!r} (type={rtype}, uid={uid})")
                    },
                    "level": "warning",
                    "properties": {"resource_type": rtype, "uid": uid, "title": title},
                }
            )
    return results


def build_sarif_bundle(
    unmanaged: dict[str, list[dict[str, Any]]],
    metadata: dict[str, Any],
) -> dict[str, Any]:
    return {
        "$schema": _SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "keeper-manifest",
                        "version": metadata["keeper_manifest_version"],
                        "informationUri": "https://docs.keeper.io/keeperpam/keeper-manifest/",
                        "rules": [
                            {
                                "id": _SARIF_RULE_ID,
                                "name": _SARIF_RULE_NAME,
                                "shortDescription": {
                                    "text": "PAM resource not managed by Keeper Manifest"
                                },
                            }
                        ],
                    }
                },
                "results": _sarif_results(unmanaged),
                "properties": {
                    "keeper_manifest_version": metadata["keeper_manifest_version"],
                    "family_count": metadata["family_count"],
                    "timestamp": metadata["timestamp"],
                    "tenant": metadata["tenant"],
                },
            }
        ],
    }


# ---------------------------------------------------------------------------
# Serialisation helpers
# ---------------------------------------------------------------------------


def _serialize_json(bundle: dict[str, Any]) -> str:
    return json.dumps(bundle, indent=2)


def _serialize_yaml(bundle: dict[str, Any]) -> str:
    return yaml.dump(bundle, default_flow_style=False, sort_keys=False)


def _serialize(bundle: dict[str, Any], fmt: str) -> str:
    if fmt == "json":
        return _serialize_json(bundle)
    if fmt == "yaml":
        return _serialize_yaml(bundle)
    raise ValueError(f"unsupported format: {fmt!r}")


# ---------------------------------------------------------------------------
# CLI entry point
# ---------------------------------------------------------------------------


@click.command("snapshot")
@click.option(
    "--format",
    "output_format",
    type=click.Choice(["json", "yaml", "sarif", "spdx", "cyclonedx"], case_sensitive=False),
    default="json",
    show_default=True,
    help="Output format: json, yaml, sarif, spdx, or cyclonedx.",
)
@click.option(
    "--output",
    "-o",
    default=None,
    help="Write snapshot to this file instead of stdout.",
)
@click.option(
    "--tenant",
    default=None,
    envvar="KEEPER_MANIFEST_TENANT",
    help="Tenant name/ID to embed in the snapshot metadata.",
)
@click.option(
    "--resource-types",
    default=",".join(_RESOURCE_TYPES),
    show_default=True,
    help="Comma-separated PAM resource types to scan.",
)
def snapshot_cmd(
    output_format: str,
    output: str | None,
    tenant: str | None,
    resource_types: str,
) -> None:
    """Generate a compliance evidence snapshot across all wired PAM families.

    Runs discover against every configured PAM resource type, aggregates the
    results into a single evidence bundle, and emits JSON, YAML, or SARIF
    output for SIEM ingestion or audit trail.

    \b
    Exit codes:
      0 = snapshot generated, no unmanaged resources
      2 = snapshot generated, unmanaged resources found
      1 = error
    """
    types = tuple(t.strip() for t in resource_types.split(",") if t.strip())
    try:
        unmanaged = _collect_unmanaged(types)
    except CapabilityError as exc:
        raise click.ClickException(str(exc)) from None
    metadata = _build_metadata(tenant)

    normalized_format = output_format.lower()
    if normalized_format == "sarif":
        bundle = build_sarif_bundle(unmanaged, metadata)
        serialized = _serialize_json(bundle)
    elif normalized_format == "spdx":
        bundle = build_spdx_document(unmanaged, metadata)
        serialized = _serialize_json(bundle)
    elif normalized_format == "cyclonedx":
        bundle = build_cyclonedx_bom(unmanaged, metadata)
        serialized = _serialize_json(bundle)
    else:
        bundle = build_snapshot_bundle(unmanaged, metadata)
        serialized = _serialize(bundle, normalized_format)

    if output:
        dest = Path(output)
        raw_out = os.fspath(dest)
        if not raw_out or raw_out.startswith("-"):
            km_output.emit_err(f"Error writing snapshot: unsafe output path {output!r}")
            sys.exit(1)
        cwd = Path.cwd()
        cwd_abs = cwd.absolute()
        cwd_res = cwd.resolve()
        root_for_write: Path | None = None
        try:
            if not dest.is_absolute():
                validate_repo_write_target(dest, label="snapshot output")
                reject_symlink_ancestors(dest, cwd, label="snapshot output")
                root_for_write = cwd
            else:
                dest_abs = dest.absolute()
                dest_alias = expand_macos_root_alias(dest_abs)
                resolved_dest = dest.resolve(strict=False)
                if (
                    dest_abs.is_relative_to(cwd_abs)
                    or dest_alias.is_relative_to(cwd_res)
                    or resolved_dest.is_relative_to(cwd_res)
                ):
                    rel = (
                        dest_abs.relative_to(cwd_abs)
                        if dest_abs.is_relative_to(cwd_abs)
                        else (
                            dest_alias.relative_to(cwd_res)
                            if dest_alias.is_relative_to(cwd_res)
                            else resolved_dest.relative_to(cwd_res)
                        )
                    )
                    validate_repo_write_target(rel, label="snapshot output")
                    reject_symlink_ancestors(dest, cwd, label="snapshot output")
                    root_for_write = cwd
                else:
                    for part in (*dest.parts, *resolved_dest.parts):
                        if normalize_path_name(part) in {
                            normalize_path_name(s) for s in FORBIDDEN_REPO_WRITE_SEGMENTS
                        }:
                            raise ValueError(
                                f"snapshot output targets forbidden directory {part!r}: {dest}"
                            )
                    if normalize_path_name(dest.name) in {
                        normalize_path_name(s) for s in FORBIDDEN_REPO_WRITE_FILENAMES
                    }:
                        raise ValueError(
                            f"snapshot output targets forbidden filename {dest.name!r}: {dest}"
                        )
            if is_symlink_or_junction(dest) or is_symlink_or_junction(dest.parent):
                raise ValueError(f"refusing to write snapshot to symlink path: {dest}")
            atomic_write_text(dest, serialized, mode=0o600, root=root_for_write)
            km_output.emit_terminal(f"Snapshot written to: {output}")
        except (OSError, ValueError) as exc:
            km_output.emit_err(f"Error writing snapshot: {exc}")
            sys.exit(1)
    else:
        if normalized_format in {"sarif", "spdx", "cyclonedx", "json"}:
            km_output.emit_json_text(serialized)
        else:
            km_output.emit_terminal_raw(serialized)

    total_unmanaged = sum(len(v) for v in unmanaged.values())
    sys.exit(2 if total_unmanaged > 0 else 0)
