"""MCP tool: km_describe_family - describe a manifest family.

Read-only. Returns schema path, capability status, example manifest path.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

_REPO_ROOT = Path(__file__).resolve().parents[4]


def km_describe_family(family_id: str) -> dict[str, Any]:
    """Describe a keeper-manifest family: schema path, capability status, example path.

    Args:
        family_id: The family identifier (e.g. 'keeper-vault.v1').

    Returns:
        dict with: family_id, found (bool), schema_resource (str), schema_title (str or None),
                   example_path (str or None), description (str).
    """
    from keeper_manifest.core.capabilities import FAMILY_DESCRIPTORS, get_family_descriptor
    from keeper_manifest.core.schema import SCHEMA_RESOURCE_BY_FAMILY, load_schema_for_family

    from keeper_manifest_mcp_server.providers_gate import validate_mcp_string

    try:
        checked_family = validate_mcp_string(family_id, field="family_id")
    except ValueError as exc:
        return {
            "family_id": "[invalid]",
            "found": False,
            "error": str(exc),
            "redacted": True,
        }
    assert checked_family is not None

    descriptor = get_family_descriptor(checked_family)
    if descriptor is None or checked_family not in SCHEMA_RESOURCE_BY_FAMILY:
        return {
            "family_id": checked_family,
            "found": False,
            "error": (
                f"Family '{checked_family}' not found in schema registry. "
                f"Use km_list_families() to see all {len(FAMILY_DESCRIPTORS)} families."
            ),
            "redacted": True,
        }

    schema_resource = descriptor.schema_resource
    schema_title: str | None = None
    support_status: str | None = descriptor.schema_status
    support_notes: str | None = descriptor.support_notes
    try:
        schema_doc = load_schema_for_family(checked_family)
        schema_title = str(schema_doc.get("title") or "").strip() or None
        proof = schema_doc.get("x-keeper-live-proof")
        if isinstance(proof, dict):
            if not support_status:
                support_status = str(proof.get("status") or "") or None
            if support_notes is None:
                support_notes = str(proof.get("notes") or "") or None
    except Exception:  # noqa: BLE001
        pass

    # example_path is best-effort; empty when installed as a wheel without examples/
    example_path: str | None = None
    try:
        from keeper_manifest.core.boundaries import fs as km_fs  # noqa: PLC0415

        examples_dir = _REPO_ROOT / "examples"
        if examples_dir.is_dir():
            with km_fs.WorkspaceRoot(examples_dir) as examples_root:
                for yaml_file in [*examples_dir.rglob("*.yaml"), *examples_dir.rglob("*.yml")]:
                    try:
                        rel_example = yaml_file.relative_to(examples_dir)
                        content = km_fs.read_bytes(
                            examples_root,
                            rel_example,
                            max_bytes=65536,
                            label="example manifest",
                        ).decode("utf-8", errors="replace")
                        if checked_family in content:
                            example_path = str(yaml_file.relative_to(_REPO_ROOT))
                            break
                    except (OSError, ValueError):
                        continue
    except (OSError, ValueError):
        pass

    return {
        "family_id": checked_family,
        "found": True,
        "descriptor_version": descriptor.schema_version,
        "schema_resource": str(schema_resource),
        "schema_title": schema_title,
        "lane": descriptor.lane,
        "public_tier": descriptor.public_tier,
        "operations": {prov: list(ops) for prov, ops in sorted(descriptor.operations.items())},
        "discover_mode": descriptor.discover_mode,
        "enforcement": descriptor.enforcement,
        "support_status": support_status,
        "support_notes": support_notes,
        "example_path": example_path,
        "description": (
            f"Manifest family '{checked_family}'. Schema resource: {schema_resource}. "
            f"Use keeper-manifest validate/plan/apply with a YAML file declaring "
            f"'schema: {checked_family}'."
        ),
        "redacted": True,
    }
