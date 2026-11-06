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
        dict with: family_id, found (bool), schema_resource (str),
                   example_path (str or None), description (str).
    """
    from keeper_manifest.core.schema import SCHEMA_RESOURCE_BY_FAMILY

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

    if checked_family not in SCHEMA_RESOURCE_BY_FAMILY:
        return {
            "family_id": checked_family,
            "found": False,
            "error": (
                f"Family '{checked_family}' not found in schema registry. "
                f"Use km_list_families() to see all {len(SCHEMA_RESOURCE_BY_FAMILY)} families."
            ),
            "redacted": True,
        }

    schema_resource = SCHEMA_RESOURCE_BY_FAMILY[checked_family]
    support_status: str | None = None
    support_notes: str | None = None
    try:
        import json as _json  # noqa: PLC0415

        schema_path = _REPO_ROOT / "src" / "keeper_manifest" / "core" / "schemas" / schema_resource
        schema_doc = _json.loads(schema_path.read_text(encoding="utf-8"))
        proof = schema_doc.get("x-keeper-live-proof")
        if isinstance(proof, dict):
            support_status = str(proof.get("status") or "") or None
            support_notes = str(proof.get("notes") or "") or None
    except Exception:  # noqa: BLE001
        pass

    # example_path is best-effort; empty when installed as a wheel without examples/
    example_path: str | None = None
    examples_dir = _REPO_ROOT / "examples"
    if examples_dir.is_dir():
        for yaml_file in examples_dir.rglob("*.yaml"):
            try:
                content = yaml_file.read_text(encoding="utf-8")[:65536]
                if checked_family in content:
                    example_path = str(yaml_file.relative_to(_REPO_ROOT))
                    break
            except OSError:
                continue

    return {
        "family_id": checked_family,
        "found": True,
        "schema_resource": str(schema_resource),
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
