"""Offline mock provider used by Keeper Manifest-MCP tools."""

from __future__ import annotations

import copy
import hashlib
import os
from pathlib import Path
from typing import Any

import yaml

DEFAULT_MANIFEST = Path(__file__).resolve().with_name("sample.yaml")
GRANT_FIELDS = ("users", "roles", "teams")


class MockProvider:
    """In-memory manifest reader and proposal builder; it never applies plans."""

    provider_name = "MockProvider"

    def __init__(self, manifest: dict[str, Any], *, source_path: Path | None = None) -> None:
        self.manifest = copy.deepcopy(manifest)
        self.source_path = source_path
        self.records = _records(self.manifest)
        self.principals = _principals(self.manifest, self.records)

    @classmethod
    def from_path(cls, manifest_path: str | Path | None = None) -> MockProvider:
        manifest, path = load_manifest(manifest_path)
        return cls(manifest, source_path=path)

    def list_records(self, *, scope: str | None = None, kind: str | None = None) -> list[dict[str, Any]]:
        rows = []
        for record in self.records:
            record_kind = str(record.get("kind") or record.get("type") or "credential")
            record_scope = str(record.get("scope") or "")
            if kind and record_kind != kind:
                continue
            if scope and record_scope != scope:
                continue
            rows.append(
                {
                    "uid": _record_uid(record),
                    "title": str(record.get("title") or record.get("name") or _record_uid(record)),
                    "kind": record_kind,
                    "principals_count": len(_principal_grants(record)),
                    "last_rotated": str(record.get("last_rotated") or ""),
                    "redacted": True,
                }
            )
        return rows

    def inspect_record(self, record_uid: str) -> dict[str, Any]:
        record = self._record(record_uid)
        return {
            "uid": _record_uid(record),
            "title": str(record.get("title") or record.get("name") or _record_uid(record)),
            "kind": str(record.get("kind") or record.get("type") or "credential"),
            "principals": _principal_grants(record),
            "rotation_settings": record.get("rotation_settings") or record.get("rotation") or {},
            "refusals_active": record.get("refusals_active") or record.get("refusals") or [],
            "redacted": True,
        }

    def list_principals(self, *, kind: str | None = None) -> list[dict[str, Any]]:
        rows = []
        for principal in self.principals:
            principal_kind = str(principal.get("kind") or "user")
            if kind and principal_kind != kind:
                continue
            uid = str(principal.get("uid") or principal.get("id") or principal.get("name"))
            rows.append(
                {
                    "uid": uid,
                    "name": str(principal.get("name") or uid),
                    "kind": principal_kind,
                    "grants_count": self._grant_count(uid),
                }
            )
        return rows

    def blast_radius(self, record_uid: str) -> dict[str, Any]:
        record = self._record(record_uid)
        principals = _principal_grants(record)
        downstream_records = [
            _record_uid(item)
            for item in self.records
            if _record_uid(item) != record_uid and set(_principal_grants(item)).intersection(principals)
        ]
        return {
            "record": self.inspect_record(record_uid),
            "downstream_principals": principals,
            "downstream_records": downstream_records,
            "dependency_graph": {
                "nodes": [{"id": record_uid, "kind": "record"}]
                + [{"id": p, "kind": "principal"} for p in principals]
                + [{"id": uid, "kind": "record"} for uid in downstream_records],
                "edges": [{"from": record_uid, "to": p, "relationship": "grants"} for p in principals],
            },
        }

    def propose_rotation(self, *, record_uid: str, reason: str) -> dict[str, Any]:
        record = self._record(record_uid)
        return {
            "kind": "keeper-manifest.rotation-plan.v1",
            "provider": self.provider_name,
            "applied": False,
            "reason": reason,
            "changes": [{"op": "rotate", "record_uid": record_uid, "title": record.get("title", record_uid)}],
            "next_action": "Review and counter-sign receipt before any separate keeper-manifest apply command.",
        }

    def propose_revoke(self, *, principal_uid: str, reason: str) -> dict[str, Any]:
        changes = []
        for record in self.records:
            remove = _matching_grants(record, principal_uid)
            if remove:
                changes.append({"op": "revoke", "record_uid": _record_uid(record), "remove": remove})
        return {
            "kind": "keeper-manifest.revoke-plan.v1",
            "provider": self.provider_name,
            "applied": False,
            "principal_uid": principal_uid,
            "reason": reason,
            "changes": changes,
            "next_action": "Review and counter-sign receipt before any separate keeper-manifest apply command.",
        }

    def propose_offboard(self, *, principal_uid: str) -> dict[str, Any]:
        revoke_plan = self.propose_revoke(principal_uid=principal_uid, reason=f"offboard {principal_uid}")
        return {
            "kind": "keeper-manifest.offboard-plan.v1",
            "provider": self.provider_name,
            "applied": False,
            "principal_uid": principal_uid,
            "cascading_changes": revoke_plan["changes"] + [{"op": "disable_principal", "principal_uid": principal_uid}],
            "next_action": "Review and counter-sign receipt before any separate keeper-manifest apply command.",
        }

    def _record(self, record_uid: str) -> dict[str, Any]:
        for record in self.records:
            if _record_uid(record) == record_uid:
                return copy.deepcopy(record)
        raise ValueError(f"record not found: {record_uid}")

    def _grant_count(self, principal_uid: str) -> int:
        return sum(1 for record in self.records if principal_uid in _principal_grants(record))


def load_manifest(manifest_path: str | Path | None = None) -> tuple[dict[str, Any], Path]:
    """Load a YAML manifest from an explicit path, env override, or bundled sample."""
    path = Path(manifest_path or os.environ.get("KEEPER_MANIFEST_MCP_MANIFEST") or DEFAULT_MANIFEST)
    data = path.read_bytes()
    manifest = yaml.safe_load(data) or {}
    if not isinstance(manifest, dict):
        raise ValueError(f"manifest must be a mapping: {path}")
    manifest["_manifest_sha256"] = hashlib.sha256(data).hexdigest()
    return manifest, path


def plan_yaml(plan: dict[str, Any]) -> str:
    """Serialize a plan for human review."""
    return yaml.safe_dump(plan, sort_keys=False)


def _records(manifest: dict[str, Any]) -> list[dict[str, Any]]:
    records = manifest.get("records", [])
    if isinstance(records, dict):
        return [copy.deepcopy(r) for r in records.values() if isinstance(r, dict)]
    if isinstance(records, list):
        return [copy.deepcopy(r) for r in records if isinstance(r, dict)]
    return []


def _principals(manifest: dict[str, Any], records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    principals = manifest.get("principals", [])
    rows: list[dict[str, Any]] = []
    if isinstance(principals, dict):
        rows.extend(copy.deepcopy(item) for item in principals.values() if isinstance(item, dict))
    elif isinstance(principals, list):
        rows.extend(copy.deepcopy(item) for item in principals if isinstance(item, dict))
    known = {str(item.get("uid") or item.get("id") or item.get("name")) for item in rows}
    for record in records:
        for p in _principal_grants(record):
            if p not in known:
                rows.append({"uid": p, "name": p, "kind": "user"})
                known.add(p)
    return rows


def _record_uid(record: dict[str, Any]) -> str:
    return str(record.get("uid") or record.get("record_uid") or record.get("id"))


def _principal_grants(record: dict[str, Any]) -> list[str]:
    grants = record.get("grants") or {}
    principals: list[str] = []
    if isinstance(grants, dict):
        for field in GRANT_FIELDS:
            principals.extend(_as_list(grants.get(field)))
    elif isinstance(grants, list):
        for item in grants:
            if isinstance(item, dict):
                principals.extend(_as_list(item.get("principal") or item.get("uid")))
            else:
                principals.extend(_as_list(item))
    return sorted(set(principals))


def _matching_grants(record: dict[str, Any], principal_uid: str) -> dict[str, list[str]]:
    grants = record.get("grants") or {}
    if not isinstance(grants, dict):
        return {}
    remove: dict[str, list[str]] = {}
    for field in GRANT_FIELDS:
        values = _as_list(grants.get(field))
        if principal_uid in values:
            remove[field] = [principal_uid]
    return remove


def _as_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, list):
        return [str(item) for item in value if item]
    return [str(value)] if value else []
