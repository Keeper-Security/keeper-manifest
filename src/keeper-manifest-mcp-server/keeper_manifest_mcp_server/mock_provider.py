"""Offline mock provider used by Keeper Manifest-MCP tools."""

from __future__ import annotations

import copy
import hashlib
import importlib.resources
import os
from pathlib import Path
from typing import Any

import yaml
from keeper_manifest.core.resource_limits import (
    ResourceLimitError,
    yaml_loads_limited,
)

from keeper_manifest_mcp_server.paths import manifest_max_bytes, read_safe_manifest_text
from keeper_manifest_mcp_server.redact import (
    extract_manifest_secrets_checked,
    extract_mcp_structured_secrets,
    format_malformed_manifest_error,
    format_malformed_manifest_message,
    is_untrusted_parse_error,
    scrub_text_with_secrets,
    scrub_value_with_secrets,
)

DEFAULT_MANIFEST = Path(__file__).resolve().with_name("sample.yaml")
GRANT_FIELDS = ("users", "roles", "teams")
_MAX_MANIFEST_BYTES_ENV = "KEEPER_MANIFEST_MCP_MAX_MANIFEST_BYTES"


class MockProvider:
    """In-memory manifest reader and proposal builder; it never applies plans."""

    provider_name = "MockProvider"

    def __init__(
        self,
        manifest: dict[str, Any],
        *,
        source_path: Path | None = None,
        manifest_secrets: tuple[str, ...] | None = None,
    ) -> None:
        self.manifest = copy.deepcopy(manifest)
        self.source_path = source_path
        derived = extract_mcp_structured_secrets(self.manifest)
        if manifest_secrets is not None:
            derived.update(manifest_secrets)
        self._manifest_secrets: tuple[str, ...] = tuple(sorted(derived))
        self.records = _records(self.manifest)
        self.principals = _principals(self.manifest, self.records)

    @property
    def manifest_secrets(self) -> tuple[str, ...]:
        """Known secret strings extracted from the exact manifest bytes read."""
        return self._manifest_secrets

    def _scrub(self, value: Any) -> Any:
        return scrub_value_with_secrets(value, self._manifest_secrets)

    @classmethod
    def from_path(cls, manifest_path: str | Path | None = None) -> MockProvider:
        manifest, path, secrets = _load_manifest_and_secrets(manifest_path)
        return cls(manifest, source_path=path, manifest_secrets=secrets)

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
        scrubbed_rows: list[dict[str, Any]] = self._scrub(rows)
        return scrubbed_rows

    def inspect_record(self, record_uid: str) -> dict[str, Any]:
        record = self._record(record_uid)
        scrubbed: dict[str, Any] = self._scrub(
            {
                "uid": _record_uid(record),
                "title": str(record.get("title") or record.get("name") or _record_uid(record)),
                "kind": str(record.get("kind") or record.get("type") or "credential"),
                "principals": _principal_grants(record),
                "rotation_settings": record.get("rotation_settings") or record.get("rotation") or {},
                "refusals_active": record.get("refusals_active") or record.get("refusals") or [],
                "redacted": True,
            }
        )
        return scrubbed

    def list_principals(self, *, kind: str | None = None) -> list[dict[str, Any]]:
        rows = []
        for principal in self.principals:
            principal_kind = str(principal.get("kind") or "user")
            if kind and principal_kind != kind:
                continue
            rows.append(
                {
                    "uid": str(principal.get("uid") or principal.get("name") or "principal"),
                    "name": str(principal.get("name") or principal.get("uid") or "principal"),
                    "kind": principal_kind,
                    "grants_count": self._grant_count(str(principal.get("uid") or principal.get("name") or "")),
                }
            )
        scrubbed_rows: list[dict[str, Any]] = self._scrub(rows)
        return scrubbed_rows

    def blast_radius(self, record_uid: str) -> dict[str, Any]:
        record = self._record(record_uid)
        principals = _principal_grants(record)
        related_records = [
            _record_uid(other)
            for other in self.records
            if _record_uid(other) != record_uid and set(principals) & set(_principal_grants(other))
        ]
        scrubbed: dict[str, Any] = self._scrub(
            {
                "record": {
                    "uid": _record_uid(record),
                    "title": str(record.get("title") or record.get("name") or _record_uid(record)),
                    "kind": str(record.get("kind") or record.get("type") or "credential"),
                },
                "downstream_principals": principals,
                "downstream_records": related_records,
                "dependency_graph": {
                    "nodes": [record_uid, *principals, *related_records],
                    "edges": [{"from": record_uid, "to": principal, "kind": "grant"} for principal in principals]
                    + [
                        {"from": principal, "to": related, "kind": "access"}
                        for principal in principals
                        for related in related_records
                    ],
                },
                "redacted": True,
            }
        )
        return scrubbed

    def propose_share(self, record_uid: str, principal_uid: str, mode: str = "grant") -> dict[str, Any]:
        record = self._record(record_uid)
        scrubbed: dict[str, Any] = self._scrub(
            {
                "kind": "keeper-manifest.proposal.share.v1",
                "provider": self.provider_name,
                "applied": False,
                "record_uid": _record_uid(record),
                "principal_uid": principal_uid,
                "mode": mode,
                "changes": [
                    {
                        "op": "grant_record_access",
                        "record_uid": _record_uid(record),
                        "principal_uid": principal_uid,
                        "mode": mode,
                    }
                ],
                "next_action": "Review plan, then apply with keeper-manifest CLI outside MCP if approved.",
            }
        )
        return scrubbed

    def propose_rotation(self, record_uid: str, reason: str) -> dict[str, Any]:
        record = self._record(record_uid)
        scrubbed: dict[str, Any] = self._scrub(
            {
                "kind": "keeper-manifest.proposal.rotation.v1",
                "provider": self.provider_name,
                "applied": False,
                "record_uid": _record_uid(record),
                "reason": reason,
                "changes": [
                    {
                        "op": "rotate_record",
                        "record_uid": _record_uid(record),
                        "reason": reason,
                    }
                ],
                "next_action": "Review plan, then execute rotation with keeper-manifest outside MCP if approved.",
            }
        )
        return scrubbed

    def propose_revoke(self, principal_uid: str, reason: str = "deprovision") -> dict[str, Any]:
        impacted = []
        for record in self.records:
            if principal_uid in _principal_grants(record):
                impacted.append(
                    {
                        "op": "revoke_record_access",
                        "record_uid": _record_uid(record),
                        "principal_uid": principal_uid,
                        "reason": reason,
                    }
                )
        scrubbed: dict[str, Any] = self._scrub(
            {
                "kind": "keeper-manifest.proposal.revoke.v1",
                "provider": self.provider_name,
                "applied": False,
                "principal_uid": principal_uid,
                "changes": impacted,
                "receipt_required": True,
                "next_action": "Collect approval receipt and remove grants with keeper-manifest outside MCP.",
            }
        )
        return scrubbed

    def propose_offboard(self, principal_uid: str) -> dict[str, Any]:
        revoke_plan = self.propose_revoke(principal_uid=principal_uid, reason=f"offboard {principal_uid}")
        scrubbed: dict[str, Any] = self._scrub(
            {
                "kind": "keeper-manifest.offboard-plan.v1",
                "provider": self.provider_name,
                "applied": False,
                "principal_uid": principal_uid,
                "cascading_changes": revoke_plan["changes"]
                + [{"op": "disable_principal", "principal_uid": principal_uid}],
                "next_action": "Review and counter-sign receipt before any separate keeper-manifest apply command.",
            }
        )
        return scrubbed

    def _record(self, record_uid: str) -> dict[str, Any]:
        for record in self.records:
            if _record_uid(record) == record_uid:
                return copy.deepcopy(record)
        safe_uid = scrub_text_with_secrets(record_uid, self._manifest_secrets)
        raise ValueError(f"record not found: {safe_uid}")

    def _grant_count(self, principal_uid: str) -> int:
        return sum(1 for record in self.records if principal_uid in _principal_grants(record))


def _load_manifest_and_secrets(
    manifest_path: str | Path | None = None,
) -> tuple[dict[str, Any], Path, tuple[str, ...]]:
    """Read a manifest once, extract checked secrets from those exact bytes, and parse."""
    explicit_or_env = manifest_path if manifest_path is not None else os.environ.get("KEEPER_MANIFEST_MCP_MANIFEST")
    if explicit_or_env:
        try:
            path, text = read_safe_manifest_text(explicit_or_env)
        except ResourceLimitError as exc:
            raise ValueError(str(exc)) from exc
    else:
        sample_res = importlib.resources.files("keeper_manifest_mcp_server").joinpath("sample.yaml")
        try:
            from keeper_manifest.core.boundaries import fs as km_fs  # noqa: PLC0415

            with importlib.resources.as_file(sample_res) as sample_path:
                # Resolve only the parent so symlinked package ancestors (e.g. venv/lib64 -> lib)
                # load cleanly while symlinked leaf sample files remain refused by km_fs.read_text.
                sample_dir = sample_path.parent.resolve(strict=True)
                with km_fs.WorkspaceRoot(sample_dir) as sample_root:
                    text = km_fs.read_text(
                        sample_root,
                        sample_path.name,
                        max_bytes=manifest_max_bytes(),
                        label="manifest",
                        limit_name=_MAX_MANIFEST_BYTES_ENV,
                    )
        except (OSError, ValueError, ResourceLimitError) as exc:
            raise ValueError(str(exc)) from exc
        path = DEFAULT_MANIFEST
    data = text.encode("utf-8")
    try:
        manifest = (
            yaml_loads_limited(
                text,
                max_bytes=manifest_max_bytes(),
                max_depth=64,
                label="MCP manifest",
                byte_limit_name=_MAX_MANIFEST_BYTES_ENV,
                depth_limit_name="KEEPER_MANIFEST_MAX_PARSE_DEPTH",
            )
            or {}
        )
    except ResourceLimitError as exc:
        if is_untrusted_parse_error(exc):
            raise ValueError(format_malformed_manifest_error(exc)) from exc
        raise ValueError(str(exc)) from exc
    extraction = extract_manifest_secrets_checked(text, suffix=path.suffix)
    if not extraction.parsed_ok:
        raise ValueError(format_malformed_manifest_message(extraction))
    if not isinstance(manifest, dict):
        raise ValueError("manifest must be a mapping")
    manifest["_manifest_sha256"] = hashlib.sha256(data).hexdigest()
    return manifest, path, extraction.secrets


def load_manifest(manifest_path: str | Path | None = None) -> tuple[dict[str, Any], Path]:
    """Load a YAML manifest from an explicit path, env override, or bundled sample."""
    manifest, path, _secrets = _load_manifest_and_secrets(manifest_path)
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
    if isinstance(principals, dict):
        base = [copy.deepcopy(p) for p in principals.values() if isinstance(p, dict)]
    elif isinstance(principals, list):
        base = [copy.deepcopy(p) for p in principals if isinstance(p, dict)]
    else:
        base = []

    known = {str(p.get("uid") or p.get("name") or "") for p in base}
    for record in records:
        for uid in _principal_grants(record):
            if uid and uid not in known:
                base.append({"uid": uid, "name": uid, "kind": "unknown"})
                known.add(uid)
    return base


def _principal_grants(record: dict[str, Any]) -> list[str]:
    grants = record.get("grants") or {}
    values: list[str] = []
    if isinstance(grants, dict):
        for field in GRANT_FIELDS:
            grant_value = grants.get(field) or []
            if isinstance(grant_value, list):
                values.extend(str(item) for item in grant_value if item)
            elif grant_value:
                values.append(str(grant_value))
    return values


def _record_uid(record: dict[str, Any]) -> str:
    return str(
        record.get("uid")
        or record.get("uid_ref")
        or record.get("keeper_uid")
        or record.get("name")
        or record.get("title")
        or "record"
    )
