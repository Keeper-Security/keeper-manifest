"""Typed models, diff, and helpers for ``keeper-manifest-spec.v1``.

This family stores Keeper Manifest YAML documents as clear-text records in
the Keeper Vault so operators can author once on disk and edit in-place via
the Vault browser. Each ``specs[]`` entry maps to a single vault record whose
``manifest_yaml`` typed field carries the full YAML body. Metadata fields
(``source_path``, ``family``, ``sha256``, ``last_synced``) live alongside
the YAML on the same record.

Design notes:

* The family is intentionally independent of ``keeper-vault.v1``. It does
  not import the vault mixin, the vault models, or the vault diff. This
  isolation is what lets the family ship its own KSM application
  (``keeper-manifest-specs``) and its own folder scope without polluting
  the existing secrets surface.
* The default record type is ``generalNote`` - a built-in Keeper record
  type that supports multiline typed fields and renders cleanly in the
  Vault browser without any admin pre-registration. Operators who want
  monospace styling and a dedicated record-type category can pre-register
  a custom ``keeperManifestSpec`` record type via the Vault browser or
  ``keeper record-type-add``; the provider uses whatever type the
  manifest declares.
* Round-trip integrity is anchored on SHA-256 of the canonical
  ``manifest_yaml`` text. The provider stores the hash on the record;
  ``keeper-manifest pull`` reads it back. A mismatch logs WARN (not
  error) - operators may have intentionally edited in the Vault browser.
"""

from __future__ import annotations

import hashlib
from collections.abc import Mapping
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.domains.vault._diff_helpers import (
    _extract_live_marker,
    _owned_by_current_manifest,
)
from keeper_manifest.core.errors import OwnershipError, SchemaError
from keeper_manifest.core.metadata import MARKER_VERSION

KEEPER_MANIFEST_SPEC_FAMILY: Literal["keeper-manifest-spec.v1"] = "keeper-manifest-spec.v1"
KEEPER_MANIFEST_SPEC_RESOURCE_TYPE: Literal["keeper_manifest_spec"] = "keeper_manifest_spec"

#: Default record type. Built-in Keeper type - works without admin pre-registration.
DEFAULT_RECORD_TYPE: Literal["generalNote"] = "generalNote"

#: Recommended custom record type (admin pre-registration buys monospace styling).
PREFERRED_CUSTOM_RECORD_TYPE: Literal["keeperManifestSpec"] = "keeperManifestSpec"


class KeeperManifestSpecEntry(BaseModel):
    """A single manifest stored as a vault record."""

    model_config = ConfigDict(populate_by_name=True, extra="forbid")

    uid_ref: str = Field(..., min_length=1)
    title: str = Field(..., min_length=1)
    record_type: str = Field(default=DEFAULT_RECORD_TYPE, min_length=1)
    manifest_yaml: str = Field(..., min_length=1)
    source_path: str | None = Field(default=None, min_length=1)
    family: str | None = Field(default=None, min_length=1)
    sha256: str | None = Field(default=None)
    last_synced: str | None = Field(default=None)
    folder_ref: str | None = Field(default=None, min_length=1)
    notes: str | None = Field(default=None)
    keeper_uid: str | None = Field(default=None, min_length=1)

    @field_validator("sha256")
    @classmethod
    def _sha_hex(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        if len(cleaned) != 64 or not all(c in "0123456789abcdefABCDEF" for c in cleaned):
            raise ValueError("sha256 must be 64 hex chars")
        return cleaned.lower()

    def expected_sha256(self) -> str:
        """Return the canonical SHA-256 of ``manifest_yaml``.

        Operators should pin this in the manifest. The provider uses
        :func:`canonical_sha256` for the same input shape, so a pinned
        hash that matches this function's output round-trips losslessly.
        """
        return canonical_sha256(self.manifest_yaml)


class KeeperManifestSpecManifestV1(BaseModel):
    """Root model for a ``keeper-manifest-spec.v1`` manifest."""

    model_config = ConfigDict(populate_by_name=True, extra="forbid")

    schema_: Literal["keeper-manifest-spec.v1"] = Field(
        default=KEEPER_MANIFEST_SPEC_FAMILY, alias="schema"
    )
    name: str | None = None
    version: Literal["1"] = "1"
    manager: str = "keeper_manifest"
    specs: list[KeeperManifestSpecEntry] = Field(default_factory=lambda: list())

    @field_validator("specs")
    @classmethod
    def _at_least_one_spec(
        cls, value: list[KeeperManifestSpecEntry]
    ) -> list[KeeperManifestSpecEntry]:
        if not value:
            raise ValueError("keeper-manifest-spec.v1 must declare at least one spec entry")
        seen: set[str] = set()
        for entry in value:
            if entry.uid_ref in seen:
                raise ValueError(f"duplicate uid_ref in specs: {entry.uid_ref!r}")
            seen.add(entry.uid_ref)
        return value

    def iter_uid_refs(self) -> list[str]:
        """Return ``uid_ref`` list in declaration order (graph prelude)."""
        return [entry.uid_ref for entry in self.specs]


def canonical_sha256(text: str) -> str:
    """Return the lower-case hex SHA-256 of ``text`` (UTF-8 encoded).

    The canonical form is the bytes as authored: no normalization, no
    line-ending munging. This matches what the provider writes to the
    vault and what the Vault browser presents back to the operator.
    """
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


_FORBIDDEN_PULL_SEGMENTS = frozenset(
    {
        ".git",
        ".github",
        ".githooks",
        ".husky",
        ".vscode",
        ".idea",
        ".venv",
        "venv",
        "node_modules",
        "site-packages",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        ".tox",
        ".terraform",
        ".direnv",
        ".aws",
        ".ssh",
        ".gnupg",
        ".keeper",
    }
)


def resolve_source_path(source_path: str, trusted_root: Path) -> Path:
    """Resolve a pull destination beneath an explicit, symlink-safe root."""
    from keeper_manifest.core.path_guard import (  # noqa: PLC0415
        is_symlink_or_junction,
        is_windows_unsafe_path_name,
        matches_protected_entry_on_disk,
        normalize_segment_for_match,
        unsafe_segment_spelling_reason,
    )

    if not source_path:
        raise ValueError("source_path cannot be empty")
    if "\x00" in source_path:
        raise ValueError("source_path contains a NUL byte")
    normalized_source = source_path.replace("\\", "/")
    raw = Path(normalized_source)
    if raw.is_absolute() or ".." in normalized_source.split("/") or ".." in raw.parts:
        raise ValueError("source_path must be relative and must not contain '..'")

    forbidden_folded = frozenset(normalize_segment_for_match(n) for n in _FORBIDDEN_PULL_SEGMENTS)
    for segment in normalized_source.split("/"):
        if not segment:
            continue
        if segment.startswith("."):
            raise ValueError("source_path cannot contain hidden segments")
        spelling_reason = unsafe_segment_spelling_reason(segment)
        if spelling_reason is not None:
            raise ValueError(f"source_path unsafe: {spelling_reason}")
        if normalize_segment_for_match(segment) in forbidden_folded:
            raise ValueError(f"source_path cannot contain forbidden segment: {segment!r}")
        win_reason = is_windows_unsafe_path_name(segment)
        if win_reason is not None:
            raise ValueError(f"source_path unsafe: {win_reason}")

    suffix = raw.suffix.lower()
    if suffix not in (".yaml", ".yml"):
        raise ValueError("source_path must have a .yaml or .yml extension")

    root = trusted_root.resolve()
    current = root
    for part in raw.parts:
        current = current / part
        if is_symlink_or_junction(current):
            raise ValueError("source_path traverses a symlink or junction")
        matched = matches_protected_entry_on_disk(current, _FORBIDDEN_PULL_SEGMENTS)
        if matched is not None:
            raise ValueError(
                f"source_path segment {part!r} matches protected entry {matched!r} on disk"
            )
    target = (root / raw).resolve(strict=False)
    if not target.is_relative_to(root):
        raise ValueError("source_path resolves outside the trusted pull root")
    if is_symlink_or_junction(target):
        raise ValueError("source_path targets a symlink or junction")

    return target


def load_keeper_manifest_spec(document: Mapping[str, Any]) -> KeeperManifestSpecManifestV1:
    """Validate ``document`` against the packaged JSON Schema, then parse."""
    from keeper_manifest.core.schema import validate_manifest

    family = validate_manifest(dict(document))
    if family != KEEPER_MANIFEST_SPEC_FAMILY:
        raise SchemaError(
            reason=f"expected {KEEPER_MANIFEST_SPEC_FAMILY!r}, got {family!r}",
            next_action=f"set schema: {KEEPER_MANIFEST_SPEC_FAMILY} on the manifest",
        )
    try:
        return KeeperManifestSpecManifestV1.model_validate(document)
    except ValueError as exc:
        raise SchemaError(
            reason=f"typed validation failed: {exc}",
            next_action=(
                "see docs/families/keeper-manifest-spec.v1.md for the field "
                "contract; fix the reported fields then re-run validate"
            ),
        ) from exc


def dump_keeper_manifest_spec(manifest: KeeperManifestSpecManifestV1, *, fmt: str = "yaml") -> str:
    """Serialise a typed manifest back to canonical YAML / JSON.

    Drops fields at their default-None state so round-trip output matches
    the hand-authored input.
    """
    data = manifest.model_dump(mode="json", exclude_none=True, by_alias=True)
    if fmt == "json":
        import json

        return json.dumps(data, indent=2, sort_keys=False)
    if fmt == "yaml":
        import yaml

        return yaml.safe_dump(data, sort_keys=False, allow_unicode=True)
    raise ValueError(f"unsupported dump format: {fmt}")


def _entry_payload(entry: KeeperManifestSpecEntry) -> dict[str, Any]:
    """Return the planner-facing payload dict for one spec entry."""
    payload = entry.model_dump(mode="python", exclude_none=True, by_alias=False)
    # Always pin the canonical hash for the planner so an operator who
    # forgot to set ``sha256`` still gets meaningful drift detection.
    payload["sha256"] = entry.sha256 or entry.expected_sha256()
    payload["record_type"] = entry.record_type or DEFAULT_RECORD_TYPE
    return payload


def compute_keeper_manifest_spec_diff(
    manifest: KeeperManifestSpecManifestV1,
    live: Mapping[str, Any] | None = None,
    *,
    manifest_name: str | None = None,
    allow_delete: bool = False,
) -> list[Change]:
    """Classify spec entries against an optional live-record snapshot.

    Live shape (mock + Commander providers agree):

    ``{"specs": [{"uid_ref": ..., "keeper_uid": ..., "sha256": ...,
                  "manifest_yaml": ..., "title": ..., "record_type": ...}, ...]}``

    Without ``live``: every entry is a CREATE.

    With ``live`` keyed by ``uid_ref``:

    * unseen entry → CREATE.
    * sha256 matches → NOOP.
    * sha256 differs → UPDATE.
    * live row whose ``uid_ref`` is absent from the manifest → DELETE
      (only when ``allow_delete=True``; otherwise SKIP).
    """
    plan_name = manifest_name or manifest.name or KEEPER_MANIFEST_SPEC_FAMILY
    changes: list[Change] = []

    live_by_uid_ref: dict[str, dict[str, Any]] = {}
    live_markers_by_uid_ref: dict[str, dict[str, Any] | None] = {}
    if live is not None:
        for row in live.get("specs") or []:
            if isinstance(row, Mapping) and row.get("uid_ref"):
                row_uid_ref = str(row["uid_ref"])
                if row_uid_ref in live_by_uid_ref:
                    raise OwnershipError(
                        reason="ambiguous live manifest spec uid_ref",
                        uid_ref=row_uid_ref,
                        next_action="resolve duplicate spec records before planning",
                    )
                live_markers_by_uid_ref[row_uid_ref] = _extract_live_marker(row)
                clean_row = {k: v for k, v in row.items() if k != "marker"}
                live_by_uid_ref[row_uid_ref] = clean_row

    manifest_uid_refs: set[str] = set()
    for entry in manifest.specs:
        payload = _entry_payload(entry)
        manifest_uid_refs.add(entry.uid_ref)
        live_row = live_by_uid_ref.get(entry.uid_ref)
        if live_row is None:
            changes.append(
                Change(
                    kind=ChangeKind.CREATE,
                    uid_ref=entry.uid_ref,
                    resource_type=KEEPER_MANIFEST_SPEC_RESOURCE_TYPE,
                    title=entry.title,
                    before={},
                    after=payload,
                    manifest_name=plan_name,
                )
            )
            continue
        marker = live_markers_by_uid_ref.get(entry.uid_ref)
        if not (
            _owned_by_current_manifest(
                marker,
                uid_ref=entry.uid_ref,
                manifest_name=plan_name,
                resource_type=KEEPER_MANIFEST_SPEC_RESOURCE_TYPE,
            )
            and marker is not None
            and marker.get("version") == MARKER_VERSION
            and marker.get("uid_ref") == entry.uid_ref
            and marker.get("resource_type") == KEEPER_MANIFEST_SPEC_RESOURCE_TYPE
        ):
            raise OwnershipError(
                reason="live manifest spec ownership marker does not match desired entry",
                uid_ref=entry.uid_ref,
                next_action="resolve the marker conflict before updating or adopting the record",
            )
        live_sha = str(live_row.get("sha256") or "").lower()
        wanted_sha = str(payload["sha256"]).lower()
        if live_sha == wanted_sha:
            changes.append(
                Change(
                    kind=ChangeKind.NOOP,
                    uid_ref=entry.uid_ref,
                    resource_type=KEEPER_MANIFEST_SPEC_RESOURCE_TYPE,
                    title=entry.title,
                    keeper_uid=str(live_row.get("keeper_uid") or "") or None,
                    before=dict(live_row),
                    after=payload,
                    reason="sha256 matches live record",
                    manifest_name=plan_name,
                )
            )
            continue
        changes.append(
            Change(
                kind=ChangeKind.UPDATE,
                uid_ref=entry.uid_ref,
                resource_type=KEEPER_MANIFEST_SPEC_RESOURCE_TYPE,
                title=entry.title,
                keeper_uid=str(live_row.get("keeper_uid") or "") or None,
                before=dict(live_row),
                after=payload,
                manifest_name=plan_name,
            )
        )

    for live_uid_ref, live_row in live_by_uid_ref.items():
        if live_uid_ref in manifest_uid_refs:
            continue
        owned = _owned_by_current_manifest(
            live_markers_by_uid_ref.get(live_uid_ref),
            uid_ref=live_uid_ref,
            manifest_name=plan_name,
            resource_type=KEEPER_MANIFEST_SPEC_RESOURCE_TYPE,
        )
        owned = (
            owned
            and (marker := live_markers_by_uid_ref.get(live_uid_ref)) is not None
            and marker.get("version") == MARKER_VERSION
            and marker.get("uid_ref") == live_uid_ref
            and marker.get("resource_type") == KEEPER_MANIFEST_SPEC_RESOURCE_TYPE
        )
        if not owned:
            changes.append(
                Change(
                    kind=ChangeKind.SKIP,
                    uid_ref=live_uid_ref,
                    resource_type=KEEPER_MANIFEST_SPEC_RESOURCE_TYPE,
                    title=str(live_row.get("title") or live_uid_ref),
                    keeper_uid=str(live_row.get("keeper_uid") or "") or None,
                    before=dict(live_row),
                    after={},
                    reason="unmanaged manifest spec (no keeper-manifest ownership marker); never deleted",
                    manifest_name=plan_name,
                )
            )
            continue
        if allow_delete:
            changes.append(
                Change(
                    kind=ChangeKind.DELETE,
                    uid_ref=live_uid_ref,
                    resource_type=KEEPER_MANIFEST_SPEC_RESOURCE_TYPE,
                    title=str(live_row.get("title") or live_uid_ref),
                    keeper_uid=str(live_row.get("keeper_uid") or "") or None,
                    before=dict(live_row),
                    after={},
                    manifest_name=plan_name,
                )
            )
        else:
            changes.append(
                Change(
                    kind=ChangeKind.SKIP,
                    uid_ref=live_uid_ref,
                    resource_type=KEEPER_MANIFEST_SPEC_RESOURCE_TYPE,
                    title=str(live_row.get("title") or live_uid_ref),
                    keeper_uid=str(live_row.get("keeper_uid") or "") or None,
                    before=dict(live_row),
                    after={},
                    reason="omitted from manifest; rerun with --allow-delete to remove",
                    manifest_name=plan_name,
                )
            )

    return changes


__all__ = [
    "DEFAULT_RECORD_TYPE",
    "KEEPER_MANIFEST_SPEC_FAMILY",
    "KEEPER_MANIFEST_SPEC_RESOURCE_TYPE",
    "PREFERRED_CUSTOM_RECORD_TYPE",
    "KeeperManifestSpecEntry",
    "KeeperManifestSpecManifestV1",
    "canonical_sha256",
    "compute_keeper_manifest_spec_diff",
    "dump_keeper_manifest_spec",
    "load_keeper_manifest_spec",
    "resolve_source_path",
]
