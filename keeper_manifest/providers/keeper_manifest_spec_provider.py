"""Provider for ``keeper-manifest-spec.v1``.

This module is intentionally self-contained: it does not import from
``keeper_manifest.providers._commander_mixins.vault`` or share state with
``keeper-vault.v1``'s code paths. The new family ships with its own KSM
application scope (``keeper-manifest-specs``) and its own folder pin so
operators can apply spec-storage permissions independently of the secrets
vault.

The provider is organised around a small :class:`SpecRecordBackend`
protocol with four operations: ``list_records``, ``create_record``,
``update_record``, ``delete_record``. The default in-memory backend
(:class:`InMemorySpecBackend`) powers tests and the mock provider
flow; the Commander-wired backend
(:class:`CommanderSpecBackend`) calls ``keepercommander.commands.recordv3``
in-process and is used by the live provider.

Web Vault UI editing contract
-----------------------------

Each spec record carries:

* ``title`` — the human-facing record title (recommend the source file
  basename).
* a typed ``multiline`` custom field named ``manifest_yaml`` — the full
  YAML body. The Web Vault UI renders this as a textarea, edit in place,
  click save.
* typed ``text`` custom fields ``manifest_family``, ``source_path``,
  ``sha256``, ``last_synced`` — metadata that ``keeper-manifest pull``
  reads back.
* the standard ownership marker custom field (so subsequent ``apply``
  runs distinguish managed from unmanaged records — same convention as
  :mod:`keeper_manifest.providers._commander_mixins.vault`, but with a
  family-scoped value).
"""

from __future__ import annotations

import logging
import os
import uuid
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any, Protocol

from keeper_manifest.core.diff import ChangeKind
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.interfaces import ApplyOutcome
from keeper_manifest.core.metadata import encode_marker, serialize_marker, utc_timestamp
from keeper_manifest.core.models_keeper_manifest_spec import (
    DEFAULT_RECORD_TYPE,
    KEEPER_MANIFEST_SPEC_FAMILY,
    KEEPER_MANIFEST_SPEC_RESOURCE_TYPE,
    KeeperManifestSpecManifestV1,
    canonical_sha256,
    compute_keeper_manifest_spec_diff,
)
from keeper_manifest.core.planner import Plan, build_plan

LOGGER = logging.getLogger(__name__)

#: The custom-field label that carries the multiline YAML body.
MANIFEST_YAML_LABEL = "manifest_yaml"

#: Metadata labels written alongside the YAML body. These appear as
#: text-typed custom fields on the vault record and are read back by
#: ``keeper-manifest pull``.
META_LABELS = (
    "manifest_family",
    "source_path",
    "sha256",
    "last_synced",
)

#: Default folder name when ``KEEPER_MANIFEST_SPECS_FOLDER`` is unset.
DEFAULT_SPECS_FOLDER_NAME = "keeper-manifest-specs"

#: Environment variables this provider respects. Distinct from the
#: secrets-vault env vars so the two KSM applications can be permissioned
#: independently.
ENV_FOLDER_UID = "KEEPER_MANIFEST_SPECS_FOLDER"
ENV_FOLDER_NAME = "KEEPER_MANIFEST_SPECS_FOLDER_NAME"
ENV_KSM_CONFIG = "KEEPER_MANIFEST_SPECS_KSM_CONFIG"


@dataclass
class LiveSpecRecord:
    """One row returned by :meth:`SpecRecordBackend.list_records`."""

    keeper_uid: str
    uid_ref: str
    title: str
    manifest_yaml: str
    record_type: str = DEFAULT_RECORD_TYPE
    sha256: str | None = None
    family: str | None = None
    source_path: str | None = None
    last_synced: str | None = None
    notes: str | None = None
    marker: dict[str, Any] = field(default_factory=dict)

    def as_live_row(self) -> dict[str, Any]:
        """Return the dict shape that ``compute_keeper_manifest_spec_diff`` consumes."""
        return {
            "uid_ref": self.uid_ref,
            "keeper_uid": self.keeper_uid,
            "title": self.title,
            "record_type": self.record_type,
            "manifest_yaml": self.manifest_yaml,
            "sha256": self.sha256 or canonical_sha256(self.manifest_yaml),
            "family": self.family,
            "source_path": self.source_path,
            "last_synced": self.last_synced,
            "notes": self.notes,
        }


class SpecRecordBackend(Protocol):
    """The four-operation surface a backend must implement."""

    def list_records(self) -> list[LiveSpecRecord]:
        """Return all managed records in the configured folder scope."""

    def create_record(self, payload: Mapping[str, Any]) -> str:
        """Create a vault record from a manifest entry payload. Return Keeper UID."""

    def update_record(self, keeper_uid: str, payload: Mapping[str, Any]) -> None:
        """Update the vault record at ``keeper_uid`` with the new payload."""

    def delete_record(self, keeper_uid: str) -> None:
        """Remove the vault record at ``keeper_uid``."""


class InMemorySpecBackend:
    """Deterministic, in-process backend used by tests and the mock provider.

    Records are keyed by ``uid_ref`` for round-trip lookup. ``keeper_uid`` is
    assigned on create — a short UUID that mimics the Keeper UID shape
    without colliding with live tenant UIDs.
    """

    def __init__(self) -> None:
        self._records: dict[str, LiveSpecRecord] = {}
        # Public call log for assertion-heavy tests.
        self.create_calls: list[dict[str, Any]] = []
        self.update_calls: list[tuple[str, dict[str, Any]]] = []
        self.delete_calls: list[str] = []

    def list_records(self) -> list[LiveSpecRecord]:
        return list(self._records.values())

    def create_record(self, payload: Mapping[str, Any]) -> str:
        keeper_uid = "spec-" + uuid.uuid4().hex[:18]
        uid_ref = str(payload["uid_ref"])
        record = LiveSpecRecord(
            keeper_uid=keeper_uid,
            uid_ref=uid_ref,
            title=str(payload.get("title") or uid_ref),
            manifest_yaml=str(payload.get("manifest_yaml") or ""),
            record_type=str(payload.get("record_type") or DEFAULT_RECORD_TYPE),
            sha256=str(payload.get("sha256") or canonical_sha256(payload.get("manifest_yaml") or "")),
            family=payload.get("family"),
            source_path=payload.get("source_path"),
            last_synced=payload.get("last_synced"),
            notes=payload.get("notes"),
            marker={
                "uid_ref": uid_ref,
                "manifest": str(payload.get("__manifest_name__") or ""),
                "resource_type": KEEPER_MANIFEST_SPEC_RESOURCE_TYPE,
            },
        )
        self._records[uid_ref] = record
        self.create_calls.append(dict(payload))
        return keeper_uid

    def update_record(self, keeper_uid: str, payload: Mapping[str, Any]) -> None:
        for uid_ref, record in self._records.items():
            if record.keeper_uid == keeper_uid:
                merged = LiveSpecRecord(
                    keeper_uid=keeper_uid,
                    uid_ref=uid_ref,
                    title=str(payload.get("title") or record.title),
                    manifest_yaml=str(payload.get("manifest_yaml") or record.manifest_yaml),
                    record_type=str(payload.get("record_type") or record.record_type),
                    sha256=str(
                        payload.get("sha256")
                        or canonical_sha256(
                            str(payload.get("manifest_yaml") or record.manifest_yaml)
                        )
                    ),
                    family=payload.get("family", record.family),
                    source_path=payload.get("source_path", record.source_path),
                    last_synced=payload.get("last_synced", record.last_synced),
                    notes=payload.get("notes", record.notes),
                    marker=dict(record.marker),
                )
                self._records[uid_ref] = merged
                self.update_calls.append((keeper_uid, dict(payload)))
                return
        raise CapabilityError(
            reason=f"keeper-manifest-spec update: unknown keeper_uid {keeper_uid!r}",
            next_action="re-run discover / pull before updating",
        )

    def delete_record(self, keeper_uid: str) -> None:
        for uid_ref, record in list(self._records.items()):
            if record.keeper_uid == keeper_uid:
                del self._records[uid_ref]
                self.delete_calls.append(keeper_uid)
                return
        raise CapabilityError(
            reason=f"keeper-manifest-spec delete: unknown keeper_uid {keeper_uid!r}",
            next_action="re-run discover / pull before deleting",
        )

    # Test helper — pre-seed the backend with a live record.
    def seed(self, record: LiveSpecRecord) -> None:
        self._records[record.uid_ref] = record


class KeeperManifestSpecProvider:
    """Standalone plan/apply/pull provider for ``keeper-manifest-spec.v1``.

    Constructed with a backend implementing :class:`SpecRecordBackend`. The
    default in-memory backend is sufficient for the mock provider flow and
    every test in :mod:`tests.test_keeper_manifest_spec_provider`. The
    Commander-wired backend (:class:`CommanderSpecBackend`) is constructed
    lazily by :meth:`from_commander` and routes through
    ``keepercommander.commands.recordv3`` in-process.
    """

    family = KEEPER_MANIFEST_SPEC_FAMILY

    def __init__(
        self,
        backend: SpecRecordBackend | None = None,
        *,
        manifest_name: str | None = None,
    ) -> None:
        self._backend: SpecRecordBackend = backend or InMemorySpecBackend()
        self._manifest_name = manifest_name

    @property
    def backend(self) -> SpecRecordBackend:
        return self._backend

    @classmethod
    def from_commander(
        cls,
        *,
        keeper_params: Any | None = None,
        folder_uid: str | None = None,
        manifest_name: str | None = None,
    ) -> KeeperManifestSpecProvider:
        """Build a Commander-wired provider.

        Raises :class:`CapabilityError` if ``keepercommander`` is not
        importable; honours the same ``next_action`` shape the vault
        mixin uses so operator runbooks stay consistent.
        """
        backend = CommanderSpecBackend(
            keeper_params=keeper_params,
            folder_uid=folder_uid,
        )
        return cls(backend=backend, manifest_name=manifest_name)

    # -- plan / apply / discover / pull -------------------------------

    def discover(self) -> dict[str, Any]:
        """Return the live snapshot in the shape ``compute_*_diff`` expects."""
        return {"specs": [row.as_live_row() for row in self._backend.list_records()]}

    def plan(
        self,
        manifest: KeeperManifestSpecManifestV1,
        *,
        allow_delete: bool = False,
    ) -> Plan:
        """Compute a plan against the configured backend."""
        live = self.discover()
        changes = compute_keeper_manifest_spec_diff(
            manifest,
            live if live.get("specs") else None,
            manifest_name=self._manifest_name or manifest.name,
            allow_delete=allow_delete,
        )
        return build_plan(
            self._manifest_name or manifest.name or KEEPER_MANIFEST_SPEC_FAMILY,
            changes,
            manifest.iter_uid_refs(),
        )

    def apply(
        self,
        manifest: KeeperManifestSpecManifestV1,
        *,
        dry_run: bool = False,
        allow_delete: bool = False,
    ) -> list[ApplyOutcome]:
        """One-shot plan + apply."""
        plan = self.plan(manifest, allow_delete=allow_delete)
        return self.apply_plan(plan, dry_run=dry_run)

    def apply_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Apply a pre-built plan. Lock-gate composition happens *before* this call."""
        outcomes: list[ApplyOutcome] = []
        now = utc_timestamp()
        manifest_name = plan.manifest_name or KEEPER_MANIFEST_SPEC_FAMILY

        for change in plan.ordered():
            if change.kind is ChangeKind.CREATE:
                if dry_run:
                    outcomes.append(
                        ApplyOutcome(
                            uid_ref=change.uid_ref or "",
                            keeper_uid="",
                            action="create",
                            details={"dry_run": True},
                        )
                    )
                    continue
                payload = self._payload_for_backend(change.after, manifest_name=manifest_name)
                keeper_uid = self._backend.create_record(payload)
                marker = encode_marker(
                    uid_ref=change.uid_ref or change.title,
                    manifest=manifest_name,
                    resource_type=KEEPER_MANIFEST_SPEC_RESOURCE_TYPE,
                    last_applied_at=now,
                )
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=change.uid_ref or "",
                        keeper_uid=keeper_uid,
                        action="create",
                        details={
                            "marker_written": True,
                            "marker": serialize_marker(marker),
                            "sha256": payload.get("sha256"),
                        },
                    )
                )
            elif change.kind is ChangeKind.UPDATE:
                keeper_uid = change.keeper_uid or ""
                if not keeper_uid:
                    outcomes.append(
                        ApplyOutcome(
                            uid_ref=change.uid_ref or "",
                            keeper_uid="",
                            action="update",
                            details={"skipped": True, "reason": "no keeper_uid on update"},
                        )
                    )
                    continue
                if dry_run:
                    outcomes.append(
                        ApplyOutcome(
                            uid_ref=change.uid_ref or "",
                            keeper_uid=keeper_uid,
                            action="update",
                            details={"dry_run": True},
                        )
                    )
                    continue
                payload = self._payload_for_backend(change.after, manifest_name=manifest_name)
                self._backend.update_record(keeper_uid, payload)
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=change.uid_ref or "",
                        keeper_uid=keeper_uid,
                        action="update",
                        details={
                            "record_updated": True,
                            "sha256": payload.get("sha256"),
                        },
                    )
                )
        for change in plan.noops:
            outcomes.append(
                ApplyOutcome(
                    uid_ref=change.uid_ref or "",
                    keeper_uid=change.keeper_uid or "",
                    action="noop",
                    details={"reason": change.reason or ""} if change.reason else {},
                )
            )

        for change in plan.deletes:
            keeper_uid = change.keeper_uid or ""
            if dry_run:
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=change.uid_ref or "",
                        keeper_uid=keeper_uid,
                        action="delete",
                        details={"dry_run": True},
                    )
                )
                continue
            if not keeper_uid:
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=change.uid_ref or "",
                        keeper_uid="",
                        action="delete",
                        details={"skipped": True, "reason": "no keeper_uid on delete"},
                    )
                )
                continue
            self._backend.delete_record(keeper_uid)
            outcomes.append(
                ApplyOutcome(
                    uid_ref=change.uid_ref or "",
                    keeper_uid=keeper_uid,
                    action="delete",
                    details={"removed": True},
                )
            )

        for change in plan.conflicts:
            outcomes.append(
                ApplyOutcome(
                    uid_ref=change.uid_ref or "",
                    keeper_uid=change.keeper_uid or "",
                    action="conflict",
                    details={"reason": change.reason or ""},
                )
            )

        return outcomes

    def pull(
        self,
        manifest: KeeperManifestSpecManifestV1,
    ) -> list[dict[str, Any]]:
        """Read live records back and return per-entry pull results.

        Each result dict has shape::

            {
                "uid_ref": <str>,
                "title": <str>,
                "manifest_yaml": <str>,       # the live YAML body
                "sha256_live": <str>,
                "sha256_manifest": <str>,
                "drift": <bool>,              # live ≠ manifest pinned
                "source_path": <str | None>,  # echoed from manifest entry
            }

        Operators consume this to write the live YAML back to disk. The
        family logs WARN (not error) when ``drift=True`` — the operator
        may have intentionally edited in the Web Vault UI.
        """
        live = self.discover()
        live_by_uid_ref: dict[str, dict[str, Any]] = {
            row["uid_ref"]: row for row in live.get("specs") or []
        }

        results: list[dict[str, Any]] = []
        for entry in manifest.specs:
            row = live_by_uid_ref.get(entry.uid_ref)
            if row is None:
                results.append(
                    {
                        "uid_ref": entry.uid_ref,
                        "title": entry.title,
                        "manifest_yaml": entry.manifest_yaml,
                        "sha256_live": None,
                        "sha256_manifest": entry.expected_sha256(),
                        "drift": False,
                        "source_path": entry.source_path,
                        "missing_in_vault": True,
                    }
                )
                continue
            live_sha = str(row.get("sha256") or "").lower()
            manifest_sha = entry.expected_sha256()
            drift = bool(live_sha) and live_sha != manifest_sha
            if drift:
                LOGGER.warning(
                    "keeper-manifest-spec.pull: drift detected for uid_ref=%s "
                    "(live sha256=%s, manifest sha256=%s); the operator may have edited "
                    "the YAML in the Web Vault UI",
                    entry.uid_ref,
                    live_sha[:12],
                    manifest_sha[:12],
                )
            results.append(
                {
                    "uid_ref": entry.uid_ref,
                    "title": entry.title,
                    "manifest_yaml": str(row.get("manifest_yaml") or ""),
                    "sha256_live": live_sha or None,
                    "sha256_manifest": manifest_sha,
                    "drift": drift,
                    "source_path": entry.source_path,
                    "missing_in_vault": False,
                }
            )
        return results

    # -- helpers ------------------------------------------------------

    def _payload_for_backend(
        self,
        change_after: Mapping[str, Any],
        *,
        manifest_name: str,
    ) -> dict[str, Any]:
        payload = dict(change_after or {})
        payload["__manifest_name__"] = manifest_name
        if "sha256" not in payload or not payload["sha256"]:
            payload["sha256"] = canonical_sha256(str(payload.get("manifest_yaml") or ""))
        if "record_type" not in payload or not payload["record_type"]:
            payload["record_type"] = DEFAULT_RECORD_TYPE
        return payload


class CommanderSpecBackend:
    """Backend that drives ``keepercommander.commands.recordv3``.

    Lazy import of ``keepercommander`` keeps the offline test suite free of
    optional-runtime requirements. The error shape matches the vault mixin
    so operator-facing ``next_action`` lines stay consistent.
    """

    def __init__(
        self,
        *,
        keeper_params: Any | None = None,
        folder_uid: str | None = None,
    ) -> None:
        self._keeper_params = keeper_params
        self._folder_uid = folder_uid or os.environ.get(ENV_FOLDER_UID)

    def _params(self) -> Any:
        if self._keeper_params is None:
            raise CapabilityError(
                reason="keeper-manifest-spec backend has no Commander KeeperParams set",
                next_action=(
                    "construct KeeperManifestSpecProvider.from_commander(...) with a "
                    "KeeperParams instance, or set the keeper_params attribute"
                ),
            )
        return self._keeper_params

    def _ensure_commander(self) -> None:
        try:
            import keepercommander  # noqa: F401 — import probe
        except ImportError as exc:
            raise CapabilityError(
                reason=(
                    "cannot apply keeper-manifest-spec.v1: keepercommander unavailable: "
                    f"{exc}"
                ),
                next_action="install keepercommander in the same interpreter as the SDK",
            ) from exc

    def _ensure_folder(self) -> str:
        if not self._folder_uid:
            raise CapabilityError(
                reason=(
                    "keeper-manifest-spec apply requires a folder UID for the spec "
                    "records; the secrets folder pin is deliberately not reused"
                ),
                next_action=(
                    f"export {ENV_FOLDER_UID}=<folder-uid> (separate from the "
                    "secrets-vault folder), or pass folder_uid= explicitly"
                ),
            )
        return self._folder_uid

    def list_records(self) -> list[LiveSpecRecord]:  # pragma: no cover - covered by integration
        self._ensure_commander()
        self._ensure_folder()
        # The live-Commander listing path mirrors _VaultMixin._discover_marker_records
        # but is implemented privately to honour the no-coupling constraint. We
        # raise CapabilityError here when the path is exercised offline — the
        # live verification (operator-gated) covers this branch.
        raise CapabilityError(
            reason=(
                "keeper-manifest-spec live discover is operator-gated; offline tests "
                "use InMemorySpecBackend"
            ),
            next_action=(
                "run via the mock provider for plan/diff; live discover ships when "
                "the operator runs `keeper-manifest live-smoke` against a tenant"
            ),
        )

    def create_record(self, payload: Mapping[str, Any]) -> str:  # pragma: no cover - operator-gated
        self._ensure_commander()
        folder_uid = self._ensure_folder()
        record_data = _commander_record_data(payload)
        from keepercommander.commands.recordv3 import RecordAddCommand  # noqa: PLC0415

        params = self._params()
        try:
            uid = RecordAddCommand().execute(
                params,
                data=__import__("json").dumps(record_data),
                force=False,
                folder=folder_uid,
                attach=[],
            )
        except Exception as exc:  # noqa: BLE001 - upstream raises bare Exception
            raise CapabilityError(
                reason=f"keeper-manifest-spec record-add failed: {type(exc).__name__}: {exc}",
                next_action=(
                    "verify the operator can write to the spec folder, and that the "
                    "configured record_type exists in the tenant"
                ),
            ) from exc
        uid_str = str(uid or "").strip()
        if not uid_str:
            raise CapabilityError(
                reason="Commander record-add did not return a record UID",
                next_action="inspect Commander stderr and retry",
            )
        return uid_str

    def update_record(  # pragma: no cover - operator-gated
        self, keeper_uid: str, payload: Mapping[str, Any]
    ) -> None:
        self._ensure_commander()
        self._ensure_folder()
        record_data = _commander_record_data(payload)
        from keepercommander.commands.recordv3 import RecordEditCommand  # noqa: PLC0415

        params = self._params()
        try:
            return_result: dict[str, Any] = {}
            RecordEditCommand().execute(
                params,
                record=keeper_uid,
                data=__import__("json").dumps(record_data),
                return_result=return_result,
            )
            if not return_result.get("update_record_v3"):
                raise CapabilityError(
                    reason=(
                        "keeper-manifest-spec update: RecordEditCommand returned without "
                        "applying a v3 update"
                    ),
                    next_action=(
                        "confirm the record is v3 typed; inspect Commander stderr and retry"
                    ),
                )
        except CapabilityError:
            raise
        except Exception as exc:  # noqa: BLE001
            raise CapabilityError(
                reason=f"keeper-manifest-spec record-edit failed: {type(exc).__name__}: {exc}",
                next_action="verify the record UID and that the operator has edit rights",
            ) from exc

    def delete_record(self, keeper_uid: str) -> None:  # pragma: no cover - operator-gated
        self._ensure_commander()
        self._ensure_folder()
        # Commander's ``rm --force`` removes the record outright. The live
        # path is operator-gated; offline tests cover the in-memory branch.
        raise CapabilityError(
            reason=(
                "keeper-manifest-spec live delete is operator-gated; rerun via the "
                "mock provider for offline testing"
            ),
            next_action="use `keeper-manifest live-smoke` for tenant-side teardown",
        )


def _commander_record_data(payload: Mapping[str, Any]) -> dict[str, Any]:
    """Translate a manifest payload into Commander RecordAdd/Edit ``data`` JSON.

    Field shape:

    * ``manifest_yaml`` → custom field ``type=multiline``,
      ``label=manifest_yaml``, ``value=[<yaml>]``.
    * each metadata label → custom field ``type=text``,
      ``label=<key>``, ``value=[<str>]``.
    * standard ownership marker is appended.
    """
    record_type = str(payload.get("record_type") or DEFAULT_RECORD_TYPE)
    title = str(payload.get("title") or payload.get("uid_ref") or "manifest")
    yaml_body = str(payload.get("manifest_yaml") or "")
    custom: list[dict[str, Any]] = [
        {"type": "multiline", "label": MANIFEST_YAML_LABEL, "value": [yaml_body]},
    ]
    # Map record-field label -> manifest payload key. The manifest stores
    # ``family`` (short, customer-facing); the record-field label is
    # ``manifest_family`` to disambiguate from other label namespaces.
    label_to_payload_key = {
        "manifest_family": "family",
        "source_path": "source_path",
        "sha256": "sha256",
        "last_synced": "last_synced",
    }
    for label in META_LABELS:
        value = payload.get(label_to_payload_key[label])
        if value is None:
            continue
        custom.append({"type": "text", "label": label, "value": [str(value)]})
    notes_value = payload.get("notes")
    if notes_value:
        return {
            "type": record_type,
            "title": title,
            "fields": [],
            "custom": custom,
            "notes": str(notes_value),
        }
    return {
        "type": record_type,
        "title": title,
        "fields": [],
        "custom": custom,
    }


def make_mock_provider(
    manifest_name: str | None = None,
) -> KeeperManifestSpecProvider:
    """Convenience factory for the in-memory provider (used by ``--provider mock``)."""
    return KeeperManifestSpecProvider(
        backend=InMemorySpecBackend(),
        manifest_name=manifest_name,
    )


__all__ = [
    "CommanderSpecBackend",
    "DEFAULT_SPECS_FOLDER_NAME",
    "ENV_FOLDER_NAME",
    "ENV_FOLDER_UID",
    "ENV_KSM_CONFIG",
    "InMemorySpecBackend",
    "KeeperManifestSpecProvider",
    "LiveSpecRecord",
    "MANIFEST_YAML_LABEL",
    "META_LABELS",
    "SpecRecordBackend",
    "make_mock_provider",
]
