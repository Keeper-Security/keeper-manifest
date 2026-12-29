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

* ``title`` - the human-facing record title (recommend the source file
  basename).
* a typed ``multiline`` custom field named ``manifest_yaml`` - the full
  YAML body. The Web Vault UI renders this as a textarea, edit in place,
  click save.
* typed ``text`` custom fields ``manifest_family``, ``source_path``,
  ``sha256``, ``last_synced`` - metadata that ``keeper-manifest pull``
  reads back.
* the standard ownership marker custom field (so subsequent ``apply``
  runs distinguish managed from unmanaged records - same convention as
  :mod:`keeper_manifest.providers._commander_mixins.vault`, but with a
  family-scoped value).
"""

from __future__ import annotations

import json
import logging
import os
import uuid
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Any, Protocol

from keeper_manifest.core.diff import ChangeKind
from keeper_manifest.core.domains.spec.models_keeper_manifest_spec import (
    DEFAULT_RECORD_TYPE,
    KEEPER_MANIFEST_SPEC_FAMILY,
    KEEPER_MANIFEST_SPEC_RESOURCE_TYPE,
    KeeperManifestSpecManifestV1,
    canonical_sha256,
    compute_keeper_manifest_spec_diff,
)
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.field_names import field_name_matches
from keeper_manifest.core.interfaces import ApplyOutcome
from keeper_manifest.core.metadata import (
    MARKER_FIELD_LABEL,
    MARKER_VERSION,
    decode_marker,
    encode_marker,
    is_accepted_manager,
    is_primary_marker_label,
    serialize_marker,
    utc_timestamp,
)
from keeper_manifest.core.planner import Plan, build_plan
from keeper_manifest.core.redact import extract_structured_secrets, redact_command_output
from keeper_manifest.providers._commander_facade import (
    commander_module,
    keeper_api_module,
    keeper_vault_module,
    record_add_command_class,
    record_edit_command_class,
    record_remove_command_class,
)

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
        row: dict[str, Any] = {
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
        if self.marker:
            row["marker"] = dict(self.marker)
        return row


class SpecRecordBackend(Protocol):
    """The four-operation surface a backend must implement."""

    def list_records(self) -> list[LiveSpecRecord]:
        """Return all managed records in the configured folder scope."""

    def create_record(self, payload: Mapping[str, Any]) -> str:
        """Create a vault record from a manifest entry payload. Return Keeper UID."""

    def update_record(self, keeper_uid: str, payload: Mapping[str, Any]) -> None:
        """Update the vault record at ``keeper_uid`` with the new payload."""

    def delete_record(
        self, keeper_uid: str, *, expected_uid_ref: str, expected_manifest: str
    ) -> None:
        """Remove the vault record only when it still matches the planned identity."""


class InMemorySpecBackend:
    """Deterministic, in-process backend used by tests and the mock provider.

    Records are keyed by ``uid_ref`` for round-trip lookup. ``keeper_uid`` is
    assigned on create - a short UUID that mimics the Keeper UID shape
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
            sha256=str(
                payload.get("sha256") or canonical_sha256(payload.get("manifest_yaml") or "")
            ),
            family=payload.get("family"),
            source_path=payload.get("source_path"),
            last_synced=payload.get("last_synced"),
            notes=payload.get("notes"),
            marker=dict(
                payload.get("__marker__")
                or {
                    "uid_ref": uid_ref,
                    "manifest": str(payload.get("__manifest_name__") or ""),
                    "resource_type": KEEPER_MANIFEST_SPEC_RESOURCE_TYPE,
                }
            ),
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
                    marker=dict(payload.get("__marker__") or record.marker),
                )
                self._records[uid_ref] = merged
                self.update_calls.append((keeper_uid, dict(payload)))
                return
        raise CapabilityError(
            reason=f"keeper-manifest-spec update: unknown keeper_uid {keeper_uid!r}",
            next_action="re-run discover / pull before updating",
        )

    def delete_record(
        self, keeper_uid: str, *, expected_uid_ref: str, expected_manifest: str
    ) -> None:
        for uid_ref, record in list(self._records.items()):
            if record.keeper_uid == keeper_uid:
                del self._records[uid_ref]
                self.delete_calls.append(keeper_uid)
                return
        raise CapabilityError(
            reason=f"keeper-manifest-spec delete: unknown keeper_uid {keeper_uid!r}",
            next_action="re-run discover / pull before deleting",
        )

    # Test helper - pre-seed the backend with a live record.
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
        keeper_params_factory: Callable[[], Any] | None = None,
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
            keeper_params_factory=keeper_params_factory,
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

    def _runtime_context_identity(self) -> Any:
        from keeper_manifest.core.interfaces import ContextIdentity
        from keeper_manifest.providers._commander_mixins._shared import (
            _build_context_identity_for_params,
        )

        if not isinstance(self._backend, CommanderSpecBackend):
            return ContextIdentity(provider="mock")
        return _build_context_identity_for_params(
            self._backend._params(),
            provider_id=f"commander:{id(self)}",
            folder_uid=self._backend._ensure_folder(),
        )

    def _durable_context_identity(self) -> Any:
        import base64
        import hashlib

        from keeper_manifest.core.apply_state import DurableContextIdentity

        if not isinstance(self._backend, CommanderSpecBackend):
            return DurableContextIdentity(provider="mock")
        params = self._backend._params()
        account = getattr(params, "account_uid", None) or getattr(params, "account_uid_bytes", None)
        if isinstance(account, bytes):
            account = base64.urlsafe_b64encode(account).decode().rstrip("=")
        server = str(getattr(getattr(params, "rest_context", None), "server_base", "") or "")
        runtime = self._runtime_context_identity()
        return DurableContextIdentity(
            provider="commander",
            principal=str(account or ""),
            tenant_id=runtime.tenant_id,
            target_mc=runtime.target_mc,
            folder_uid=self._backend._ensure_folder(),
            provider_scope=hashlib.sha256(server.encode()).hexdigest() if server else "",
            account_binding_verified=bool(account and server),
        )

    def _journal_rows(self) -> Any:
        if isinstance(self._backend, CommanderSpecBackend):
            # Verification must bypass the backend's ordinary warm-cache shortcut.
            keeper_api_module().sync_down(self._backend._params())
        return self._backend.list_records()

    def _journal_preobserve(self, change: Any) -> Any:
        self._journal_prior = None
        if change.kind in {ChangeKind.UPDATE, ChangeKind.DELETE}:
            matches = [r for r in self._journal_rows() if r.keeper_uid == change.keeper_uid]
            if (
                len(matches) != 1
                or matches[0].uid_ref != change.uid_ref
                or matches[0].marker.get("manifest") != self._journal_manifest_name
            ):
                raise CapabilityError(reason="spec target lacks fresh exact owned UID")
            self._journal_prior = matches[0]

    def _observe_journal_row(self, change: Any, result: Any) -> Any:
        from keeper_manifest.providers._commander.provider_helpers import _pilot_observation

        rows = self._journal_rows()
        matches = [r for r in rows if r.keeper_uid == result.keeper_uid]
        prior = getattr(self, "_journal_prior", None)
        if change.kind is ChangeKind.DELETE:
            owned = bool(prior and prior.keeper_uid == result.keeper_uid)
            desired = not matches
        else:
            row = matches[0] if len(matches) == 1 else None
            owned = bool(
                row
                and row.uid_ref == change.uid_ref
                and row.marker.get("manifest") == self._journal_manifest_name
            )
            desired = bool(
                row
                and all(
                    row.as_live_row().get(k) == v
                    for k, v in (change.after or {}).items()
                    if k not in {"uid_ref", "keeper_uid", "last_synced"}
                )
                and row.sha256 == canonical_sha256(row.manifest_yaml)
            )
        return _pilot_observation(
            getattr(self, "_apply_run_session", None),
            change,
            result,
            rows,
            owned=owned,
            desired=desired,
        )

    def apply_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Apply a pre-built plan. Lock-gate composition happens *before* this call."""
        from keeper_manifest.providers._commander.provider_helpers import _pilot_row

        self._journal_manifest_name = plan.manifest_name
        outcomes: list[ApplyOutcome] = []
        now = utc_timestamp()
        manifest_name = plan.manifest_name or KEEPER_MANIFEST_SPEC_FAMILY

        for change in plan.ordered():
            if change.kind not in {ChangeKind.CREATE, ChangeKind.UPDATE}:
                continue
            with _pilot_row(
                self, change, outcomes, dry_run=dry_run, observer=self._observe_journal_row
            ):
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
                    marker = encode_marker(
                        uid_ref=change.uid_ref or change.title,
                        manifest=manifest_name,
                        resource_type=KEEPER_MANIFEST_SPEC_RESOURCE_TYPE,
                        last_applied_at=now,
                    )
                    payload["__marker__"] = marker
                    keeper_uid = self._backend.create_record(payload)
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
                    payload["__marker__"] = encode_marker(
                        uid_ref=change.uid_ref or change.title,
                        manifest=manifest_name,
                        resource_type=KEEPER_MANIFEST_SPEC_RESOURCE_TYPE,
                        last_applied_at=now,
                    )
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
            with _pilot_row(
                self, change, outcomes, dry_run=dry_run, observer=self._observe_journal_row
            ):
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
                self._backend.delete_record(
                    keeper_uid,
                    expected_uid_ref=change.uid_ref or "",
                    expected_manifest=manifest_name,
                )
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
        family logs WARN (not error) when ``drift=True`` - the operator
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
        keeper_params_factory: Callable[[], Any] | None = None,
        folder_uid: str | None = None,
    ) -> None:
        self._keeper_params = keeper_params
        self._keeper_params_factory = keeper_params_factory
        self._explicit_folder_uid = folder_uid
        self._folder_uid = folder_uid or os.environ.get(ENV_FOLDER_UID)

    def _params(self) -> Any:
        if self._keeper_params is None and self._keeper_params_factory is not None:
            self._keeper_params = self._keeper_params_factory()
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
            commander_module("keepercommander")
        except CapabilityError as exc:
            raise CapabilityError(
                reason=(
                    f"cannot apply keeper-manifest-spec.v1: keepercommander unavailable: {exc}"
                ),
                next_action="install keepercommander in the same interpreter as the SDK",
            ) from exc

    def _ensure_folder(self) -> str:
        # UID pins are explicit inputs, never inferred from the spelling of a name.
        params = self._params()
        self._ensure_vault_ready(params)
        pinned_uid = self._explicit_folder_uid or os.environ.get(ENV_FOLDER_UID, "").strip()
        if pinned_uid:
            self._require_owned_folder(params, pinned_uid)
            uid = pinned_uid
        else:
            path = os.environ.get(ENV_FOLDER_NAME, "").strip() or f"/{DEFAULT_SPECS_FOLDER_NAME}"
            # Resolve names on each use: a previously resolved UID is not authority.
            uid = self._resolve_folder_uid_by_path(path)
            self._require_owned_folder(params, uid)
            self._folder_uid = uid
        LOGGER.info(
            "keeper-manifest-spec: selected folder_uid=%r "
            "type=user_folder owner_proof=personal_ancestry_to_root",
            uid,
        )
        return uid

    @staticmethod
    def _require_owned_folder(params: Any, folder_uid: str) -> None:
        folders = getattr(params, "folder_cache", {})
        # Commander exposes no unambiguous shared-folder owner boolean. Its
        # owner_account_uid may be synthesized from the current account at sync.
        # Do not treat manage rights or that fallback as proof of ownership.
        # A personal leaf is insufficient: every ancestor must be known and
        # personal, and the chain must terminate explicitly at the vault root.
        seen: set[str] = set()
        current_uid = folder_uid
        unknown_parent = object()
        while isinstance(current_uid, str) and current_uid and current_uid not in seen:
            seen.add(current_uid)
            folder = folders.get(current_uid) if isinstance(folders, Mapping) else None
            if folder is None or getattr(folder, "type", None) != "user_folder":
                break
            parent_uid = getattr(folder, "parent_uid", unknown_parent)
            if parent_uid is None or parent_uid == "":
                return
            if not isinstance(parent_uid, str):
                break
            current_uid = parent_uid
        raise CapabilityError(
            reason="keeper-manifest-spec folder ancestry ownership cannot be proven",
            next_action="use a verified personal folder with a complete personal ancestry to root",
        )

    def _ensure_vault_ready(self, params: Any) -> None:
        if (
            params is None
            or getattr(params, "_km_vault_synced", False) is True
            or bool(getattr(params, "subfolder_record_cache", None))
            or bool(getattr(params, "record_cache", None))
        ):
            return
        has_session = any(
            bool(getattr(params, attr, None))
            for attr in ("session_token", "client_key", "data_key", "user")
        )
        if not has_session:
            return
        api = keeper_api_module()
        api.sync_down(params)
        setattr(params, "_km_vault_synced", True)

    @staticmethod
    def _refresh_vault_for_mutation(params: Any) -> None:
        """Refresh unconditionally; warm caches are not mutation authority."""
        keeper_api_module().sync_down(params)
        setattr(params, "_km_vault_synced", True)

    def _resolve_folder_uid_by_path(self, path: str) -> str:
        self._ensure_commander()
        params = self._params()
        keeper_api_module().sync_down(params)
        setattr(params, "_km_vault_synced", True)
        folders = getattr(params, "folder_cache", {})
        absolute = path.startswith("/") and not path.startswith("//")
        current_uid = "" if absolute else getattr(params, "current_folder", "")
        # Match names only. Commander's general resolver also accepts a UID at
        # every component, which must not silently redirect a configured name.
        components = (path[1:] if absolute else path).replace("//", "\0").split("/")
        for component in components:
            component = component.replace("\0", "/")
            if not component or component in {".", ".."}:
                raise CapabilityError(
                    reason="keeper-manifest-spec invalid folder path",
                    next_action="use an explicit UID or a path without navigation components",
                )
            candidates = [
                (uid, folder)
                for uid, folder in folders.items()
                if (getattr(folder, "parent_uid", None) or "") == current_uid
                and (getattr(folder, "name", "") or "").casefold() == component.casefold()
            ]
            if len(candidates) != 1:
                raise CapabilityError(
                    reason="keeper-manifest-spec folder path is ambiguous or missing",
                    next_action=f"set {ENV_FOLDER_UID} to a verified personal folder UID",
                )
            current_uid = str(candidates[0][0])
            self._require_owned_folder(params, current_uid)
        return current_uid

    def list_records(self) -> list[LiveSpecRecord]:  # pragma: no cover - covered by integration
        self._ensure_commander()
        folder_uid = self._ensure_folder()
        params = self._params()
        try:
            self._ensure_vault_ready(params)
            rows: list[LiveSpecRecord] = []
            seen_refs: set[str] = set()
            for keeper_uid in self._candidate_record_uids(params, folder_uid):
                record = self._load_cached_record(params, keeper_uid)
                row = _live_spec_record_from_commander_record(keeper_uid, record)
                if row is not None:
                    self._require_record_owner(params, keeper_uid)
                    if row.uid_ref in seen_refs:
                        raise CapabilityError(
                            reason="keeper-manifest-spec ambiguous live uid_ref",
                            next_action="resolve duplicate spec records before discover or apply",
                        )
                    seen_refs.add(row.uid_ref)
                    rows.append(row)
            return rows
        except CapabilityError:
            raise
        except Exception as exc:  # noqa: BLE001
            clean_exc = redact_command_output(None, str(exc))
            raise CapabilityError(
                reason=(
                    f"keeper-manifest-spec live discover failed: {type(exc).__name__}: {clean_exc}"
                ),
                next_action=(
                    "sync the Commander vault cache, verify the spec folder UID, "
                    "and retry list/plan"
                ),
            ) from exc

    @staticmethod
    def _candidate_record_uids(params: Any, folder_uid: str) -> list[str]:
        subfolder_cache = getattr(params, "subfolder_record_cache", None)
        if isinstance(subfolder_cache, Mapping) and folder_uid in subfolder_cache:
            return [str(uid) for uid in subfolder_cache.get(folder_uid) or []]
        # Commander omits entries for empty folders. Only a completed sync
        # plus a verified personal folder makes that absence authoritative.
        if (
            isinstance(subfolder_cache, Mapping)
            and getattr(params, "_km_vault_synced", False) is True
        ):
            CommanderSpecBackend._require_owned_folder(params, folder_uid)
            return []
        raise CapabilityError(
            reason="keeper-manifest-spec folder membership cache is unavailable",
            next_action="sync the vault and verify the configured folder UID; never scan the vault",
        )

    @staticmethod
    def _require_record_owner(params: Any, keeper_uid: str) -> None:
        owners = getattr(params, "record_owner_cache", None)
        owner = owners.get(keeper_uid) if isinstance(owners, Mapping) else None
        if getattr(owner, "owner", None) is not True:
            raise CapabilityError(
                reason="keeper-manifest-spec record ownership cannot be proven",
                next_action="sync the vault and use a record owned by the authenticated account",
            )

    def _mutation_target(self, params: Any, folder_uid: str, keeper_uid: str) -> LiveSpecRecord:
        if keeper_uid not in self._candidate_record_uids(params, folder_uid):
            raise CapabilityError(
                reason="keeper-manifest-spec mutation target is outside the configured folder",
                next_action="re-run plan against the verified spec folder",
            )
        self._require_record_owner(params, keeper_uid)
        row = _live_spec_record_from_commander_record(
            keeper_uid, self._load_cached_record(params, keeper_uid)
        )
        if row is None or not _valid_spec_marker(row.marker, uid_ref=row.uid_ref):
            raise CapabilityError(
                reason="keeper-manifest-spec mutation target has no valid ownership marker",
                next_action="re-run plan and resolve the marker conflict before mutating",
            )
        return row

    @staticmethod
    def _load_cached_record(params: Any, keeper_uid: str) -> Any:
        record_cache = getattr(params, "record_cache", None)
        cached = record_cache.get(keeper_uid) if isinstance(record_cache, Mapping) else None
        try:
            vault = keeper_vault_module()
            loaded = vault.KeeperRecord.load(params, keeper_uid)
            if loaded is not None:
                return loaded
        except Exception:  # noqa: BLE001 - cache fallback keeps list testable/offline
            LOGGER.debug(
                "keeper-manifest-spec: falling back to raw Commander cache for %s",
                keeper_uid,
                exc_info=True,
            )
        return cached

    def create_record(self, payload: Mapping[str, Any]) -> str:  # pragma: no cover - operator-gated
        self._ensure_commander()
        record_data = _commander_record_data(payload)
        RecordAddCommand = record_add_command_class()

        params = self._params()
        known_secrets = extract_structured_secrets(payload)
        expected_marker_raw = _field_value(record_data, MARKER_FIELD_LABEL)
        expected_marker = decode_marker(expected_marker_raw)
        expected_uid_ref = str(
            (expected_marker.get("uid_ref") if isinstance(expected_marker, Mapping) else None)
            or payload.get("uid_ref")
            or ""
        )
        expected_manifest = str(
            (expected_marker.get("manifest") if isinstance(expected_marker, Mapping) else None)
            or payload.get("__manifest_name__")
            or ""
        )
        expected_manifest_yaml = payload.get("manifest_yaml")
        expected_sha256 = str(payload.get("sha256") or "")
        expected_title = str(record_data.get("title") or "")
        expected_record_type = str(record_data.get("type") or "")
        uncertain_next_action = (
            "inspect live vault state in the spec folder by exact UID before retrying; "
            "do not retry blindly or adopt a record by title"
        )
        try:
            self._refresh_vault_for_mutation(params)
            folder_uid = self._ensure_folder()
            from keeper_manifest.providers._gateway.authority import (  # noqa: PLC0415
                IntentAuthorityIssuer,
            )
            from keeper_manifest.providers._gateway.executor import (  # noqa: PLC0415
                execute_sealed_operation,
            )
            from keeper_manifest.providers._gateway.operations import (  # noqa: PLC0415
                VaultRecordCreateIntent,
            )
            from keeper_manifest.providers._gateway.scope import (  # noqa: PLC0415
                startup_scope_from_params,
            )
            from keeper_manifest.providers._write_leases import (  # noqa: PLC0415
                acquire_create_lease,
            )

            before_cache = getattr(params, "record_cache", None)
            before_uids = (
                frozenset(str(k) for k in before_cache)
                if isinstance(before_cache, Mapping)
                else frozenset()
            )
            scope = startup_scope_from_params(params, startup_folder_uid=folder_uid)
            uid_ref_label = expected_uid_ref or expected_title or folder_uid
            create_lease = acquire_create_lease(
                tenant_id=scope.tenant_id,
                mc_context_id=scope.mc_context_id,
                resource_type=expected_record_type or "encryptedNotes",
                uid_ref=uid_ref_label,
                native_uid=folder_uid,
                owner_proof=True,
            )
            create_intent = VaultRecordCreateIntent(
                folder_uid=folder_uid,
                record_type=expected_record_type,
                title=expected_title,
                fields_json=json.dumps(
                    record_data.get("fields", []), sort_keys=True, separators=(",", ":")
                ),
                custom_json=json.dumps(
                    record_data.get("custom", []), sort_keys=True, separators=(",", ":")
                ),
                notes=record_data.get("notes"),
                uid_ref=uid_ref_label,
                allow_reserved_custom_markers=True,
                preexisting_uids=before_uids,
            )
            create_authority = IntentAuthorityIssuer.issue_direct_cli(
                create_intent,
                canonical_bytes=json.dumps(
                    record_data, sort_keys=True, separators=(",", ":")
                ).encode("utf-8"),
                params=params,
                scope=scope,
                lease=create_lease,
                observed_revision="create",
            )

            def _readback_created_record(
                target_uid: str,
                _out: Any,
                *,
                bypass_cache: bool = True,  # noqa: ARG001
            ) -> Any:
                self._refresh_vault_for_mutation(params)
                self._require_owned_folder(params, folder_uid)
                if target_uid not in self._candidate_record_uids(params, folder_uid):
                    raise CapabilityError(
                        reason=(
                            f"keeper-manifest-spec create readback uncertain: record {target_uid} "
                            "is not present in the configured folder after sync"
                        ),
                        next_action=uncertain_next_action,
                    )
                self._require_record_owner(params, target_uid)
                raw_after = self._load_cached_record(params, target_uid)
                if raw_after is None:
                    raise CapabilityError(
                        reason=(
                            f"keeper-manifest-spec create readback uncertain: record {target_uid} "
                            "is missing from vault cache after sync"
                        ),
                        next_action=uncertain_next_action,
                    )
                embedded_uid = (
                    raw_after.get("record_uid") or raw_after.get("uid")
                    if isinstance(raw_after, Mapping)
                    else getattr(raw_after, "record_uid", None) or getattr(raw_after, "uid", None)
                )
                if embedded_uid is not None and str(embedded_uid) != target_uid:
                    raise CapabilityError(
                        reason=(
                            f"keeper-manifest-spec create readback uncertain: record_uid mismatch "
                            f"for {target_uid}"
                        ),
                        next_action=uncertain_next_action,
                    )
                after = _live_spec_record_from_commander_record(target_uid, raw_after)
                if (
                    after is None
                    or not _valid_spec_marker(after.marker, uid_ref=after.uid_ref)
                    or (expected_uid_ref and after.uid_ref != expected_uid_ref)
                    or (expected_manifest and after.marker.get("manifest") != expected_manifest)
                    or (
                        expected_manifest_yaml is not None
                        and after.manifest_yaml != str(expected_manifest_yaml)
                    )
                    or (expected_sha256 and after.sha256 != expected_sha256)
                    or (expected_title and after.title != expected_title)
                    or (expected_record_type and after.record_type != expected_record_type)
                ):
                    raise CapabilityError(
                        reason=(
                            f"keeper-manifest-spec create readback verification failed for "
                            f"{target_uid}"
                        ),
                        next_action=uncertain_next_action,
                    )
                return params

            verified = execute_sealed_operation(
                create_authority,
                scope=scope,
                params=params,
                lease=create_lease,
                readback=_readback_created_record,
                command_cls=RecordAddCommand,
                observed_revision="create",
                uid_ref=uid_ref_label,
                resource_type=expected_record_type or "encryptedNotes",
            )
        except CapabilityError:
            raise
        except Exception as exc:  # noqa: BLE001 - upstream raises bare Exception
            clean_exc = redact_command_output(None, str(exc), extra_secrets=known_secrets)
            raise CapabilityError(
                reason=f"keeper-manifest-spec record-add failed: {type(exc).__name__}: {clean_exc}",
                next_action=(
                    "verify the operator can write to the spec folder, and that the "
                    "configured record_type exists in the tenant"
                ),
            ) from exc
        return str(verified.target_id)

    def update_record(  # pragma: no cover - operator-gated
        self, keeper_uid: str, payload: Mapping[str, Any]
    ) -> None:
        self._ensure_commander()
        record_data = _commander_record_data(payload)
        RecordEditCommand = record_edit_command_class()

        params = self._params()
        known_secrets = extract_structured_secrets(payload)
        try:
            self._refresh_vault_for_mutation(params)
            folder_uid = self._ensure_folder()
            target = self._mutation_target(params, folder_uid, keeper_uid)
            expected_marker = payload.get("__marker__")
            expected_manifest = payload.get("__manifest_name__")
            if isinstance(expected_marker, Mapping):
                expected_manifest = expected_marker.get("manifest")
            if (
                target.uid_ref != payload.get("uid_ref")
                or not expected_manifest
                or target.marker.get("manifest") != expected_manifest
            ):
                raise CapabilityError(
                    reason="keeper-manifest-spec update ownership marker does not match manifest",
                    next_action="re-run plan and resolve the marker conflict before updating",
                )
            import hashlib  # noqa: PLC0415
            import json  # noqa: PLC0415

            from keeper_manifest.providers._gateway.authority import (  # noqa: PLC0415
                IntentAuthorityIssuer,
            )
            from keeper_manifest.providers._gateway.executor import (  # noqa: PLC0415
                execute_sealed_operation,
            )
            from keeper_manifest.providers._gateway.operations import (  # noqa: PLC0415
                VaultRecordUpdateIntent,
            )
            from keeper_manifest.providers._gateway.scope import (  # noqa: PLC0415
                startup_scope_from_params,
            )
            from keeper_manifest.providers._write_leases import (  # noqa: PLC0415
                acquire_write_lease,
                require_verified_owner_flag,
            )

            expected_uid_ref = str(payload.get("uid_ref") or "")
            expected_sha256 = str(payload.get("sha256") or "")
            canonical_bytes = json.dumps(record_data, sort_keys=True, separators=(",", ":")).encode(
                "utf-8"
            )
            scope = startup_scope_from_params(params, startup_folder_uid=folder_uid)
            rec_cache = getattr(params, "record_cache", None)
            cached_entry = rec_cache.get(keeper_uid) if isinstance(rec_cache, Mapping) else None
            raw_rev = cached_entry.get("revision") if isinstance(cached_entry, Mapping) else None
            observed_rev = (
                str(raw_rev).strip()
                if raw_rev is not None and not isinstance(raw_rev, bool) and str(raw_rev).strip()
                else "verified-owner-preflight"
            )
            owner_ok = require_verified_owner_flag(
                getattr(params, "record_owner_cache", None), keeper_uid
            )
            _verified, update_lease = acquire_write_lease(
                [{"uid": keeper_uid, "title": keeper_uid}],
                id_key=lambda item: str(item["uid"]),
                name_key=lambda item: str(item["title"]),
                action="update",
                tenant_id=scope.tenant_id,
                mc_context_id=scope.mc_context_id,
                resource_type="record",
                observed_revision=observed_rev,
                owner_proof=owner_ok,
                target_id=keeper_uid,
                entity_label="keeper-manifest-spec record",
            )
            update_intent = VaultRecordUpdateIntent(
                target_uid=keeper_uid,
                folder_uid=folder_uid,
                update_mode="edit_command",
                expected_record_type=str(record_data.get("type") or DEFAULT_RECORD_TYPE),
                expected_title=str(record_data.get("title") or ""),
                expected_notes=record_data.get("notes"),
                expected_fields_json=json.dumps(
                    record_data.get("fields", []), sort_keys=True, separators=(",", ":")
                ),
                expected_custom_json=json.dumps(
                    record_data.get("custom", []), sort_keys=True, separators=(",", ":")
                ),
                expected_data_sha256=hashlib.sha256(canonical_bytes).hexdigest(),
                require_v3=True,
                allow_reserved_custom_markers=True,
            )
            update_authority = IntentAuthorityIssuer.issue_direct_cli(
                update_intent,
                canonical_bytes=canonical_bytes,
                params=params,
                scope=scope,
                lease=update_lease,
                observed_revision=observed_rev,
            )

            def _readback_spec_record(
                target_uid: str,
                _out: Any,
                *,
                bypass_cache: bool = True,  # noqa: ARG001
            ) -> Any:
                self._refresh_vault_for_mutation(params)
                raw_after = self._load_cached_record(params, target_uid)
                if raw_after is None:
                    raise CapabilityError(
                        reason=(
                            f"keeper-manifest-spec update readback missing record {target_uid!r}"
                        ),
                        next_action="inspect the live spec record by exact UID before retrying",
                    )
                after = _live_spec_record_from_commander_record(target_uid, raw_after)
                if (
                    after is None
                    or (expected_uid_ref and after.uid_ref != expected_uid_ref)
                    or (expected_sha256 and after.sha256 != expected_sha256)
                ):
                    raise CapabilityError(
                        reason=(
                            f"keeper-manifest-spec update readback verification failed for "
                            f"{target_uid!r}"
                        ),
                        next_action="inspect the live spec record by exact UID before retrying",
                    )
                return params

            execute_sealed_operation(
                update_authority,
                scope=scope,
                params=params,
                lease=update_lease,
                readback=_readback_spec_record,
                command_cls=RecordEditCommand,
                observed_revision=observed_rev,
                uid_ref=expected_uid_ref or keeper_uid,
                resource_type=str(record_data.get("type") or DEFAULT_RECORD_TYPE),
            )
        except CapabilityError:
            raise
        except Exception as exc:  # noqa: BLE001
            clean_exc = redact_command_output(None, str(exc), extra_secrets=known_secrets)
            raise CapabilityError(
                reason=(
                    f"keeper-manifest-spec record-edit failed: {type(exc).__name__}: {clean_exc}"
                ),
                next_action="verify the record UID and that the operator has edit rights",
            ) from exc

    def delete_record(  # pragma: no cover - operator-gated
        self, keeper_uid: str, *, expected_uid_ref: str, expected_manifest: str
    ) -> None:
        self._ensure_commander()
        params = self._params()
        try:
            RecordRemoveCommand = record_remove_command_class()
        except CapabilityError as exc:
            raise CapabilityError(
                reason="keeper-manifest-spec record-remove command is unavailable",
                next_action="upgrade keepercommander or delete the spec record manually",
            ) from exc
        try:
            self._refresh_vault_for_mutation(params)
            folder_uid = self._ensure_folder()
            target = self._mutation_target(params, folder_uid, keeper_uid)
            if (
                not expected_uid_ref
                or not expected_manifest
                or target.uid_ref != expected_uid_ref
                or target.marker.get("manifest") != expected_manifest
            ):
                raise CapabilityError(
                    reason="keeper-manifest-spec delete ownership marker does not match plan",
                    next_action="re-run plan and resolve the marker conflict before deleting",
                )
            RecordRemoveCommand().execute(params, records=[keeper_uid], force=True)
        except CapabilityError:
            raise
        except Exception as exc:  # noqa: BLE001
            clean_exc = redact_command_output(None, str(exc))
            raise CapabilityError(
                reason=(
                    f"keeper-manifest-spec record-remove failed: {type(exc).__name__}: {clean_exc}"
                ),
                next_action="verify the record UID and that the operator has delete rights",
            ) from exc


def _valid_spec_marker(marker: Mapping[str, Any], *, uid_ref: str) -> bool:
    return (
        is_accepted_manager(marker.get("manager"))
        and marker.get("version") == MARKER_VERSION
        and marker.get("resource_type") == KEEPER_MANIFEST_SPEC_RESOURCE_TYPE
        and marker.get("uid_ref") == uid_ref
        and isinstance(marker.get("manifest"), str)
        and bool(marker["manifest"].strip())
    )


def _live_spec_record_from_commander_record(
    keeper_uid: str,
    record: Any,
) -> LiveSpecRecord | None:
    data = _record_data(record, keeper_uid)
    if data is None:
        return None
    marker_raw = _field_value(data, MARKER_FIELD_LABEL)
    marker = decode_marker(marker_raw)
    if not isinstance(marker, dict):
        return None
    if marker.get("resource_type") != KEEPER_MANIFEST_SPEC_RESOURCE_TYPE:
        return None
    uid_ref = marker.get("uid_ref")
    if not isinstance(uid_ref, str) or not uid_ref:
        return None
    manifest_yaml = _field_value(data, MANIFEST_YAML_LABEL)
    if manifest_yaml is None:
        return None

    title = _string_or_none(data.get("title")) or keeper_uid
    record_type = (
        _string_or_none(data.get("record_type"))
        or _string_or_none(data.get("type"))
        or DEFAULT_RECORD_TYPE
    )
    sha256 = _field_value(data, "sha256") or canonical_sha256(manifest_yaml)
    return LiveSpecRecord(
        keeper_uid=keeper_uid,
        uid_ref=uid_ref,
        title=title,
        manifest_yaml=manifest_yaml,
        record_type=record_type,
        sha256=sha256,
        family=_field_value(data, "manifest_family"),
        source_path=_field_value(data, "source_path"),
        last_synced=_field_value(data, "last_synced"),
        notes=_string_or_none(data.get("notes")),
        marker=marker,
    )


def _record_data(record: Any, keeper_uid: str) -> dict[str, Any] | None:
    if record is None:
        return None
    if isinstance(record, Mapping):
        return _record_data_from_mapping(record, keeper_uid)
    custom = getattr(record, "custom", None) or getattr(record, "custom_fields", None) or []
    return {
        "keeper_uid": getattr(record, "record_uid", None)
        or getattr(record, "uid", None)
        or keeper_uid,
        "title": getattr(record, "title", None) or keeper_uid,
        "record_type": getattr(record, "record_type", None)
        or getattr(record, "type_name", None)
        or getattr(record, "type", None)
        or DEFAULT_RECORD_TYPE,
        "fields": getattr(record, "fields", None) or [],
        "custom": custom,
        "notes": getattr(record, "notes", None),
    }


def _record_data_from_mapping(record: Mapping[str, Any], keeper_uid: str) -> dict[str, Any]:
    raw_data = record.get("data_unencrypted")
    if isinstance(raw_data, bytes):
        raw_data = raw_data.decode("utf-8", errors="replace")
    if isinstance(raw_data, str) and raw_data:
        try:
            parsed = json.loads(raw_data)
        except ValueError:
            parsed = None
        if isinstance(parsed, dict):
            out = dict(parsed)
            out.setdefault(
                "keeper_uid", record.get("record_uid") or record.get("uid") or keeper_uid
            )
            out.setdefault("record_type", out.get("type") or record.get("record_type"))
            return out
    out = dict(record)
    out.setdefault("keeper_uid", record.get("record_uid") or record.get("uid") or keeper_uid)
    out.setdefault("record_type", record.get("type") or record.get("resource_type"))
    out.setdefault("title", record.get("record_title") or record.get("name") or keeper_uid)
    return out


def _field_value(data: Mapping[str, Any], label: str) -> str | None:
    for block_name in ("custom", "custom_fields", "fields"):
        block = data.get(block_name)
        value = _field_value_from_block(block, label)
        if value is not None:
            return value
    value = data.get(label)
    return _string_or_none(value)


def _field_value_from_block(block: Any, label: str) -> str | None:
    match_primary = is_primary_marker_label(label)
    if isinstance(block, Mapping):
        for field_label, value in block.items():
            if (
                is_primary_marker_label(str(field_label))
                if match_primary
                else field_name_matches(str(field_label), label)
            ):
                return _first_field_value(value)
        return None
    if not isinstance(block, list):
        return None
    for entry in block:
        entry_label = _field_label(entry)
        if entry_label and (
            is_primary_marker_label(entry_label)
            if match_primary
            else field_name_matches(entry_label, label)
        ):
            return _first_field_value(_field_raw_value(entry))
    return None


def _field_label(entry: Any) -> str | None:
    if isinstance(entry, Mapping):
        return _string_or_none(entry.get("label") or entry.get("name"))
    return _string_or_none(getattr(entry, "label", None) or getattr(entry, "name", None))


def _field_raw_value(entry: Any) -> Any:
    if isinstance(entry, Mapping):
        return entry.get("value")
    return getattr(entry, "value", None)


def _first_field_value(value: Any) -> str | None:
    if isinstance(value, list):
        if not value:
            return None
        return _string_or_none(value[0])
    return _string_or_none(value)


def _string_or_none(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, str):
        return value
    if isinstance(value, (int, float, bool)):
        return str(value)
    return None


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
    marker = payload.get("__marker__")
    if marker is None and payload.get("uid_ref"):
        marker = encode_marker(
            uid_ref=str(payload["uid_ref"]),
            manifest=str(payload.get("__manifest_name__") or KEEPER_MANIFEST_SPEC_FAMILY),
            resource_type=KEEPER_MANIFEST_SPEC_RESOURCE_TYPE,
        )
    if isinstance(marker, Mapping):
        custom.append(
            {
                "type": "text",
                "label": MARKER_FIELD_LABEL,
                "value": [serialize_marker(dict(marker))],
            }
        )
    elif marker:
        custom.append({"type": "text", "label": MARKER_FIELD_LABEL, "value": [str(marker)]})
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
    *,
    state_manifest: KeeperManifestSpecManifestV1 | None = None,
) -> KeeperManifestSpecProvider:
    """Convenience factory for the in-memory provider (used by ``--provider mock``)."""
    backend = InMemorySpecBackend()
    if state_manifest is not None:
        _seed_mock_backend(backend, state_manifest, manifest_name=manifest_name)
    return KeeperManifestSpecProvider(
        backend=backend,
        manifest_name=manifest_name,
    )


def _seed_mock_backend(
    backend: InMemorySpecBackend,
    state_manifest: KeeperManifestSpecManifestV1,
    *,
    manifest_name: str | None = None,
) -> None:
    """Seed mock live state from an earlier spec manifest."""
    seed_manifest_name = state_manifest.name or manifest_name or KEEPER_MANIFEST_SPEC_FAMILY
    for idx, entry in enumerate(state_manifest.specs, start=1):
        backend.seed(
            LiveSpecRecord(
                keeper_uid=entry.keeper_uid or f"spec-mock-{idx:04d}",
                uid_ref=entry.uid_ref,
                title=entry.title,
                manifest_yaml=entry.manifest_yaml,
                record_type=entry.record_type or DEFAULT_RECORD_TYPE,
                sha256=entry.sha256 or entry.expected_sha256(),
                family=entry.family,
                source_path=entry.source_path,
                last_synced=entry.last_synced,
                notes=entry.notes,
                marker=encode_marker(
                    uid_ref=entry.uid_ref,
                    manifest=seed_manifest_name,
                    resource_type=KEEPER_MANIFEST_SPEC_RESOURCE_TYPE,
                ),
            )
        )


def spec_provider_for_cli(
    *,
    provider_name: str,
    manifest_name: str | None = None,
    folder_uid: str | None = None,
    state_manifest: KeeperManifestSpecManifestV1 | None = None,
) -> KeeperManifestSpecProvider:
    """Build a spec provider for CLI plan/apply/diff (mock or Commander session)."""
    if provider_name == "mock":
        return make_mock_provider(manifest_name=manifest_name, state_manifest=state_manifest)
    if provider_name == "service":
        raise CapabilityError(
            reason=("keeper-manifest-spec.v1 is not implemented for the service provider"),
            next_action=(
                "use `--provider commander` for live Vault-backed spec records, "
                "or `--provider mock --state-from <spec.yaml>` for offline plan/diff"
            ),
        )
    from keeper_manifest.providers.commander_cli import CommanderCliProvider

    effective_folder = (
        folder_uid or os.environ.get("KEEPER_DECLARATIVE_FOLDER", "")
    ).strip() or None
    cli = CommanderCliProvider(
        folder_uid=effective_folder or "",
    )
    resolved_folder = (getattr(cli, "_folder_uid", "") or "").strip() or effective_folder
    return KeeperManifestSpecProvider.from_commander(
        manifest_name=manifest_name,
        keeper_params=cli._get_keeper_params(),
        folder_uid=resolved_folder,
    )


__all__ = [
    "DEFAULT_SPECS_FOLDER_NAME",
    "ENV_FOLDER_NAME",
    "ENV_FOLDER_UID",
    "ENV_KSM_CONFIG",
    "MANIFEST_YAML_LABEL",
    "META_LABELS",
    "CommanderSpecBackend",
    "InMemorySpecBackend",
    "KeeperManifestSpecProvider",
    "LiveSpecRecord",
    "SpecRecordBackend",
    "make_mock_provider",
    "spec_provider_for_cli",
]
