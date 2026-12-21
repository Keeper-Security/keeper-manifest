"""Mixin wrapper - sharing resource family of _SharingMixin.

Compatibility surface only: the Commander-touching logic lives in
:mod:`keeper_manifest.providers._commander_handlers.sharing`. The mixin
keeps every historical method name on ``CommanderCliProvider`` (all
private, preserving the characterization surface) and wires the handler
with provider-bound callables so monkeypatched provider methods keep
working.

The vault handler takes ``revoke_folder_grantee`` and
``share_folder_to_grantee`` as injected callables; those route through
``self._revoke_folder_grantee`` / ``self._share_folder_to_grantee`` which
delegate to the handler, so the cross-injection keeps working after the
extraction.

Cache contract: ``_sharing_sidecars_cache`` is owned by the mixin (on
``self``).  The cache-touching methods - ``_discover_sharing_sidecars_cached``,
``_sharing_upsert_sidecar``, ``_sharing_delete_sidecar``, and
``_sharing_sidecar_for`` - all read/write ``self._sharing_sidecars_cache``
directly rather than going through a transient handler, so monkeypatches of
``self._discover_sharing_sidecars`` and cache-mutation tests remain effective.

Private implementation module. Not a public API.
"""

from __future__ import annotations

import json
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from typing import TYPE_CHECKING, Any, Literal

from keeper_manifest.core.checkpoint import ApplyCheckpoint
from keeper_manifest.core.diff import Change
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.interfaces import ApplyOutcome, LiveRecord
from keeper_manifest.core.metadata import MARKER_VERSION, is_accepted_manager
from keeper_manifest.core.planner import Plan
from keeper_manifest.providers._commander_handlers.sharing import (
    SharingHandler,
    _payload_bool,
    _require_payload_str,
    _share_folder_grantee_arg,
    _sharing_delete_order,
    _sharing_grantee,
    _sharing_missing_folder_error,
    _sharing_sidecar_title,
    _sharing_uid_ref_from_ref,
)
from keeper_manifest.providers._commander_mixins._shared import (
    _ensure_keepercommander_version_for_apply,
)
from keeper_manifest.providers.commander_cli import (
    _SHARING_PAYLOAD_FIELD_LABEL,
)

if TYPE_CHECKING:
    pass


class _SharingMixin:
    """Method carrier - sharing resource family (delegates to SharingHandler)."""

    if TYPE_CHECKING:
        # Instance attrs
        _folder_uid: str | None
        _manifest_name: str | None
        _manifest_source: dict[str, Any]
        _sharing_sidecars_cache: list[LiveRecord] | None

        # Cross-mixin methods (transport)
        def _run_cmd(self, args: list[str]) -> str: ...
        # Cross-mixin methods (vault)
        def _create_shared_folder(self, *a: Any, **kw: Any) -> Any: ...
        def _create_user_folder(self, *a: Any, **kw: Any) -> Any: ...
        def _delete_folder(self, *a: Any, **kw: Any) -> Any: ...
        def _discover_marker_records(self, *a: Any, **kw: Any) -> Any: ...
        def _ensure_operator_project_folder(self, *, live: bool = False) -> str | None: ...

        def _ensure_operator_project_folder_for_handler(
            self, *, live: bool = False
        ) -> str | None: ...
        def _resolve_folder_uid_by_path(self, path: str) -> str: ...
        def _vault_add_login_record(self, *a: Any, **kw: Any) -> Any: ...
        def _write_marker(self, *a: Any, **kw: Any) -> Any: ...

    # ------------------------------------------------------------------
    # Handler factory
    # ------------------------------------------------------------------

    def _sharing_handler(self) -> SharingHandler:
        """Build a SharingHandler bound to this provider.

        Every dependency is a lambda so attribute lookup happens at call
        time - class- or instance-level monkeypatches on the provider stay
        effective exactly as with the historical in-mixin implementation.
        """
        return SharingHandler(
            run_cmd=lambda args: self._run_cmd(args),
            get_folder_uid=lambda: self._folder_uid,
            set_folder_uid=lambda uid: setattr(self, "_folder_uid", uid),
            resolve_folder_uid_by_path=lambda path: self._resolve_folder_uid_by_path(path),
            get_manifest_name=lambda: getattr(self, "_manifest_name", None),
            get_manifest_source=lambda: getattr(self, "_manifest_source", None),
            state_owner=self,
            ensure_operator_project_folder=self._ensure_operator_project_folder_for_handler,
            create_user_folder=lambda **kw: self._create_user_folder(**kw),
            create_shared_folder=lambda **kw: self._create_shared_folder(**kw),
            delete_folder=lambda *, path_or_uid: self._delete_folder(path_or_uid=path_or_uid),
            discover_marker_records=lambda: self._discover_marker_records(),
            vault_add_login_record=lambda after: self._vault_add_login_record(after),
            write_marker=lambda keeper_uid, marker: self._write_marker(keeper_uid, marker),
            batch_commands_scope=lambda: self.batch_commands_scope(),  # type: ignore[attr-defined]
            ensure_keepercommander_version_for_apply=(
                lambda: _ensure_keepercommander_version_for_apply()
            ),
            # Provider-routed seams: handler-internal cross-method dispatch
            # comes back through these provider methods so class/instance
            # monkeypatches stay effective (tests patch them on the provider).
            resolve_ref_route=(
                lambda ref, *, expected_resource_type: self._sharing_resolve_ref(
                    ref, expected_resource_type=expected_resource_type
                )
            ),
            resolve_record_ref_route=lambda ref: self._sharing_resolve_record_ref(ref),
            share_folder_to_grantee_route=lambda **kw: self._share_folder_to_grantee(**kw),
            revoke_folder_grantee_route=lambda **kw: self._revoke_folder_grantee(**kw),
            share_record_to_shared_folder_route=(
                lambda **kw: self._share_record_to_shared_folder(**kw)
            ),
            set_shared_folder_default_record_share_route=(
                lambda **kw: self._set_shared_folder_default_record_share(**kw)
            ),
            apply_sharing_plan_paced_route=(
                lambda *a, **kw: self._apply_sharing_plan_paced(*a, **kw)
            ),
            discover_share_folder_acl_rows_route=(
                lambda *a, **kw: self._discover_share_folder_acl_rows(*a, **kw)
            ),
            discover_shared_folder_acl_route=(
                lambda *a, **kw: self._discover_shared_folder_acl(*a, **kw)
            ),
            discover_sharing_sidecars_route=(
                lambda *a, **kw: self._discover_sharing_sidecars(*a, **kw)
            ),
            discover_sharing_sidecars_cached_route=(
                lambda *a, **kw: self._discover_sharing_sidecars_cached(*a, **kw)
            ),
            revoke_record_share_from_user_route=(
                lambda *a, **kw: self._revoke_record_share_from_user(*a, **kw)
            ),
            share_record_to_user_route=(lambda *a, **kw: self._share_record_to_user(*a, **kw)),
            sharing_apply_create_or_update_route=(
                lambda *a, **kw: self._sharing_apply_create_or_update(*a, **kw)
            ),
            sharing_apply_delete_route=(lambda *a, **kw: self._sharing_apply_delete(*a, **kw)),
            sharing_apply_share_folder_acl_route=(
                lambda *a, **kw: self._sharing_apply_share_folder_acl(*a, **kw)
            ),
            sharing_delete_sidecar_route=(lambda *a, **kw: self._sharing_delete_sidecar(*a, **kw)),
            sharing_sidecar_for_route=(lambda *a, **kw: self._sharing_sidecar_for(*a, **kw)),
            sharing_upsert_sidecar_route=(lambda *a, **kw: self._sharing_upsert_sidecar(*a, **kw)),
        )

    # ------------------------------------------------------------------
    # Delegating methods (Commander-touching logic lives in the handler)
    # ------------------------------------------------------------------

    def _apply_sharing_plan(
        self,
        plan: Plan,
        *,
        dry_run: bool = False,
        checkpoint: ApplyCheckpoint | None = None,
    ) -> list[ApplyOutcome]:
        """Apply ``keeper-vault-sharing.v1`` folder + ACL rows."""
        self._sharing_sidecars_cache = None
        try:
            result = self._sharing_handler().apply_sharing_plan(
                plan, dry_run=dry_run, checkpoint=checkpoint
            )
        finally:
            self._sharing_sidecars_cache = None
            for attr in (
                "_sharing_journal_manifest_name",
                "_sharing_journal_prior",
                "_sharing_journal_native_defaults",
                "_sharing_journal_record_uid",
            ):
                if hasattr(self, attr):
                    delattr(self, attr)
        return result

    def _apply_sharing_plan_paced(
        self,
        plan: Plan,
        *,
        dry_run: bool = False,
        checkpoint: ApplyCheckpoint | None = None,
    ) -> list[ApplyOutcome]:
        handler = self._sharing_handler()
        try:
            handler._journal_manifest_name = handler._initial_plan_manifest(plan)
            return handler._apply_sharing_plan_paced(plan, dry_run=dry_run, checkpoint=checkpoint)
        finally:
            for attr in (
                "_sharing_journal_manifest_name",
                "_sharing_journal_prior",
                "_sharing_journal_native_defaults",
                "_sharing_journal_record_uid",
            ):
                if hasattr(self, attr):
                    delattr(self, attr)

    @contextmanager
    def _sharing_change_manifest_scope(self, change: Change) -> Iterator[None]:
        if not change.manifest_name and hasattr(self, "_sharing_journal_manifest_name"):
            yield
            return
        active = self._sharing_handler()._active_sharing_manifest(change, "")
        had_attr = hasattr(self, "_sharing_journal_manifest_name")
        prev_val = getattr(self, "_sharing_journal_manifest_name", None)
        setattr(self, "_sharing_journal_manifest_name", active)
        try:
            yield
        finally:
            if had_attr:
                setattr(self, "_sharing_journal_manifest_name", prev_val)
            elif hasattr(self, "_sharing_journal_manifest_name"):
                delattr(self, "_sharing_journal_manifest_name")

    def _sharing_apply_create_or_update(self, change: Change) -> str:
        with self._sharing_change_manifest_scope(change):
            return self._sharing_handler()._sharing_apply_create_or_update(change)

    def _sharing_apply_delete(self, change: Change) -> None:
        with self._sharing_change_manifest_scope(change):
            return self._sharing_handler()._sharing_apply_delete(change)

    def _discover_sharing_rows(self) -> list[LiveRecord]:
        return self._sharing_handler().discover_sharing_rows()

    def _discover_share_folder_acl_rows(self, sidecars: list[LiveRecord]) -> list[LiveRecord]:
        return self._sharing_handler()._discover_share_folder_acl_rows(sidecars)

    def _discover_sharing_sidecars(self) -> list[LiveRecord]:
        """Discover sharing sidecar records.

        Kept as a standalone delegating method so tests can monkeypatch it
        on the provider instance and have ``_discover_sharing_sidecars_cached``
        pick up the patch (the cached variant calls ``self._discover_sharing_sidecars()``
        rather than going through the handler).
        """
        return self._sharing_handler()._discover_sharing_sidecars()

    # ------------------------------------------------------------------
    # Cache operations (implemented directly on self to honour monkeypatches
    # of self._discover_sharing_sidecars and direct cache attribute access)
    # ------------------------------------------------------------------

    def _discover_sharing_sidecars_cached(self) -> list[LiveRecord]:
        cache = getattr(self, "_sharing_sidecars_cache", None)
        if cache is None:
            cache = list(self._discover_sharing_sidecars())
            self._sharing_sidecars_cache = cache
        return cache

    def _sharing_explicit_manifest(self) -> str | None:
        for candidate in (
            getattr(self, "_sharing_journal_manifest_name", None),
            getattr(self, "_journal_manifest_name", None),
            getattr(self, "_manifest_name", None),
        ):
            if isinstance(candidate, str) and candidate.strip():
                return candidate.strip()
        source = getattr(self, "_manifest_source", None)
        if isinstance(source, Mapping):
            meta = source.get("metadata")
            meta_name = meta.get("name") if isinstance(meta, Mapping) else None
            for candidate in (meta_name, source.get("name"), source.get("project")):
                if isinstance(candidate, str) and candidate.strip():
                    return candidate.strip()
        return None

    def _sharing_expected_manifest(self) -> str:
        return self._sharing_explicit_manifest() or "vault-sharing"

    def _sharing_sidecar_matches_scope(
        self,
        sidecar: LiveRecord,
        uid_ref: str,
        resource_type: str,
        *,
        manifest_override: str | None = None,
    ) -> bool:
        marker = sidecar.marker or {}
        if marker.get("uid_ref") != uid_ref or marker.get("resource_type") != resource_type:
            return False
        session = getattr(self, "_apply_run_session", None)
        explicit_manifest = manifest_override or self._sharing_explicit_manifest()
        expected_manifest = explicit_manifest or "vault-sharing"
        expected_folder = getattr(self, "_folder_uid", None)
        if session is not None:
            if (
                not is_accepted_manager(marker.get("manager"))
                or marker.get("version") != MARKER_VERSION
            ):
                return False
            if expected_manifest and marker.get("manifest") != expected_manifest:
                return False
            if expected_folder and sidecar.folder_uid != expected_folder:
                return False
            return True
        if "manager" in marker and not is_accepted_manager(marker.get("manager")):
            return False
        if "version" in marker and marker.get("version") != MARKER_VERSION:
            return False
        if "manifest" in marker or (explicit_manifest and "manager" in marker):
            if marker.get("manifest") != expected_manifest:
                return False
        if (
            expected_folder
            and sidecar.folder_uid is not None
            and sidecar.folder_uid != expected_folder
        ):
            return False
        return True

    def _sharing_upsert_sidecar(
        self,
        *,
        payload: dict[str, Any],
        marker: dict[str, Any],
        title: str,
    ) -> str:
        marker_manifest = marker.get("manifest")
        had_active = hasattr(self, "_sharing_journal_manifest_name")
        prev_active = getattr(self, "_sharing_journal_manifest_name", None)
        try:
            if isinstance(marker_manifest, str) and marker_manifest.strip():
                setattr(self, "_sharing_journal_manifest_name", marker_manifest.strip())
            self._sharing_delete_sidecar(
                str(marker.get("uid_ref") or ""),
                str(marker.get("resource_type") or ""),
            )
        finally:
            if had_active:
                setattr(self, "_sharing_journal_manifest_name", prev_active)
            elif hasattr(self, "_sharing_journal_manifest_name"):
                delattr(self, "_sharing_journal_manifest_name")
        payload_for_record = dict(payload)
        payload_for_record.pop("marker", None)
        payload_for_record.pop("_sidecar_uid", None)
        sidecar_title = _sharing_sidecar_title(marker, title)
        payload_json = json.dumps(payload_for_record, separators=(",", ":"), sort_keys=True)
        sidecar_uid = self._vault_add_login_record(
            {
                "type": "login",
                "title": sidecar_title,
                "fields": [
                    {
                        "type": "login",
                        "label": "Login",
                        "value": ["keeper-manifest-sharing-marker"],
                    }
                ],
                "custom": [
                    {
                        "type": "text",
                        "label": _SHARING_PAYLOAD_FIELD_LABEL,
                        "value": [payload_json],
                    }
                ],
            }
        )
        self._write_marker(sidecar_uid, marker)
        cache = getattr(self, "_sharing_sidecars_cache", None)
        if cache is not None:
            from keeper_manifest.core.interfaces import LiveRecord as _LR  # noqa: PLC0415

            new_sidecar = _LR(
                keeper_uid=str(payload_for_record.get("keeper_uid") or sidecar_uid),
                title=sidecar_title,
                resource_type=str(marker.get("resource_type")),
                folder_uid=self._folder_uid,
                payload={**payload_for_record, "_sidecar_uid": sidecar_uid},
                marker=marker,
            )
            cache.append(new_sidecar)
        return sidecar_uid

    def _sharing_delete_sidecar(self, uid_ref: str | None, resource_type: str | None) -> None:
        if not uid_ref or not resource_type:
            return
        sidecars = self._discover_sharing_sidecars_cached()
        prior = getattr(self, "_sharing_journal_prior", None) or getattr(
            self, "_journal_prior", None
        )
        if isinstance(prior, LiveRecord) and self._sharing_sidecar_matches_scope(
            prior, uid_ref, resource_type
        ):
            prior_sidecar_uid = str((prior.payload or {}).get("_sidecar_uid") or "")
            if prior_sidecar_uid:
                handler = self._sharing_handler()
                handler._verify_sidecar_record_owned(
                    prior_sidecar_uid,
                    uid_ref=uid_ref,
                    resource_type=resource_type,
                )
                self._run_cmd(handler._rm_force_sidecar_argv(prior_sidecar_uid))
                for cached_row in list(sidecars):
                    if (
                        str((cached_row.payload or {}).get("_sidecar_uid") or "")
                        == prior_sidecar_uid
                    ):
                        sidecars.remove(cached_row)
                return
        matches = [
            sidecar
            for sidecar in list(sidecars)
            if self._sharing_sidecar_matches_scope(sidecar, uid_ref, resource_type)
        ]
        if not matches:
            return
        if len(matches) > 1:
            raise CapabilityError(reason="ambiguous sharing folder reference", uid_ref=uid_ref)
        target_sidecar = matches[0]
        sidecar_uid = str(target_sidecar.payload.get("_sidecar_uid") or "")
        if sidecar_uid:
            handler = self._sharing_handler()
            handler._verify_sidecar_record_owned(
                sidecar_uid,
                uid_ref=uid_ref,
                resource_type=resource_type,
            )
            self._run_cmd(handler._rm_force_sidecar_argv(sidecar_uid))
            if target_sidecar in sidecars:
                sidecars.remove(target_sidecar)

    def _sharing_sidecar_for(
        self,
        uid_ref: str | None,
        resource_type: str | None,
    ) -> LiveRecord | None:
        if not uid_ref or not resource_type:
            return None
        matches = [
            sidecar
            for sidecar in self._discover_sharing_sidecars_cached()
            if self._sharing_sidecar_matches_scope(sidecar, uid_ref, resource_type)
        ]
        if len(matches) > 1:
            raise CapabilityError(reason="ambiguous sharing folder reference", uid_ref=uid_ref)
        return matches[0] if matches else None

    # ------------------------------------------------------------------
    # Commander share/revoke primitives (delegated to handler)
    # ------------------------------------------------------------------

    def _share_record_to_user(
        self,
        *,
        record_uid: str,
        user_email: str,
        can_edit: bool,
        can_share: bool,
        contacts_only: bool = False,
        recursive: bool = False,
        expiration_iso: str | None = None,
    ) -> None:
        return self._sharing_handler()._share_record_to_user(
            record_uid=record_uid,
            user_email=user_email,
            can_edit=can_edit,
            can_share=can_share,
            contacts_only=contacts_only,
            recursive=recursive,
            expiration_iso=expiration_iso,
        )

    def _revoke_record_share_from_user(self, *, record_uid: str, user_email: str) -> None:
        return self._sharing_handler()._revoke_record_share_from_user(
            record_uid=record_uid, user_email=user_email
        )

    def _share_folder_to_grantee(
        self,
        *,
        shared_folder_uid: str,
        grantee_kind: Literal["user", "team", "default"],
        identifier: str | None = None,
        manage_records: bool,
        manage_users: bool,
        expiration_iso: str | None = None,
    ) -> None:
        return self._sharing_handler()._share_folder_to_grantee(
            shared_folder_uid=shared_folder_uid,
            grantee_kind=grantee_kind,
            identifier=identifier,
            manage_records=manage_records,
            manage_users=manage_users,
            expiration_iso=expiration_iso,
        )

    def _revoke_folder_grantee(
        self,
        *,
        shared_folder_uid: str,
        grantee_kind: Literal["user", "team", "default"],
        identifier: str | None = None,
    ) -> None:
        return self._sharing_handler()._revoke_folder_grantee(
            shared_folder_uid=shared_folder_uid,
            grantee_kind=grantee_kind,
            identifier=identifier,
        )

    def _share_folder_to_ksm_app(self, *, folder_uid: str, app_uid: str) -> None:
        return self._sharing_handler()._share_folder_to_ksm_app(
            folder_uid=folder_uid, app_uid=app_uid
        )

    def _discover_shared_folder_acl(self, *, shared_folder_uid: str) -> dict[str, Any]:
        return self._sharing_handler()._discover_shared_folder_acl(
            shared_folder_uid=shared_folder_uid
        )

    def _share_record_to_shared_folder(
        self,
        *,
        shared_folder_uid: str,
        record_uid: str,
        can_edit: bool,
        can_share: bool,
        expiration_iso: str | None = None,
    ) -> None:
        return self._sharing_handler()._share_record_to_shared_folder(
            shared_folder_uid=shared_folder_uid,
            record_uid=record_uid,
            can_edit=can_edit,
            can_share=can_share,
            expiration_iso=expiration_iso,
        )

    def _set_shared_folder_default_record_share(
        self,
        *,
        shared_folder_uid: str,
        can_edit: bool,
        can_share: bool,
    ) -> None:
        return self._sharing_handler()._set_shared_folder_default_record_share(
            shared_folder_uid=shared_folder_uid,
            can_edit=can_edit,
            can_share=can_share,
        )

    def _sharing_apply_share_folder_acl(self, payload: dict[str, Any], *, change: Change) -> None:
        with self._sharing_change_manifest_scope(change):
            return self._sharing_handler()._sharing_apply_share_folder_acl(payload, change=change)

    def _sharing_resolve_ref(self, ref: str, *, expected_resource_type: str) -> str:
        return self._sharing_handler()._sharing_resolve_ref(
            ref, expected_resource_type=expected_resource_type
        )

    def _sharing_resolve_record_ref(self, ref: str) -> str:
        return self._sharing_handler()._sharing_resolve_record_ref(ref)

    # ------------------------------------------------------------------
    # Pure static/class helpers re-exported from handler module
    # (tests call these directly on the provider instance/class)
    # ------------------------------------------------------------------

    @staticmethod
    def _sharing_delete_order(changes: list[Change]) -> list[Change]:
        return _sharing_delete_order(changes)

    @staticmethod
    def _require_payload_str(payload: Mapping[str, Any], key: str, change: Change) -> str:
        return _require_payload_str(payload, key, change)

    @staticmethod
    def _payload_bool(payload: Mapping[str, Any], key: str, default: bool) -> bool:
        return _payload_bool(payload, key, default)

    @staticmethod
    def _sharing_grantee(
        payload: Mapping[str, Any],
    ) -> tuple[Literal["user", "team"], str]:
        return _sharing_grantee(payload)

    @staticmethod
    def _sharing_uid_ref_from_ref(ref: str) -> str:
        return _sharing_uid_ref_from_ref(ref)

    @staticmethod
    def _sharing_sidecar_title(marker: Mapping[str, Any], fallback: str) -> str:
        return _sharing_sidecar_title(marker, fallback)

    @staticmethod
    def _share_folder_grantee_arg(
        *,
        grantee_kind: Literal["user", "team", "default"],
        identifier: str | None,
    ) -> str:
        return _share_folder_grantee_arg(grantee_kind=grantee_kind, identifier=identifier)

    @staticmethod
    def _sharing_missing_folder_error(exc: Any) -> bool:
        return _sharing_missing_folder_error(exc)


__all__ = [
    "SharingHandler",
    "_SharingMixin",
    "_payload_bool",
    "_require_payload_str",
    "_share_folder_grantee_arg",
    "_sharing_delete_order",
    "_sharing_grantee",
    "_sharing_missing_folder_error",
    "_sharing_sidecar_title",
    "_sharing_uid_ref_from_ref",
]
