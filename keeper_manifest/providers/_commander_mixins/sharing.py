"""Mixin wrapper — sharing resource family of _SharingMixin.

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
``self``).  The cache-touching methods — ``_discover_sharing_sidecars_cached``,
``_sharing_upsert_sidecar``, ``_sharing_delete_sidecar``, and
``_sharing_sidecar_for`` — all read/write ``self._sharing_sidecars_cache``
directly rather than going through a transient handler, so monkeypatches of
``self._discover_sharing_sidecars`` and cache-mutation tests remain effective.

Private implementation module. Not a public API.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from typing import TYPE_CHECKING, Any, Literal

from keeper_manifest.core.checkpoint import ApplyCheckpoint
from keeper_manifest.core.diff import Change
from keeper_manifest.core.interfaces import ApplyOutcome, LiveRecord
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
    """Method carrier — sharing resource family (delegates to SharingHandler)."""

    if TYPE_CHECKING:
        # Instance attrs
        _folder_uid: str | None
        _sharing_sidecars_cache: list[LiveRecord] | None

        # Cross-mixin methods (transport)
        def _run_cmd(self, args: list[str]) -> str: ...
        # Cross-mixin methods (vault)
        def _create_shared_folder(self, *a: Any, **kw: Any) -> Any: ...
        def _create_user_folder(self, *a: Any, **kw: Any) -> Any: ...
        def _delete_folder(self, *a: Any, **kw: Any) -> Any: ...
        def _discover_marker_records(self, *a: Any, **kw: Any) -> Any: ...
        def _ensure_operator_project_folder(self) -> str | None: ...
        def _vault_add_login_record(self, *a: Any, **kw: Any) -> Any: ...
        def _write_marker(self, *a: Any, **kw: Any) -> Any: ...

    # ------------------------------------------------------------------
    # Handler factory
    # ------------------------------------------------------------------

    def _sharing_handler(self) -> SharingHandler:
        """Build a SharingHandler bound to this provider.

        Every dependency is a lambda so attribute lookup happens at call
        time — class- or instance-level monkeypatches on the provider stay
        effective exactly as with the historical in-mixin implementation.
        """
        return SharingHandler(
            run_cmd=lambda args: self._run_cmd(args),
            get_folder_uid=lambda: self._folder_uid,
            ensure_operator_project_folder=lambda: self._ensure_operator_project_folder(),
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
            handler = self._sharing_handler()
            # Wire all cache-ops and resolution methods to self so internal calls
            # to these methods inside the handler hit the mixin-owned implementations.
            handler._sharing_sidecars_cache = getattr(self, "_sharing_sidecars_cache", None)
            handler._discover_sharing_sidecars_cached = (  # type: ignore[method-assign]
                lambda: self._discover_sharing_sidecars_cached()
            )
            handler._sharing_sidecar_for = (  # type: ignore[method-assign]
                lambda uid_ref, resource_type: self._sharing_sidecar_for(uid_ref, resource_type)
            )
            handler._sharing_upsert_sidecar = (  # type: ignore[method-assign]
                lambda *, payload, marker, title: self._sharing_upsert_sidecar(
                    payload=payload, marker=marker, title=title
                )
            )
            handler._sharing_delete_sidecar = (  # type: ignore[method-assign]
                lambda uid_ref, resource_type: self._sharing_delete_sidecar(uid_ref, resource_type)
            )
            handler._sharing_resolve_record_ref = lambda ref: self._sharing_resolve_record_ref(ref)  # type: ignore[method-assign]
            result = handler.apply_sharing_plan(plan, dry_run=dry_run, checkpoint=checkpoint)
        finally:
            self._sharing_sidecars_cache = None
        return result

    def _apply_sharing_plan_paced(
        self,
        plan: Plan,
        *,
        dry_run: bool = False,
        checkpoint: ApplyCheckpoint | None = None,
    ) -> list[ApplyOutcome]:
        handler = self._sharing_handler()
        return handler._apply_sharing_plan_paced(plan, dry_run=dry_run, checkpoint=checkpoint)

    def _sharing_apply_create_or_update(self, change: Change) -> str:
        handler = self._sharing_handler()
        # Wire the handler's cache-ops to self's cache so internal calls to
        # _sharing_sidecar_for / _sharing_upsert_sidecar / _sharing_delete_sidecar
        # within the handler hit the mixin-owned cache.
        handler._sharing_sidecars_cache = getattr(self, "_sharing_sidecars_cache", None)
        handler._discover_sharing_sidecars_cached = (  # type: ignore[method-assign]
            lambda: self._discover_sharing_sidecars_cached()
        )
        handler._sharing_sidecar_for = (  # type: ignore[method-assign]
            lambda uid_ref, resource_type: self._sharing_sidecar_for(uid_ref, resource_type)
        )
        handler._sharing_upsert_sidecar = (  # type: ignore[method-assign]
            lambda *, payload, marker, title: self._sharing_upsert_sidecar(
                payload=payload, marker=marker, title=title
            )
        )
        handler._sharing_delete_sidecar = (  # type: ignore[method-assign]
            lambda uid_ref, resource_type: self._sharing_delete_sidecar(uid_ref, resource_type)
        )
        handler._sharing_resolve_record_ref = (  # type: ignore[method-assign]
            lambda ref: self._sharing_resolve_record_ref(ref)
        )
        return handler._sharing_apply_create_or_update(change)

    def _sharing_apply_delete(self, change: Change) -> None:
        handler = self._sharing_handler()
        handler._discover_sharing_sidecars_cached = (  # type: ignore[method-assign]
            lambda: self._discover_sharing_sidecars_cached()
        )
        handler._sharing_sidecar_for = (  # type: ignore[method-assign]
            lambda uid_ref, resource_type: self._sharing_sidecar_for(uid_ref, resource_type)
        )
        handler._sharing_delete_sidecar = (  # type: ignore[method-assign]
            lambda uid_ref, resource_type: self._sharing_delete_sidecar(uid_ref, resource_type)
        )
        return handler._sharing_apply_delete(change)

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

    def _sharing_upsert_sidecar(
        self,
        *,
        payload: dict[str, Any],
        marker: dict[str, Any],
        title: str,
    ) -> str:
        self._sharing_delete_sidecar(
            str(marker.get("uid_ref") or ""),
            str(marker.get("resource_type") or ""),
        )
        payload_for_record = dict(payload)
        payload_for_record.pop("marker", None)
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
                keeper_uid=sidecar_uid,
                title=sidecar_title,
                resource_type=str(marker.get("resource_type")),
                folder_uid=self._folder_uid,
                payload={_SHARING_PAYLOAD_FIELD_LABEL: [payload_json]},
                marker=marker,
            )
            cache.append(new_sidecar)
        return sidecar_uid

    def _sharing_delete_sidecar(self, uid_ref: str | None, resource_type: str | None) -> None:
        if not uid_ref or not resource_type:
            return
        sidecars = self._discover_sharing_sidecars_cached()
        for sidecar in list(sidecars):
            marker = sidecar.marker or {}
            if marker.get("uid_ref") != uid_ref or marker.get("resource_type") != resource_type:
                continue
            sidecar_uid = str(sidecar.payload.get("_sidecar_uid") or "")
            if sidecar_uid:
                self._run_cmd(["rm", "--force", sidecar_uid])
                sidecars.remove(sidecar)
            return

    def _sharing_sidecar_for(
        self,
        uid_ref: str | None,
        resource_type: str | None,
    ) -> LiveRecord | None:
        if not uid_ref or not resource_type:
            return None
        for sidecar in self._discover_sharing_sidecars_cached():
            marker = sidecar.marker or {}
            if marker.get("uid_ref") == uid_ref and marker.get("resource_type") == resource_type:
                return sidecar
        return None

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
    ) -> None:
        return self._sharing_handler()._share_folder_to_grantee(
            shared_folder_uid=shared_folder_uid,
            grantee_kind=grantee_kind,
            identifier=identifier,
            manage_records=manage_records,
            manage_users=manage_users,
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
    ) -> None:
        return self._sharing_handler()._share_record_to_shared_folder(
            shared_folder_uid=shared_folder_uid,
            record_uid=record_uid,
            can_edit=can_edit,
            can_share=can_share,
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
        handler = self._sharing_handler()
        handler._sharing_sidecar_for = (  # type: ignore[method-assign]
            lambda uid_ref, resource_type: self._sharing_sidecar_for(uid_ref, resource_type)
        )
        handler._discover_sharing_sidecars_cached = (  # type: ignore[method-assign]
            lambda: self._discover_sharing_sidecars_cached()
        )
        return handler._sharing_apply_share_folder_acl(payload, change=change)

    def _sharing_resolve_ref(self, ref: str, *, expected_resource_type: str) -> str:
        handler = self._sharing_handler()
        handler._sharing_sidecar_for = (  # type: ignore[method-assign]
            lambda uid_ref, resource_type: self._sharing_sidecar_for(uid_ref, resource_type)
        )
        handler._discover_sharing_sidecars_cached = (  # type: ignore[method-assign]
            lambda: self._discover_sharing_sidecars_cached()
        )
        return handler._sharing_resolve_ref(ref, expected_resource_type=expected_resource_type)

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
    "_sharing_delete_order",
    "_require_payload_str",
    "_payload_bool",
    "_sharing_grantee",
    "_sharing_uid_ref_from_ref",
    "_sharing_sidecar_title",
    "_share_folder_grantee_arg",
    "_sharing_missing_folder_error",
]
