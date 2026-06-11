"""Mixin wrapper — ksm resource family of CommanderCliProvider.

Private implementation module. Not a public API. The implementation lives in
:mod:`keeper_manifest.providers._commander_handlers.ksm`; this module keeps
the historical ``_KsmMixin`` surface (and module-level helper names) intact
for ``CommanderCliProvider`` MRO dispatch, cross-mixin callers, and tests.
"""

from __future__ import annotations

import time
from typing import TYPE_CHECKING, Any

from keeper_manifest.core.interfaces import ApplyOutcome
from keeper_manifest.core.planner import Plan
from keeper_manifest.providers._commander_handlers.ksm import (
    _KSM_APP_LIST_AUTH_TOKENS,
    _KSM_DISCOVER_BLOCKS,
    _OTAT_URL_RE,
    KsmHandler,
    _extract_otat_url,
    _ksm_app_list_error_is_empty_inventory,
)
from keeper_manifest.providers._commander_mixins._shared import (
    _ensure_keepercommander_version_for_apply,
)

if TYPE_CHECKING:
    from keeper_manifest.core.diff import Change
    from keeper_manifest.core.models_ksm import KsmManifestV1


def utc_timestamp() -> str:
    """Proxy — delegates to commander_cli so tests can monkeypatch there."""
    import keeper_manifest.providers.commander_cli as _cli_m  # noqa: PLC0415

    return _cli_m.utc_timestamp()  # type: ignore[no-any-return]


def _supports_secrets_manager_token_add() -> bool:
    """Proxy — delegates to commander_cli so tests can monkeypatch there."""
    import keeper_manifest.providers.commander_cli as _cli_m  # noqa: PLC0415

    return _cli_m._supports_secrets_manager_token_add()  # type: ignore[no-any-return]


# Minimum interval between live `secrets-manager token add` calls to avoid
# parallel OTAT rate-limit errors. Applied unconditionally; 8 s is conservative
# but safe for single-persona and multi-persona unfurl scenarios.
_OTAT_INTER_REQUEST_SEC = 8.0
_last_otat_request_start_monotonic: float | None = None


def _throttle_otat_request_rate() -> None:
    """Sleep if the previous OTAT request started less than 8s ago."""
    global _last_otat_request_start_monotonic
    now = time.monotonic()
    if _last_otat_request_start_monotonic is not None:
        wait = _OTAT_INTER_REQUEST_SEC - (now - _last_otat_request_start_monotonic)
        if wait > 0:
            time.sleep(wait)
    _last_otat_request_start_monotonic = time.monotonic()


class _KsmMixin:
    """Compatibility surface — ksm resource family (delegates to KsmHandler)."""

    if TYPE_CHECKING:
        # Instance attrs
        _ksm_app_rows_cache: list[dict[str, str]] | None
        _manifest_source: dict[str, Any]

        # Cross-mixin methods (transport)
        def _get_keeper_params(self) -> Any: ...
        def _run_cmd(self, args: list[str]) -> str: ...
        def _with_keeper_session_refresh(self, fn: Any, *a: Any, **kw: Any) -> Any: ...
        # Cross-mixin methods (vault)
        def _vault_record_ref_for_uid(self, uid: str) -> Any: ...
        def _write_marker(self, *a: Any, **kw: Any) -> Any: ...
        # Cross-mixin methods (sharing) — used to resolve record uid_refs
        def _sharing_resolve_record_ref(self, ref: str) -> str: ...
        # Cross-mixin methods (msp) — used when target_mc is set
        def _with_mc_context(self, mc: str | int, fn: Any) -> Any: ...

    def _ksm_handler(self) -> KsmHandler:
        # All dependencies are wrapped in lambdas so attribute lookup happens
        # at call time on the provider instance. This keeps instance/class
        # monkeypatching (e.g. ``provider._ksm_app_rows = ...``) and partial
        # test stand-ins (providers lacking some cross-mixin attrs) working
        # exactly as they did when this code lived on the mixin.
        return KsmHandler(
            run_cmd=lambda args: self._run_cmd(args),
            get_keeper_params=lambda: self._get_keeper_params(),
            with_keeper_session_refresh=lambda fn: self._with_keeper_session_refresh(fn),
            with_mc_context=lambda mc, fn: self._with_mc_context(mc, fn),
            vault_record_ref_for_uid=lambda uid: self._vault_record_ref_for_uid(uid),
            write_marker=lambda uid, marker: self._write_marker(uid, marker),
            sharing_resolve_record_ref=lambda ref: self._sharing_resolve_record_ref(ref),
            get_manifest_source=lambda: getattr(self, "_manifest_source", None),
            get_manifest_name=lambda: getattr(self, "_manifest_name", None),
            get_app_rows_cache=lambda: self._ksm_app_rows_cache,
            set_app_rows_cache=lambda rows: setattr(self, "_ksm_app_rows_cache", rows),
            has_app_rows_cache=lambda: hasattr(self, "_ksm_app_rows_cache"),
            app_rows=lambda: self._ksm_app_rows(),
            app_share_rows=lambda app_uid, app_uid_ref: self._ksm_app_share_rows(
                app_uid, app_uid_ref=app_uid_ref
            ),
            ensure_keepercommander_version_for_apply=(
                lambda: _ensure_keepercommander_version_for_apply()
            ),
            throttle_otat_request_rate=lambda: _throttle_otat_request_rate(),
            supports_secrets_manager_token_add=lambda: _supports_secrets_manager_token_add(),
            utc_timestamp=lambda: utc_timestamp(),
        )

    # -- discover ----------------------------------------------------------

    def discover_ksm_state(self) -> dict[str, list[dict[str, Any]]]:
        return self._ksm_handler().discover_ksm_state()

    # -- apply -------------------------------------------------------------

    def apply_ksm_plan(
        self,
        plan: Plan,
        *,
        dry_run: bool = False,
        manifest: KsmManifestV1 | None = None,
    ) -> list[ApplyOutcome]:
        return self._ksm_handler().apply_ksm_plan(plan, dry_run=dry_run, manifest=manifest)

    def adopt_managed_companies(
        self,
        plan: Plan,
        *,
        dry_run: bool = False,
    ) -> list[ApplyOutcome]:
        return self._ksm_handler().adopt_managed_companies(plan, dry_run=dry_run)

    def _apply_ksm_token_add(
        self,
        change: Change,
        plan: Plan,
        *,
        dry_run: bool,
        app_uid_by_uid_ref: dict[str, str] | None = None,
    ) -> ApplyOutcome:
        return self._ksm_handler().apply_ksm_token_add(
            change,
            plan,
            dry_run=dry_run,
            app_uid_by_uid_ref=app_uid_by_uid_ref,
        )

    def _create_ksm_app(self, app_name: str) -> str:
        return self._ksm_handler().create_ksm_app(app_name)

    def _apply_ksm_app_owner_share(
        self,
        app_uid: str,
        owner_email: str,
        *,
        dry_run: bool = False,
    ) -> ApplyOutcome:
        return self._ksm_handler().apply_ksm_app_owner_share(
            app_uid,
            owner_email,
            dry_run=dry_run,
        )

    # -- KSM app / client / share verbs -------------------------------------

    def _ksm_app_rows(self) -> list[dict[str, str]]:
        return self._ksm_handler().ksm_app_rows()

    def ksm_app_remove(
        self,
        app_name_or_uid: str,
        *,
        purge: bool = False,
        force: bool = False,
    ) -> None:
        self._ksm_handler().ksm_app_remove(app_name_or_uid, purge=purge, force=force)

    def ksm_app_share_update(
        self,
        app_uid: str,
        secret_uids: list[str],
        editable: bool,
    ) -> None:
        self._ksm_handler().ksm_app_share_update(app_uid, secret_uids, editable)

    def ksm_app_share_remove(
        self,
        app_uid: str,
        secret_uids: list[str],
    ) -> None:
        self._ksm_handler().ksm_app_share_remove(app_uid, secret_uids)

    def ksm_app_share_add(
        self,
        app_uid: str,
        secret_uids: list[str],
        editable: bool,
    ) -> None:
        self._ksm_handler().ksm_app_share_add(app_uid, secret_uids, editable)

    def _ksm_client_edit_argv(
        self,
        change: Change,
        app_uid: str,
        client_identifier: str,
    ) -> list[str]:
        return self._ksm_handler().ksm_client_edit_argv(change, app_uid, client_identifier)

    def ksm_client_edit(self, argv: list[str]) -> None:
        self._ksm_handler().ksm_client_edit(argv)

    def ksm_client_add(
        self,
        app_uid: str,
        *,
        count: int,
        unlock_ip: bool,
        first_access_expire_on: int,
        access_expire_in_min: int | None,
        client_name: str | None,
        config_init: str | None,
        client_type: int,
    ) -> Any:
        return self._ksm_handler().ksm_client_add(
            app_uid,
            count=count,
            unlock_ip=unlock_ip,
            first_access_expire_on=first_access_expire_on,
            access_expire_in_min=access_expire_in_min,
            client_name=client_name,
            config_init=config_init,
            client_type=client_type,
        )

    def ksm_client_remove(
        self,
        app_uid: str,
        client_identifiers: list[str],
        *,
        force: bool = True,
    ) -> None:
        self._ksm_handler().ksm_client_remove(app_uid, client_identifiers, force=force)

    # -- readback helpers used by other mixins (pam_core) -------------------

    def _ksm_app_marker(self, app_uid: str) -> dict[str, Any] | None:
        return self._ksm_handler().ksm_app_marker(app_uid)

    def _ksm_app_detail(self, app_uid: str) -> dict[str, Any]:
        return self._ksm_handler().ksm_app_detail(app_uid)

    def _ksm_app_share_rows(self, app_uid: str, *, app_uid_ref: str) -> list[dict[str, Any]]:
        return self._ksm_handler().ksm_app_share_rows(app_uid, app_uid_ref=app_uid_ref)

    def _gateway_bound_app_name(self, row: dict[str, str]) -> tuple[str | None, str | None]:
        return self._ksm_handler().gateway_bound_app_name(row)


__all__ = [
    "KsmHandler",
    "_KSM_APP_LIST_AUTH_TOKENS",
    "_KSM_DISCOVER_BLOCKS",
    "_KsmMixin",
    "_OTAT_INTER_REQUEST_SEC",
    "_OTAT_URL_RE",
    "_ensure_keepercommander_version_for_apply",
    "_extract_otat_url",
    "_ksm_app_list_error_is_empty_inventory",
    "_supports_secrets_manager_token_add",
    "_throttle_otat_request_rate",
    "utc_timestamp",
]
