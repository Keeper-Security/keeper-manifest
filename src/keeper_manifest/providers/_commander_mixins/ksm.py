"""Mixin wrapper - ksm resource family of CommanderCliProvider.

Private implementation module. Not a public API. The implementation lives in
:mod:`keeper_manifest.providers._commander_handlers.ksm`; this module keeps
the historical ``_KsmMixin`` surface (and module-level helper names) intact
for ``CommanderCliProvider`` MRO dispatch, cross-mixin callers, and tests.
"""

from __future__ import annotations

import contextlib
import io
import logging
import shlex
import time
from typing import TYPE_CHECKING, Any

from keeper_manifest.core.diff import ChangeKind
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.interfaces import ApplyOutcome
from keeper_manifest.core.planner import Plan
from keeper_manifest.core.redact import redact
from keeper_manifest.providers._commander.provider_routes import bind_provider_overrides
from keeper_manifest.providers._commander_facade import import_commander_module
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
    from keeper_manifest.core.domains.ksm.models_ksm import KsmManifestV1


def utc_timestamp() -> str:
    """Proxy - delegates to commander_cli so tests can monkeypatch there."""
    import keeper_manifest.providers.commander_cli as _cli_m  # noqa: PLC0415

    return _cli_m.utc_timestamp()  # type: ignore[no-any-return]


def _supports_secrets_manager_token_add() -> bool:
    """Proxy - delegates to commander_cli so tests can monkeypatch there."""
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
    """Compatibility surface - ksm resource family (delegates to KsmHandler)."""

    if TYPE_CHECKING:
        # Instance attrs
        _ksm_app_rows_cache: list[dict[str, str]] | None
        _manifest_source: dict[str, Any]

        # Cross-mixin methods (transport)
        def _get_keeper_params(self) -> Any: ...
        def _run_cmd(self, args: list[str]) -> str: ...
        def _run_record_get_in_process(self, args: list[str]) -> str: ...
        def _run_ls_in_process(self, args: list[str]) -> str: ...
        def _with_keeper_session_refresh(self, fn: Any, *a: Any, **kw: Any) -> Any: ...
        # Cross-mixin methods (vault)
        def _vault_record_ref_for_uid(self, uid: str) -> Any: ...
        def _write_marker(self, *a: Any, **kw: Any) -> Any: ...
        # Cross-mixin methods (sharing) - used to resolve record uid_refs
        def _sharing_resolve_record_ref(self, ref: str) -> str: ...
        # Cross-mixin methods (msp) - used when target_mc is set
        def _with_mc_context(self, mc: str | int, fn: Any) -> Any: ...

    def _ksm_handler(self) -> KsmHandler:
        # All dependencies are wrapped in lambdas so attribute lookup happens
        # at call time on the provider instance. This keeps instance/class
        # monkeypatching (e.g. ``provider._ksm_app_rows = ...``) and partial
        # test stand-ins (providers lacking some cross-mixin attrs) working
        # exactly as they did when this code lived on the mixin.
        handler = bind_provider_overrides(
            KsmHandler(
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
                supports_secrets_manager_token_add=lambda: (
                    bool(getattr(self, "_ksm_native_mc_active", False))
                    or _supports_secrets_manager_token_add()
                ),
                utc_timestamp=lambda: utc_timestamp(),
            ),
            self,
            _KsmMixin,
        )
        handler._in_mc_scope = bool(getattr(self, "_ksm_native_mc_active", False))
        handler._active_mc_id = getattr(self, "_ksm_native_mc_id", None)
        return handler

    # -- discover ----------------------------------------------------------

    def _ksm_parent_params_snapshot(self) -> Any:
        parent = getattr(self, "_keeper_params", None) or getattr(
            self, "_last_in_process_params", None
        )
        if parent is not None:
            return parent
        try:
            msp_mod = import_commander_module("keepercommander.commands.msp")
            return getattr(msp_mod, "msp_params", None)
        except (ImportError, AttributeError):
            return None

    def discover_ksm_state(self) -> dict[str, list[dict[str, Any]]]:
        from keeper_manifest.providers._commander_handlers.ksm import (
            assert_isolated_mc_ksm_session,
        )

        source = getattr(self, "_manifest_source", {}) or {}
        target = (
            source.get("target_mc")
            if isinstance(source, dict)
            else getattr(source, "target_mc", None)
        )
        if target is not None:

            def _scoped_discover(params: Any) -> dict[str, list[dict[str, Any]]]:
                assert_isolated_mc_ksm_session(target, self._ksm_parent_params_snapshot(), params)
                return self._ksm_call_in_target_session(
                    params,
                    lambda: self._ksm_handler().discover_ksm_state(),
                    target_mc=target,
                )

            return self._with_mc_context(target, _scoped_discover)
        return self._ksm_handler().discover_ksm_state()

    def _ksm_call_in_target_session(
        self, params: Any, callback: Any, *, target_mc: str | int | None = None
    ) -> Any:
        command_class = getattr(
            import_commander_module("keepercommander.commands.ksm"), "KSMCommand", None
        )
        if command_class is None or not callable(getattr(command_class, "execute_args", None)):
            raise CapabilityError(
                reason="target_mc KSM native command transport is unavailable",
                next_action="use a Commander release with params-bound KSMCommand.execute_args",
            )
        missing = object()
        keys = (
            "_get_keeper_params",
            "_keeper_params",
            "_last_in_process_params",
            "_vault_synced",
            "_ksm_app_rows_cache",
            "_run_cmd",
            "_ksm_native_mc_active",
            "_ksm_native_mc_id",
        )
        mc_id = str(target_mc).strip() if target_mc is not None and str(target_mc).strip() else None
        previous = {key: self.__dict__.get(key, missing) for key in keys}
        self.__dict__["_ksm_native_mc_active"] = True
        self.__dict__["_ksm_native_mc_id"] = mc_id
        self.__dict__["_get_keeper_params"] = lambda: params
        self.__dict__["_keeper_params"] = params
        self.__dict__["_last_in_process_params"] = params
        self.__dict__["_vault_synced"] = False
        self.__dict__["_ksm_app_rows_cache"] = None
        self.__dict__["_run_cmd"] = lambda args: self._run_ksm_mc_command(args, params)
        try:
            return callback()
        finally:
            for key, value in previous.items():
                if value is missing:
                    self.__dict__.pop(key, None)
                else:
                    self.__dict__[key] = value

    def _run_ksm_mc_command(self, args: list[str], params: Any) -> str:
        if not args or args[0] not in {"secrets-manager", "ksm"}:
            # Marker reads and shares use the same params-bound Vault transport.
            if args and args[0] == "get":
                return self._run_record_get_in_process(args)
            if args and args[0] == "ls":
                return self._run_ls_in_process(args)
            native_vault = getattr(self, "_run_vault_command_in_process", None)
            if (
                native_vault is None
                or not args
                or args[0]
                not in {
                    "get",
                    "ls",
                    "rm",
                    "share-record",
                    "share-folder",
                    "record-update",
                    "record-add",
                }
            ):
                raise CapabilityError(
                    reason="unsupported target_mc KSM transport command",
                    next_action="use a params-bound native command",
                )
            return native_vault(args)
        command_class = getattr(
            import_commander_module("keepercommander.commands.ksm"), "KSMCommand"
        )
        output, errors = io.StringIO(), io.StringIO()
        root = logging.getLogger()
        previous_handlers = root.handlers[:]
        log_output = io.StringIO()
        error_records: list[logging.LogRecord] = []
        handler = logging.StreamHandler(log_output)

        def capture_error(record: logging.LogRecord) -> bool:
            if record.levelno >= logging.ERROR:
                error_records.append(record)
            return True

        handler.addFilter(capture_error)
        root.handlers = [handler]
        try:
            with contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors):
                native_args = list(args[1:])
                token_create = args[1:3] == ["token", "add"]
                if token_create:
                    native_args.append("--return-tokens")
                result = command_class().execute_args(params, shlex.join(native_args))
                if token_create and not result:
                    raise CapabilityError(
                        reason="target_mc native token create returned no issuance proof",
                        next_action="inspect target client state before retrying",
                    )
            text = output.getvalue()
            if isinstance(result, str):
                text += result
            elif result is not None:
                import json

                text += json.dumps(result)
            diagnostic = errors.getvalue() + log_output.getvalue()
            if (
                error_records
                or errors.getvalue().strip()
                or "Unknown combination of KSM commands." in text
            ):
                raise CapabilityError(
                    reason="target_mc native KSM command did not apply",
                    context={"stdout": redact(text)[-400:], "stderr": redact(diagnostic)[-400:]},
                )
            return text
        except CapabilityError:
            raise
        except Exception as exc:
            raise CapabilityError(
                reason="target_mc native KSM command failed",
                context={
                    "stdout": redact(output.getvalue())[-400:],
                    "stderr": redact(str(exc) + errors.getvalue() + log_output.getvalue())[-400:],
                },
                next_action="verify target tenant permissions before retrying",
            ) from None
        finally:
            root.handlers = previous_handlers

    # -- apply -------------------------------------------------------------

    def apply_ksm_plan(
        self,
        plan: Plan,
        *,
        dry_run: bool = False,
        manifest: KsmManifestV1 | None = None,
    ) -> list[ApplyOutcome]:
        if any(
            change.resource_type == "ksm_client" and change.kind is ChangeKind.UPDATE
            for change in plan.changes
        ):
            raise CapabilityError(
                reason="KSM client update/edit is unsupported by the pinned native Commander command",
                next_action="create a replacement client explicitly; use supported keeper-ksm.v1 lifecycle operations",
            )
        target_mc = getattr(manifest, "target_mc", None)
        if manifest is not None and target_mc is not None and not dry_run:
            from keeper_manifest.providers._commander_handlers.ksm import (
                assert_isolated_mc_ksm_session,
            )

            def _scoped_apply(params: Any) -> list[ApplyOutcome]:
                assert_isolated_mc_ksm_session(
                    target_mc, self._ksm_parent_params_snapshot(), params
                )
                return self._ksm_call_in_target_session(
                    params,
                    lambda: self._ksm_handler().apply_ksm_plan(
                        plan, dry_run=False, manifest=manifest
                    ),
                    target_mc=target_mc,
                )

            return self._with_mc_context(target_mc, _scoped_apply)

        return self._ksm_handler().apply_ksm_plan(plan, dry_run=dry_run, manifest=manifest)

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
    "_KSM_APP_LIST_AUTH_TOKENS",
    "_KSM_DISCOVER_BLOCKS",
    "_OTAT_INTER_REQUEST_SEC",
    "_OTAT_URL_RE",
    "KsmHandler",
    "_KsmMixin",
    "_ensure_keepercommander_version_for_apply",
    "_extract_otat_url",
    "_ksm_app_list_error_is_empty_inventory",
    "_supports_secrets_manager_token_add",
    "_throttle_otat_request_rate",
    "utc_timestamp",
]
