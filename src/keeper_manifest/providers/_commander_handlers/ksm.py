"""Handler for ``keeper-ksm.v1`` Commander integration.

Private implementation module. Not a public API.
"""

from __future__ import annotations

import hashlib
from collections.abc import Callable, Mapping
from typing import TYPE_CHECKING, Any

from keeper_manifest.core.diff import Change
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.interfaces import ApplyOutcome
from keeper_manifest.core.outcome_helpers import (
    outcome,
)
from keeper_manifest.core.planner import Plan
from keeper_manifest.providers._commander.ksm import (
    _ksm_app_record_uid,
    _ksm_change_name,
    _ksm_create_result_uid,
)
from keeper_manifest.providers._commander.msp import (
    _msp_plan_changes,
)
from keeper_manifest.providers._commander_cli_helpers import (
    _load_json,
)
from keeper_manifest.providers._commander_facade import (
    keeper_api_module,
    ksm_command_class,
)
from keeper_manifest.providers._commander_handlers._ksm_apply import (
    _KsmApplyMixin,
)
from keeper_manifest.providers._commander_handlers._ksm_discover import (
    _KsmDiscoverMixin,
)
from keeper_manifest.providers._commander_handlers._ksm_helpers import (
    _KSM_APP_LIST_AUTH_TOKENS,
    _KSM_DISCOVER_BLOCKS,
    _OTAT_URL_RE,
    _extract_otat_url,
    _ksm_allowed_ips_for_client,
    _ksm_app_list_error_is_empty_inventory,
    _ksm_build_client_edit_argv,
    _ksm_client_list_items,
    _ksm_client_merge_key,
    _ksm_detail_rows,
    _ksm_merge_client_rows,
    _ksm_secret_uid_from_share,
    _ksm_share_type_from_share,
    _ksm_string_list,
    _ksm_unlock_ip_for_client,
    assert_isolated_mc_ksm_session,
)
from keeper_manifest.providers.commander_cli import (
    _MSP_MARKER_UNSUPPORTED_REASON,
    _ref_leaf,
)

if TYPE_CHECKING:
    pass


def _ksm_command() -> Any:
    """Return Commander's ``KSMCommand`` class via the typed facade."""
    return ksm_command_class()


def _commander_api_or_none() -> Any:
    """Return ``keepercommander.api`` or ``None`` when unavailable."""
    try:
        return keeper_api_module()
    except CapabilityError:
        return None


RunCommander = Callable[[list[str]], str]
GetKeeperParams = Callable[[], Any]
SessionRefresh = Callable[[Callable[[], Any]], Any]
McContext = Callable[[Any, Callable[[Any], Any]], Any]
VaultRecordRef = Callable[[str], Any]
WriteMarker = Callable[[str, Any], Any]
ResolveRecordRef = Callable[[str], str]
GetManifestSource = Callable[[], Any]
GetManifestName = Callable[[], Any]
GetAppRowsCache = Callable[[], "list[dict[str, str]] | None"]
SetAppRowsCache = Callable[["list[dict[str, str]] | None"], None]
HasAppRowsCache = Callable[[], bool]
AppRows = Callable[[], "list[dict[str, str]]"]
AppShareRows = Callable[[str, str], "list[dict[str, Any]]"]
EnsureCommanderVersion = Callable[[], None]
ThrottleOtat = Callable[[], None]
SupportsTokenAdd = Callable[[], bool]
UtcTimestamp = Callable[[], str]


class KsmHandler(_KsmDiscoverMixin, _KsmApplyMixin):
    """Commander discover/apply for the ``keeper-ksm.v1`` resource family.

    All provider touchpoints (transport, vault markers, sharing resolution,
    MSP MC context, and the per-provider app-rows cache) are injected as
    callables so per-provider semantics - including monkeypatched test
    overrides on the provider - stay identical to the historical mixin.
    """

    def __init__(
        self,
        *,
        run_cmd: RunCommander,
        get_keeper_params: GetKeeperParams,
        with_keeper_session_refresh: SessionRefresh,
        with_mc_context: McContext,
        vault_record_ref_for_uid: VaultRecordRef,
        write_marker: WriteMarker,
        sharing_resolve_record_ref: ResolveRecordRef,
        get_manifest_source: GetManifestSource,
        get_manifest_name: GetManifestName,
        get_app_rows_cache: GetAppRowsCache,
        set_app_rows_cache: SetAppRowsCache,
        has_app_rows_cache: HasAppRowsCache,
        app_rows: AppRows,
        app_share_rows: AppShareRows,
        ensure_keepercommander_version_for_apply: EnsureCommanderVersion,
        throttle_otat_request_rate: ThrottleOtat,
        supports_secrets_manager_token_add: SupportsTokenAdd,
        utc_timestamp: UtcTimestamp,
    ) -> None:
        self._run_cmd = run_cmd
        self._get_keeper_params = get_keeper_params
        self._with_keeper_session_refresh = with_keeper_session_refresh
        self._with_mc_context = with_mc_context
        self._vault_record_ref_for_uid = vault_record_ref_for_uid
        self._write_marker = write_marker
        self._sharing_resolve_record_ref = sharing_resolve_record_ref
        self._get_manifest_source = get_manifest_source
        self._get_manifest_name = get_manifest_name
        self._get_app_rows_cache = get_app_rows_cache
        self._set_app_rows_cache = set_app_rows_cache
        self._has_app_rows_cache = has_app_rows_cache
        self._app_rows = app_rows
        self._app_share_rows = app_share_rows
        self._ensure_keepercommander_version_for_apply = ensure_keepercommander_version_for_apply
        self._throttle_otat_request_rate = throttle_otat_request_rate
        self._supports_secrets_manager_token_add = supports_secrets_manager_token_add
        self._utc_timestamp = utc_timestamp
        self._in_mc_scope: bool = False
        self._ksm_sidecar_markers_cache: dict[str, dict[str, Any]] | None = None

    def _resolve_target_mc(self, manifest: Any = None) -> str | int | None:
        src = manifest if manifest is not None else self._get_manifest_source()
        mc = src.get("target_mc") if isinstance(src, Mapping) else getattr(src, "target_mc", None)
        if mc is not None or manifest is None:
            return mc
        fallback = self._get_manifest_source()
        return (
            fallback.get("target_mc")
            if isinstance(fallback, Mapping)
            else getattr(fallback, "target_mc", None)
        )

    def _parent_params_or_none(self) -> Any:
        try:
            return self._get_keeper_params()
        except Exception:  # noqa: BLE001
            return None

    def _run_in_mc_if_needed(self, target_mc: str | int | None, fn: Callable[[], Any]) -> Any:
        if target_mc is None or self._in_mc_scope:
            return fn()
        parent_params = self._parent_params_or_none()

        def _scoped(mc_params: Any) -> Any:
            assert_isolated_mc_ksm_session(target_mc, parent_params, mc_params)
            prev_get, prev_in_mc, prev_cache = (
                self._get_keeper_params,
                self._in_mc_scope,
                self._ksm_sidecar_markers_cache,
            )
            self._get_keeper_params = lambda: mc_params
            self._in_mc_scope = True
            self._ksm_sidecar_markers_cache = None
            self._set_app_rows_cache(None)
            try:
                return fn()
            finally:
                self._get_keeper_params, self._in_mc_scope, self._ksm_sidecar_markers_cache = (
                    prev_get,
                    prev_in_mc,
                    prev_cache,
                )
                self._set_app_rows_cache(None)

        return self._with_mc_context(target_mc, _scoped)

    def _load_ksm_sidecar_markers(self) -> dict[str, dict[str, Any]]:
        if self._ksm_sidecar_markers_cache is None:
            from keeper_manifest.providers._commander_handlers._ksm_helpers import (
                _ksm_load_sidecar_markers,
            )

            try:
                params = self._get_keeper_params()
            except Exception:  # noqa: BLE001
                params = None
            self._ksm_sidecar_markers_cache = _ksm_load_sidecar_markers(
                params, self._get_manifest_name()
            )
        return self._ksm_sidecar_markers_cache

    def _persist_ksm_sidecar_marker(self, app_uid: str, marker: dict[str, Any] | None) -> bool:
        from keeper_manifest.providers._commander_handlers._ksm_helpers import (
            _ksm_save_sidecar_markers,
        )

        markers = dict(self._load_ksm_sidecar_markers())
        if marker is None:
            markers.pop(app_uid, None)
        else:
            markers[app_uid] = dict(marker)
        self._ksm_sidecar_markers_cache = markers
        try:
            params = self._get_keeper_params()
        except Exception:  # noqa: BLE001
            return False
        return _ksm_save_sidecar_markers(
            params, self._get_manifest_name(), markers, commander_api=_commander_api_or_none()
        )

    def adopt_managed_companies(
        self,
        plan: Plan,
        *,
        dry_run: bool = False,  # noqa: ARG002
    ) -> list[ApplyOutcome]:
        """Reject MSP marker adoption on Commander until a marker writer exists."""
        first = next(iter(_msp_plan_changes(plan)), None)
        raise CapabilityError.from_command(
            family="keeper-ksm.v1",
            reason=_MSP_MARKER_UNSUPPORTED_REASON,
            uid_ref=(first.uid_ref if first else None),
            resource_type=(first.resource_type if first else "managed_company"),
            next_action=(
                "use the mock provider for offline adoption tests; wait for a Commander "
                "managed-company metadata writer before live MSP marker import"
            ),
        )

    def apply_ksm_token_add(
        self,
        change: Change,
        plan: Plan,
        *,
        dry_run: bool,
        app_uid_by_uid_ref: dict[str, str] | None = None,
    ) -> ApplyOutcome:
        name = _ksm_change_name(change)
        app_uid_ref = str(change.after.get("app_uid_ref") or "")
        app_uid = _ref_leaf(app_uid_ref, "keeper-ksm:apps:")
        # Resolve in-plan: if the manifest's app was just created in this
        # same apply, swap the uid_ref leaf for the live UID so the
        # `secrets-manager token add` subprocess can find it via name lookup.
        if app_uid_by_uid_ref is not None:
            app_uid = app_uid_by_uid_ref.get(app_uid, app_uid)
        if not app_uid:
            raise CapabilityError.from_command(
                family="keeper-ksm.v1",
                command="secrets-manager token add",
                reason="KSM token create requires after.app_uid_ref",
                uid_ref=change.uid_ref or name,
                resource_type=change.resource_type,
                next_action="refresh plan from a keeper-ksm.v1 manifest with tokens[].app_uid_ref",
            )
        argv = ["secrets-manager", "token", "add", app_uid]
        if dry_run:
            return outcome(change, "create", {"dry_run": True, "command": argv})
        self._throttle_otat_request_rate()
        token_output = self._run_cmd(argv)
        # Y₁.4 gap-B: capture OTAT URL from verb output.
        # L063 redaction: NEVER log the raw URL - derive a stable uid from SHA-256
        # so the operator can match apply output to their vault/audit trail.
        # The URL itself is only stored inside the Commander session keychain or
        # returned from the token_output by the CLI; it is not replicated here.
        otat_url = _extract_otat_url(token_output)
        otat_present = bool(otat_url)
        stashed_uid = (
            "otat-" + hashlib.sha256(otat_url.encode()).hexdigest()[:16] if otat_url else ""
        )
        return outcome(
            change,
            "create",
            {
                "dry_run": False,
                "command": argv,
                "token_created": True,  # nosec B105
                "otat_present": otat_present,
                # stashed_uid is a SHA-256 prefix of the OTAT URL - traceability
                # without URL exposure. Operator can match via Commander KSM token list.
                "stashed_uid": stashed_uid,
            },
            keeper_uid=stashed_uid,
        )

    def create_ksm_app(self, app_name: str) -> str:
        """Create a KSM application in the current Commander session."""
        name = app_name.strip()
        if not name:
            raise CapabilityError.from_command(
                family="keeper-ksm.v1",
                reason="KSM application create requires a name",
                next_action="set a non-empty ksm_application_name",
            )
        duplicate = next(
            (
                row
                for row in self._app_rows()
                if str(row.get("app_title") or "").casefold() == name.casefold()
            ),
            None,
        )
        if duplicate is not None:
            return str(duplicate.get("app_uid") or "")

        try:
            ksm_command = _ksm_command()
        except CapabilityError as exc:
            raise CapabilityError.from_command(
                family="keeper-ksm.v1",
                command="KSMCommand",
                exc=exc,
                reason=f"Commander KSMCommand is unavailable: {exc}",
                next_action=(
                    "upgrade keepercommander to a version that provides "
                    "keepercommander.commands.ksm.KSMCommand"
                ),
            ) from exc

        if not hasattr(ksm_command, "add_new_v5_app"):
            raise CapabilityError.from_command(
                family="keeper-ksm.v1",
                command="KSMCommand.add_new_v5_app",
                reason="Commander KSMCommand has no add_new_v5_app(params, name) API",
                next_action="need KSMCommand.add_new_v5_app(params, name)",
            )

        commander_api = _commander_api_or_none()

        def create_with_params(params: Any) -> str:
            result = ksm_command.add_new_v5_app(params, name)
            if commander_api is not None and hasattr(commander_api, "sync_down"):
                commander_api.sync_down(params)
            uid = _ksm_create_result_uid(result)
            if not uid and hasattr(ksm_command, "get_app_record"):
                uid = _ksm_app_record_uid(ksm_command.get_app_record(params, name))
            if not uid:
                raise CapabilityError.from_command(
                    family="keeper-ksm.v1",
                    command="KSMCommand.add_new_v5_app",
                    reason=f"Commander KSMCommand created no resolvable app UID for {name!r}",
                    next_action="inspect Commander KSM app-create output and retry after cleanup",
                )
            return uid

        source = self._get_manifest_source()
        target_mc = source.get("target_mc") if isinstance(source, Mapping) else None
        try:
            if target_mc is not None:
                parent_params = self._parent_params_or_none()

                def _mc_create_with_guard(mc_params: Any) -> str:
                    assert_isolated_mc_ksm_session(target_mc, parent_params, mc_params)
                    return create_with_params(mc_params)

                app_uid = self._with_mc_context(target_mc, _mc_create_with_guard)
            else:
                app_uid = self._with_keeper_session_refresh(
                    lambda: create_with_params(self._get_keeper_params())
                )
        except CapabilityError:
            raise
        except Exception as exc:  # noqa: BLE001 - intentional broad catch: KSM share apply outcome boundary
            raise CapabilityError.from_command(
                family="keeper-ksm.v1",
                command="KSMCommand.add_new_v5_app",
                exc=exc,
                reason=f"KSM application create failed: {type(exc).__name__}: {exc}",
                next_action="verify Keeper Secrets Manager application create permissions",
            ) from exc

        if self._has_app_rows_cache():
            self._set_app_rows_cache(None)
        return app_uid

    def apply_ksm_app_owner_share(
        self,
        app_uid: str,
        owner_email: str,
        *,
        dry_run: bool = False,
    ) -> ApplyOutcome:
        """Share a newly-created KSM app with its declared owner (delegated access).

        Uses Commander share_app(params, app_name_or_uid, email, is_admin=False, unshare=False).
        This is a best-effort ownership proxy: Commander has no native owner= param on
        add_new_v5_app, so we share post-create. Gap-D partial-live wire (Y3.3 2026-05-14).
        """
        if dry_run:
            return ApplyOutcome(
                uid_ref=app_uid,
                keeper_uid="",
                action="noop",
                details={"message": "dry-run: owner share skipped"},
            )

        if "@" not in owner_email:
            return ApplyOutcome(
                uid_ref=app_uid,
                keeper_uid="",
                action="skipped",
                details={
                    "message": (
                        "owner_user_uid_ref is a uid_ref (not email); "
                        "cross-manifest resolution not yet implemented"
                    )
                },
            )

        try:
            ksm_command = _ksm_command()
        except CapabilityError:
            return ApplyOutcome(
                uid_ref=app_uid,
                keeper_uid="",
                action="skipped",
                details={"message": "Commander has no share_app; ownership wire pending"},
            )

        if not hasattr(ksm_command, "share_app"):
            return ApplyOutcome(
                uid_ref=app_uid,
                keeper_uid="",
                action="skipped",
                details={"message": "Commander has no share_app; ownership wire pending"},
            )

        def _run_share() -> None:
            params = self._get_keeper_params()
            ksm_command.share_app(params, app_uid, owner_email, is_admin=False, unshare=False)

        try:
            self._with_keeper_session_refresh(_run_share)
        except Exception as exc:  # noqa: BLE001 - intentional broad catch: KSM share apply outcome boundary
            return ApplyOutcome(
                uid_ref=app_uid,
                keeper_uid="",
                action="skipped",
                details={"message": f"share_app failed (best-effort): {exc}"},
            )

        return ApplyOutcome(
            uid_ref=app_uid,
            keeper_uid=app_uid,
            action="create",
            details={"owner_email": owner_email, "is_admin": False, "owner_share": True},
        )

    def ksm_app_rows(self) -> list[dict[str, str]]:
        """Return KSM application rows, caching the JSON payload per provider.

               Empty-state bootstrap: Commander's
               ``secrets-manager app list --format json`` returns ``rc=1`` with empty
               stdout on a fresh MC that has zero KSM apps. That's a fragile contract
        - the call succeeded (no apps to list) but the exit code says failure.
               We treat ``rc=1`` + benign (empty / whitespace-only) stdout AND
               stderr as the empty inventory it actually represents; auth or
               permission failures (signalled by recognisable stderr tokens) still
               propagate so we don't silently mask real problems.
        """
        cached = self._get_app_rows_cache()
        if cached is not None:
            return cached
        try:
            raw = self._run_cmd(["secrets-manager", "app", "list", "--format", "json"])
        except CapabilityError as exc:
            if not _ksm_app_list_error_is_empty_inventory(exc):
                raise
            empty: list[dict[str, str]] = []
            self._set_app_rows_cache(empty)
            return empty
        from keeper_manifest.providers._commander_handlers._ksm_helpers import _ksm_parse_app_rows

        data = _load_json(raw, command="secrets-manager app list --format json")
        rows = _ksm_parse_app_rows(data)
        self._set_app_rows_cache(rows)
        return rows

    def ksm_app_remove(
        self,
        app_name_or_uid: str,
        *,
        purge: bool = False,
        force: bool = False,
    ) -> None:
        """Remove a KSM application through Commander's in-process API."""
        from keeper_manifest.providers._commander_handlers._ksm_helpers import (
            _ksm_invoke_in_process_mutation,
        )

        _ksm_invoke_in_process_mutation(
            command="KSMCommand.remove_v5_app",
            method_name="remove_v5_app",
            unavailable_next_action=(
                "upgrade keepercommander to a version that provides "
                "KSMCommand.remove_v5_app(params, app_name_or_uid, purge, force)"
            ),
            missing_next_action="need KSMCommand.remove_v5_app(params, app_name_or_uid, purge, force)",
            failure_prefix="KSM application delete failed",
            failure_next_action="verify Keeper Secrets Manager application delete permissions",
            api_getter=keeper_api_module,
            ksm_cmd_getter=_ksm_command,
            params_getter=self._get_keeper_params,
            session_refresh=self._with_keeper_session_refresh,
            call_fn=lambda cmd, p: cmd.remove_v5_app(p, app_name_or_uid, purge, force),
        )

    def ksm_app_share_update(
        self,
        app_uid: str,
        secret_uids: list[str],
        editable: bool,
    ) -> None:
        """Update editable permission on secrets already shared to a KSM app."""
        from keeper_manifest.providers._commander_handlers._ksm_helpers import (
            _ksm_invoke_in_process_mutation,
        )

        _ksm_invoke_in_process_mutation(
            command="KSMCommand.update_app_share",
            method_name="update_app_share",
            unavailable_next_action=(
                "upgrade keepercommander to a version that provides "
                "KSMCommand.update_app_share(params, secret_uids, app_uid, editable)"
            ),
            missing_next_action=(
                "need KSMCommand.update_app_share(params, secret_uids, app_name_or_uid, is_editable)"
            ),
            failure_prefix="KSM app share update failed",
            failure_next_action="verify the secret is already shared with this KSM app",
            api_getter=keeper_api_module,
            ksm_cmd_getter=_ksm_command,
            params_getter=self._get_keeper_params,
            session_refresh=self._with_keeper_session_refresh,
            call_fn=lambda cmd, p: cmd.update_app_share(p, secret_uids, app_uid, editable),
            sync_before=True,
        )

    def ksm_app_share_remove(
        self,
        app_uid: str,
        secret_uids: list[str],
    ) -> None:
        """Remove record/shared-folder grants from a KSM app."""
        try:
            commander_api = keeper_api_module()
            ksm_command = _ksm_command()
        except CapabilityError as exc:
            raise CapabilityError.from_command(
                family="keeper-ksm.v1",
                command="KSMCommand.remove_share",
                exc=exc,
                reason=f"Commander KSMCommand is unavailable: {exc}",
                next_action=(
                    "upgrade keepercommander to a version that provides "
                    "KSMCommand.remove_share(params, app_uid, secret_uids)"
                ),
            ) from exc

        def run_once() -> None:
            params = self._get_keeper_params()
            if not hasattr(ksm_command, "remove_share"):
                raise CapabilityError.from_command(
                    family="keeper-ksm.v1",
                    command="KSMCommand.remove_share",
                    reason="Commander KSMCommand has no remove_share API",
                    next_action=(
                        "need KSMCommand.remove_share(params, app_name_or_uid, secret_uids); "
                        "manual fallback: keeper secrets-manager share remove --app "
                        "<app_uid> --secret <record_or_shared_folder_uid>"
                    ),
                )
            if hasattr(commander_api, "sync_down"):
                commander_api.sync_down(params)
            ksm_command.remove_share(params, app_uid, secret_uids)
            if hasattr(commander_api, "sync_down"):
                commander_api.sync_down(params)

        try:
            self._with_keeper_session_refresh(run_once)
        except CapabilityError:
            raise
        except Exception as exc:
            raise CapabilityError.from_command(
                family="keeper-ksm.v1",
                command="KSMCommand.remove_share",
                exc=exc,
                reason=f"KSM app share delete failed: {type(exc).__name__}: {exc}",
                next_action=(
                    "keeper secrets-manager share remove --app <app_uid> "
                    "--secret <record_or_shared_folder_uid>"
                ),
            ) from exc

    def ksm_app_share_add(
        self,
        app_uid: str,
        secret_uids: list[str],
        editable: bool,
    ) -> None:
        """Share vault records with a KSM app via ``KSMCommand.add_app_share``."""
        try:
            commander_api = keeper_api_module()
            ksm_command = _ksm_command()
        except CapabilityError as exc:
            raise CapabilityError.from_command(
                family="keeper-ksm.v1",
                command="KSMCommand.add_app_share",
                exc=exc,
                reason=f"Commander KSMCommand is unavailable: {exc}",
                next_action=(
                    "upgrade keepercommander to a version that provides "
                    "KSMCommand.add_app_share(params, secret_uids, app_uid, editable)"
                ),
            ) from exc

        def run_once() -> None:
            params = self._get_keeper_params()
            if not hasattr(ksm_command, "add_app_share"):
                raise CapabilityError.from_command(
                    family="keeper-ksm.v1",
                    command="KSMCommand.add_app_share",
                    reason="Commander KSMCommand has no add_app_share API",
                    next_action=(
                        "run manually: keeper secrets-manager app share <app_uid> "
                        "--record-uid <record_uid>"
                    ),
                )
            if hasattr(commander_api, "sync_down"):
                commander_api.sync_down(params)
            ksm_command.add_app_share(params, secret_uids, app_uid, editable)
            if hasattr(commander_api, "sync_down"):
                commander_api.sync_down(params)

        try:
            self._with_keeper_session_refresh(run_once)
        except CapabilityError:
            raise
        except Exception as exc:
            raise CapabilityError.from_command(
                family="keeper-ksm.v1",
                command="KSMCommand.add_app_share",
                exc=exc,
                reason=f"KSM app share create failed: {type(exc).__name__}: {exc}",
                next_action=(
                    "keeper secrets-manager app share <app_uid> --record-uid <record_uid>"
                ),
            ) from exc

    def ksm_client_edit_argv(
        self,
        change: Change,
        app_uid: str,
        client_identifier: str,
    ) -> list[str]:
        return _ksm_build_client_edit_argv(change, app_uid, client_identifier)

    def ksm_client_edit(self, argv: list[str]) -> None:
        """Update an existing KSM client device via Commander's CLI surface."""
        try:
            self._run_cmd(argv)
        except CapabilityError:
            raise
        except Exception as exc:
            raise CapabilityError.from_command(
                family="keeper-ksm.v1",
                command="secrets-manager client edit",
                exc=exc,
                reason=f"KSM client update failed: {type(exc).__name__}: {exc}",
                next_action=(
                    "verify Commander exposes `secrets-manager client edit` and "
                    "the client identifier belongs to the selected KSM app"
                ),
            ) from exc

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
        """Register KSM client devices and return Commander's token rows."""
        try:
            commander_api = keeper_api_module()
            ksm_command = _ksm_command()
        except CapabilityError as exc:
            raise CapabilityError.from_command(
                family="keeper-ksm.v1",
                command="KSMCommand.add_client",
                exc=exc,
                reason=f"Commander KSMCommand is unavailable: {exc}",
                next_action=(
                    "upgrade keepercommander to a version that provides "
                    "KSMCommand.add_client(params, app_uid, ...)"
                ),
            ) from exc

        def run_once() -> Any:
            params = self._get_keeper_params()
            if not hasattr(ksm_command, "add_client"):
                raise CapabilityError.from_command(
                    family="keeper-ksm.v1",
                    command="KSMCommand.add_client",
                    reason="Commander KSMCommand has no add_client API",
                    next_action=(
                        "need KSMCommand.add_client(params, app_name_or_uid, count, "
                        "unlock_ip, first_access_expire_on, access_expire_in_min, ...); "
                        "manual fallback: keeper secrets-manager client add --app <app_uid>"
                    ),
                )
            if hasattr(commander_api, "sync_down"):
                commander_api.sync_down(params)
            return ksm_command.add_client(
                params,
                app_uid,
                count,
                unlock_ip,
                first_access_expire_on,
                access_expire_in_min,
                client_name=client_name,
                config_init=config_init,
                silent=True,
                client_type=client_type,
            )

        try:
            return self._with_keeper_session_refresh(run_once)
        except CapabilityError:
            raise
        except Exception as exc:
            raise CapabilityError.from_command(
                family="keeper-ksm.v1",
                command="KSMCommand.add_client",
                exc=exc,
                reason=f"KSM client registration failed: {type(exc).__name__}: {exc}",
                next_action=(
                    "keeper secrets-manager client add --app <app_uid> --name <client_name>"
                ),
            ) from exc

    def ksm_client_remove(
        self,
        app_uid: str,
        client_identifiers: list[str],
        *,
        force: bool = True,
    ) -> None:
        """Remove one or more KSM client devices from an application."""
        try:
            commander_api = keeper_api_module()
            ksm_command = _ksm_command()
        except CapabilityError as exc:
            raise CapabilityError.from_command(
                family="keeper-ksm.v1",
                command="KSMCommand.remove_client",
                exc=exc,
                reason=f"Commander KSMCommand is unavailable: {exc}",
                next_action=(
                    "upgrade keepercommander to a version that provides "
                    "KSMCommand.remove_client(params, app_uid, client_names_and_hashes, force)"
                ),
            ) from exc

        def run_once() -> None:
            from keeper_manifest.providers._commander_handlers._ksm_helpers import (
                _ksm_run_remove_clients,
            )

            _ksm_run_remove_clients(
                self._get_keeper_params(),
                ksm_command,
                commander_api,
                app_uid,
                client_identifiers,
                force=force,
            )

        try:
            self._with_keeper_session_refresh(run_once)
        except CapabilityError:
            raise
        except Exception as exc:
            raise CapabilityError.from_command(
                family="keeper-ksm.v1",
                command="KSMCommand.remove_client",
                exc=exc,
                reason=f"KSM client removal failed: {type(exc).__name__}: {exc}",
                next_action=(
                    "keeper secrets-manager client remove --app <app_uid> "
                    "--client <name_or_id> --force"
                ),
            ) from exc


__all__ = [
    "_KSM_APP_LIST_AUTH_TOKENS",
    "_KSM_DISCOVER_BLOCKS",
    "_OTAT_URL_RE",
    "KsmHandler",
    "_extract_otat_url",
    "_ksm_allowed_ips_for_client",
    "_ksm_app_list_error_is_empty_inventory",
    "_ksm_client_list_items",
    "_ksm_client_merge_key",
    "_ksm_detail_rows",
    "_ksm_merge_client_rows",
    "_ksm_secret_uid_from_share",
    "_ksm_share_type_from_share",
    "_ksm_string_list",
    "_ksm_unlock_ip_for_client",
    "assert_isolated_mc_ksm_session",
]
