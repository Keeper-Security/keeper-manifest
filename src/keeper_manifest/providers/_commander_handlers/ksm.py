"""Handler for ``keeper-ksm.v1`` Commander integration.

Private implementation module. Not a public API.
"""

from __future__ import annotations

import base64
from collections.abc import Callable, Mapping
from typing import TYPE_CHECKING, Any

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.interfaces import ApplyOutcome
from keeper_manifest.core.outcome_helpers import (
    outcome,
)
from keeper_manifest.core.planner import Plan
from keeper_manifest.providers._commander.ksm import (
    _ksm_change_name,
    _require_ksm_client_delete_id,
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
    _require_ksm_uid,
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


def _encode_ksm_raw_uid(value: Any) -> str:
    if isinstance(value, bytes | bytearray):
        return base64.urlsafe_b64encode(bytes(value)).decode("ascii").rstrip("=")
    return str(value or "")


def _read_ksm_app_shares_map(cmd: Any, params: Any, app_uid: str) -> dict[str, bool]:
    """Read authoritative ``{secret_uid: editable}`` map via ``cmd.get_app_info``."""
    get_info = getattr(cmd, "get_app_info", None)
    if not callable(get_info):
        raise CapabilityError(
            reason="KSM share verification requires native KSMCommand.get_app_info readback",
            next_action="upgrade keepercommander and retry",
        )
    app_infos_raw = get_info(params, app_uid)
    if app_infos_raw is None:
        raise CapabilityError(
            reason="KSM get_app_info returned no application state for share verification",
            next_action="inspect live application shares and re-plan",
        )
    app_infos = list(app_infos_raw)
    if not app_infos:
        raise CapabilityError(
            reason="KSM get_app_info returned empty application list for share verification",
            next_action="inspect live application shares and re-plan",
        )
    shares_map: dict[str, bool] = {}
    for ai in app_infos:
        raw_shares = ai.get("shares") if isinstance(ai, Mapping) else getattr(ai, "shares", None)
        for share in raw_shares or []:
            if isinstance(share, Mapping):
                sec_uid = _encode_ksm_raw_uid(share.get("secretUid") or share.get("secret_uid"))
                is_edit = bool(share.get("editable", False))
            else:
                sec_uid = _encode_ksm_raw_uid(getattr(share, "secretUid", None))
                is_edit = bool(getattr(share, "editable", False))
            if sec_uid:
                shares_map[sec_uid] = is_edit
    return shares_map


def _read_ksm_app_clients(cmd: Any, params: Any, app_uid: str) -> list[tuple[str, str]]:
    """Read authoritative ``[(full_client_id, display_name), ...]`` via ``cmd.get_app_info``."""
    get_info = getattr(cmd, "get_app_info", None)
    if not callable(get_info):
        raise CapabilityError(
            reason="KSM client deletion requires native KSMCommand.get_app_info readback",
            next_action="upgrade keepercommander and retry",
        )
    app_infos_raw = get_info(params, app_uid)
    if app_infos_raw is None:
        raise CapabilityError(
            reason="KSM get_app_info returned no application state for client verification",
            next_action="inspect live application clients and re-plan",
        )
    app_infos = list(app_infos_raw)
    if not app_infos:
        raise CapabilityError(
            reason="KSM get_app_info returned empty application list for client verification",
            next_action="inspect live application clients and re-plan",
        )
    clients: list[tuple[str, str]] = []
    for ai in app_infos:
        raw_clients = ai.get("clients") if isinstance(ai, Mapping) else getattr(ai, "clients", None)
        for client in raw_clients or []:
            if isinstance(client, Mapping):
                cid = _encode_ksm_raw_uid(client.get("clientId") or client.get("client_id"))
                cname = str(client.get("id") or client.get("name") or "")
            else:
                cid = _encode_ksm_raw_uid(getattr(client, "clientId", None))
                cname = str(getattr(client, "id", "") or "")
            if cid:
                clients.append((cid, cname))
    return clients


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
        # Resolve only for dry-run display; live subprocess token creation is refused below.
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
        raise CapabilityError(
            reason="KSM token create has no verified UID-bound native mutation route",
            next_action="use the supported native client registration operation",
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
        change = Change(
            kind=ChangeKind.CREATE,
            resource_type="ksm_app",
            uid_ref="ksm.native-create",
            title=name,
            after={"name": name},
        )
        target_mc = self._resolve_target_mc()
        command, api = _ksm_command(), _commander_api_or_none()
        if target_mc is not None:
            uid = self._ksm_create_app_in_mc(
                change,
                name=name,
                target_mc=target_mc,
                ksm_command=command,
                commander_api=api,
            )
        else:
            uid = self._ksm_create_app_in_session(
                change,
                name=name,
                ksm_command=command,
                commander_api=api,
            )
        self._set_app_rows_cache(None)
        return uid

    def apply_ksm_app_owner_share(
        self,
        app_uid: str,
        owner_email: str,
        *,
        dry_run: bool = False,
    ) -> ApplyOutcome:
        """Refuse the SDK owner-share flow's unguarded internal refresh/mutations."""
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

        raise CapabilityError(
            reason="KSM app owner sharing has no verified same-session native mutation route",
            next_action="manage app user sharing in Keeper Vault; do not infer ownership from a marker",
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
        """Delete only the freshly owned, exact native app UID."""
        self._run_owned_ksm_mutation(
            app_name_or_uid,
            "KSMCommand.remove_v5_app",
            lambda cmd, params, api: cmd.remove_v5_app(params, app_name_or_uid, purge, force),
        )

    def ksm_app_share_update(
        self,
        app_uid: str,
        secret_uids: list[str],
        editable: bool,
    ) -> None:
        if not secret_uids:
            raise CapabilityError(
                reason="KSM share update requires at least one canonical secret UID",
                next_action="pin native record/shared-folder UIDs and re-plan",
            )
        validated_uids = [_require_ksm_uid(uid) for uid in secret_uids]
        desired_editable = bool(editable)

        def update(cmd: Any, params: Any, api: Any) -> None:
            if callable(getattr(cmd, "resolve_secret_uids", None)):
                resolved = cmd.resolve_secret_uids(params, list(validated_uids))
                if not resolved or set(resolved) != set(validated_uids):
                    raise CapabilityError(
                        reason="KSM share update targets must resolve to the exact requested native UIDs",
                        next_action="pin native record/shared-folder UIDs and re-plan",
                    )
            cmd.update_app_share(params, list(validated_uids), app_uid, desired_editable)
            api.sync_down(params)
            self._assert_owned_ksm_app(params, cmd, app_uid)
            observed_shares = _read_ksm_app_shares_map(cmd, params, app_uid)
            for sec_uid in validated_uids:
                if (
                    sec_uid not in observed_shares
                    or observed_shares[sec_uid] is not desired_editable
                ):
                    raise CapabilityError(
                        reason=(
                            "KSM share permission readback failed or did not match requested "
                            "editable state"
                        ),
                        next_action="inspect live application shares and permissions, then re-plan",
                    )

        self._run_owned_ksm_mutation(app_uid, "KSMCommand.update_app_share", update)

    def ksm_app_share_remove(
        self,
        app_uid: str,
        secret_uids: list[str],
    ) -> None:
        if not secret_uids:
            raise CapabilityError(
                reason="KSM share removal requires at least one canonical secret UID",
                next_action="pin native record/shared-folder UIDs and re-plan",
            )
        validated_uids = [_require_ksm_uid(uid) for uid in secret_uids]

        def remove(cmd: Any, params: Any, api: Any) -> None:
            if callable(getattr(cmd, "resolve_secret_uids", None)):
                resolved = cmd.resolve_secret_uids(params, list(validated_uids))
                if not resolved or set(resolved) != set(validated_uids):
                    raise CapabilityError(
                        reason="KSM share removal targets must resolve to the exact requested native UIDs",
                        next_action="pin native record/shared-folder UIDs and re-plan",
                    )
            cmd.remove_share(params, app_uid, list(validated_uids))
            api.sync_down(params)
            self._assert_owned_ksm_app(params, cmd, app_uid)
            observed_shares = _read_ksm_app_shares_map(cmd, params, app_uid)
            if any(sec_uid in observed_shares for sec_uid in validated_uids):
                raise CapabilityError(
                    reason="KSM share removal readback failed: secret remains shared with application",
                    next_action="inspect live application shares and permissions, then re-plan",
                )

        self._run_owned_ksm_mutation(app_uid, "KSMCommand.remove_share", remove)

    def ksm_app_share_add(
        self,
        app_uid: str,
        secret_uids: list[str],
        editable: bool,
    ) -> None:
        """Split the SDK's internal sync so ownership is checked after it too."""
        if not secret_uids:
            raise CapabilityError(
                reason="KSM share add requires at least one canonical secret UID",
                next_action="pin native record/shared-folder UIDs and re-plan",
            )
        validated_uids = [_require_ksm_uid(uid) for uid in secret_uids]

        def add(cmd: Any, params: Any, api: Any) -> None:
            record = cmd.get_app_record(params, app_uid)
            resolved = cmd.resolve_secret_uids(params, list(validated_uids))
            if not resolved or set(resolved) != set(validated_uids):
                raise CapabilityError(
                    reason="KSM share targets must resolve to the exact requested native UIDs",
                    next_action="pin native record/shared-folder UIDs and re-plan",
                )
            cmd.share_secret(
                params=params,
                app_uid=app_uid,
                master_key=record["record_key_unencrypted"],
                secret_uids=resolved,
                is_editable=editable,
            )
            api.sync_down(params)
            self._assert_owned_ksm_app(params, cmd, app_uid)
            cmd.update_secrets_user_permissions(params, app_uid)

        self._run_owned_ksm_mutation(app_uid, "KSMCommand.share_secret", add)

    def ksm_client_edit_argv(
        self,
        change: Change,
        app_uid: str,
        client_identifier: str,
    ) -> list[str]:
        return _ksm_build_client_edit_argv(change, app_uid, client_identifier)

    def ksm_client_edit(self, argv: list[str]) -> None:
        raise CapabilityError(
            reason="KSM client edit has no verified UID-bound native mutation route",
            next_action="create a replacement client explicitly and remove the old one",
        )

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
        return self._run_owned_ksm_mutation(
            app_uid,
            "KSMCommand.add_client",
            lambda cmd, params, api: cmd.add_client(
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
            ),
        )

    def ksm_client_remove(
        self,
        app_uid: str,
        client_identifiers: list[str],
        *,
        force: bool = True,
    ) -> None:
        if len(client_identifiers) != 1:
            raise CapabilityError(
                reason="KSM client deletion requires exactly one validated full client_id",
                next_action="specify a single full client_id; bulk or wildcard deletion is refused",
            )
        target_client_id = _require_ksm_client_delete_id(client_identifiers[0])

        def remove(cmd: Any, params: Any, api: Any) -> None:
            before_clients = _read_ksm_app_clients(cmd, params, app_uid)
            exact_matches = [cid for cid, _cname in before_clients if cid == target_client_id]
            if len(exact_matches) != 1:
                raise CapabilityError(
                    reason="KSM client full ID is missing or ambiguous in live application state",
                    next_action="re-discover KSM application clients and re-plan before deleting",
                )
            if any(
                cid != target_client_id
                and (cname == target_client_id or cid.startswith(target_client_id))
                for cid, cname in before_clients
            ):
                raise CapabilityError(
                    reason=(
                        "KSM client deletion refused: another client's display name or ID prefix "
                        "collides with the target client_id"
                    ),
                    next_action="rename or inspect colliding KSM clients in Keeper Vault before deleting",
                )
            cmd.remove_client(params, app_uid, [target_client_id], force=force)
            api.sync_down(params)
            self._assert_owned_ksm_app(params, cmd, app_uid)
            after_clients = _read_ksm_app_clients(cmd, params, app_uid)
            if any(cid == target_client_id for cid, _cname in after_clients):
                raise CapabilityError(
                    reason="KSM client removal readback failed: target client_id remains active",
                    next_action="inspect live application clients and permissions, then re-plan",
                )

        self._run_owned_ksm_mutation(app_uid, "KSMCommand.remove_client", remove)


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
