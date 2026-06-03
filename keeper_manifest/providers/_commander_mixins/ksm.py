"""Mixin — ksm resource family of CommanderCliProvider.

Private implementation module. Not a public API.
"""

from __future__ import annotations

import hashlib
import re
import time
from collections.abc import Mapping, Sequence
from typing import TYPE_CHECKING, Any

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.interfaces import ApplyOutcome
from keeper_manifest.core.metadata import (
    decode_marker,
    encode_marker,
)
from keeper_manifest.core.planner import Plan
from keeper_manifest.providers._commander.ksm import (
    _ksm_app_record_uid,
    _ksm_change_bool,
    _ksm_change_name,
    _ksm_client_app_uid,
    _ksm_client_identifiers,
    _ksm_create_result_uid,
    _ksm_plan_changes,
    _ksm_share_keeper_uids,
    _ksm_upstream_gap_next_action,
    _looks_like_keeper_uid,
)
from keeper_manifest.providers._commander.msp import (
    _msp_plan_changes,
)
from keeper_manifest.providers._commander_cli_helpers import (
    _extract_marker_field,
    _load_json,
)
from keeper_manifest.providers._commander_mixins._shared import (
    _ensure_keepercommander_version_for_apply,
)
from keeper_manifest.providers.commander_cli import (
    _KSM_APP_RESOURCE_TYPE,
    _KSM_CLIENT_RESOURCE_TYPE,
    _KSM_CREATE_ONLY_UNSUPPORTED_REASON,
    _KSM_RECORD_SHARE_RESOURCE_TYPE,
    _MSP_MARKER_UNSUPPORTED_REASON,
    ConflictError,
    _ref_leaf,
)
from keeper_manifest.secrets.ksm import ksm_client_add_kwargs, ksm_client_token_summary

if TYPE_CHECKING:
    from keeper_manifest.core.models_ksm import KsmManifestV1


def utc_timestamp() -> str:
    """Proxy — delegates to commander_cli so tests can monkeypatch there."""
    import keeper_manifest.providers.commander_cli as _cli_m  # noqa: PLC0415

    return _cli_m.utc_timestamp()  # type: ignore[no-any-return]


def _supports_secrets_manager_token_add() -> bool:
    """Proxy — delegates to commander_cli so tests can monkeypatch there."""
    import keeper_manifest.providers.commander_cli as _cli_m  # noqa: PLC0415

    return _cli_m._supports_secrets_manager_token_add()  # type: ignore[no-any-return]


_OTAT_URL_RE = re.compile(r"https?://\S+")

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


def _extract_otat_url(output: str) -> str:
    """Return the first https URL found in Commander token-add output.

    L063 redaction note: this function is called ONLY within apply context;
    the returned URL must NOT be logged or stored in plain text. Callers
    should derive a SHA-256 prefix for traceability (``stashed_uid``) and
    instruct the operator to retrieve the full URL from their Commander
    session or vault record.
    """
    if not output:
        return ""
    m = _OTAT_URL_RE.search(output)
    return m.group(0).rstrip(".,;)") if m else ""


# Stderr substrings that signal a real failure (auth / permission /
# session) of ``secrets-manager app list``. When matched, the empty-state
# bootstrap shortcut in ``_ksm_app_rows`` MUST propagate the original
# CapabilityError so we don't silently mask a real outage as "no apps
# yet". Match is case-insensitive and substring-based — Commander's exact
# error wording shifts across versions.
_KSM_APP_LIST_AUTH_TOKENS: tuple[str, ...] = (
    "permission",
    "not authorized",
    "unauthorized",
    "authentication failed",
    "session expired",
    "token expired",
    "forbidden",
    "access denied",
    "invalid credentials",
    "login required",
)

_KSM_DISCOVER_BLOCKS: tuple[str, ...] = (
    "apps",
    "tokens",
    "clients",
    "record_shares",
    "config_outputs",
)


def _ksm_app_list_error_is_empty_inventory(exc: CapabilityError) -> bool:
    """True when ``secrets-manager app list`` rc=1 looks like an empty inventory.

    Commander returns ``rc=1`` with empty stdout on a fresh MC that has zero
    KSM applications — the call effectively succeeded with no rows but the
    exit code says otherwise. Treat that as ``[]`` so discover doesn't block
    bootstrap. Real failures (auth, permission, session) are detected via
    stderr substrings and propagate unchanged.
    """
    context = getattr(exc, "context", None) or {}
    stdout = str(context.get("stdout", "") or "").strip()
    stderr = str(context.get("stderr", "") or "")
    if stdout:
        # Non-empty stdout means Commander returned *something* the JSON
        # decoder rejected — that's a real (decode/format) failure, not a
        # benign empty-inventory case.
        return False
    stderr_lower = stderr.casefold()
    if any(token in stderr_lower for token in _KSM_APP_LIST_AUTH_TOKENS):
        return False
    return True


class _KsmMixin:
    """Method carrier — ksm resource family."""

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

    def discover_ksm_state(self) -> dict[str, list[dict[str, Any]]]:
        """Return live KSM apps, clients, and shares from Commander JSON readback."""
        state: dict[str, list[dict[str, Any]]] = {block: [] for block in _KSM_DISCOVER_BLOCKS}
        # Back-compat/reporting alias. ``compute_ksm_diff`` consumes
        # ``record_shares``; operators often ask for "shares".
        state["shares"] = []
        desired = self._ksm_desired_indexes()
        app_refs_by_uid: dict[str, str] = {}
        app_refs_by_name: dict[str, str] = {}

        for row in self._ksm_app_rows():
            app_uid = str(row.get("app_uid") or "")
            app_name = str(row.get("app_title") or row.get("app_name") or "").strip()
            if not app_uid:
                continue

            marker = self._ksm_app_marker(app_uid) or {}
            uid_ref = self._ksm_uid_ref_for_live_app(
                app_uid=app_uid,
                app_name=app_name,
                marker=marker,
                desired=desired,
            )
            app_uid_ref = f"keeper-ksm:apps:{uid_ref}"
            app_refs_by_uid[app_uid] = app_uid_ref
            if app_name:
                app_refs_by_name[app_name.casefold()] = app_uid_ref
            state["apps"].append(
                {
                    "uid_ref": uid_ref,
                    "name": app_name or uid_ref,
                    "keeper_uid": app_uid,
                    "scopes": [],
                    "allowed_ips": [],
                }
            )

            detail = self._ksm_app_detail(app_uid)
            if detail:
                client_rows, share_rows, summary_rows = self._ksm_rows_from_app_detail(
                    detail,
                    app_uid=app_uid,
                    app_uid_ref=app_uid_ref,
                    desired=desired,
                )
                state["clients"].extend(client_rows)
                if not share_rows:
                    share_rows = self._ksm_app_share_rows(app_uid, app_uid_ref=uid_ref)
                state["record_shares"].extend(share_rows)
                state["shares"].extend(summary_rows)
            else:
                state["record_shares"].extend(
                    self._ksm_app_share_rows(app_uid, app_uid_ref=uid_ref)
                )
        state["clients"] = self._ksm_merge_client_rows(
            [
                *state["clients"],
                *self._ksm_client_rows_from_client_list(
                    app_refs_by_uid=app_refs_by_uid,
                    app_refs_by_name=app_refs_by_name,
                    desired=desired,
                ),
            ]
        )
        return state

    def _ksm_desired_indexes(self) -> dict[str, Any]:
        """Index desired KSM rows so live readback can match by app/client name."""
        source = getattr(self, "_manifest_source", {}) or {}
        if hasattr(source, "model_dump"):
            source = source.model_dump(mode="python", exclude_none=True, by_alias=True)
        if not isinstance(source, Mapping):
            source = {}

        apps_by_name: dict[str, str] = {}
        desired_clients: dict[tuple[str, str], dict[str, Any]] = {}
        for item in source.get("apps") or []:
            if not isinstance(item, Mapping):
                continue
            uid_ref = str(item.get("uid_ref") or "").strip()
            name = str(item.get("name") or "").strip()
            if uid_ref and name:
                apps_by_name[name.casefold()] = uid_ref
        for item in source.get("clients") or []:
            if not isinstance(item, Mapping):
                continue
            uid_ref = str(item.get("uid_ref") or "").strip()
            app_uid_ref = str(item.get("app_uid_ref") or "").strip()
            name = str(item.get("name") or item.get("client_name") or "").strip()
            if uid_ref and app_uid_ref and name:
                desired_clients[(app_uid_ref, name.casefold())] = dict(item)
        return {"apps_by_name": apps_by_name, "clients": desired_clients}

    def _ksm_uid_ref_for_live_app(
        self,
        *,
        app_uid: str,
        app_name: str,
        marker: Mapping[str, Any],
        desired: Mapping[str, Any],
    ) -> str:
        marker_uid_ref = str(marker.get("uid_ref") or "").strip()
        marker_manifest = marker.get("manifest")
        marker_type = marker.get("resource_type")
        manifest_name = getattr(self, "_manifest_name", None)
        if (
            marker_uid_ref
            and marker_type == _KSM_APP_RESOURCE_TYPE
            and (not manifest_name or marker_manifest in (None, manifest_name))
        ):
            return marker_uid_ref
        apps_by_name = desired.get("apps_by_name")
        if isinstance(apps_by_name, Mapping) and app_name:
            desired_uid_ref = apps_by_name.get(app_name.casefold())
            if desired_uid_ref:
                return str(desired_uid_ref)
        return app_uid

    def _ksm_app_detail(self, app_uid: str) -> dict[str, Any]:
        """Best-effort ``secrets-manager app get`` JSON readback.

        Returns ``{}`` on any :class:`CapabilityError` (e.g. Commander < 18.1
        does not support ``--format json`` for this sub-command).  Discovery
        callers already fall back to ``_ksm_app_share_rows`` + client-list for
        partial state; graceful degradation here avoids a hard discovery abort.
        """
        try:
            raw = self._run_cmd(["secrets-manager", "app", "get", app_uid, "--format", "json"])
            data = _load_json(raw, command="secrets-manager app get <app_uid> --format json")
        except CapabilityError:
            return {}
        if isinstance(data, dict):
            apps = data.get("applications")
            if isinstance(apps, list) and apps and isinstance(apps[0], dict):
                return dict(apps[0])
            return data
        if isinstance(data, list) and data and isinstance(data[0], dict):
            return dict(data[0])
        return {}

    def _ksm_rows_from_app_detail(
        self,
        detail: Mapping[str, Any],
        *,
        app_uid: str,
        app_uid_ref: str,
        desired: Mapping[str, Any],
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
        clients = self._ksm_client_rows_from_app_detail(
            detail,
            app_uid=app_uid,
            app_uid_ref=app_uid_ref,
            desired=desired,
        )
        record_shares: list[dict[str, Any]] = []
        share_summaries: list[dict[str, Any]] = []
        for share in self._ksm_detail_rows(detail, "shares", "record_shares"):
            secret_uid = self._ksm_secret_uid_from_share(share)
            if not secret_uid:
                continue
            editable = bool(share.get("editable"))
            share_type = self._ksm_share_type_from_share(share)
            row: dict[str, Any] = {
                "app_uid_ref": app_uid_ref,
                "editable": editable,
                "keeper_uid": f"{app_uid}|{secret_uid}",
            }
            if "FOLDER" in share_type or share_type == "1":
                row["shared_folder_uid_ref"] = f"keeper-vault:shared-folders:{secret_uid}"
            else:
                row["record_uid_ref"] = self._vault_record_ref_for_uid(secret_uid)
            record_shares.append(row)
            share_summaries.append(
                {
                    "record_uid": secret_uid,
                    "app_uid": app_uid,
                    "app_uid_ref": app_uid_ref,
                    "editable": editable,
                }
            )
        return clients, record_shares, share_summaries

    @staticmethod
    def _ksm_secret_uid_from_share(share: Mapping[str, Any]) -> str:
        for key in (
            "uid",
            "record_uid",
            "recordUid",
            "secret_uid",
            "secretUid",
            "shared_folder_uid",
            "sharedFolderUid",
        ):
            value = share.get(key)
            if value in (None, ""):
                continue
            if isinstance(value, bytes):
                try:
                    from keepercommander import utils

                    return utils.base64_url_encode(value)
                except (ImportError, AttributeError):
                    return value.decode(errors="ignore").strip()
            return str(value).strip()
        return ""

    @staticmethod
    def _ksm_share_type_from_share(share: Mapping[str, Any]) -> str:
        return str(
            share.get("share_type") or share.get("shareType") or share.get("type") or ""
        ).upper()

    def _ksm_client_rows_from_app_detail(
        self,
        detail: Mapping[str, Any],
        *,
        app_uid: str,
        app_uid_ref: str,
        desired: Mapping[str, Any],
    ) -> list[dict[str, Any]]:
        desired_clients = desired.get("clients")
        if not isinstance(desired_clients, Mapping):
            desired_clients = {}
        rows: list[dict[str, Any]] = []
        for client in self._ksm_detail_rows(
            detail,
            "client_devices",
            "clients",
            "devices",
        ):
            name = str(
                client.get("device_name") or client.get("name") or client.get("id") or ""
            ).strip()
            client_id = str(client.get("client_id") or client.get("clientId") or "").strip()
            short_id = str(client.get("short_id") or client.get("shortId") or "").strip()
            if not (name or client_id or short_id):
                continue
            desired_client = desired_clients.get((app_uid_ref, name.casefold()))
            uid_ref = ""
            if isinstance(desired_client, Mapping):
                uid_ref = str(desired_client.get("uid_ref") or "").strip()
            if not uid_ref:
                uid_ref = name or short_id or client_id
            row: dict[str, Any] = {
                "uid_ref": uid_ref,
                "app_uid_ref": app_uid_ref,
                "keeper_uid": f"{app_uid}|{client_id or short_id or name}",
            }
            if name:
                row["name"] = name
            if client_id:
                row["client_id"] = client_id
            if short_id:
                row["short_id"] = short_id
            if "ip_lock_enabled" in client or "lockIp" in client or "lock_ip" in client:
                row["unlock_ip"] = self._ksm_unlock_ip_for_client(client)
            allowed_ips = self._ksm_allowed_ips_for_client(client)
            if allowed_ips is not None:
                row["allowed_ips"] = allowed_ips
            elif isinstance(desired_client, Mapping) and "allowed_ips" in desired_client:
                row["allowed_ips"] = []
            if isinstance(desired_client, Mapping):
                for key in (
                    "count",
                    "first_access_expires_in_min",
                    "access_expires_in_min",
                    "config_init",
                    "client_type",
                ):
                    if key in desired_client and desired_client[key] is not None:
                        row[key] = desired_client[key]
            rows.append(row)
        return rows

    def _ksm_client_rows_from_client_list(
        self,
        *,
        app_refs_by_uid: Mapping[str, str],
        app_refs_by_name: Mapping[str, str],
        desired: Mapping[str, Any],
    ) -> list[dict[str, Any]]:
        """Return client rows from ``secrets-manager client list --format json``.

        Current Commander builds may print "Listing clients is not available".
        Treat that as a best-effort gap and keep the app-detail fallback above.
        """
        try:
            raw = self._run_cmd(["secrets-manager", "client", "list", "--format", "json"])
            data = _load_json(raw, command="secrets-manager client list --format json")
        except CapabilityError:
            return []
        rows: list[dict[str, Any]] = []
        for client in self._ksm_client_list_items(data):
            row = self._ksm_client_row_from_live_client(
                client,
                app_refs_by_uid=app_refs_by_uid,
                app_refs_by_name=app_refs_by_name,
                desired=desired,
            )
            if row:
                rows.append(row)
        return rows

    def _ksm_client_row_from_live_client(
        self,
        client: Mapping[str, Any],
        *,
        app_refs_by_uid: Mapping[str, str],
        app_refs_by_name: Mapping[str, str],
        desired: Mapping[str, Any],
    ) -> dict[str, Any] | None:
        app_uid = str(
            client.get("app_uid")
            or client.get("appUid")
            or client.get("application_uid")
            or client.get("applicationUid")
            or client.get("app_record_uid")
            or client.get("appRecordUid")
            or ""
        ).strip()
        app_name = str(client.get("app_name") or client.get("application_name") or "").strip()
        app_uid_ref = ""
        if app_uid:
            app_uid_ref = app_refs_by_uid.get(app_uid, "")
        if not app_uid_ref and app_name:
            app_uid_ref = app_refs_by_name.get(app_name.casefold(), "")
        if not app_uid_ref and app_uid:
            app_uid_ref = f"keeper-ksm:apps:{app_uid}"
        if not app_uid_ref:
            return None

        name = str(
            client.get("device_name") or client.get("name") or client.get("id") or ""
        ).strip()
        client_id = str(client.get("client_id") or client.get("clientId") or "").strip()
        short_id = str(client.get("short_id") or client.get("shortId") or "").strip()
        if not (name or client_id or short_id):
            return None

        desired_clients = desired.get("clients")
        if not isinstance(desired_clients, Mapping):
            desired_clients = {}
        desired_client = desired_clients.get((app_uid_ref, name.casefold()))
        uid_ref = ""
        if isinstance(desired_client, Mapping):
            uid_ref = str(desired_client.get("uid_ref") or "").strip()
        if not uid_ref:
            uid_ref = str(client.get("uid_ref") or name or short_id or client_id).strip()

        row: dict[str, Any] = {
            "uid_ref": uid_ref,
            "app_uid_ref": app_uid_ref,
            "keeper_uid": f"{app_uid}|{client_id or short_id or name}" if app_uid else "",
        }
        if name:
            row["name"] = name
        if client_id:
            row["client_id"] = client_id
        if short_id:
            row["short_id"] = short_id
        unlock_ip = self._ksm_unlock_ip_for_client(client)
        if unlock_ip is not None:
            row["unlock_ip"] = unlock_ip
        allowed_ips = self._ksm_allowed_ips_for_client(client)
        if allowed_ips is not None:
            row["allowed_ips"] = allowed_ips
        elif isinstance(desired_client, Mapping) and "allowed_ips" in desired_client:
            row["allowed_ips"] = []
        if isinstance(desired_client, Mapping):
            for key in (
                "count",
                "first_access_expires_in_min",
                "access_expires_in_min",
                "config_init",
                "client_type",
            ):
                if key in desired_client and desired_client[key] is not None:
                    row[key] = desired_client[key]
        return row

    @classmethod
    def _ksm_client_list_items(cls, data: Any) -> list[dict[str, Any]]:
        if isinstance(data, list):
            return [dict(item) for item in data if isinstance(item, Mapping)]
        if not isinstance(data, Mapping):
            return []
        for key in ("clients", "client_devices", "devices"):
            raw = data.get(key)
            if isinstance(raw, list):
                app_uid = str(
                    data.get("app_uid")
                    or data.get("appUid")
                    or data.get("application_uid")
                    or data.get("applicationUid")
                    or ""
                ).strip()
                app_name = str(data.get("app_name") or data.get("name") or "").strip()
                rows: list[dict[str, Any]] = []
                for item in raw:
                    if not isinstance(item, Mapping):
                        continue
                    row = dict(item)
                    if app_uid:
                        row.setdefault("app_uid", app_uid)
                    if app_name:
                        row.setdefault("app_name", app_name)
                    rows.append(row)
                return rows

        result_rows: list[dict[str, Any]] = []
        for app in cls._ksm_detail_rows(data, "applications", "apps"):
            app_uid = str(
                app.get("app_uid")
                or app.get("appUid")
                or app.get("application_uid")
                or app.get("applicationUid")
                or ""
            ).strip()
            app_name = str(app.get("app_name") or app.get("name") or "").strip()
            for client in cls._ksm_detail_rows(app, "clients", "client_devices", "devices"):
                row = dict(client)
                if app_uid:
                    row.setdefault("app_uid", app_uid)
                if app_name:
                    row.setdefault("app_name", app_name)
                result_rows.append(row)
        return result_rows

    @staticmethod
    def _ksm_merge_client_rows(rows: Sequence[dict[str, Any]]) -> list[dict[str, Any]]:
        merged: dict[str, dict[str, Any]] = {}
        order: list[str] = []
        for row in rows:
            key = _KsmMixin._ksm_client_merge_key(row)
            if not key:
                continue
            if key not in merged:
                order.append(key)
                merged[key] = dict(row)
                continue
            current = merged[key]
            for field, value in row.items():
                if value not in (None, "", []):
                    current[field] = value
                elif field not in current:
                    current[field] = value
        return [merged[key] for key in order]

    @staticmethod
    def _ksm_client_merge_key(row: Mapping[str, Any]) -> str:
        keeper_uid = str(row.get("keeper_uid") or "").strip()
        if keeper_uid:
            return f"keeper:{keeper_uid}"
        app_uid_ref = str(row.get("app_uid_ref") or "").strip()
        client_ref = str(
            row.get("client_id")
            or row.get("short_id")
            or row.get("name")
            or row.get("uid_ref")
            or ""
        ).strip()
        return f"{app_uid_ref}|{client_ref}" if app_uid_ref and client_ref else ""

    @staticmethod
    def _ksm_unlock_ip_for_client(client: Mapping[str, Any]) -> bool | None:
        for key in ("unlock_ip", "unlockIp"):
            if key in client:
                return bool(client.get(key))
        for key in ("ip_lock_enabled", "lockIp", "lock_ip"):
            if key in client:
                return not bool(client.get(key))
        return None

    @staticmethod
    def _ksm_allowed_ips_for_client(client: Mapping[str, Any]) -> list[str] | None:
        for key in (
            "allowed_ips",
            "allowedIps",
            "allowed_ip_addresses",
            "allowedIpAddresses",
            "ip_addresses",
            "ipAddresses",
        ):
            if key in client:
                return _KsmMixin._ksm_string_list(client.get(key))
        for key in ("ip_address", "ipAddress"):
            if key in client:
                if _KsmMixin._ksm_unlock_ip_for_client(client) is True:
                    return []
                return _KsmMixin._ksm_string_list(client.get(key))
        return None

    @staticmethod
    def _ksm_string_list(value: Any) -> list[str]:
        if value is None:
            return []
        if isinstance(value, str):
            return [item.strip() for item in value.split(",") if item.strip()]
        if isinstance(value, Sequence):
            return [str(item).strip() for item in value if str(item).strip()]
        return [str(value).strip()] if str(value).strip() else []

    @staticmethod
    def _ksm_detail_rows(detail: Mapping[str, Any], *keys: str) -> list[dict[str, Any]]:
        for key in keys:
            raw = detail.get(key)
            if isinstance(raw, list):
                return [dict(item) for item in raw if isinstance(item, Mapping)]
        return []

    def apply_ksm_plan(
        self,
        plan: Plan,
        *,
        dry_run: bool = False,
        manifest: KsmManifestV1 | None = None,
    ) -> list[ApplyOutcome]:
        """Apply supported ``keeper-ksm.v1`` app-create rows via Commander."""
        target_mc: str | int | None = manifest.target_mc if manifest is not None else None
        changes = _ksm_plan_changes(plan)
        _ensure_keepercommander_version_for_apply()
        outcomes: list[ApplyOutcome] = []
        # In-plan memo: app uid_ref leaf → just-created UID. Populated after each
        # CREATE ksm_app branch and consulted by the CREATE ksm_token / ksm_client
        # branches so downstream rows resolve to the live UID rather than the
        # logical uid_ref leaf (which `KSMCommand.add_client` / `secrets-manager
        # token add` look up by NAME, not uid_ref). Pre-existing apps are still
        # resolvable via the existing _ksm_app_rows lookup; the memo just plugs
        # the gap inside the same apply call.
        app_uid_by_uid_ref: dict[str, str] = {}

        def _resolve_app_uid_from_ref(raw_app_ref: str) -> str:
            """Map an app uid_ref leaf (or full ref) to a Keeper UID, in-plan."""
            if not raw_app_ref:
                return raw_app_ref
            leaf = _ref_leaf(raw_app_ref, "keeper-ksm:apps:")
            mapped = app_uid_by_uid_ref.get(leaf)
            return mapped or leaf

        # Pre-seed app_uid_by_uid_ref with all pre-existing (NOOP) ksm_app
        # keeper_uids.  CREATE changes sort before NOOP in the plan, so record
        # shares / clients that target an already-existing app must have its
        # UID available before those CREATE rows are processed.
        for _pre in changes:
            if (
                _pre.kind is ChangeKind.NOOP
                and _pre.resource_type == _KSM_APP_RESOURCE_TYPE
                and _pre.keeper_uid
                and _pre.uid_ref
            ):
                app_uid_by_uid_ref[_ref_leaf(_pre.uid_ref, "keeper-ksm:apps:")] = _pre.keeper_uid

        for change in changes:
            name = _ksm_change_name(change)

            if change.kind is ChangeKind.CONFLICT:
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=change.uid_ref or name,
                        keeper_uid=change.keeper_uid or "",
                        action="conflict",
                        details={"reason": change.reason or ""},
                    )
                )
                continue

            upstream_gap_next_action = _ksm_upstream_gap_next_action(change.resource_type)
            if upstream_gap_next_action:
                raise CapabilityError(
                    reason=(
                        f"{change.resource_type} is an upstream-gap KSM operation on "
                        "Commander 18.0.0"
                    ),
                    uid_ref=change.uid_ref or name,
                    resource_type=change.resource_type,
                    next_action=upstream_gap_next_action,
                )

            if change.kind is not ChangeKind.CREATE:
                details: dict[str, Any] = {"dry_run": dry_run}
                if change.reason is not None:
                    details["reason"] = change.reason
                if (
                    change.kind is ChangeKind.UPDATE
                    and change.resource_type == _KSM_RECORD_SHARE_RESOURCE_TYPE
                ):
                    app_uid, secret_uid = _ksm_share_keeper_uids(change)
                    editable = _ksm_change_bool(change, "editable")
                    if dry_run:
                        outcomes.append(
                            ApplyOutcome(
                                uid_ref=change.uid_ref or name,
                                keeper_uid=change.keeper_uid or "",
                                action="update",
                                details={
                                    "dry_run": True,
                                    "app_uid": app_uid,
                                    "secret_uid": secret_uid,
                                    "editable": editable,
                                },
                            )
                        )
                        continue
                    if not app_uid or not secret_uid:
                        raise CapabilityError(
                            reason="KSM share update requires resolvable app and secret UIDs",
                            uid_ref=change.uid_ref or name,
                            resource_type=change.resource_type,
                            next_action=(
                                "refresh live KSM state so change.keeper_uid is "
                                "`<app_uid>|<secret_uid>` or use UID-shaped refs"
                            ),
                        )
                    self.ksm_app_share_update(app_uid, [secret_uid], editable)
                    outcomes.append(
                        ApplyOutcome(
                            uid_ref=change.uid_ref or name,
                            keeper_uid=change.keeper_uid or f"{app_uid}|{secret_uid}",
                            action="update",
                            details={
                                "dry_run": False,
                                "app_uid": app_uid,
                                "secret_uid": secret_uid,
                                "editable": editable,
                            },
                        )
                    )
                    continue
                if (
                    change.kind is ChangeKind.DELETE
                    and change.resource_type == _KSM_RECORD_SHARE_RESOURCE_TYPE
                ):
                    app_uid, secret_uid = _ksm_share_keeper_uids(change)
                    if dry_run:
                        outcomes.append(
                            ApplyOutcome(
                                uid_ref=change.uid_ref or name,
                                keeper_uid=change.keeper_uid or "",
                                action="delete",
                                details={
                                    "dry_run": True,
                                    "app_uid": app_uid,
                                    "secret_uid": secret_uid,
                                },
                            )
                        )
                        continue
                    if not app_uid or not secret_uid:
                        raise CapabilityError(
                            reason="KSM share delete requires resolvable app and secret UIDs",
                            uid_ref=change.uid_ref or name,
                            resource_type=change.resource_type,
                            next_action=(
                                "refresh live KSM state so change.keeper_uid is "
                                "`<app_uid>|<secret_uid>` or use UID-shaped refs"
                            ),
                        )
                    self.ksm_app_share_remove(app_uid, [secret_uid])
                    outcomes.append(
                        ApplyOutcome(
                            uid_ref=change.uid_ref or name,
                            keeper_uid=change.keeper_uid or f"{app_uid}|{secret_uid}",
                            action="delete",
                            details={
                                "dry_run": False,
                                "app_uid": app_uid,
                                "secret_uid": secret_uid,
                                "removed": True,
                            },
                        )
                    )
                    continue
                if (
                    change.kind is ChangeKind.DELETE
                    and change.resource_type == _KSM_CLIENT_RESOURCE_TYPE
                ):
                    app_uid = _ksm_client_app_uid(change)
                    client_ids = _ksm_client_identifiers(change)
                    if dry_run:
                        outcomes.append(
                            ApplyOutcome(
                                uid_ref=change.uid_ref or name,
                                keeper_uid=change.keeper_uid or "",
                                action="delete",
                                details={
                                    "dry_run": True,
                                    "app_uid": app_uid,
                                    "client_identifiers": client_ids,
                                },
                            )
                        )
                        continue
                    if not app_uid or not client_ids:
                        raise CapabilityError(
                            reason="KSM client delete requires app_uid_ref and client identifier",
                            uid_ref=change.uid_ref or name,
                            resource_type=change.resource_type,
                            next_action=(
                                "set app_uid_ref plus client_id/client_name, or set "
                                "change.keeper_uid as `<app_uid>|<client_id>`"
                            ),
                        )
                    self.ksm_client_remove(app_uid, client_ids, force=True)
                    outcomes.append(
                        ApplyOutcome(
                            uid_ref=change.uid_ref or name,
                            keeper_uid=change.keeper_uid or f"{app_uid}|{client_ids[0]}",
                            action="delete",
                            details={
                                "dry_run": False,
                                "app_uid": app_uid,
                                "client_identifiers": client_ids,
                                "removed": True,
                            },
                        )
                    )
                    continue
                if (
                    change.kind is ChangeKind.DELETE
                    and change.resource_type == _KSM_APP_RESOURCE_TYPE
                ):
                    app_uid_or_name = change.keeper_uid or name
                    if dry_run:
                        outcomes.append(
                            ApplyOutcome(
                                uid_ref=change.uid_ref or name,
                                keeper_uid=change.keeper_uid or "",
                                action="delete",
                                details={
                                    "dry_run": True,
                                    "purge": False,
                                    "force": True,
                                },
                            )
                        )
                        continue
                    self.ksm_app_remove(app_uid_or_name, purge=False, force=True)
                    self._ksm_app_rows_cache = None
                    outcomes.append(
                        ApplyOutcome(
                            uid_ref=change.uid_ref or name,
                            keeper_uid=change.keeper_uid or "",
                            action="delete",
                            details={
                                "dry_run": False,
                                "purge": False,
                                "force": True,
                                "removed": True,
                            },
                        )
                    )
                    continue
                if (
                    change.kind is ChangeKind.UPDATE
                    and change.resource_type == _KSM_APP_RESOURCE_TYPE
                ):
                    # Metadata update (name change) — delegate to KSMCommand.update_app.
                    new_name = str(change.after.get("name") or "").strip()
                    app_uid_or_name = change.keeper_uid or name
                    if not new_name:
                        raise CapabilityError(
                            reason="KSM app UPDATE change has no new 'name' in after-dict",
                            uid_ref=change.uid_ref or name,
                            resource_type=change.resource_type,
                            next_action="refresh plan from live KSM state",
                        )
                    try:
                        from keepercommander.commands.ksm import (
                            KSMCommand,  # noqa: PLC0415
                        )
                    except (ImportError, AttributeError) as exc:
                        raise CapabilityError(
                            reason=f"Commander KSMCommand is unavailable: {exc}",
                            uid_ref=change.uid_ref or name,
                            resource_type=change.resource_type,
                            next_action="upgrade keepercommander",
                        ) from exc
                    if dry_run:
                        outcomes.append(
                            ApplyOutcome(
                                uid_ref=change.uid_ref or name,
                                keeper_uid=change.keeper_uid or "",
                                action="update",
                                details={
                                    "dry_run": True,
                                    "new_name": new_name,
                                },
                            )
                        )
                        continue
                    if not hasattr(KSMCommand, "update_app"):
                        raise CapabilityError(
                            reason="Commander KSMCommand has no update_app API",
                            uid_ref=change.uid_ref or name,
                            resource_type=change.resource_type,
                            next_action="need KSMCommand.update_app(params, app_name_or_uid, new_name)",
                        )

                    def _run_update_app() -> None:
                        params = self._get_keeper_params()
                        KSMCommand.update_app(params, app_uid_or_name, new_name)

                    try:
                        self._with_keeper_session_refresh(_run_update_app)
                    except CapabilityError:
                        raise
                    except Exception as exc:
                        raise CapabilityError(
                            reason=f"KSM app rename failed: {type(exc).__name__}: {exc}",
                            uid_ref=change.uid_ref or name,
                            resource_type=change.resource_type,
                            next_action="verify the app exists and the new name is unique",
                        ) from exc
                    self._ksm_app_rows_cache = None
                    outcomes.append(
                        ApplyOutcome(
                            uid_ref=change.uid_ref or name,
                            keeper_uid=change.keeper_uid or "",
                            action="update",
                            details={
                                "dry_run": False,
                                "new_name": new_name,
                            },
                        )
                    )
                    continue

                if (
                    change.kind is ChangeKind.UPDATE
                    and change.resource_type == _KSM_CLIENT_RESOURCE_TYPE
                ):
                    if change.after.get("rotate"):
                        raise CapabilityError(
                            reason="KSM client rotation is not implemented",
                            uid_ref=change.uid_ref or name,
                            resource_type=change.resource_type,
                            next_action=(
                                "Commander 18.0.0 has no `secrets-manager client rotate` "
                                "verb; remove the old client with `secrets-manager client "
                                "remove` and register a new one with `secrets-manager "
                                "client add`"
                            ),
                        )
                    app_uid = _ksm_client_app_uid(change)
                    client_ids = _ksm_client_identifiers(change)
                    client_id = client_ids[0] if client_ids else ""
                    command = self._ksm_client_edit_argv(change, app_uid, client_id)
                    if dry_run:
                        outcomes.append(
                            ApplyOutcome(
                                uid_ref=change.uid_ref or name,
                                keeper_uid=change.keeper_uid or "",
                                action="update",
                                details={
                                    "dry_run": True,
                                    "app_uid": app_uid,
                                    "client_identifier": client_id,
                                    "command": command,
                                },
                            )
                        )
                        continue
                    self.ksm_client_edit(command)
                    outcomes.append(
                        ApplyOutcome(
                            uid_ref=change.uid_ref or name,
                            keeper_uid=change.keeper_uid or f"{app_uid}|{client_id}",
                            action="update",
                            details={
                                "dry_run": False,
                                "app_uid": app_uid,
                                "client_identifier": client_id,
                                "command": command,
                            },
                        )
                    )
                    continue

                if change.kind in (ChangeKind.UPDATE, ChangeKind.DELETE):
                    raise CapabilityError(
                        reason=_KSM_CREATE_ONLY_UNSUPPORTED_REASON,
                        uid_ref=change.uid_ref or name,
                        resource_type=change.resource_type,
                        next_action=(
                            "apply ksm_app create/delete rows or existing ksm_record_share "
                            "editable updates with Commander; use mock provider for full "
                            "offline KSM lifecycle simulation"
                        ),
                    )
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=change.uid_ref or name,
                        keeper_uid=change.keeper_uid or "",
                        action="noop",
                        details=details,
                    )
                )
                continue

            if (
                change.kind is ChangeKind.CREATE
                and change.resource_type == _KSM_CLIENT_RESOURCE_TYPE
            ):
                app_uid = _ksm_client_app_uid(change)
                # Resolve in-plan: if the manifest's app was just created in
                # this same apply, map the uid_ref leaf to its real UID. The
                # raw leaf (e.g. "ksm.craig.demoview-gateway") is not a valid
                # name OR UID for KSMCommand.add_client.
                app_uid = app_uid_by_uid_ref.get(app_uid, app_uid)
                add_kwargs = ksm_client_add_kwargs(change.after)
                if dry_run:
                    outcomes.append(
                        ApplyOutcome(
                            uid_ref=change.uid_ref or name,
                            keeper_uid=change.keeper_uid or "",
                            action="create",
                            details={
                                "dry_run": True,
                                "app_uid": app_uid,
                                "count": add_kwargs["count"],
                                "unlock_ip": add_kwargs["unlock_ip"],
                                "first_access_expire_on": add_kwargs["first_access_expire_on"],
                                "access_expire_in_min": add_kwargs["access_expire_in_min"],
                                "client_name": add_kwargs["client_name"],
                                "config_init": add_kwargs["config_init"],
                            },
                        )
                    )
                    continue
                if not app_uid:
                    raise CapabilityError(
                        reason="KSM client create requires after.app_uid_ref",
                        uid_ref=change.uid_ref or name,
                        resource_type=change.resource_type,
                        next_action="refresh plan from a keeper-ksm.v1 manifest with clients[].app_uid_ref",
                    )
                tokens = self.ksm_client_add(app_uid, **add_kwargs)
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=change.uid_ref or name,
                        keeper_uid=change.keeper_uid or app_uid,
                        action="create",
                        details={
                            "dry_run": False,
                            "app_uid": app_uid,
                            **ksm_client_token_summary(tokens),
                        },
                    )
                )
                continue

            if change.kind is ChangeKind.CREATE and change.resource_type == "ksm_token":
                if not _supports_secrets_manager_token_add():
                    raise CapabilityError(
                        reason=(
                            "KSM token create requires Commander capability "
                            "`secrets-manager token add <app_uid>`"
                        ),
                        uid_ref=change.uid_ref or name,
                        resource_type=change.resource_type,
                        next_action=(
                            "install a Commander build that exposes "
                            "`secrets-manager token add <app_uid>`"
                        ),
                    )
                outcomes.append(
                    self._apply_ksm_token_add(
                        change,
                        plan,
                        dry_run=dry_run,
                        app_uid_by_uid_ref=app_uid_by_uid_ref,
                    )
                )
                continue

            if change.kind is ChangeKind.CREATE and change.resource_type == "ksm_record_share":
                app_uid, secret_uid = _ksm_share_keeper_uids(change)
                # Resolve uid_ref leaf to the live Keeper UID (covers both
                # apps created earlier in this same apply and pre-existing
                # NOOP apps whose uid_ref was seeded into the map above).
                app_uid = app_uid_by_uid_ref.get(app_uid, app_uid)
                # Resolve record uid_ref to a real Keeper UID via vault
                # markers. uid_refs look like "vault.demo.ci-deploy-token";
                # real Keeper UIDs are 22-char base64url. Skip resolution when
                # it already looks like a Keeper UID (only a-z, A-Z, 0-9,
                # +, /, _, - and exactly 22 chars or has the pipe separator).
                if "|" not in secret_uid and not _looks_like_keeper_uid(secret_uid):
                    try:
                        secret_uid = self._sharing_resolve_record_ref(secret_uid)
                    except Exception:
                        pass  # leave uid as-is; Commander will surface the real error
                editable = _ksm_change_bool(change, "editable")
                if dry_run:
                    outcomes.append(
                        ApplyOutcome(
                            uid_ref=change.uid_ref or name,
                            keeper_uid=change.keeper_uid or "",
                            action="create",
                            details={
                                "dry_run": True,
                                "app_uid": app_uid,
                                "secret_uid": secret_uid,
                                "editable": editable,
                            },
                        )
                    )
                    continue
                if not app_uid or not secret_uid:
                    raise CapabilityError(
                        reason="KSM record share create requires resolvable app and secret UIDs",
                        uid_ref=change.uid_ref or name,
                        resource_type=change.resource_type,
                        next_action=(
                            "set after.app_uid_ref and after.record_uid_ref on the share row, "
                            "or change.keeper_uid as `<app_uid>|<secret_uid>`"
                        ),
                    )
                self.ksm_app_share_add(app_uid, [secret_uid], editable)
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=change.uid_ref or name,
                        keeper_uid=f"{app_uid}|{secret_uid}",
                        action="create",
                        details={
                            "dry_run": False,
                            "app_uid": app_uid,
                            "secret_uid": secret_uid,
                            "editable": editable,
                        },
                    )
                )
                continue

            if change.resource_type == "ksm_config_output":
                # config_output writes require exchanging the one-time client
                # bootstrap token with the KSM SDK — Commander has no verb for
                # this.  Record a skip so apply can continue and the caller can
                # generate the file manually from the one-time token printed by
                # `keeper secrets-manager client add`.
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=change.uid_ref or name,
                        keeper_uid=change.keeper_uid or "",
                        action="skip",
                        details={
                            "reason": (
                                "ksm_config_output is not supported by CommanderCliProvider; "
                                "run `keeper secrets-manager client add --app <app> "
                                "--name <client> --unlock-ip` and import the one-time token "
                                "with `ksm config import <token>` or write it to "
                                f"{change.after.get('output_path', '~/.keeper/ksm-config.json')}"
                            )
                        },
                    )
                )
                continue

            if change.resource_type != _KSM_APP_RESOURCE_TYPE:
                raise CapabilityError(
                    reason=_KSM_CREATE_ONLY_UNSUPPORTED_REASON,
                    uid_ref=change.uid_ref or name,
                    resource_type=change.resource_type,
                    next_action=(
                        "apply only ksm_app create rows with Commander; use mock provider "
                        "or CLI for unsupported KSM resource creates (e.g. config outputs)"
                    ),
                )

            if dry_run:
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=change.uid_ref or name,
                        keeper_uid="",
                        action="create",
                        details={"dry_run": True, "marker_written": False},
                    )
                )
                continue

            try:
                from keepercommander.commands.ksm import KSMCommand  # noqa: PLC0415
            except (ImportError, AttributeError) as exc:
                raise CapabilityError(
                    reason=f"Commander KSMCommand is unavailable: {exc}",
                    uid_ref=change.uid_ref or name,
                    resource_type=change.resource_type,
                    next_action=(
                        "upgrade keepercommander to a version that provides "
                        "keepercommander.commands.ksm.KSMCommand"
                    ),
                ) from exc

            try:
                from keepercommander import api as commander_api  # noqa: PLC0415
            except (ImportError, AttributeError):
                commander_api = None

            if target_mc is not None:
                # MC-scope create: run inside _with_mc_context so the app lands in the MC tenant.
                # Skip MSP-parent duplicate check: _ksm_app_rows() lists MSP-parent apps, not MC apps.
                def _mc_create(mc_params: Any) -> str:
                    if not hasattr(KSMCommand, "add_new_v5_app"):
                        raise CapabilityError(
                            reason="Commander KSMCommand has no add_new_v5_app(params, name) API",
                            uid_ref=change.uid_ref or name,
                            resource_type=change.resource_type,
                            next_action="need KSMCommand.add_new_v5_app(params, name)",
                        )
                    result = KSMCommand.add_new_v5_app(mc_params, name)
                    if commander_api is not None and hasattr(commander_api, "sync_down"):
                        commander_api.sync_down(mc_params)
                    uid = _ksm_create_result_uid(result)
                    if not uid and hasattr(KSMCommand, "get_app_record"):
                        uid = _ksm_app_record_uid(KSMCommand.get_app_record(mc_params, name))
                    if not uid:
                        raise CapabilityError(
                            reason=f"KSM app create returned no UID for {name!r} in MC {target_mc!r}",
                            uid_ref=change.uid_ref or name,
                            resource_type=change.resource_type,
                            next_action="inspect Commander KSM app-create output and retry after cleanup",
                        )
                    return uid

                try:
                    app_uid = self._with_mc_context(target_mc, _mc_create)
                except CapabilityError:
                    raise
                except Exception as exc:
                    raise CapabilityError(
                        reason=f"KSM app create in MC {target_mc!r} failed: {type(exc).__name__}: {exc}",
                        uid_ref=change.uid_ref or name,
                        resource_type=change.resource_type,
                        next_action="verify MC session is valid and KSM app-create permissions exist in the MC",
                    ) from exc
            else:
                # MSP-parent or direct-enterprise create: check for existing app first.
                duplicate = next(
                    (
                        row
                        for row in self._ksm_app_rows()
                        if str(row.get("app_title", "")).casefold() == name.casefold()
                    ),
                    None,
                )
                if duplicate is not None:
                    raise ConflictError(
                        reason=f"KSM application {name!r} already exists; refusing create",
                        uid_ref=change.uid_ref or name,
                        resource_type=change.resource_type,
                        live_identifier=str(
                            duplicate.get("app_uid") or duplicate.get("app_title") or name
                        ),
                        next_action="refresh plan from live KSM state or rename the application",
                        context={"live": duplicate},
                    )

                def _run_create() -> str:
                    params = self._get_keeper_params()
                    if not hasattr(KSMCommand, "add_new_v5_app"):
                        raise CapabilityError(
                            reason="Commander KSMCommand has no add_new_v5_app(params, name) API",
                            uid_ref=change.uid_ref or name,
                            resource_type=change.resource_type,
                            next_action="need KSMCommand.add_new_v5_app(params, name)",
                        )
                    result = KSMCommand.add_new_v5_app(params, name)
                    if commander_api is not None and hasattr(commander_api, "sync_down"):
                        commander_api.sync_down(params)
                    uid = _ksm_create_result_uid(result)
                    if not uid and hasattr(KSMCommand, "get_app_record"):
                        uid = _ksm_app_record_uid(KSMCommand.get_app_record(params, name))
                    if not uid:
                        raise CapabilityError(
                            reason=f"Commander KSMCommand created no resolvable app UID for {name!r}",
                            uid_ref=change.uid_ref or name,
                            resource_type=change.resource_type,
                            next_action="inspect Commander KSM app-create output and retry after cleanup",
                        )
                    return uid

                try:
                    app_uid = self._with_keeper_session_refresh(_run_create)
                except CapabilityError:
                    raise
                except Exception as exc:
                    raise CapabilityError(
                        reason=f"KSM application create failed: {type(exc).__name__}: {exc}",
                        uid_ref=change.uid_ref or name,
                        resource_type=change.resource_type,
                        next_action="verify Keeper Secrets Manager application create permissions",
                    ) from exc

            # Memo the just-created UID so downstream client/token rows in
            # this same plan can resolve `app_uid_ref` to the live UID.
            if change.uid_ref:
                app_uid_by_uid_ref[_ref_leaf(change.uid_ref, "keeper-ksm:apps:")] = app_uid
            marker = encode_marker(
                uid_ref=change.uid_ref or name,
                manifest=plan.manifest_name,
                resource_type=change.resource_type,
                last_applied_at=utc_timestamp(),
            )
            # Marker write is best-effort for ApplicationRecord (KSM v5 apps);
            # _write_marker returns False when it gracefully skips on
            # ApplicationRecord (see vault.py docstring). Record the honest
            # outcome rather than always claiming True.
            marker_written = self._write_marker(app_uid, marker)
            self._ksm_app_rows_cache = None
            outcomes.append(
                ApplyOutcome(
                    uid_ref=change.uid_ref or name,
                    keeper_uid=app_uid,
                    action="create",
                    details={"dry_run": False, "marker_written": bool(marker_written)},
                )
            )
            # Y₃.3 gap-D partial-live wire: post-create owner share.
            # owner_user_uid_ref is set by the schema (Y₃.2); share_app is called here
            # as a best-effort ownership proxy (Commander add_new_v5_app has no owner= param).
            owner_ref = str(change.after.get("owner_user_uid_ref") or "").strip()
            if owner_ref:
                outcomes.append(
                    self._apply_ksm_app_owner_share(app_uid, owner_ref, dry_run=dry_run)
                )
        return outcomes

    def adopt_managed_companies(
        self,
        plan: Plan,
        *,
        dry_run: bool = False,  # noqa: ARG002
    ) -> list[ApplyOutcome]:
        """Reject MSP marker adoption on Commander until a marker writer exists."""
        first = next(iter(_msp_plan_changes(plan)), None)
        raise CapabilityError(
            reason=_MSP_MARKER_UNSUPPORTED_REASON,
            uid_ref=(first.uid_ref if first else None),
            resource_type=(first.resource_type if first else "managed_company"),
            next_action=(
                "use the mock provider for offline adoption tests; wait for a Commander "
                "managed-company metadata writer before live MSP marker import"
            ),
        )

    def _apply_ksm_token_add(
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
            raise CapabilityError(
                reason="KSM token create requires after.app_uid_ref",
                uid_ref=change.uid_ref or name,
                resource_type=change.resource_type,
                next_action="refresh plan from a keeper-ksm.v1 manifest with tokens[].app_uid_ref",
            )
        argv = ["secrets-manager", "token", "add", app_uid]
        if dry_run:
            return ApplyOutcome(
                uid_ref=change.uid_ref or name,
                keeper_uid="",
                action="create",
                details={"dry_run": True, "command": argv},
            )
        _throttle_otat_request_rate()
        token_output = self._run_cmd(argv)
        # Y₁.4 gap-B: capture OTAT URL from verb output.
        # L063 redaction: NEVER log the raw URL — derive a stable uid from SHA-256
        # so the operator can match apply output to their vault/audit trail.
        # The URL itself is only stored inside the Commander session keychain or
        # returned from the token_output by the CLI; it is not replicated here.
        otat_url = _extract_otat_url(token_output)
        otat_present = bool(otat_url)
        stashed_uid = (
            "otat-" + hashlib.sha256(otat_url.encode()).hexdigest()[:16] if otat_url else ""
        )
        return ApplyOutcome(
            uid_ref=change.uid_ref or name,
            keeper_uid=stashed_uid,  # empty string if OTAT URL not parseable from output
            action="create",
            details={
                "dry_run": False,
                "command": argv,
                "token_created": True,
                "otat_present": otat_present,
                # stashed_uid is a SHA-256 prefix of the OTAT URL — traceability
                # without URL exposure. Operator can match via Commander KSM token list.
                "stashed_uid": stashed_uid,
            },
        )

    def _create_ksm_app(self, app_name: str) -> str:
        """Create a KSM application in the current Commander session."""
        name = app_name.strip()
        if not name:
            raise CapabilityError(
                reason="KSM application create requires a name",
                next_action="set a non-empty ksm_application_name",
            )
        duplicate = next(
            (
                row
                for row in self._ksm_app_rows()
                if str(row.get("app_title") or "").casefold() == name.casefold()
            ),
            None,
        )
        if duplicate is not None:
            return str(duplicate.get("app_uid") or "")

        try:
            from keepercommander.commands.ksm import KSMCommand  # noqa: PLC0415
        except (ImportError, AttributeError) as exc:
            raise CapabilityError(
                reason=f"Commander KSMCommand is unavailable: {exc}",
                next_action=(
                    "upgrade keepercommander to a version that provides "
                    "keepercommander.commands.ksm.KSMCommand"
                ),
            ) from exc

        if not hasattr(KSMCommand, "add_new_v5_app"):
            raise CapabilityError(
                reason="Commander KSMCommand has no add_new_v5_app(params, name) API",
                next_action="need KSMCommand.add_new_v5_app(params, name)",
            )

        try:
            from keepercommander import api as commander_api  # noqa: PLC0415
        except (ImportError, AttributeError):
            commander_api = None

        def create_with_params(params: Any) -> str:
            result = KSMCommand.add_new_v5_app(params, name)
            if commander_api is not None and hasattr(commander_api, "sync_down"):
                commander_api.sync_down(params)
            uid = _ksm_create_result_uid(result)
            if not uid and hasattr(KSMCommand, "get_app_record"):
                uid = _ksm_app_record_uid(KSMCommand.get_app_record(params, name))
            if not uid:
                raise CapabilityError(
                    reason=f"Commander KSMCommand created no resolvable app UID for {name!r}",
                    next_action="inspect Commander KSM app-create output and retry after cleanup",
                )
            return uid

        target_mc = (
            self._manifest_source.get("target_mc")
            if isinstance(getattr(self, "_manifest_source", None), Mapping)
            else None
        )
        try:
            if target_mc is not None:
                app_uid = self._with_mc_context(target_mc, create_with_params)
            else:
                app_uid = self._with_keeper_session_refresh(
                    lambda: create_with_params(self._get_keeper_params())
                )
        except CapabilityError:
            raise
        except Exception as exc:  # noqa: BLE001 - intentional broad catch: KSM share apply outcome boundary
            raise CapabilityError(
                reason=f"KSM application create failed: {type(exc).__name__}: {exc}",
                next_action="verify Keeper Secrets Manager application create permissions",
            ) from exc

        if hasattr(self, "_ksm_app_rows_cache"):
            self._ksm_app_rows_cache = None
        return app_uid

    def _apply_ksm_app_owner_share(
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
            from keepercommander.commands.ksm import KSMCommand  # noqa: PLC0415
        except (ImportError, AttributeError):
            return ApplyOutcome(
                uid_ref=app_uid,
                keeper_uid="",
                action="skipped",
                details={"message": "Commander has no share_app; ownership wire pending"},
            )

        if not hasattr(KSMCommand, "share_app"):
            return ApplyOutcome(
                uid_ref=app_uid,
                keeper_uid="",
                action="skipped",
                details={"message": "Commander has no share_app; ownership wire pending"},
            )

        def _run_share() -> None:
            params = self._get_keeper_params()
            KSMCommand.share_app(params, app_uid, owner_email, is_admin=False, unshare=False)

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

    def _ksm_app_rows(self) -> list[dict[str, str]]:
        """Return KSM application rows, caching the JSON payload per provider.

        Empty-state bootstrap: Commander's
        ``secrets-manager app list --format json`` returns ``rc=1`` with empty
        stdout on a fresh MC that has zero KSM apps. That's a fragile contract
        — the call succeeded (no apps to list) but the exit code says failure.
        We treat ``rc=1`` + benign (empty / whitespace-only) stdout AND
        stderr as the empty inventory it actually represents; auth or
        permission failures (signalled by recognisable stderr tokens) still
        propagate so we don't silently mask real problems.
        """
        if self._ksm_app_rows_cache is not None:
            return self._ksm_app_rows_cache
        try:
            raw = self._run_cmd(["secrets-manager", "app", "list", "--format", "json"])
        except CapabilityError as exc:
            if not _ksm_app_list_error_is_empty_inventory(exc):
                raise
            self._ksm_app_rows_cache = []
            return self._ksm_app_rows_cache
        data = _load_json(raw, command="secrets-manager app list --format json")
        if isinstance(data, dict):
            items = data.get("applications") or []
        elif isinstance(data, list):
            items = data
        else:
            items = []
        rows: list[dict[str, str]] = []
        for item in items:
            if not isinstance(item, dict):
                continue
            rows.append(
                {
                    "app_title": str(
                        item.get("app_name")
                        or item.get("title")
                        or item.get("name")
                        or item.get("application_name")
                        or ""
                    ),
                    "app_uid": str(
                        item.get("app_uid") or item.get("uid") or item.get("application_uid") or ""
                    ),
                }
            )
        self._ksm_app_rows_cache = rows
        return rows

    def ksm_app_remove(
        self,
        app_name_or_uid: str,
        *,
        purge: bool = False,
        force: bool = False,
    ) -> None:
        """Remove a KSM application through Commander's in-process API."""
        try:
            from keepercommander import api as commander_api
            from keepercommander.commands.ksm import KSMCommand
        except (ImportError, AttributeError) as exc:
            raise CapabilityError(
                reason=f"Commander KSMCommand is unavailable: {exc}",
                next_action=(
                    "upgrade keepercommander to a version that provides "
                    "KSMCommand.remove_v5_app(params, app_name_or_uid, purge, force)"
                ),
            ) from exc

        def run_once() -> None:
            params = self._get_keeper_params()
            if not hasattr(KSMCommand, "remove_v5_app"):
                raise CapabilityError(
                    reason="Commander KSMCommand has no remove_v5_app API",
                    next_action="need KSMCommand.remove_v5_app(params, app_name_or_uid, purge, force)",
                )
            KSMCommand.remove_v5_app(params, app_name_or_uid, purge, force)
            if hasattr(commander_api, "sync_down"):
                commander_api.sync_down(params)

        try:
            self._with_keeper_session_refresh(run_once)
        except CapabilityError:
            raise
        except Exception as exc:
            raise CapabilityError(
                reason=f"KSM application delete failed: {type(exc).__name__}: {exc}",
                next_action="verify Keeper Secrets Manager application delete permissions",
            ) from exc

    def ksm_app_share_update(
        self,
        app_uid: str,
        secret_uids: list[str],
        editable: bool,
    ) -> None:
        """Update editable permission on secrets already shared to a KSM app."""
        try:
            from keepercommander import api as commander_api
            from keepercommander.commands.ksm import KSMCommand
        except (ImportError, AttributeError) as exc:
            raise CapabilityError(
                reason=f"Commander KSMCommand is unavailable: {exc}",
                next_action=(
                    "upgrade keepercommander to a version that provides "
                    "KSMCommand.update_app_share(params, secret_uids, app_uid, editable)"
                ),
            ) from exc

        def run_once() -> None:
            params = self._get_keeper_params()
            if not hasattr(KSMCommand, "update_app_share"):
                raise CapabilityError(
                    reason="Commander KSMCommand has no update_app_share API",
                    next_action=(
                        "need KSMCommand.update_app_share(params, secret_uids, "
                        "app_name_or_uid, is_editable)"
                    ),
                )
            if hasattr(commander_api, "sync_down"):
                commander_api.sync_down(params)
            KSMCommand.update_app_share(params, secret_uids, app_uid, editable)
            if hasattr(commander_api, "sync_down"):
                commander_api.sync_down(params)

        try:
            self._with_keeper_session_refresh(run_once)
        except CapabilityError:
            raise
        except Exception as exc:
            raise CapabilityError(
                reason=f"KSM app share update failed: {type(exc).__name__}: {exc}",
                next_action="verify the secret is already shared with this KSM app",
            ) from exc

    def ksm_app_share_remove(
        self,
        app_uid: str,
        secret_uids: list[str],
    ) -> None:
        """Remove record/shared-folder grants from a KSM app."""
        try:
            from keepercommander import api as commander_api
            from keepercommander.commands.ksm import KSMCommand
        except (ImportError, AttributeError) as exc:
            raise CapabilityError(
                reason=f"Commander KSMCommand is unavailable: {exc}",
                next_action=(
                    "upgrade keepercommander to a version that provides "
                    "KSMCommand.remove_share(params, app_uid, secret_uids)"
                ),
            ) from exc

        def run_once() -> None:
            params = self._get_keeper_params()
            if not hasattr(KSMCommand, "remove_share"):
                raise CapabilityError(
                    reason="Commander KSMCommand has no remove_share API",
                    next_action=(
                        "need KSMCommand.remove_share(params, app_name_or_uid, secret_uids); "
                        "manual fallback: keeper secrets-manager share remove --app "
                        "<app_uid> --secret <record_or_shared_folder_uid>"
                    ),
                )
            if hasattr(commander_api, "sync_down"):
                commander_api.sync_down(params)
            KSMCommand.remove_share(params, app_uid, secret_uids)
            if hasattr(commander_api, "sync_down"):
                commander_api.sync_down(params)

        try:
            self._with_keeper_session_refresh(run_once)
        except CapabilityError:
            raise
        except Exception as exc:
            raise CapabilityError(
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
            from keepercommander import api as commander_api
            from keepercommander.commands.ksm import KSMCommand
        except (ImportError, AttributeError) as exc:
            raise CapabilityError(
                reason=f"Commander KSMCommand is unavailable: {exc}",
                next_action=(
                    "upgrade keepercommander to a version that provides "
                    "KSMCommand.add_app_share(params, secret_uids, app_uid, editable)"
                ),
            ) from exc

        def run_once() -> None:
            params = self._get_keeper_params()
            if not hasattr(KSMCommand, "add_app_share"):
                raise CapabilityError(
                    reason="Commander KSMCommand has no add_app_share API",
                    next_action=(
                        "run manually: keeper secrets-manager app share <app_uid> "
                        "--record-uid <record_uid>"
                    ),
                )
            if hasattr(commander_api, "sync_down"):
                commander_api.sync_down(params)
            KSMCommand.add_app_share(params, secret_uids, app_uid, editable)
            if hasattr(commander_api, "sync_down"):
                commander_api.sync_down(params)

        try:
            self._with_keeper_session_refresh(run_once)
        except CapabilityError:
            raise
        except Exception as exc:
            raise CapabilityError(
                reason=f"KSM app share create failed: {type(exc).__name__}: {exc}",
                next_action=(
                    "keeper secrets-manager app share <app_uid> --record-uid <record_uid>"
                ),
            ) from exc

    def _ksm_client_edit_argv(
        self,
        change: Change,
        app_uid: str,
        client_identifier: str,
    ) -> list[str]:
        if not app_uid or not client_identifier:
            raise CapabilityError(
                reason="KSM client update requires app_uid_ref and client identifier",
                uid_ref=change.uid_ref or _ksm_change_name(change),
                resource_type=change.resource_type,
                next_action=(
                    "refresh live KSM state so change.keeper_uid is `<app_uid>|<client_id>` "
                    "or set app_uid_ref plus client_id/client_name"
                ),
            )
        argv = [
            "secrets-manager",
            "client",
            "edit",
            "--app",
            app_uid,
            "--client",
            client_identifier,
        ]
        before = change.before or {}
        after = change.after or {}
        name = str(after.get("name") or after.get("client_name") or "").strip()
        before_name = str(before.get("name") or before.get("client_name") or "").strip()
        if name and name != before_name:
            argv.extend(["--name", name])
        if "unlock_ip" in after or "unlockIp" in after:
            unlock_ip = _ksm_change_bool(
                change,
                "unlockIp" if "unlockIp" in after and "unlock_ip" not in after else "unlock_ip",
            )
            before_unlock = _ksm_change_bool(
                Change(
                    kind=change.kind,
                    uid_ref=change.uid_ref,
                    resource_type=change.resource_type,
                    title=change.title,
                    before=before,
                    after=before,
                ),
                "unlockIp" if "unlockIp" in before and "unlock_ip" not in before else "unlock_ip",
            )
            if unlock_ip != before_unlock:
                argv.append("--unlock-ip" if unlock_ip else "--lock-ip")
        if after.get("allowed_ips") != before.get("allowed_ips"):
            for ip in after.get("allowed_ips") or []:
                argv.extend(["--allowed-ip", str(ip)])
        if len(argv) == 7:
            raise CapabilityError(
                reason="KSM client update has no editable fields",
                uid_ref=change.uid_ref or _ksm_change_name(change),
                resource_type=change.resource_type,
                next_action="set name, unlock_ip, or allowed_ips on the client change",
            )
        return argv

    def ksm_client_edit(self, argv: list[str]) -> None:
        """Update an existing KSM client device via Commander's CLI surface."""
        try:
            self._run_cmd(argv)
        except CapabilityError:
            raise
        except Exception as exc:
            raise CapabilityError(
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
            from keepercommander import api as commander_api
            from keepercommander.commands.ksm import KSMCommand
        except (ImportError, AttributeError) as exc:
            raise CapabilityError(
                reason=f"Commander KSMCommand is unavailable: {exc}",
                next_action=(
                    "upgrade keepercommander to a version that provides "
                    "KSMCommand.add_client(params, app_uid, ...)"
                ),
            ) from exc

        def run_once() -> Any:
            params = self._get_keeper_params()
            if not hasattr(KSMCommand, "add_client"):
                raise CapabilityError(
                    reason="Commander KSMCommand has no add_client API",
                    next_action=(
                        "need KSMCommand.add_client(params, app_name_or_uid, count, "
                        "unlock_ip, first_access_expire_on, access_expire_in_min, ...); "
                        "manual fallback: keeper secrets-manager client add --app <app_uid>"
                    ),
                )
            if hasattr(commander_api, "sync_down"):
                commander_api.sync_down(params)
            return KSMCommand.add_client(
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
            raise CapabilityError(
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
            from keepercommander import api as commander_api
            from keepercommander.commands.ksm import KSMCommand
        except (ImportError, AttributeError) as exc:
            raise CapabilityError(
                reason=f"Commander KSMCommand is unavailable: {exc}",
                next_action=(
                    "upgrade keepercommander to a version that provides "
                    "KSMCommand.remove_client(params, app_uid, client_names_and_hashes, force)"
                ),
            ) from exc

        def run_once() -> None:
            params = self._get_keeper_params()
            remove_all = any(item in {"*", "all"} for item in client_identifiers)
            if remove_all:
                if not hasattr(KSMCommand, "remove_all_clients"):
                    raise CapabilityError(
                        reason="Commander KSMCommand has no remove_all_clients API",
                        next_action=(
                            "need KSMCommand.remove_all_clients(params, app_name_or_uid, force); "
                            "manual fallback: keeper secrets-manager client remove --app "
                            "<app_uid> --client all --force"
                        ),
                    )
                KSMCommand.remove_all_clients(params, app_uid, force)
            else:
                if not hasattr(KSMCommand, "remove_client"):
                    raise CapabilityError(
                        reason="Commander KSMCommand has no remove_client API",
                        next_action=(
                            "need KSMCommand.remove_client(params, app_name_or_uid, "
                            "client_names_and_hashes, force); manual fallback: keeper "
                            "secrets-manager client remove --app <app_uid> --client "
                            "<name_or_id> --force"
                        ),
                    )
                KSMCommand.remove_client(params, app_uid, client_identifiers, force=force)
            if hasattr(commander_api, "sync_down"):
                commander_api.sync_down(params)

        try:
            self._with_keeper_session_refresh(run_once)
        except CapabilityError:
            raise
        except Exception as exc:
            raise CapabilityError(
                reason=f"KSM client removal failed: {type(exc).__name__}: {exc}",
                next_action=(
                    "keeper secrets-manager client remove --app <app_uid> "
                    "--client <name_or_id> --force"
                ),
            ) from exc

    def _ksm_app_marker(self, app_uid: str) -> dict[str, Any] | None:
        """Best-effort read of the SDK ownership marker from a KSM app record."""
        try:
            raw = self._run_cmd(["get", app_uid, "--format", "json"])
            item = _load_json(raw, command="get <ksm_app_uid> --format json")
        except CapabilityError:
            return None
        if not isinstance(item, dict):
            return None
        marker = decode_marker(_extract_marker_field(item))
        return marker if isinstance(marker, dict) else None

    def _ksm_app_share_rows(self, app_uid: str, *, app_uid_ref: str) -> list[dict[str, Any]]:
        """Best-effort KSM app-share readback for editable-permission updates."""
        try:
            from keepercommander import utils
            from keepercommander.commands.ksm import KSMCommand
        except (ImportError, AttributeError):
            return []
        if not hasattr(KSMCommand, "get_app_info"):
            return []

        def run_once() -> list[dict[str, Any]]:
            params = self._get_keeper_params()
            app_infos = KSMCommand.get_app_info(params, app_uid) or []
            rows: list[dict[str, Any]] = []
            for app_info in app_infos:
                for share in getattr(app_info, "shares", None) or []:
                    share_type = getattr(share, "shareType", None)
                    if str(share_type) not in {"0", "SHARE_TYPE_RECORD"}:
                        continue
                    secret_uid_raw = getattr(share, "secretUid", None)
                    if isinstance(secret_uid_raw, bytes):
                        secret_uid = utils.base64_url_encode(secret_uid_raw)
                    else:
                        secret_uid = str(secret_uid_raw or "")
                    if not secret_uid:
                        continue
                    rows.append(
                        {
                            "record_uid_ref": self._vault_record_ref_for_uid(secret_uid),
                            "app_uid_ref": f"keeper-ksm:apps:{app_uid_ref}",
                            "editable": bool(getattr(share, "editable", False)),
                            "keeper_uid": f"{app_uid}|{secret_uid}",
                        }
                    )
            return rows

        try:
            return self._with_keeper_session_refresh(run_once)
        except Exception:  # noqa: BLE001 - intentional broad catch: KSM readback fallback
            return []

    def _gateway_bound_app_name(self, row: dict[str, str]) -> tuple[str | None, str | None]:
        """Resolve the KSM app title for a gateway row, or explain why not."""
        app_title = row.get("app_title") or ""
        if app_title:
            return app_title, None

        app_uid = row.get("app_uid") or ""
        next_action = (
            "next_action=confirm the gateway's bound KSM application in the Keeper UI "
            "(PAM Gateway details / Secrets Manager Applications) and update the manifest "
            "or tenant to match"
        )
        if not app_uid:
            return (
                None,
                "CLI output exposed neither a KSM app name nor a KSM app UID for this gateway; "
                f"`secrets-manager app list --format json` is application-only and cannot link "
                f"an unlabelled gateway to an app. {next_action}",
            )

        try:
            app_rows = self._ksm_app_rows()
        except (CapabilityError, OSError) as exc:
            return (
                None,
                "CLI output exposed only KSM app UID "
                f"'{app_uid}', and `secrets-manager app list --format json` could not be read: "
                f"{exc}. {next_action}",
            )

        app_by_uid = {item["app_uid"]: item for item in app_rows if item.get("app_uid")}
        resolved = app_by_uid.get(app_uid)
        if resolved and resolved.get("app_title"):
            return resolved["app_title"], None
        return (
            None,
            "CLI output exposed only KSM app UID "
            f"'{app_uid}', and `secrets-manager app list --format json` did not resolve it "
            f"to a visible application name. {next_action}",
        )
