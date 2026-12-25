"""KSM app usage report from offline mock state or Commander JSON."""

from __future__ import annotations

import io
import json
from collections import Counter
from collections.abc import Mapping, Sequence
from typing import Any

from rich.console import Console
from rich.table import Table

import keeper_manifest.cli._report.runner as keeper_runner
from keeper_manifest.cli._report.common import (
    is_commander_cli_provider,
    mapping_error_reason,
    normalize_report_bool,
    observation_to_meta_dict,
    prepare_report_rows,
    provider_report_source,
)
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.interfaces import ObservationStatus, ObservedSnapshot
from keeper_manifest.core.safe_text import safe_rich_text

_USAGE_COMMAND = ["secrets-manager", "usage", "--format", "json"]
_APP_LIST_COMMAND = ["secrets-manager", "app", "list", "--format", "json"]
_KSM_UNAVAILABLE_WARNING = "ksm_unavailable"
_APP_ROW_KEYS = ("applications", "apps", "items", "rows", "data")
_APP_NAME_KEYS = ("name", "app_name", "title", "application_name", "appTitle")
_APP_UID_KEYS = ("app_uid", "uid", "application_uid", "keeper_uid", "appUid")
_APP_UID_REF_KEYS = ("uid_ref", "app_uid_ref", "ref")
_USAGE_ROW_KEYS = ("items", "rows", "data", "usage", "results")
_USAGE_NAME_KEYS = (
    "Application Owner",
    "application_owner",
    "applicationOwner",
    "Owner",
    "owner",
    "Email",
    "email",
    "Device",
    "device",
    "Metric",
    "metric",
)
_USAGE_COUNT_KEYS = (
    "Count",
    "count",
    "API Usage per Month",
    "api_usage_per_month",
    "apiUsagePerMonth",
    "Value",
    "value",
    "Number of Events",
    "number_of_events",
    "numberOfEvents",
)
_KEY_COUNT_KEYS = (
    "key_count",
    "keys_count",
    "secret_count",
    "record_count",
    "shared_record_count",
    "records_count",
    "records",
)
_KEY_LIST_KEYS = ("keys", "secrets", "records", "record_uids", "recordUids")
_LAST_ACCESS_KEYS = (
    "last_access_at",
    "last_access",
    "last_used_at",
    "last_used",
    "lastAccess",
)


def run_ksm_usage_report(
    *,
    provider: Any | None = None,
    sanitize_uids: bool = False,
    quiet: bool = False,
    keeper_bin: str | None = None,
    config_file: str | None = None,
    password: str | None = None,
) -> dict[str, Any]:
    """Return KSM app usage rows.

    When ``provider`` is a live ``CommanderCliProvider``, reuses its in-process
    ``KeeperParams`` session via batched ``vault/get_applications_summary`` and
    ``vault/get_app_info`` RPCs (0 subprocesses). Offline/service providers use
    their discovery methods; ``provider=None`` runs ``secrets-manager app list``.
    """
    degraded_sources: tuple[str, ...] = ()
    degraded_reason = ""
    source_failed = False
    if provider is not None:
        if is_commander_cli_provider(provider) and callable(
            getattr(provider, "_get_keeper_params", None)
        ):
            apps, degraded_sources = _collect_ksm_apps_in_process_with_status(provider)
            source = provider_report_source(provider, commander_detail="app-info")
            if "vault/get_applications_summary" in degraded_sources and not apps:
                source_failed = True
                degraded_reason = "ksm_applications_summary_unavailable"
        else:
            apps, degraded_sources, degraded_reason, source_failed = (
                _apps_from_provider_with_status(provider)
            )
            source = provider_report_source(provider, commander_detail="provider")
    else:
        try:
            raw = keeper_runner.run_keeper_batch(
                _APP_LIST_COMMAND,
                keeper_bin=keeper_bin,
                config_file=config_file,
                password=password,
            )
            apps, degraded_sources, degraded_reason, source_failed = (
                _apps_from_commander_with_status(raw)
            )
            source = "commander:app-list"
        except CapabilityError:
            # Monthly usage is event telemetry, not an application inventory.
            # Falling back to it silently invents application and key counts.
            return _ksm_unavailable_envelope()

    apps = sorted(apps, key=lambda row: (str(row.get("name") or ""), str(row.get("uid_ref") or "")))
    all_known = all(
        bool(app.get("key_count_known", app.get("key_count") is not None)) for app in apps
    )
    total_keys: int | None = (
        sum(int(app.get("key_count") or 0) for app in apps) if all_known else None
    )
    safe_apps = prepare_report_rows(
        apps,
        sanitize_uids=sanitize_uids,
        quiet=quiet,
        fingerprint_keys=("app_uid", "keeper_uid"),
    )
    obs_status: ObservationStatus
    if source_failed and not safe_apps:
        obs_status = "failed"
    elif degraded_sources:
        obs_status = "partial"
    else:
        obs_status = "complete"
    obs = ObservedSnapshot(
        items=tuple(safe_apps),
        status=obs_status,
        verified_empty=(obs_status == "complete") and not degraded_sources and len(safe_apps) == 0,
        degraded_sources=degraded_sources,
        reason=degraded_reason or ("ksm_app_info_degraded" if degraded_sources else ""),
        source=source,
    )
    return {
        "keeper_manifest_report_version": 1,
        "command": "ksm-usage",
        "apps": safe_apps,
        "total_keys": total_keys,
        "meta": {
            "source": source,
            "sanitize_uids": sanitize_uids,
            "total_keys_known": all_known,
            "observation": observation_to_meta_dict(obs),
        },
    }


def _ksm_unavailable_envelope() -> dict[str, Any]:
    return {"apps": [], "total_keys": 0, "warning": _KSM_UNAVAILABLE_WARNING}


def render_ksm_usage_table(payload: Mapping[str, Any]) -> str:
    """Render a compact KSM app usage table."""
    console = Console(file=io.StringIO(), force_terminal=False, record=True)
    table = Table(title="KSM Usage")
    table.add_column("Application")
    table.add_column("App UID")
    table.add_column("Keys", justify="right")
    table.add_column("Last Access")

    apps = [row for row in payload.get("apps") or [] if isinstance(row, Mapping)]
    for app in apps:
        raw_kc = app.get("key_count")
        kc_cell = "unknown" if raw_kc is None else str(raw_kc)
        table.add_row(
            _display(app.get("name")),
            _display(app.get("app_uid")),
            safe_rich_text(kc_cell),
            _display(app.get("last_access_at")),
        )
    console.print(table)
    raw_total = payload.get("total_keys")
    if apps and ("total_keys" in payload and raw_total is None):
        console.print(f"{len(apps)} apps, unknown keys")
    else:
        console.print(f"{len(apps)} apps, {raw_total or 0} keys")
    return console.export_text()


def _apps_from_provider_with_status(
    provider: Any,
) -> tuple[list[dict[str, Any]], tuple[str, ...], str, bool]:
    if hasattr(provider, "discover_ksm_state"):
        state = provider.discover_ksm_state()
        if not isinstance(state, Mapping):
            raise CapabilityError(
                reason="KSM provider returned non-object state",
                next_action="use a provider with discover_ksm_state() returning KSM blocks",
            )
        err_reason = mapping_error_reason(state)
        raw_apps = state.get("apps")
        has_malformed_apps = False
        if "apps" in state:
            if not isinstance(raw_apps, list):
                has_malformed_apps = True
            elif any(not isinstance(row, Mapping) for row in raw_apps):
                has_malformed_apps = True
        elif err_reason is None and "apps" not in state and "record_shares" not in state:
            has_malformed_apps = True
        rows = (
            _apps_from_state(state)
            if not ("apps" in state and not isinstance(raw_apps, list))
            else []
        )
        if err_reason or has_malformed_apps:
            reason = err_reason or "malformed_ksm_state_rows"
            return rows, ("provider:ksm_state",), reason, len(rows) == 0
        return rows, (), "", False
    if hasattr(provider, "discover_ksm_apps"):
        apps = provider.discover_ksm_apps()
        if not isinstance(apps, list):
            raise CapabilityError(
                reason="KSM provider returned non-list app rows",
                next_action="use a provider with discover_ksm_apps() returning app rows",
            )
        valid_rows = [_normalise_app_row(row) for row in apps if isinstance(row, Mapping)]
        if any(not isinstance(row, Mapping) for row in apps):
            return (
                valid_rows,
                ("provider:ksm_apps",),
                "malformed_ksm_app_rows",
                len(valid_rows) == 0,
            )
        return valid_rows, (), "", False
    raise CapabilityError(
        reason="provider does not expose KSM app discovery",
        next_action="use --provider mock or a Commander-backed KSM provider",
    )


def _apps_from_provider(provider: Any) -> list[dict[str, Any]]:
    rows, _deg, _reason, _failed = _apps_from_provider_with_status(provider)
    return rows


def _collect_ksm_apps_in_process(provider: Any) -> list[dict[str, Any]]:
    """Collect all KSM apps + shares in-process via single batched ``vault/get_app_info`` RPC."""
    rows, _degraded = _collect_ksm_apps_in_process_with_status(provider)
    return rows


def _collect_ksm_apps_in_process_with_status(
    provider: Any,
) -> tuple[list[dict[str, Any]], tuple[str, ...]]:
    """Collect in-process KSM apps while recording partial detail RPC degradation."""
    import datetime as _dt  # noqa: PLC0415
    import importlib as _importlib  # noqa: PLC0415

    try:
        api_mod: Any = _importlib.import_module("keepercommander.api")
        pb_mod: Any = _importlib.import_module("keepercommander.proto.APIRequest_pb2")
        utils_mod: Any = _importlib.import_module("keepercommander.utils")
        vault_mod: Any = _importlib.import_module("keepercommander.vault")
    except ImportError as exc:
        raise CapabilityError(
            reason="keepercommander package is unavailable for in-process KSM reporting",
            next_action="install keepercommander>=18.1.9 or use --provider mock",
        ) from exc

    def _fetch() -> tuple[list[dict[str, Any]], tuple[str, ...]]:
        params = provider._get_keeper_params()
        if not getattr(params, "record_cache", None) and hasattr(api_mod, "sync_down"):
            api_mod.sync_down(params)

        degraded: list[str] = []
        summary_by_uid: dict[str, dict[str, Any]] = {}
        try:
            summary_rs = api_mod.communicate_rest(
                params,
                None,
                "vault/get_applications_summary",
                rs_type=pb_mod.GetApplicationsSummaryResponse,
            )
        except Exception:
            summary_rs = None
            degraded.append("vault/get_applications_summary")
        summary_rows = getattr(summary_rs, "applicationSummary", None)
        if not isinstance(summary_rows, Sequence) or isinstance(
            summary_rows, (str, bytes, bytearray)
        ):
            if "vault/get_applications_summary" not in degraded:
                degraded.append("vault/get_applications_summary")
            summary_rows = []
        for entry in summary_rows:
            try:
                raw_uid = getattr(entry, "appRecordUid", None)
                if isinstance(raw_uid, (bytes, bytearray)) and raw_uid:
                    uid = str(utils_mod.base64_url_encode(raw_uid))
                elif isinstance(raw_uid, str) and raw_uid.strip():
                    uid = raw_uid.strip()
                    decoded = utils_mod.base64_url_decode(uid)
                    if not decoded or utils_mod.base64_url_encode(decoded) != uid:
                        raise ValueError("Invalid application UID")
                else:
                    raise ValueError("Missing application UID")
                summary: dict[str, Any] = {}
                for attr, key in (
                    ("lastAccess", "last_access"),
                    ("recordShares", "record_shares"),
                    ("folderShares", "folder_shares"),
                    ("folderRecords", "folder_records"),
                    ("clientCount", "client_count"),
                ):
                    raw_value = getattr(entry, attr, 0)
                    if isinstance(raw_value, bool) or not isinstance(raw_value, (int, str)):
                        raise ValueError("Invalid application summary number")
                    value = int(raw_value)
                    if not 0 <= value <= 2**64 - 1:
                        raise ValueError("Application summary number out of range")
                    if attr == "lastAccess" and value:
                        _dt.datetime.fromtimestamp(value / 1000, tz=_dt.UTC)
                    summary[key] = value
                summary_by_uid[uid] = summary
            except (AttributeError, TypeError, ValueError, OverflowError, OSError):
                if "vault/get_applications_summary" not in degraded:
                    degraded.append("vault/get_applications_summary")
                continue

        app_titles: dict[str, str] = {}
        app_rec_cls = getattr(vault_mod, "ApplicationRecord", None)
        keeper_rec_cls = getattr(vault_mod, "KeeperRecord", None)
        for uid in list(summary_by_uid):
            if keeper_rec_cls is not None and hasattr(keeper_rec_cls, "load"):
                try:
                    loaded = keeper_rec_cls.load(params, uid)
                    if app_rec_cls is not None and isinstance(loaded, app_rec_cls):
                        app_titles[uid] = str(getattr(loaded, "title", "") or uid)
                        continue
                except Exception:
                    pass
            title = _extract_cached_v5_app_title(params, uid)
            if title is not None:
                app_titles[uid] = title

        for uid in list((getattr(params, "record_cache", None) or {}).keys()):
            uid_str = str(uid)
            if uid_str in app_titles:
                continue
            title = _extract_cached_v5_app_title(params, uid_str)
            if title is not None:
                app_titles[uid_str] = title

        app_uids = sorted(set(app_titles) | set(summary_by_uid))
        if not app_uids:
            return [], tuple(degraded)

        info_by_uid: dict[str, Any] = {}
        rq = pb_mod.GetAppInfoRequest()
        for uid in app_uids:
            rq.appRecordUid.append(utils_mod.base64_url_decode(uid))
        try:
            info_rs = api_mod.communicate_rest(
                params,
                rq,
                "vault/get_app_info",
                rs_type=pb_mod.GetAppInfoResponse,
            )
            if info_rs is None or not hasattr(info_rs, "appInfo"):
                degraded.append("vault/get_app_info")
            for ai in getattr(info_rs, "appInfo", None) or []:
                uid = str(utils_mod.base64_url_encode(ai.appRecordUid))
                info_by_uid[uid] = ai
            if any(uid not in info_by_uid for uid in app_uids):
                if "vault/get_app_info" not in degraded:
                    degraded.append("vault/get_app_info")
        except Exception:
            if "vault/get_app_info" not in degraded:
                degraded.append("vault/get_app_info")

        owners_by_uid: dict[str, str] = {}
        try:
            record_cache = getattr(params, "record_cache", None) or {}
            missing_shares = [
                uid for uid in app_uids if not (record_cache.get(uid) or {}).get("shares")
            ]
            if missing_shares and hasattr(api_mod, "get_record_shares"):
                api_mod.get_record_shares(params, missing_shares)
            record_cache = getattr(params, "record_cache", None) or {}
            for uid in app_uids:
                rec = record_cache.get(uid) or {}
                user_perms = (rec.get("shares") or {}).get("user_permissions") or []
                for up in user_perms:
                    if isinstance(up, Mapping) and up.get("owner") and up.get("username"):
                        owners_by_uid[uid] = str(up["username"])
                        break
        except Exception:
            pass

        rows_out: list[dict[str, Any]] = []
        for uid in app_uids:
            summ = summary_by_uid.get(uid, {})
            ai = info_by_uid.get(uid)
            shares_list = list(getattr(ai, "shares", None) or []) if ai is not None else []
            clients_list = list(getattr(ai, "clients", None) or []) if ai is not None else []

            share_uids = sorted(
                {
                    str(utils_mod.base64_url_encode(s.secretUid))
                    for s in shares_list
                    if getattr(s, "secretUid", None)
                }
                - {""}
            )
            editable = (
                any(bool(getattr(s, "editable", False)) for s in shares_list)
                if ai is not None
                else None
            )
            if ai is not None:
                key_count = max(int(summ.get("folder_records") or 0), len(shares_list))
            else:
                key_count = max(
                    int(summ.get("folder_records") or 0),
                    int(summ.get("record_shares") or 0),
                )

            last_ms = int(summ.get("last_access") or 0)
            for client in clients_list:
                c_last = int(getattr(client, "lastAccess", 0) or 0)
                if c_last > last_ms:
                    last_ms = c_last
            last_access_str = (
                _dt.datetime.fromtimestamp(last_ms / 1000, tz=_dt.UTC).strftime("%Y-%m-%d %H:%M:%S")
                if last_ms > 0
                else None
            )

            raw_row: dict[str, Any] = {
                "name": app_titles.get(uid, uid),
                "app_uid": uid,
                "key_count": key_count,
                "last_access_at": last_access_str,
                "editable": editable,
                "share_fingerprint": ",".join(share_uids) if ai is not None else None,
            }
            if uid in owners_by_uid:
                raw_row["owner"] = owners_by_uid[uid]
            norm = _normalise_app_row(raw_row)
            norm["key_count_known"] = ai is not None
            if ai is None and "key_count" not in norm["unknown_fields"]:
                norm["unknown_fields"].append("key_count")
            rows_out.append(norm)
        return rows_out, tuple(degraded)

    try:
        refresh = getattr(provider, "_with_keeper_session_refresh", None)
        if callable(refresh):
            result: tuple[list[dict[str, Any]], tuple[str, ...]] = refresh(_fetch)
            return result
        return _fetch()
    except CapabilityError:
        raise
    except Exception as exc:
        raise CapabilityError(
            reason=f"Commander in-process KSM discovery failed: {exc}",
            next_action="verify Keeper session and KSM permissions",
        ) from exc


def _extract_cached_v5_app_title(params: Any, uid: str) -> str | None:
    cached = (getattr(params, "record_cache", None) or {}).get(uid)
    if not isinstance(cached, Mapping) or cached.get("version") != 5:
        return None
    raw_data = cached.get("data_unencrypted")
    if not raw_data:
        return None
    try:
        decoded = raw_data.decode("utf-8") if isinstance(raw_data, bytes) else str(raw_data)
        parsed = json.loads(decoded)
    except Exception:
        return None
    if isinstance(parsed, Mapping) and parsed.get("type") == "app":
        return str(parsed.get("title") or uid)
    return None


def _apps_from_state(state: Mapping[str, Any]) -> list[dict[str, Any]]:
    apps = [row for row in state.get("apps") or [] if isinstance(row, Mapping)]
    shares = [row for row in state.get("record_shares") or [] if isinstance(row, Mapping)]
    share_counts = Counter(str(share.get("app_uid_ref") or "") for share in shares)
    out: list[dict[str, Any]] = []
    for app in apps:
        row = _normalise_app_row(app)
        uid_ref = str(app.get("uid_ref") or "")
        app_uid = str(app.get("keeper_uid") or app.get("app_uid") or app.get("uid") or "")
        app_ref = f"keeper-ksm:apps:{uid_ref}" if uid_ref else ""
        added_shares = share_counts[app_ref] + share_counts[uid_ref] + share_counts[app_uid]
        if "record_shares" in state or row.get("key_count") is not None or added_shares > 0:
            row["key_count"] = added_shares + int(row.get("key_count") or 0)
        app_shares = [
            share
            for share in shares
            if str(share.get("app_uid_ref") or "") in {uid_ref, app_uid, app_ref} - {""}
        ]
        if "record_shares" in state:
            row["key_count_known"] = True
            permissions = [normalize_report_bool(s.get("editable")) for s in app_shares]
            if "editable" in app:
                permissions.append(normalize_report_bool(app.get("editable")))
            row["editable"] = (
                True
                if any(p is True for p in permissions)
                else None
                if any(p is None for p in permissions)
                else False
            )
            row["share_fingerprint"] = ",".join(
                sorted(
                    {
                        str(s.get("record_uid_ref") or s.get("folder_uid_ref") or "")
                        for s in app_shares
                    }
                    - {""}
                )
            )
            row["unknown_fields"] = [
                key
                for key in row["unknown_fields"]
                if key not in {"editable", "share_fingerprint", "key_count"}
            ]
        out.append(row)
    return out


def _apps_from_commander_with_status(
    raw: str,
) -> tuple[list[dict[str, Any]], tuple[str, ...], str, bool]:
    parsed = _parse_json(raw, command="secrets-manager app list --format json")
    rows: list[Any]
    err_reason: str | None = None
    if isinstance(parsed, list):
        rows = parsed
    elif isinstance(parsed, dict):
        err_reason = mapping_error_reason(parsed)
        selected_rows = _first_list_value(parsed, _APP_ROW_KEYS)
        if selected_rows is None:
            if err_reason:
                return [], ("commander:app-list",), err_reason, True
            raise CapabilityError(
                reason="KSM app list JSON object did not contain applications/apps/items/rows/data",
                context={"keys": sorted(str(key) for key in parsed.keys())[:20]},
                next_action="inspect `keeper secrets-manager app list --format json` output",
            )
        rows = selected_rows
    else:
        raise CapabilityError(
            reason="KSM app list JSON was not an array or object",
            context={"sample": str(parsed)[:200]},
            next_action="upgrade Keeper Commander to a compatible version",
        )
    valid_rows = [_normalise_app_row(row) for row in rows if isinstance(row, Mapping)]
    has_malformed = any(not isinstance(row, Mapping) for row in rows)
    if err_reason or has_malformed:
        reason = err_reason or "malformed_ksm_app_rows"
        return valid_rows, ("commander:app-list",), reason, len(valid_rows) == 0
    return valid_rows, (), "", False


def _apps_from_commander(raw: str) -> list[dict[str, Any]]:
    rows, _deg, _reason, _failed = _apps_from_commander_with_status(raw)
    return rows


def _apps_from_native_usage(raw: str) -> list[dict[str, Any]]:
    parsed = _parse_json(raw, command="secrets-manager usage --format json")
    rows: list[Any]
    if isinstance(parsed, list):
        rows = parsed
    elif isinstance(parsed, dict):
        selected_rows = _first_list_value(parsed, _USAGE_ROW_KEYS)
        if selected_rows is None:
            raise CapabilityError(
                reason="KSM usage JSON object did not contain items/rows/data/usage/results",
                context={"keys": sorted(str(key) for key in parsed.keys())[:20]},
                next_action="inspect `keeper secrets-manager usage --format json` output",
            )
        rows = selected_rows
    else:
        raise CapabilityError(
            reason="KSM usage JSON was not an array or object",
            context={"sample": str(parsed)[:200]},
            next_action="upgrade Keeper Commander to a compatible version",
        )
    return [_normalise_usage_row(row) for row in rows if isinstance(row, Mapping)]


def _parse_json(raw: str, *, command: str) -> Any:
    text = (raw or "").strip()
    try:
        return json.loads(text)
    except json.JSONDecodeError as exc:
        decoder = json.JSONDecoder()
        for index, char in enumerate(text):
            if char not in "[{":
                continue
            try:
                parsed, _end = decoder.raw_decode(text[index:])
            except json.JSONDecodeError:
                continue
            return parsed
        raise CapabilityError(
            reason=f"{command} returned non-JSON stdout",
            context={"head": text[:400]},
            next_action=f"run `keeper {command}` manually",
        ) from exc


def _normalise_app_row(row: Mapping[str, Any]) -> dict[str, Any]:
    app_uid = _first_value(row, _APP_UID_KEYS)
    uid_ref = _first_value(row, _APP_UID_REF_KEYS)
    name = _first_value(row, _APP_NAME_KEYS) or uid_ref or app_uid or "<unnamed>"
    known = _key_count_known(row)
    unknown_fields = [
        key
        for key in (
            "owner",
            "editable",
            "share_fingerprint",
            "rotation_schedule_days",
            "requires_human_approval",
        )
        if row.get(key) is None and not (key == "owner" and row.get("owner_email") is not None)
    ]
    if not known:
        unknown_fields.append("key_count")
    return {
        "name": str(name),
        "uid_ref": str(uid_ref) if uid_ref is not None else None,
        "app_uid": str(app_uid) if app_uid is not None else None,
        "key_count": _key_count(row) if known else None,
        "key_count_known": known,
        "last_access_at": _string_or_none(_first_value(row, _LAST_ACCESS_KEYS)),
        "owner": row.get("owner", row.get("owner_email")),
        "editable": normalize_report_bool(row.get("editable")),
        "pinned": normalize_report_bool(row.get("pinned")),
        "access_tier": row.get("access_tier"),
        "share_fingerprint": row.get("share_fingerprint"),
        "rotation_schedule_days": row.get("rotation_schedule_days"),
        "requires_human_approval": normalize_report_bool(row.get("requires_human_approval")),
        "unknown_fields": unknown_fields,
    }


def _normalise_usage_row(row: Mapping[str, Any]) -> dict[str, Any]:
    name = _first_value(row, _USAGE_NAME_KEYS) or "<unknown>"
    app_uid = _first_value(row, _APP_UID_KEYS)
    return {
        "name": str(name),
        "uid_ref": None,
        "app_uid": str(app_uid) if app_uid not in (None, "") else None,
        "key_count": _int_or_zero(_first_value(row, _USAGE_COUNT_KEYS)),
        "last_access_at": None,
    }


def _key_count_known(row: Mapping[str, Any]) -> bool:
    value = _first_value(row, _KEY_COUNT_KEYS)
    if value is not None:
        if isinstance(value, (list, tuple, set)):
            return True
        if isinstance(value, bool):
            return False
        if isinstance(value, int):
            return value >= 0
        return isinstance(value, str) and value.strip().isdigit()
    return any(isinstance(row.get(key), (list, tuple, set)) for key in _KEY_LIST_KEYS)


def _key_count(row: Mapping[str, Any]) -> int:
    value = _first_value(row, _KEY_COUNT_KEYS)
    if value is not None:
        return len(value) if isinstance(value, (list, tuple, set)) else _int_or_zero(value)
    for key in _KEY_LIST_KEYS:
        item = row.get(key)
        if isinstance(item, list | tuple | set):
            return len(item)
    return 0


def _int_or_zero(value: Any) -> int:
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value)
    if isinstance(value, str):
        try:
            return int(value)
        except ValueError:
            return 0
    return 0


def _first_list_value(data: Mapping[str, Any], keys: tuple[str, ...]) -> list[Any] | None:
    for key in keys:
        value = data.get(key)
        if isinstance(value, list):
            return value
    return None


def _first_value(data: Mapping[str, Any], keys: tuple[str, ...]) -> Any:
    for key in keys:
        value = data.get(key)
        if value not in (None, ""):
            return value
    return None


def _string_or_none(value: Any) -> str | None:
    if value in (None, ""):
        return None
    return str(value)


def _display(value: Any) -> str:
    if value in (None, ""):
        return "-"
    return safe_rich_text(value)
