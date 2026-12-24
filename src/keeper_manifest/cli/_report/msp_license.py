"""MSP license allocation and managed-company seat usage report (`report msp-license`)."""

from __future__ import annotations

import json
from collections.abc import Mapping
from typing import Any

import keeper_manifest.cli._report.runner as keeper_runner
from keeper_manifest.cli._report.common import (
    build_envelope,
    prepare_report_rows,
)
from keeper_manifest.core.errors import CapabilityError


def _parse_msp_info_rows(raw: str) -> list[dict[str, Any]]:
    text = (raw or "").strip()
    if not text:
        return []
    try:
        parsed = json.loads(keeper_runner.extract_json_array_stdout(text))
    except Exception:  # noqa: BLE001
        try:
            parsed = json.loads(text)
        except Exception as exc:  # noqa: BLE001
            raise CapabilityError(
                reason=f"msp-info returned non-JSON stdout: {exc}",
                next_action="run `keeper msp-info --format json` and verify MSP admin permissions",
            ) from exc
    if isinstance(parsed, list):
        return [dict(item) for item in parsed if isinstance(item, Mapping)]
    if isinstance(parsed, Mapping):
        for key in ("managed_companies", "companies", "rows", "items"):
            val = parsed.get(key)
            if isinstance(val, list):
                return [dict(item) for item in val if isinstance(item, Mapping)]
    return []


_UNLIMITED_SEATS_THRESHOLD = 1_000_000_000


def _normalize_seats(raw: Any) -> tuple[int, bool]:
    """Normalize seat count, mapping negative or sentinel values to ``(-1, True)``."""
    try:
        seats = int(raw) if raw is not None else 0
    except (TypeError, ValueError):
        return 0, False
    if seats < 0 or seats >= _UNLIMITED_SEATS_THRESHOLD:
        return -1, True
    return seats, False


def _normalize_mc_row(row: Mapping[str, Any]) -> dict[str, Any]:
    mc_id = row.get("mc_enterprise_id") or row.get("company_id") or row.get("id")
    name = str(
        row.get("mc_enterprise_name")
        or row.get("name")
        or row.get("company_name")
        or (f"mc-{mc_id}" if mc_id is not None else "")
    )
    plan = str(row.get("product_id") or row.get("plan") or "")
    seats_raw = row.get("number_of_seats")
    if seats_raw is None:
        seats_raw = row.get("seats")
    if seats_raw is None:
        seats_raw = row.get("allocated_seats")
    seats, seats_unlimited = _normalize_seats(seats_raw)
    active_raw = row.get("number_of_users")
    if active_raw is None:
        active_raw = row.get("active_users")
    try:
        active_users = int(active_raw) if active_raw is not None else 0
    except (TypeError, ValueError):
        active_users = 0
    file_plan = str(row.get("file_plan_type") or row.get("file_plan") or "")
    raw_addons = row.get("add_ons") or row.get("addons") or []
    addons: list[str] = []
    if isinstance(raw_addons, list):
        for item in raw_addons:
            if isinstance(item, Mapping):
                aname = str(item.get("name") or item.get("id") or "").strip()
                if aname:
                    addons.append(aname)
            elif isinstance(item, str) and item.strip():
                addons.append(item.strip())
    return {
        "mc_enterprise_id": str(mc_id) if mc_id is not None else "",
        "name": name,
        "plan": plan,
        "seats": seats,
        "seats_unlimited": seats_unlimited,
        "active_users": active_users,
        "file_plan": file_plan,
        "add_ons": sorted(set(addons)),
        "is_expired": bool(row.get("is_expired", False)),
    }


def run_msp_license_report(
    *,
    provider: Any = None,
    quiet: bool = False,
    sanitize_uids: bool = False,
    keeper_bin: str | None = None,
    config_file: str | None = None,
    password: str | None = None,
) -> dict[str, Any]:
    """Return MSP license / managed-company seat allocation summary (no unrelated vault sync)."""
    raw_rows: list[dict[str, Any]]
    source: str
    if provider is not None and callable(getattr(provider, "discover_managed_companies", None)):
        raw_rows = list(provider.discover_managed_companies() or [])
        source = f"provider:{type(provider).__name__}"
    else:
        raw = keeper_runner.run_keeper_batch(
            ["msp-info", "--format", "json"],
            keeper_bin=keeper_bin,
            config_file=config_file,
            password=password,
        )
        raw_rows = _parse_msp_info_rows(raw)
        source = "msp-info"

    normalized = [_normalize_mc_row(r) for r in raw_rows]
    sanitized = prepare_report_rows(
        normalized,
        sanitize_uids=sanitize_uids,
        quiet=quiet,
        fingerprint_keys=("mc_enterprise_id",),
    )
    total_seats = sum(
        r["seats"] for r in normalized if not r["seats_unlimited"] and r["seats"] >= 0
    )
    unlimited_mc_count = sum(1 for r in normalized if r["seats_unlimited"] or r["seats"] < 0)
    total_active_users = sum(r["active_users"] for r in normalized)
    return build_envelope(
        command="msp-license",
        rows=sanitized,
        meta={
            "source": source,
            "managed_company_count": len(normalized),
            "total_allocated_seats": total_seats,
            "unlimited_company_count": unlimited_mc_count,
            "total_active_users": total_active_users,
            "quiet": quiet,
            "sanitize_uids": sanitize_uids,
        },
    )
