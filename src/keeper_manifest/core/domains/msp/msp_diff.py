"""Desired-vs-live diff for ``msp-environment.v1`` managed companies.

Slice 1 compares the manifest's ``managed_companies[]`` against raw live
managed-company rows. Identity is the managed-company ``name`` using
case-insensitive matching, because Commander name/id lookup is case-insensitive.

Seat normalisation uses ``1_000_000_000`` as the canonical unlimited sentinel:
live Commander data may expose unlimited seats as ``-1`` or as a very large
integer, so both ``-1`` and any value ``>= 1_000_000_000`` map to that canonical
integer before equality checks.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Mapping
from typing import Any

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.domains.vault._diff_helpers import (
    _extract_live_marker,
    _owned_by_current_manifest,
)
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.msp_models import MspManifestV1

_MANAGED_COMPANY_RESOURCE = "managed_company"
_UNLIMITED_SEATS = 1_000_000_000
_DELETE_SKIP_REASON = "unmanaged managed_company; pass allow_delete=True to remove"
_UNOWNED_DELETE_SKIP_REASON = (
    "live managed_company has no keeper-manifest ownership marker (manager); "
    "never deleted (no marker = no edit)"
)
_DIFF_FIELDS = ("plan", "seats", "file_plan", "addons")

# Static mapping derived from keepercommander.constants.MSP_PLANS
# (product_id → slug and display_name → slug). Kept here so msp_diff
# works without a live Commander install; the provider layer already maps
# raw product_ids via _msp_plan_slug_from_product_id before calling
# compute_msp_diff, but direct SDK callers may pass raw Commander rows.
_MSP_PLAN_ID_TO_SLUG: dict[Any, str] = {
    # integer product_id → slug
    1: "business",
    2: "businessPlus",
    3: "businessStarter",
    10: "enterprise",
    11: "enterprisePlus",
    # display name → slug
    "Business": "business",
    "Business Plus": "businessPlus",
    "Business Starter": "businessStarter",
    "Enterprise": "enterprise",
    "Enterprise Plus": "enterprisePlus",
}
_KIND_ORDER = {
    ChangeKind.CREATE: 0,
    ChangeKind.UPDATE: 1,
    ChangeKind.NOOP: 2,
    ChangeKind.DELETE: 3,
    ChangeKind.SKIP: 3,
    ChangeKind.CONFLICT: 4,
}

__all__ = ["compute_msp_diff"]


def _is_valid_mock_msp_marker(
    raw_marker: Mapping[str, Any],
    *,
    uid_ref: str,
    manifest_manager: str,
) -> bool:
    """Validate strict 4-field ``ManagedCompanyMarker`` shape used by mock/offline tests."""
    if set(raw_marker.keys()) != {"manager", "uid_ref", "manifest", "resource_type"}:
        return False
    marker_uid_ref = str(raw_marker.get("uid_ref") or "").strip()
    if not marker_uid_ref:
        return False
    if uid_ref and marker_uid_ref.casefold() != uid_ref.strip().casefold():
        return False
    marker_manifest = str(raw_marker.get("manifest") or "").strip()
    return (
        str(raw_marker.get("manager") or "").strip() == manifest_manager
        and marker_manifest in (manifest_manager, "msp-environment", "mock")
        and str(raw_marker.get("resource_type") or "").strip() == _MANAGED_COMPANY_RESOURCE
    )


def _msp_row_is_owned(
    live: Mapping[str, Any],
    raw_marker: Mapping[str, Any] | None,
    manifest_manager: str,
) -> bool:
    live_manager = _live_manager(dict(live))
    if isinstance(raw_marker, Mapping) and raw_marker:
        uid_ref = str(live.get("name") or "")
        owned_canonical = _owned_by_current_manifest(
            raw_marker,
            uid_ref=uid_ref,
            manifest_name=manifest_manager,
            resource_type=_MANAGED_COMPANY_RESOURCE,
        )
        owned_mock = _is_valid_mock_msp_marker(
            raw_marker,
            uid_ref=uid_ref,
            manifest_manager=manifest_manager,
        )
        return (owned_canonical or owned_mock) and (
            live_manager is None or live_manager == manifest_manager
        )
    return live_manager is not None and live_manager == manifest_manager


def compute_msp_diff(
    manifest: MspManifestV1,
    live_mcs: list[dict[str, Any]],
    *,
    allow_delete: bool = False,
    adopt: bool = False,
) -> list[Change]:
    """Classify desired managed-company state against raw live MSP rows."""
    if manifest.policies:
        raise CapabilityError(
            reason=(
                "msp-environment.v1 non-empty 'policies' is unsupported: "
                "MSP policy planning/apply is not implemented"
            ),
            next_action="remove non-empty entries from policies: (or leave policies: {})",
        )
    desired_by_key = _desired_managed_companies(manifest)
    live_by_key, duplicate_live, live_markers_by_key = _index_live_managed_companies(live_mcs)
    manifest_manager = _manifest_manager(manifest)

    changes: list[Change] = []

    for key, desired in desired_by_key.items():
        if key in duplicate_live:
            continue

        live = live_by_key.get(key)
        if live is None:
            changes.append(
                Change(
                    kind=ChangeKind.CREATE,
                    uid_ref=desired["name"],
                    resource_type=_MANAGED_COMPANY_RESOURCE,
                    title=desired["name"],
                    before={},
                    after=desired,
                )
            )
            continue

        live_manager = _live_manager(live)
        raw_marker = live_markers_by_key.get(key)
        owned = _msp_row_is_owned(live, raw_marker, manifest_manager)
        if not owned and (
            live_manager is not None or (isinstance(raw_marker, Mapping) and raw_marker)
        ):
            foreign_mgr = live_manager or str(
                (raw_marker or {}).get("manifest") or (raw_marker or {}).get("manager") or ""
            )
            changes.append(
                Change(
                    kind=ChangeKind.CONFLICT,
                    uid_ref=desired["name"],
                    resource_type=_MANAGED_COMPANY_RESOURCE,
                    title=desired["name"],
                    keeper_uid=_live_keeper_uid(live),
                    before=live,
                    after=desired,
                    reason=(
                        f"managed by other manager {foreign_mgr!r}; expected {manifest_manager!r}"
                    ),
                )
            )
            continue

        if owned:
            if adopt:
                changes.append(
                    Change(
                        kind=ChangeKind.NOOP,
                        uid_ref=desired["name"],
                        resource_type=_MANAGED_COMPANY_RESOURCE,
                        title=desired["name"],
                        keeper_uid=_live_keeper_uid(live),
                        before=live,
                        after=desired,
                        reason="already managed by manifest manager",
                    )
                )
                continue
        else:
            if adopt:
                changes.append(
                    Change(
                        kind=ChangeKind.UPDATE,
                        uid_ref=desired["name"],
                        resource_type=_MANAGED_COMPANY_RESOURCE,
                        title=desired["name"],
                        keeper_uid=_live_keeper_uid(live),
                        before=live,
                        after=_adoption_after(desired, manifest_manager),
                        reason="adoption: write ownership marker",
                    )
                )
                continue
            changes.append(
                Change(
                    kind=ChangeKind.CONFLICT,
                    uid_ref=desired["name"],
                    resource_type=_MANAGED_COMPANY_RESOURCE,
                    title=desired["name"],
                    keeper_uid=_live_keeper_uid(live),
                    before=live,
                    after=desired,
                    reason=(
                        "unmanaged managed_company has no keeper-manifest ownership marker; "
                        "pass --adopt to take ownership"
                    ),
                )
            )
            continue

        diff_fields = _diff_fields(live, desired)
        if diff_fields:
            changes.append(
                Change(
                    kind=ChangeKind.UPDATE,
                    uid_ref=desired["name"],
                    resource_type=_MANAGED_COMPANY_RESOURCE,
                    title=desired["name"],
                    keeper_uid=_live_keeper_uid(live),
                    before=live,
                    after=desired,
                )
            )
            continue

        changes.append(
            Change(
                kind=ChangeKind.NOOP,
                uid_ref=desired["name"],
                resource_type=_MANAGED_COMPANY_RESOURCE,
                title=desired["name"],
                keeper_uid=_live_keeper_uid(live),
                before=live,
                after=desired,
                reason="no drift",
            )
        )

    for key, live in live_by_key.items():
        if key in desired_by_key or key in duplicate_live:
            continue
        raw_marker = live_markers_by_key.get(key)
        owned = _msp_row_is_owned(live, raw_marker, manifest_manager)
        if not owned:
            # Core invariant: unmarked or foreign-managed MC is NEVER a delete
            # candidate, even under allow_delete.
            changes.append(
                Change(
                    kind=ChangeKind.SKIP,
                    uid_ref=live["name"],
                    resource_type=_MANAGED_COMPANY_RESOURCE,
                    title=live["name"],
                    keeper_uid=_live_keeper_uid(live),
                    before=live,
                    reason=_UNOWNED_DELETE_SKIP_REASON,
                )
            )
            continue
        kind = ChangeKind.DELETE if allow_delete else ChangeKind.SKIP
        changes.append(
            Change(
                kind=kind,
                uid_ref=live["name"],
                resource_type=_MANAGED_COMPANY_RESOURCE,
                title=live["name"],
                keeper_uid=_live_keeper_uid(live),
                before=live,
                reason=None if allow_delete else _DELETE_SKIP_REASON,
            )
        )

    for key, rows in duplicate_live.items():
        name = _duplicate_display_name(rows)
        changes.append(
            Change(
                kind=ChangeKind.CONFLICT,
                uid_ref=name,
                resource_type=_MANAGED_COMPANY_RESOURCE,
                title=name,
                before={"names": [str(row.get("name", "")) for row in rows]},
                reason=f"duplicate live managed_company name: {name}",
            )
        )

    return sorted(changes, key=_change_sort_key)


def _desired_managed_companies(manifest: MspManifestV1) -> dict[str, dict[str, Any]]:
    data = manifest.model_dump(mode="python", exclude_none=True)
    desired: dict[str, dict[str, Any]] = {}
    for row in data.get("managed_companies") or []:
        normalised = _normalise_managed_company(row)
        desired[_name_key(normalised["name"])] = normalised
    return desired


def _index_live_managed_companies(
    live_mcs: list[dict[str, Any]],
) -> tuple[
    dict[str, dict[str, Any]],
    dict[str, list[dict[str, Any]]],
    dict[str, dict[str, Any] | None],
]:
    grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in live_mcs:
        grouped[_name_key(row["name"])].append(row)

    live_by_key: dict[str, dict[str, Any]] = {}
    duplicate_live: dict[str, list[dict[str, Any]]] = {}
    live_markers_by_key: dict[str, dict[str, Any] | None] = {}
    for key, rows in grouped.items():
        if len(rows) > 1:
            duplicate_live[key] = rows
        else:
            live_markers_by_key[key] = _extract_live_marker(rows[0])
            live_by_key[key] = _normalise_managed_company(rows[0], include_live_id=True)
    return live_by_key, duplicate_live, live_markers_by_key


def _normalise_plan(value: Any) -> str:
    """Map Commander plan product_id or display name to canonical slug."""
    if value is None:
        return ""
    if isinstance(value, int):
        return _MSP_PLAN_ID_TO_SLUG.get(value, str(value))
    s = str(value).strip()
    return _MSP_PLAN_ID_TO_SLUG.get(s, s)


def _normalise_managed_company(
    row: dict[str, Any],
    *,
    include_live_id: bool = False,
) -> dict[str, Any]:
    out: dict[str, Any] = {
        "name": str(row["name"]),
        "plan": _normalise_plan(row["plan"]),
        "seats": _canonical_seats(row["seats"]),
        "file_plan": _normalise_file_plan(row.get("file_plan")),
        "addons": _normalise_addons(row.get("addons")),
    }
    if include_live_id and row.get("mc_enterprise_id") is not None:
        out["mc_enterprise_id"] = row["mc_enterprise_id"]
    if include_live_id and _live_manager(row) is not None:
        out["manager"] = _live_manager(row)
    return out


def _canonical_seats(value: Any) -> int:
    seats = int(value)
    if seats == -1 or seats >= _UNLIMITED_SEATS:
        return _UNLIMITED_SEATS
    return seats


def _normalise_file_plan(value: Any) -> str | None:
    if value is None or value == "":
        return None
    return str(value)


def _normalise_addons(value: Any) -> list[dict[str, Any]]:
    addons = value if isinstance(value, list) else []
    normalised = [
        {
            "name": str(addon["name"]),
            "seats": _canonical_seats(addon["seats"]),
        }
        for addon in addons
    ]
    return sorted(normalised, key=lambda addon: addon["name"].casefold())


def _diff_fields(live: dict[str, Any], desired: dict[str, Any]) -> list[str]:
    """Return list of fields with drift between live state and desired manifest.

    Special-case for ``addons``: when ``desired.allow_addon_removal`` is False
    (the default), addons use *manifest-subset* semantics - every addon declared
    in the manifest must exist in tenant with matching seats, but extra addons
    in tenant (e.g. plan-tier-bundled defaults) are tolerated and do NOT count
    as drift. Set ``allow_addon_removal: true`` on the manifest row to enable
    strict equality (live and desired must match exactly; tenant extras
    register as drift and would be removed on apply).
    """
    fields: list[str] = []
    for field_name in _DIFF_FIELDS:
        live_val = live.get(field_name)
        desired_val = desired.get(field_name)
        if field_name == "addons":
            if _addons_drift(
                live_val if isinstance(live_val, list) else [],
                desired_val if isinstance(desired_val, list) else [],
                allow_removal=bool(desired.get("allow_addon_removal", False)),
            ):
                fields.append(field_name)
            continue
        if field_name == "file_plan" and desired_val is None:
            # Omitting file_plan in the manifest means unmanaged (don't drift against Keeper default).
            continue
        if live_val != desired_val:
            fields.append(field_name)
    return fields


_FLAT_RATE_ADDONS: frozenset[str] = frozenset({"compliance_report", "secrets_manager"})


def _addons_drift(
    live_addons: list[dict[str, Any]],
    desired_addons: list[dict[str, Any]],
    *,
    allow_removal: bool,
) -> bool:
    """True iff the addon-list difference between live and desired counts as drift.

    Default (``allow_removal=False``) uses manifest-subset semantics:
        - every desired addon must be present in live with the same seat count
        - extra live addons (auto-bundled by plan tier) are tolerated
    Strict (``allow_removal=True``) uses set equality:
        - live and desired must match exactly
    """
    from keeper_manifest.core.boundaries.identity import index_unique_by_key  # noqa: PLC0415

    live_by_name = index_unique_by_key(
        live_addons,
        key=lambda addon: str(addon["name"]),
        entity_label="live MSP addon",
        hint="deduplicate addon names in live MSP state",
        casefold=True,
    )
    desired_by_name = index_unique_by_key(
        desired_addons,
        key=lambda addon: str(addon["name"]),
        entity_label="desired MSP addon",
        hint="deduplicate addon names in the manifest",
        casefold=True,
    )

    # Every desired addon must be in live with matching seats
    for key, desired_addon in desired_by_name.items():
        if key not in live_by_name:
            return True
        live_seats = live_by_name[key].get("seats")
        desired_seats = desired_addon.get("seats")
        if live_seats != desired_seats:
            # Flat-rate / org-wide addons report seats=0 live regardless of manifest seats >= 0.
            if (
                key in _FLAT_RATE_ADDONS
                and live_seats == 0
                and isinstance(desired_seats, int)
                and desired_seats >= 0
            ):
                continue
            return True

    # Extra live addons not in manifest: strict mode counts as drift,
    # default mode tolerates them as plan-tier bundles
    if allow_removal:
        for key in live_by_name:
            if key not in desired_by_name:
                return True

    return False


def _name_key(name: Any) -> str:
    return str(name).casefold()


def _manifest_manager(manifest: MspManifestV1) -> str:
    manager = manifest.manager.strip() if isinstance(manifest.manager, str) else ""
    return manager or manifest.name


def _live_manager(row: dict[str, Any]) -> str | None:
    value = row.get("manager")
    if value is None:
        return None
    manager = str(value).strip()
    return manager or None


def _adoption_after(desired: dict[str, Any], manager: str) -> dict[str, Any]:
    out = dict(desired)
    out["manager"] = manager
    return out


def _live_keeper_uid(live: dict[str, Any]) -> str | None:
    value = live.get("mc_enterprise_id")
    return str(value) if value is not None else None


def _duplicate_display_name(rows: list[dict[str, Any]]) -> str:
    names = sorted((str(row.get("name", "")) for row in rows), key=lambda value: value.casefold())
    return names[0]


def _change_sort_key(change: Change) -> tuple[int, str]:
    return (_KIND_ORDER[change.kind], change.title.casefold())
