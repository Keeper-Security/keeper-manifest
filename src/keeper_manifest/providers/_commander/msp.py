"""Internal helpers for the MSP managed-company resource family.

Used by :class:`keeper_manifest.providers.commander_cli.CommanderCliProvider`.
Not a public API.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from keeper_manifest.core.diff import Change
from keeper_manifest.core.errors import CapabilityError, CollisionError
from keeper_manifest.core.planner import Plan

ConflictError = CollisionError

_MSP_UNLIMITED_SEATS = 1_000_000_000


def _msp_plan_slug_from_product_id(product_id: Any) -> str:
    """Map Commander ``product_id`` (int slug id or string slug) to MSP plan code."""
    try:
        from keeper_manifest.providers._commander_facade import import_commander_module

        constants = import_commander_module("keepercommander.constants")
    except ImportError:
        return str(product_id) if product_id is not None else ""
    if product_id is None:
        return ""
    if isinstance(product_id, str):
        s = product_id.strip()
        for row in constants.MSP_PLANS:
            if row[1] == s or row[1].lower() == s.lower():
                return str(row[1])
        return s
    if isinstance(product_id, int):
        for row in constants.MSP_PLANS:
            if row[0] == product_id:
                return str(row[1])
    return str(product_id)


def _msp_file_plan_slug(file_plan_type: Any) -> str | None:
    """Return the canonical SLUG form (e.g. ``STORAGE_1TB``) for any file-plan
    representation Commander may emit.

    Commander's ``params.enterprise['managed_companies'][i]['file_plan_type']``
    has been observed returning the SLUG (``STORAGE_1TB``), the DISPLAY
    name (``1TB``), or the numeric ID (``7``) depending on tenant state /
    Commander version. The MSP diff engine expects manifest-shape values
    (slugs), so this normaliser produces the slug regardless of input shape.

    Returns ``None`` for empty / unset input. Unknown values pass through
    unchanged for forward-compatibility with future Commander file plans.

    Historical note: this function was previously ``_msp_file_plan_display``
    and returned the display form (``1TB``), which caused every read-back of
    a tenant MC row to produce a spurious diff against any manifest declaring
    the canonical slug. Renamed + repurposed 2026-05-14 (see
    `demo/msp-lab/design/DESIGN.md ## 2.5`).
    """
    if file_plan_type is None or file_plan_type == "":
        return None
    try:
        from keeper_manifest.providers._commander_facade import import_commander_module

        constants = import_commander_module("keepercommander.constants")
    except ImportError:
        return str(file_plan_type)
    fpt = str(file_plan_type)
    # Try matching as numeric id first
    try:
        fpt_int = int(fpt)
        for row in constants.MSP_FILE_PLANS:
            if row[0] == fpt_int:
                return str(row[1])
    except ValueError:
        pass
    # Match as slug or display name
    for row in constants.MSP_FILE_PLANS:
        if row[1] == fpt or row[2] == fpt:
            return str(row[1])
    return fpt


# Deprecated alias kept for one release cycle to avoid breaking out-of-tree
# helpers. Internal callers should use `_msp_file_plan_slug` directly.
_msp_file_plan_display = _msp_file_plan_slug


def _msp_plan_changes(plan: Plan) -> list[Change]:
    ordered = plan.ordered()
    seen = {id(change) for change in ordered}
    return ordered + [change for change in plan.changes if id(change) not in seen]


def _msp_change_name(change: Change) -> str:
    for payload in (change.after, change.before):
        value = payload.get("name")
        if value is not None:
            return str(value)
    return str(change.uid_ref or change.title)


def _msp_commander_seats(value: Any) -> int:
    seats = int(value)
    return -1 if seats >= _MSP_UNLIMITED_SEATS else seats


def _msp_addon_arg(addon: Mapping[str, Any]) -> str:
    name = str(addon["name"])
    seats = _msp_commander_seats(addon.get("seats", 0))
    return f"{name}:{seats}" if seats else name


def _msp_add_command_kwargs(change: Change) -> dict[str, Any]:
    after = change.after
    name = after.get("name") or change.uid_ref or change.title
    if not name:
        raise CapabilityError(
            reason="MSP managed-company create change is missing after.name",
            uid_ref=change.uid_ref,
            resource_type=change.resource_type,
            next_action="rebuild the MSP plan from a valid msp-environment.v1 manifest",
        )
    kwargs: dict[str, Any] = {"name": str(name)}
    if after.get("plan") is not None:
        kwargs["plan"] = str(after["plan"])
    if after.get("seats") is not None:
        kwargs["seats"] = _msp_commander_seats(after["seats"])
    if after.get("file_plan") not in (None, ""):
        kwargs["file_plan"] = str(after["file_plan"])
    if after.get("node") not in (None, ""):
        kwargs["node"] = str(after["node"])
    addons = after.get("addons")
    if isinstance(addons, list):
        addon_args = [_msp_addon_arg(addon) for addon in addons if isinstance(addon, Mapping)]
        if addon_args:
            kwargs["addon"] = addon_args
    return kwargs


def _msp_parse_mc_id(
    value: Any,
    *,
    change: Change | None = None,
) -> str:
    if isinstance(value, bool) or value in (None, ""):
        raise CapabilityError(
            reason="MSP managed-company update/delete requires a numeric mc_enterprise_id",
            uid_ref=change.uid_ref if change is not None else None,
            resource_type=change.resource_type if change is not None else "managed_company",
            next_action="refresh plan from live MSP state so mc_enterprise_id is populated",
        )
    text = str(value).strip()
    if not text.isdecimal() or int(text) <= 0:
        raise CapabilityError(
            reason=(
                f"invalid MSP managed-company mc_enterprise_id {value!r}; "
                "positive numeric ID required"
            ),
            uid_ref=change.uid_ref if change is not None else None,
            resource_type=change.resource_type if change is not None else "managed_company",
            next_action="refresh plan from live MSP state so mc_enterprise_id is populated",
        )
    return str(int(text))


def _msp_mc_id_from_payload(
    payload: Mapping[str, Any],
    *,
    strict: bool = False,
    change: Change | None = None,
) -> str | None:
    if "mc_enterprise_id" not in payload:
        return None
    value = payload.get("mc_enterprise_id")
    if value in (None, "") and not isinstance(value, bool):
        return None
    if strict:
        return _msp_parse_mc_id(value, change=change)
    if isinstance(value, bool):
        return None
    text = str(value).strip()
    if not text.isdecimal() or int(text) <= 0:
        return None
    return str(int(text))


def _msp_target_mc(change: Change, existing: Mapping[str, Any] | None = None) -> str:
    raw_candidates = [
        value
        for value in (
            change.keeper_uid,
            change.before.get("mc_enterprise_id") if isinstance(change.before, Mapping) else None,
            change.after.get("mc_enterprise_id") if isinstance(change.after, Mapping) else None,
        )
        if value not in (None, "") or isinstance(value, bool)
    ]
    if not raw_candidates:
        raise CapabilityError(
            reason=(
                "MSP managed-company update/delete requires canonical numeric mc_enterprise_id "
                "(refusing name fallback)"
            ),
            uid_ref=change.uid_ref or _msp_change_name(change),
            resource_type=change.resource_type,
            next_action="refresh plan from live MSP state so keeper_uid / mc_enterprise_id is set",
        )
    parsed_ids = {_msp_parse_mc_id(candidate, change=change) for candidate in raw_candidates}
    if len(parsed_ids) > 1:
        raise CapabilityError(
            reason="MSP managed-company mc_enterprise_id mismatch across planned change fields",
            uid_ref=change.uid_ref or _msp_change_name(change),
            resource_type=change.resource_type,
            next_action="re-plan from live MSP state before applying",
        )
    target_id = next(iter(parsed_ids))
    if existing is not None:
        existing_id = _msp_mc_id_from_payload(existing, strict=True, change=change)
        if existing_id is not None and existing_id != target_id:
            raise CapabilityError(
                reason="MSP managed-company live target mc_enterprise_id mismatch",
                uid_ref=change.uid_ref or _msp_change_name(change),
                resource_type=change.resource_type,
                next_action="re-plan from live MSP state before applying",
            )
    return target_id


def _msp_same_mc(row: Mapping[str, Any], *, target_id: str | None, target_names: set[str]) -> bool:
    _ = target_names
    row_id = _msp_mc_id_from_payload(row)
    return bool(target_id is not None and row_id is not None and row_id == target_id)


def _msp_find_target(
    live_rows: list[dict[str, Any]],
    change: Change,
    *,
    name: str,
) -> dict[str, Any] | None:
    _ = name
    target_id = _msp_target_mc(change)
    matches = [row for row in live_rows if _msp_mc_id_from_payload(row) == target_id]
    if len(matches) > 1:
        raise CapabilityError(
            reason=f"ambiguous live MSP managed-company rows share mc_enterprise_id={target_id}",
            uid_ref=change.uid_ref or _msp_change_name(change),
            resource_type=change.resource_type,
            next_action="inspect duplicate managed-company enterprise IDs in Keeper MSP",
        )
    return matches[0] if matches else None


def _msp_guard_update_name_collision(
    *,
    live_rows: list[dict[str, Any]],
    change: Change,
    existing: Mapping[str, Any] | None,
    name: str,
) -> None:
    new_name = str(change.after.get("name") or name)
    target_id = _msp_target_mc(change, existing)
    target_names = {
        str(value).casefold()
        for value in (
            (existing or {}).get("name"),
            change.before.get("name"),
            change.uid_ref,
            change.title,
            name,
        )
        if value not in (None, "")
    }
    conflict = next(
        (
            row
            for row in live_rows
            if str(row.get("name") or "").casefold() == new_name.casefold()
            and not _msp_same_mc(row, target_id=target_id, target_names=target_names)
        ),
        None,
    )
    if conflict is None:
        return
    raise ConflictError(
        reason=f"managed company {new_name!r} already exists; refusing update rename",
        uid_ref=change.uid_ref or name,
        resource_type=change.resource_type,
        live_identifier=str(conflict.get("mc_enterprise_id") or conflict.get("name") or new_name),
        next_action="refresh plan from live MSP state or choose a unique managed-company name",
        context={"live": conflict},
    )


def _msp_addons_by_name(addons: Any) -> dict[str, Mapping[str, Any]]:
    if not isinstance(addons, list):
        return {}
    from keeper_manifest.core.boundaries.identity import index_unique_by_key  # noqa: PLC0415

    return index_unique_by_key(
        (addon for addon in addons if isinstance(addon, Mapping) and addon.get("name") is not None),
        key=lambda addon: str(addon["name"]),
        entity_label="MSP addon",
        hint="deduplicate addon names before applying managed-company updates",
        casefold=True,
    )


def _msp_update_command_kwargs(
    change: Change,
    existing: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    after = change.after
    kwargs: dict[str, Any] = {"mc": _msp_target_mc(change, existing)}
    if after.get("name") not in (None, ""):
        kwargs["name"] = str(after["name"])
    if after.get("plan") is not None:
        kwargs["plan"] = str(after["plan"])
    if after.get("seats") is not None:
        kwargs["seats"] = _msp_commander_seats(after["seats"])
    if after.get("file_plan") not in (None, ""):
        kwargs["file_plan"] = str(after["file_plan"])
    if after.get("node") not in (None, ""):
        kwargs["node"] = str(after["node"])

    before_addons = _msp_addons_by_name(change.before.get("addons"))
    after_addons = _msp_addons_by_name(after.get("addons"))
    add_addon = [
        _msp_addon_arg(addon)
        for key, addon in sorted(after_addons.items())
        if key not in before_addons
        or _msp_commander_seats(before_addons[key].get("seats", 0))
        != _msp_commander_seats(addon.get("seats", 0))
    ]

    # `remove_addon` is OPT-IN: Commander auto-bundles addons by plan tier
    # (e.g. `enterprise_audit_and_reporting` on enterprisePlus, `keeper_endpoint_
    # privilege_manager` on businessPlus). A naive diff would emit destructive
    # `remove_addon` for any auto-bundled addon not declared in manifest, even
    # though the tenant MUST keep them. Default: don't remove. Set
    # `allow_addon_removal: true` on the manifest row to enable.
    # See `demo/msp-lab/design/DESIGN.md ## 2.5` for rationale.
    allow_addon_removal = bool(after.get("allow_addon_removal", False))
    if allow_addon_removal:
        remove_addon = [
            str(addon["name"])
            for key, addon in sorted(before_addons.items())
            if key not in after_addons
        ]
    else:
        remove_addon = []

    if add_addon:
        kwargs["add_addon"] = add_addon
    if remove_addon:
        kwargs["remove_addon"] = remove_addon
    return kwargs
