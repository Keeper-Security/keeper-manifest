"""Adoption of existing tenant objects, and the tenant-wide read behind export.

Adoption only records ownership. It never changes the object itself: records get
a marker field, and objects without fields of their own get a private note in the
signed-in account's vault.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping
from dataclasses import replace
from typing import TYPE_CHECKING, Any

from keeper_manifest.core._unicode17 import casefold_17, nfc_17
from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.interfaces import ApplyOutcome, LiveRecord
from keeper_manifest.core.metadata import encode_marker, is_accepted_manager
from keeper_manifest.core.outcome_helpers import outcome
from keeper_manifest.core.planner import Plan
from keeper_manifest.providers._commander_cli_helpers import _record_from_get
from keeper_manifest.providers._commander_facade import (
    commander_module,
    keeper_api_module,
)

_SHARING_TYPES = frozenset(
    {
        "sharing_folder",
        "sharing_shared_folder",
        "sharing_share_folder",
        "sharing_record_share",
    }
)
_SHARING_PAYLOAD_LABEL = "keeper_declarative_payload"
_SHARED_DEFAULTS = ("manage_records", "manage_users", "can_edit", "can_share")
_ENTERPRISE_ID_FIELDS = {
    "enterprise_node": ("nodes", "node_id"),
    "enterprise_role": ("roles", "role_id"),
    "enterprise_team": ("teams", "team_uid"),
    "enterprise_user": ("users", "enterprise_user_id"),
}
# Pass this as the folder UID to work with records that are in no folder.
VAULT_ROOT = "/"
SIDECAR_TITLE_PREFIX = "km_sidecar_index::"


def _cf(value: str) -> str:
    return casefold_17(nfc_17(value))


def _adoption_rows(plan: Plan) -> list[Change]:
    return [c for c in plan.changes if c.kind is ChangeKind.UPDATE]


def _adopted(change: Change, storage: str) -> ApplyOutcome:
    return outcome(
        change,
        "update",
        {"marker_written": True, "marker_storage": storage, "record_updated": False},
        keeper_uid=change.keeper_uid or "",
    )


def folder_paths(params: Any) -> dict[str, dict[str, Any]]:
    """Describe every folder in the synced vault: name, full path, type and parent."""
    cache = getattr(params, "folder_cache", None)
    if not isinstance(cache, Mapping):
        return {}
    out: dict[str, dict[str, Any]] = {}
    for uid, node in cache.items():
        names: list[str] = []
        root_uid, cur, seen = str(uid), node, set()
        while cur is not None and getattr(cur, "uid", None) not in seen:
            seen.add(getattr(cur, "uid", None))
            # Commander doubles a slash that is part of a folder name.
            names.append(str(getattr(cur, "name", "") or "").replace("/", "//"))
            root_uid = str(getattr(cur, "uid", "") or root_uid)
            parent = getattr(cur, "parent_uid", None) or None
            if not parent and getattr(cur, "type", None) == "shared_folder_folder":
                parent = getattr(cur, "shared_folder_uid", None)
            cur = cache.get(parent) if parent else None
        out[str(uid)] = {
            "uid": str(uid),
            "name": str(getattr(node, "name", "") or ""),
            "path": "/".join(reversed(names)),
            "type": str(getattr(node, "type", "") or ""),
            "parent_uid": getattr(node, "parent_uid", None) or None,
            "root_uid": root_uid,
        }
    return out


def root_records(params: Any) -> list[LiveRecord]:
    """Records that are in no folder, in the shape that folder discovery returns."""
    return [
        replace(record, folder_uid=VAULT_ROOT)
        for record in cached_records(params)
        if record.folder_uid is None and not record.title.startswith(SIDECAR_TITLE_PREFIX)
    ]


def cached_records(params: Any) -> list[LiveRecord]:
    """Decode every typed record in the synced vault, once each."""
    owners = getattr(params, "record_owner_cache", None)
    owners = owners if isinstance(owners, Mapping) else {}
    folders_of: dict[str, list[str]] = {}
    for folder_uid, uids in (getattr(params, "subfolder_record_cache", None) or {}).items():
        if folder_uid:
            for uid in uids or ():
                folders_of.setdefault(str(uid), []).append(str(folder_uid))
    out: list[LiveRecord] = []
    for uid, cached in (getattr(params, "record_cache", None) or {}).items():
        if not isinstance(cached, Mapping) or cached.get("version") not in (None, 3):
            continue
        try:
            raw = cached.get("data_unencrypted") or b""
            data = json.loads(raw)
        except (TypeError, ValueError):
            continue
        if not isinstance(data, Mapping):
            continue
        item = {
            "record_uid": str(uid),
            "title": data.get("title") or "",
            "type": data.get("type") or "",
            "fields": data.get("fields") or [],
            "custom": data.get("custom") or [],
        }
        if data.get("notes"):
            item["notes"] = data["notes"]
        homes = sorted(folders_of.get(str(uid), []))
        record = _record_from_get(
            item, listing_entry={"uid": str(uid), "folder_uid": homes[0] if homes else None}
        )
        if record is None:
            continue
        out.append(
            LiveRecord(
                keeper_uid=record.keeper_uid,
                title=record.title,
                resource_type=record.resource_type,
                folder_uid=record.folder_uid,
                payload={**record.payload, "_folders": homes},
                marker=record.marker,
                owned=getattr(owners.get(str(uid)), "owner", None) is True,
            )
        )
    return sorted(out, key=lambda r: (_cf(r.title), r.keeper_uid))


class _AdoptionMixin:
    """Ownership writers for each family, plus the tenant inventory reader."""

    # Aliases and enforcements follow their user or role, so they need no note.
    adoptable_enterprise_types = frozenset(_ENTERPRISE_ID_FIELDS)

    if TYPE_CHECKING:
        _manifest_name: str | None
        _folder_uid: str | None

        def _get_keeper_params(self) -> Any: ...
        def _with_keeper_session_refresh(self, fn: Any, *a: Any, **kw: Any) -> Any: ...
        def _with_mc_context(self, mc: str | int, fn: Callable[[Any], Any]) -> Any: ...
        def _vault_handler(self) -> Any: ...
        def _sharing_handler(self) -> Any: ...
        def _ksm_handler(self) -> Any: ...
        def _ksm_app_rows(self) -> list[dict[str, str]]: ...
        def discover_enterprise(self) -> dict[str, Any]: ...
        def discover_managed_companies(self) -> list[dict[str, Any]]: ...

    def _synced_params(self) -> Any:
        def read() -> Any:
            params = self._get_keeper_params()
            keeper_api_module().sync_down(params)
            return params

        return self._with_keeper_session_refresh(read)

    # -- records -------------------------------------------------------

    def adopt_record_plan(self, plan: Plan) -> list[ApplyOutcome]:
        """Write the marker field on each record. Record contents stay as they are."""
        rows = _adoption_rows(plan)
        written = self._vault_handler().write_markers_batch(
            [
                (
                    str(change.keeper_uid),
                    encode_marker(
                        uid_ref=change.uid_ref or change.title,
                        manifest=plan.manifest_name,
                        resource_type=change.resource_type,
                    ),
                )
                for change in rows
            ]
        )
        missing = [c.title for c in rows if not written.get(str(c.keeper_uid))]
        if missing:
            raise CapabilityError(
                reason=f"ownership marker was not saved on: {', '.join(missing[:5])}",
                next_action="run the import again; records already claimed are skipped",
            )
        return [_adopted(change, "record") for change in rows]

    # -- folders and shares ------------------------------------------------

    def discover_unmanaged_sharing(self) -> list[LiveRecord]:
        """Read folders and shares that no manifest owns yet, from the synced vault."""
        from keeper_manifest.core.domains.vault.sharing_diff import (
            _normalize_expires_at,  # noqa: PLC0415
        )

        params = self._synced_params()
        records = cached_records(params)
        claimed: set[tuple[str, str]] = set()
        record_refs: dict[str, str] = {}
        for record in records:
            marker = record.marker or {}
            if marker.get("resource_type") in _SHARING_TYPES:
                raw = record.payload.get(_SHARING_PAYLOAD_LABEL)
                try:
                    payload = json.loads(raw) if isinstance(raw, str) else {}
                except ValueError:
                    payload = {}
                claimed.add((str(marker["resource_type"]), str(payload.get("keeper_uid") or "")))
            elif is_accepted_manager(marker.get("manager")) and marker.get("uid_ref"):
                record_refs[record.keeper_uid] = str(marker["uid_ref"])
        rows: list[LiveRecord] = []
        handler = self._sharing_handler()

        def add(kind: str, uid: str, title: str, payload: dict[str, Any]) -> None:
            if (kind, uid) not in claimed:
                rows.append(
                    LiveRecord(
                        keeper_uid=uid,
                        title=title,
                        resource_type=kind,
                        payload={**payload, "keeper_uid": uid},
                    )
                )

        paths = folder_paths(params)
        shared_cache = getattr(params, "shared_folder_cache", None) or {}
        for uid, folder in sorted(paths.items(), key=lambda kv: _cf(kv[1]["path"])):
            if folder["type"] == "user_folder":
                add(
                    "sharing_folder",
                    uid,
                    folder["path"],
                    {"path": folder["path"], "_parent_uid": folder["parent_uid"]},
                )
            elif folder["type"] == "shared_folder":
                raw = shared_cache.get(uid) or {}
                defaults = {
                    f"default_{key}": raw[f"default_{key}"]
                    for key in _SHARED_DEFAULTS
                    if isinstance(raw.get(f"default_{key}"), bool)
                }
                add(
                    "sharing_shared_folder",
                    uid,
                    folder["path"],
                    {"path": folder["path"], "name": folder["path"], **defaults},
                )
        rows = handler._normalize_sharing_native_proof(rows)
        owned = {r.keeper_uid for r in rows if r.payload.get("_native_owner_verified") is True}
        for uid in sorted(
            owned | {uid for kind, uid in claimed if kind == "sharing_shared_folder"}
        ):
            raw = shared_cache.get(uid) or {}
            grants = [
                ("team", str(row.get("team_uid") or ""), row) for row in raw.get("teams") or []
            ]
            if uid in owned:
                # Once the folder is claimed, user access is read from the folder itself.
                grants += [
                    ("user", str(row.get("username") or ""), row) for row in raw.get("users") or []
                ]
            for kind, grantee, row in grants:
                if not grantee or uid not in paths:
                    continue
                add(
                    "sharing_share_folder",
                    f"{uid}:{grantee}",
                    f"{paths[uid]['path']}: {row.get('name') or grantee}",
                    {
                        "kind": "grantee",
                        "_shared_folder_uid": uid,
                        "_follows_folder": kind == "user",
                        "grantee": {
                            "kind": kind,
                            "team_uid_ref" if kind == "team" else "user_email": grantee,
                        },
                        "manage_records": bool(row.get("manage_records")),
                        "manage_users": bool(row.get("manage_users")),
                        "expires_at": _normalize_expires_at(row.get("expiration")),
                    },
                )
        for share in self._read_record_shares(params, records):
            record_uid, email = share["record_uid"], share["user_email"]
            ref = record_refs.get(record_uid, record_uid)
            add(
                "sharing_record_share",
                f"{record_uid}:{email}",
                f"{share['title']}: {email}",
                {
                    "record_uid_ref": f"keeper-vault:records:{ref}",
                    "user_email": email,
                    "can_edit": share["can_edit"],
                    "can_share": share["can_share"],
                    **({"expires_at": share["expires_at"]} if share.get("expires_at") else {}),
                },
            )
        return rows

    def _read_record_shares(self, params: Any, records: list[LiveRecord]) -> list[dict[str, Any]]:
        """Direct shares of records this account owns. Folder access is not repeated here."""
        from keeper_manifest.core.domains.vault.sharing_diff import (
            _normalize_expires_at,  # noqa: PLC0415
        )

        cache = getattr(params, "record_cache", None) or {}
        shared = [r for r in records if r.owned and (cache.get(r.keeper_uid) or {}).get("shared")]
        if not shared:
            return []
        read = getattr(keeper_api_module(), "get_record_shares", None)
        if callable(read):
            read(params, [r.keeper_uid for r in shared])
        me = _cf(str(getattr(params, "user", "") or ""))
        rows: list[dict[str, Any]] = []
        for record in shared:
            shares = (cache.get(record.keeper_uid) or {}).get("shares") or {}
            for grant in shares.get("user_permissions") or []:
                email = str(grant.get("username") or "").strip()
                if not email or grant.get("owner") or _cf(email) == me:
                    continue
                rows.append(
                    {
                        "record_uid": record.keeper_uid,
                        "title": record.title,
                        "user_email": email,
                        "can_edit": bool(grant.get("editable")),
                        "can_share": bool(grant.get("shareable", grant.get("share_admin"))),
                        "expires_at": _normalize_expires_at(grant.get("expiration")),
                    }
                )
        return rows

    def adopt_sharing_plan(self, plan: Plan) -> list[ApplyOutcome]:
        """Record ownership of folders and shares in private notes. Access is unchanged."""
        if not self._folder_uid:
            raise CapabilityError(
                reason="folder and share ownership notes need a private folder",
                next_action="pass --folder-uid with the UID of a folder that is not shared",
            )
        handler = self._sharing_handler()
        done: list[ApplyOutcome] = []
        for change in _adoption_rows(plan):
            uid = str(change.keeper_uid or "")
            if change.resource_type in {"sharing_folder", "sharing_shared_folder"}:
                handler._require_native_sharing_owner(uid, change.resource_type)
            # Store what is live, so a later plan still shows how the manifest differs.
            payload = {k: v for k, v in (change.before or {}).items() if not k.startswith("_")}
            payload.update(uid_ref=change.uid_ref, keeper_uid=uid)
            handler._route_sharing_upsert_sidecar(
                payload=payload,
                marker=encode_marker(
                    uid_ref=change.uid_ref or change.title,
                    manifest=plan.manifest_name,
                    resource_type=change.resource_type,
                    parent_uid_ref=payload.get("shared_folder_uid_ref")
                    or payload.get("record_uid_ref"),
                ),
                title=change.title,
            )
            done.append(_adopted(change, "vault_note"))
        return done

    # -- KSM applications --------------------------------------------------

    def owned_ksm_apps(self) -> set[str]:
        owners = getattr(self._synced_params(), "record_owner_cache", None) or {}
        return {str(uid) for uid, row in owners.items() if getattr(row, "owner", None) is True}

    def claimed_by_other_manifests(self, family: str, manifest_name: str | None) -> dict[str, str]:
        """Return ``{keeper_uid: manifest}`` from every other manifest's private note."""
        prefix = f"{SIDECAR_TITLE_PREFIX}{family}::"
        claimed: dict[str, str] = {}
        for record in cached_records(self._synced_params()):
            if not record.title.startswith(prefix) or not record.owned:
                continue
            try:
                note = json.loads(record.payload.get("notes") or "{}")
            except ValueError:
                continue
            owner = str(note.get("manifest") or "")
            if not owner or owner == manifest_name:
                continue
            blocks = note.get("managed") or {"apps": note.get("apps") or {}}
            for entries in blocks.values():
                claimed.update(dict.fromkeys(map(str, entries), owner))
        return claimed

    def adopt_ksm_plan(self, plan: Plan) -> list[ApplyOutcome]:
        from keeper_manifest.providers._commander_handlers.ksm import _ksm_command  # noqa: PLC0415

        handler = self._ksm_handler()
        done: list[ApplyOutcome] = []
        for change in _adoption_rows(plan):
            app_uid = str(change.keeper_uid or "")
            handler._assert_owned_ksm_app(self._synced_params(), _ksm_command(), app_uid)
            marker = encode_marker(
                uid_ref=change.uid_ref or change.title,
                manifest=plan.manifest_name,
                resource_type="ksm_app",
            )
            # An application record has no custom fields, so its marker is always a note.
            if not handler._persist_ksm_sidecar_marker(app_uid, marker):
                raise CapabilityError(
                    reason=f"ownership note for KSM application {change.title!r} was not saved",
                    next_action="check vault write access, then run the import again",
                )
            done.append(_adopted(change, "vault_note"))
        return done

    # -- enterprise and MSP ------------------------------------------------

    def adopt_enterprise_plan(
        self, plan: Plan, *, target_mc: str | int | None = None
    ) -> list[ApplyOutcome]:
        from keeper_manifest.providers._commander.enterprise import (  # noqa: PLC0415
            _enterprise_sidecar_enterprise_id,
            _is_valid_enterprise_sidecar_entry,
            _load_enterprise_ownership_index,
            _other_manifest_claims_enterprise_id,
            _save_enterprise_ownership_index,
        )
        from keeper_manifest.providers._commander_handlers._enterprise_helpers import (  # noqa: PLC0415
            _live_node_displayname,
            _live_role_displayname,
        )
        from keeper_manifest.providers._write_leases import params_tenant_context  # noqa: PLC0415

        rows = _adoption_rows(plan)
        manifest = (plan.manifest_name or "").strip() or "keeper-enterprise"

        def write(params: Any) -> None:
            api = keeper_api_module()
            api.query_enterprise(params)
            api.sync_down(params)
            enterprise = getattr(params, "enterprise", None) or {}
            managed = _load_enterprise_ownership_index(params, manifest)
            eid = _enterprise_sidecar_enterprise_id(params)
            tenant_id, mc_context_id = params_tenant_context(params)
            for change in rows:
                if change.resource_type not in _ENTERPRISE_ID_FIELDS:
                    raise CapabilityError(
                        reason=f"{change.resource_type} has no ownership note of its own",
                        next_action="adopt the user or role it belongs to",
                    )
                block, id_field = _ENTERPRISE_ID_FIELDS[change.resource_type]
                uid = str(change.keeper_uid or "").strip()
                found = [r for r in enterprise.get(block) or [] if str(r.get(id_field)) == uid]
                if not uid or len(found) != 1:
                    raise CapabilityError(
                        reason=f"{change.title!r} no longer matches exactly one live object",
                        next_action="run the import again to rebuild the list",
                    )
                before = change.before if isinstance(change.before, Mapping) else {}
                if before.get("manager") not in (None, "") or before.get("marker") not in (
                    None,
                    {},
                ):
                    raise CapabilityError(
                        reason=(
                            f"{change.resource_type} {uid!r} already carries ownership metadata; "
                            "refusing adoption"
                        ),
                        uid_ref=change.uid_ref,
                        resource_type=change.resource_type,
                    )
                other_manifest = _other_manifest_claims_enterprise_id(params, manifest, block, uid)
                if other_manifest is not None:
                    raise CapabilityError(
                        reason=(
                            f"{change.resource_type} {uid!r} is owned by other manifest "
                            f"{other_manifest!r}; refusing adoption"
                        ),
                        uid_ref=change.uid_ref,
                        resource_type=change.resource_type,
                    )
                existing_entry = (managed.get(block) or {}).get(uid)
                if existing_entry is not None and not _is_valid_enterprise_sidecar_entry(
                    uid,
                    existing_entry,
                    block=block,
                    params=params,
                    manifest_name=manifest,
                ):
                    raise CapabilityError(
                        reason=(
                            f"{change.resource_type} {uid!r} has incompatible existing sidecar "
                            "ownership metadata; refusing adoption"
                        ),
                        uid_ref=change.uid_ref,
                        resource_type=change.resource_type,
                    )
                live_row = found[0]
                if change.resource_type == "enterprise_node":
                    expected_label = str(before.get("name") or "").strip()
                    live_label = _live_node_displayname(live_row)
                elif change.resource_type == "enterprise_role":
                    expected_label = str(before.get("name") or "").strip()
                    live_label = _live_role_displayname(live_row)
                elif change.resource_type == "enterprise_team":
                    expected_label = str(before.get("name") or "").strip()
                    live_label = str(live_row.get("name") or "").strip()
                else:
                    expected_label = str(before.get("email") or "").strip()
                    live_label = str(
                        live_row.get("username") or live_row.get("email") or ""
                    ).strip()
                if expected_label and live_label.casefold() != expected_label.casefold():
                    raise CapabilityError(
                        reason=(
                            f"{change.resource_type} {uid!r} live identity {live_label!r} "
                            f"does not match planned {expected_label!r}"
                        ),
                        uid_ref=change.uid_ref,
                        resource_type=change.resource_type,
                    )
                managed.setdefault(block, {})[uid] = {
                    "uid_ref": str(change.uid_ref or uid),
                    "keeper_uid": uid,
                    "native_id": uid,
                    "resource_type": change.resource_type,
                    "manifest": manifest,
                    "enterprise_id": eid,
                    "tenant_id": tenant_id,
                    "mc_context_id": mc_context_id,
                    "name": change.title,
                    "marker": encode_marker(
                        uid_ref=str(change.uid_ref or uid),
                        manifest=manifest,
                        resource_type=change.resource_type,
                    ),
                }
            if not _save_enterprise_ownership_index(params, manifest, managed):
                raise CapabilityError(
                    reason="the enterprise ownership note could not be saved and read back",
                    next_action="check vault write access, then run the import again",
                )

        if target_mc is not None:
            self._with_mc_context(target_mc, write)
        else:
            write(self._get_keeper_params())
        return [_adopted(change, "vault_note") for change in rows]

    def adopt_managed_companies(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        from keeper_manifest.core.domains.vault._diff_helpers import (  # noqa: PLC0415
            _owned_by_current_manifest,
        )
        from keeper_manifest.providers._commander.msp_ownership import (  # noqa: PLC0415
            load_msp_markers,
            msp_marker,
            save_msp_markers,
        )

        rows = _adoption_rows(plan)
        if any(change.resource_type != "managed_company" for change in rows):
            raise CapabilityError(reason="MSP adoption accepts managed companies only")
        if dry_run or not rows:
            return [outcome(change, "update", {"dry_run": True}) for change in rows]
        manifest_name = (plan.manifest_name or "").strip()
        if not manifest_name:
            raise CapabilityError(reason="MSP adoption requires a non-empty manifest_name")
        live = {str(row.get("mc_enterprise_id")): row for row in self.discover_managed_companies()}
        params = self._synced_params()
        markers = load_msp_markers(params)
        for change in rows:
            uid = str(change.keeper_uid or "").strip()
            before = change.before if isinstance(change.before, Mapping) else {}
            if not uid or str((live.get(uid) or {}).get("name")) != str(before.get("name")):
                raise CapabilityError(
                    reason=f"managed company {change.title!r} changed since the list was built",
                    next_action="run the import again",
                )
            if before.get("manager") not in (None, "") or before.get("marker") not in (None, {}):
                raise CapabilityError(
                    reason=f"managed company {change.title!r} ({uid}) already carries ownership metadata; refusing adoption",
                    uid_ref=change.uid_ref,
                    resource_type=change.resource_type,
                )
            existing_marker = markers.get(uid)
            if existing_marker is not None and not _owned_by_current_manifest(
                existing_marker,
                uid_ref=change.uid_ref or change.title,
                manifest_name=manifest_name,
                resource_type="managed_company",
            ):
                raise CapabilityError(
                    reason=(
                        f"managed company {change.title!r} ({uid}) is owned by another manifest; "
                        "refusing adoption"
                    ),
                    uid_ref=change.uid_ref,
                    resource_type=change.resource_type,
                )
            markers[uid] = msp_marker(name=change.title, manifest=manifest_name)
        if not save_msp_markers(params, markers):
            raise CapabilityError(
                reason="the MSP ownership note could not be saved and read back",
                next_action="check vault write access, then run the import again",
            )
        return [_adopted(change, "vault_note") for change in rows]

    # -- tenant export -----------------------------------------------------

    def tenant_inventory(self, families: set[str]) -> dict[str, Any]:
        """Read everything this account can see. A family it cannot read is reported."""
        params = self._synced_params()
        inventory: dict[str, Any] = {
            "folders": folder_paths(params),
            "records": cached_records(params),
            "legacy_records": sum(
                1
                for row in (getattr(params, "record_cache", None) or {}).values()
                if isinstance(row, Mapping) and row.get("version") in (0, 1, 2)
            ),
            "unavailable": {},
        }

        def read(family: str, key: str, fn: Callable[[], Any]) -> None:
            if family not in families:
                return
            try:
                inventory[key] = fn()
            except CapabilityError as exc:
                inventory["unavailable"][family] = exc.reason

        read("keeper-vault-sharing.v1", "sharing", self.discover_unmanaged_sharing)
        read("keeper-ksm.v1", "ksm", self._read_ksm_inventory)
        if getattr(params, "is_enterprise_admin", False) or getattr(params, "enterprise", None):
            read("keeper-enterprise.v1", "enterprise", self._read_enterprise_inventory)
            read("msp-environment.v1", "managed_companies", self.discover_managed_companies)
        else:
            for family in families & {"keeper-enterprise.v1", "msp-environment.v1"}:
                inventory["unavailable"][family] = "the signed-in account is not an admin"
        return inventory

    def _read_ksm_inventory(self) -> dict[str, Any]:
        from keeper_manifest.providers._commander_handlers._ksm_helpers import (  # noqa: PLC0415
            _ksm_extract_share_rows_from_app_infos,
        )

        apps = [row for row in self._ksm_app_rows() if row.get("app_uid")]
        uids = [str(row["app_uid"]) for row in apps]
        utils = commander_module("keepercommander.utils")
        shares: list[dict[str, Any]] = []
        for info in self._read_ksm_app_infos(uids):
            uid = str(utils.base64_url_encode(info.appRecordUid))
            shares += _ksm_extract_share_rows_from_app_infos(
                [info],
                app_uid=uid,
                app_uid_ref=uid,
                utils=utils,
                vault_record_ref_for_uid=lambda secret: f"keeper-vault:records:{secret}",
            )
        return {
            "apps": [
                {"uid_ref": uid, "keeper_uid": uid, "name": str(row.get("app_title") or uid)}
                for uid, row in zip(uids, apps, strict=True)
            ],
            "record_shares": shares,
            "owned": self.owned_ksm_apps(),
            "claimed": self.claimed_by_other_manifests("ksm", None),
        }

    def _read_ksm_app_infos(self, uids: list[str]) -> list[Any]:
        """Read all applications in one request instead of one request each."""
        if not uids:
            return []
        command = commander_module("keepercommander.commands.ksm").KSMCommand
        return list(command.get_app_info_bulk(self._get_keeper_params(), uids))

    def _read_enterprise_inventory(self) -> dict[str, Any]:
        claimed = self.claimed_by_other_manifests("enterprise", None)
        return {**self.discover_enterprise(), "claimed": claimed}


__all__ = ["SIDECAR_TITLE_PREFIX", "VAULT_ROOT", "_AdoptionMixin", "cached_records", "folder_paths"]
