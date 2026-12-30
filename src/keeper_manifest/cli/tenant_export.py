"""``keeper-manifest export --tenant``: write a live tenant as a folder of manifests.

The export never writes a secret value. Each manifest is loaded and compared with
the live tenant before it is written, so a fresh export plans without changes.
Anything that cannot be written safely is listed in the index with the reason.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field, replace
from typing import Any

from keeper_manifest.core._unicode17 import casefold_17, nfc_17
from keeper_manifest.core.diff import Change, ChangeKind, compute_diff
from keeper_manifest.core.domains.enterprise.enterprise_diff import compute_enterprise_diff
from keeper_manifest.core.domains.enterprise.models_enterprise import load_enterprise_manifest
from keeper_manifest.core.domains.ksm.models_ksm import load_ksm_manifest
from keeper_manifest.core.domains.msp.msp_diff import compute_msp_diff
from keeper_manifest.core.domains.vault.vault_diff import compute_vault_diff
from keeper_manifest.core.interfaces import LiveRecord
from keeper_manifest.core.metadata import MARKER_FIELD_LABEL, encode_marker, is_accepted_manager
from keeper_manifest.core.msp_models import load_msp_manifest
from keeper_manifest.core.redact import holds_secret
from keeper_manifest.core.sealed import find_credential_values, is_secret_label
from keeper_manifest.core.sharing_models import load_sharing_manifest
from keeper_manifest.core.vault_models import load_vault_manifest

VAULT, PAM = "keeper-vault.v1", "pam-environment.v1"
SHARING, KSM = "keeper-vault-sharing.v1", "keeper-ksm.v1"
ENTERPRISE, MSP = "keeper-enterprise.v1", "msp-environment.v1"
FAMILIES = (ENTERPRISE, MSP, VAULT, PAM, SHARING, KSM)

_PAM_TYPES = frozenset({"pamUser", "pamMachine", "pamDatabase", "pamDirectory", "pamRemoteBrowser"})
_PLAIN_FIELD_TYPES = frozenset({"login", "url", "email", "phone", "text", "name", "host"})
# An update keeps these when a manifest leaves them out, so they are safe to omit.
_KEPT_FIELD_TYPES = frozenset(
    {"password", "onetimecode", "passkey", "keypair", "pincode", "secret", "fileref"}
)
_CUSTOM_SECRET_TYPES = {
    "password": "password",  # nosec B105  # pragma: allowlist secret
    "secret": "secret",  # nosec B105  # pragma: allowlist secret
    "pincode": "pinCode",
    "multiline": "multiline",
    "address": "address",
    "securityquestion": "securityQuestion",
    "paymentcard": "paymentCard",
    "bankaccount": "bankAccount",
    "keypair": "keyPair",
}
_SIDECAR_PREFIX = "km_sidecar_index::"
_CHANGED = (ChangeKind.CREATE, ChangeKind.ADD, ChangeKind.UPDATE, ChangeKind.CONFLICT)


def _cf(value: str) -> str:
    return casefold_17(nfc_17(value))


@dataclass
class ExportFile:
    path: str
    family: str
    document: dict[str, Any]
    objects: int
    folder_uid: str | None = None


@dataclass
class TenantExport:
    files: list[ExportFile] = field(default_factory=list)
    skipped: list[dict[str, str]] = field(default_factory=list)

    def skip(self, family: str, title: str, reason: str, uid: str = "") -> None:
        row = {"family": family, "title": title, "reason": reason}
        self.skipped.append({**row, "keeper_uid": uid} if uid else row)

    def index(self) -> dict[str, Any]:
        return {
            "manifests": [
                {
                    "file": f.path,
                    "schema": f.family,
                    "objects": f.objects,
                    **({"folder_uid": f.folder_uid} if f.folder_uid else {}),
                }
                for f in self.files
            ],
            "not_exported": self.skipped,
        }


def _slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")[:48].strip("-") or "item"


def _ref(prefix: str, title: str, uid: str) -> str:
    """A readable handle that stays unique, because it ends with the full Keeper UID."""
    return f"{prefix}.{_slug(title)}.{uid}"


def _norm_type(value: Any) -> str:
    return _cf(str(value or "").replace("_", ""))


def _has_value(entry: Mapping[str, Any]) -> bool:
    value = entry.get("value")
    return any(value) if isinstance(value, list) else bool(value)


def _export_fields(entries: Iterable[Any]) -> list[dict[str, Any]] | None:
    """Return plain fields, or None when a field cannot be left out safely."""
    out = []
    for entry in entries:
        if not isinstance(entry, Mapping) or not _has_value(entry):
            continue
        kind, label = _norm_type(entry.get("type")), str(entry.get("label") or "")
        if kind in _KEPT_FIELD_TYPES:
            continue
        if kind not in _PLAIN_FIELD_TYPES or is_secret_label(label) or holds_secret(entry["value"]):
            return None
        out.append(
            {"type": entry["type"], **({"label": label} if label else {}), "value": entry["value"]}
        )
    return out


def _export_custom(entries: Iterable[Any]) -> list[dict[str, Any]]:
    """List each custom field. A secret one is named with no value."""
    out = []
    for entry in entries:
        if not isinstance(entry, Mapping):
            continue
        kind, label = _norm_type(entry.get("type")), str(entry.get("label") or "")
        if label == MARKER_FIELD_LABEL:
            continue
        name = {"label": label} if label else {}
        if kind in _PLAIN_FIELD_TYPES:
            value = entry.get("value") or []
            if is_secret_label(label) or holds_secret(value):
                value = []
            out.append({"type": entry["type"], **name, "value": value})
        elif kind in _CUSTOM_SECRET_TYPES:
            out.append({"type": _CUSTOM_SECRET_TYPES[kind], **name, "value": []})
    return out


def _claimed(records: list[LiveRecord], refs: Mapping[str, str], name: str) -> list[LiveRecord]:
    """The same rows as they will look once imported."""
    return [
        replace(
            row,
            marker=encode_marker(
                uid_ref=refs[row.keeper_uid], manifest=name, resource_type=row.resource_type
            ),
        )
        for row in records
        if row.keeper_uid in refs
    ]


def _drift(changes: Iterable[Change]) -> dict[str, Change]:
    return {str(c.uid_ref): c for c in changes if c.kind in _CHANGED}


def _vault_file(
    export: TenantExport, rows: list[LiveRecord], root: Mapping[str, Any], *, notes: bool
) -> ExportFile | None:
    name = f"vault-{_slug(str(root['path']))}-{root['uid'][:6].strip('-_/').lower()}".strip("-")
    refs: dict[str, str] = {}
    records: dict[str, dict[str, Any]] = {}
    for row in rows:
        ref = _ref("rec", row.title, row.keeper_uid)
        record: dict[str, Any] = {
            "uid_ref": ref,
            "type": row.resource_type,
            "title": row.title,
            "keeper_uid": row.keeper_uid,
        }
        notes_stripped = False
        raw_notes = row.payload.get("notes")
        if notes and raw_notes:
            if holds_secret(raw_notes):
                notes_stripped = True
            else:
                record["notes"] = raw_notes
        fields = _export_fields(row.payload.get("fields") or [])
        if fields:
            record["fields"] = fields
        custom = _export_custom(row.payload.get("custom") or [])
        if custom:
            record["custom"] = custom
        custom_stripped = False
        if find_credential_values({"records": [record]}):
            record.pop("fields", None)
            if find_credential_values({"records": [record]}):
                if record.pop("notes", None) is not None:
                    notes_stripped = True
                if find_credential_values({"records": [record]}):
                    if record.pop("custom", None) is not None:
                        custom_stripped = True
        if notes_stripped:
            export.skip(
                VAULT,
                row.title,
                "record exported without its notes, because they hold a value that is not "
                "safe to write; notes are not tracked",
                row.keeper_uid,
            )
        if fields is None or ("fields" not in record and fields):
            export.skip(
                VAULT,
                row.title,
                "record exported without its fields, because one holds a value that is not "
                "safe to write; those fields are not tracked",
                row.keeper_uid,
            )
        if custom_stripped:
            export.skip(
                VAULT,
                row.title,
                "record exported without its custom fields, because one holds a value that is "
                "not safe to write; those custom fields are not tracked",
                row.keeper_uid,
            )
        refs[row.keeper_uid], records[ref] = ref, record

    def load() -> dict[str, Change]:
        document = {"schema": VAULT, "records": list(records.values())}
        return _drift(
            compute_vault_diff(
                load_vault_manifest(document), _claimed(rows, refs, name), manifest_name=name
            )
        )

    # Validate one by one first, so one unusual record cannot block the folder.
    for row in rows:
        ref = refs[row.keeper_uid]
        try:
            load_vault_manifest({"schema": VAULT, "records": [records[ref]]})
        except Exception as exc:  # noqa: BLE001 - any refusal means "do not write this record"
            records.pop(ref)
            refs.pop(row.keeper_uid)
            export.skip(VAULT, row.title, _short(exc), row.keeper_uid)
    # A title shared with a record that is left out would make the folder ambiguous.
    left_out = {(r.resource_type, r.title) for r in rows if r.keeper_uid not in refs}
    for row in rows:
        if row.keeper_uid in refs and (row.resource_type, row.title) in left_out:
            records.pop(refs.pop(row.keeper_uid))
            export.skip(VAULT, row.title, "shares its title with a skipped record", row.keeper_uid)
    if not records:
        return None
    for ref in load():
        records[ref].pop("fields", None)
    for ref, change in load().items():
        record = records.pop(ref)
        refs.pop(record["keeper_uid"])
        export.skip(
            VAULT,
            record["title"],
            f"the exported form would not match the live record ({', '.join(sorted(change.after))})",
            record["keeper_uid"],
        )
    if not records:
        return None
    return ExportFile(
        path=f"{name}.yaml",
        family=VAULT,
        document={"schema": VAULT, "records": list(records.values())},
        objects=len(records),
        folder_uid=str(root["uid"]),
    )


def _short(exc: Exception) -> str:
    return " ".join(str(exc).split())[:240]


def _pam_file(
    export: TenantExport, rows: list[LiveRecord], root: Mapping[str, Any]
) -> ExportFile | None:
    name = f"pam-{_slug(str(root['path']))}-{root['uid'][:6].strip('-_').lower()}"
    titles: dict[tuple[str, str], int] = {}
    for row in rows:
        titles[row.resource_type, row.title] = titles.get((row.resource_type, row.title), 0) + 1
    document: dict[str, Any] = {
        "version": "1",
        "schema": PAM,
        "name": name,
        "resources": [],
        "users": [],
    }
    for row in rows:
        if titles[row.resource_type, row.title] > 1:
            export.skip(
                PAM, row.title, "another PAM record here has the same title", row.keeper_uid
            )
            continue
        item, dropped = _pam_item(row, name)
        if item is None:
            export.skip(PAM, row.title, "required settings are missing live", row.keeper_uid)
            continue
        if dropped:
            reason = (
                f"exported without {', '.join(dropped)}, which the schema does not accept as is"
            )
            export.skip(PAM, row.title, reason, row.keeper_uid)
        document["users" if row.resource_type == "pamUser" else "resources"].append(item)
    objects = len(document["resources"]) + len(document["users"])
    if not objects:
        return None
    return ExportFile(f"{name}.yaml", PAM, document, objects, folder_uid=str(root["uid"]))


def _pam_item(row: LiveRecord, name: str) -> tuple[dict[str, Any] | None, list[str]]:
    """Return a row that validates and matches live, and the settings it had to drop."""
    from keeper_manifest.cli.discover import _sanitized_live_pam_row  # noqa: PLC0415
    from keeper_manifest.core.manifest import load_manifest_string  # noqa: PLC0415

    item = _sanitized_live_pam_row(row, marker_field_label=MARKER_FIELD_LABEL)
    if item is None:
        return None, []
    item.pop("uid", None)
    hidden = [key for key, value in item.items() if key != "title" and holds_secret(value)]
    for key in hidden:
        del item[key]
    user = row.resource_type == "pamUser"
    item["uid_ref"] = _ref("usr" if user else "res", row.title, row.keeper_uid)
    live = _claimed([row], {row.keeper_uid: item["uid_ref"]}, name)
    optional = [key for key in item if key not in {"title", "type", "uid_ref"}]

    def fits(candidate: dict[str, Any]) -> bool:
        block = "users" if user else "resources"
        document = {"version": "1", "schema": PAM, "name": name, block: [candidate]}
        try:
            manifest = load_manifest_string(json.dumps(document), suffix=".json")
            return not _drift(compute_diff(manifest, live, manifest_name=name))
        except Exception:  # noqa: BLE001 - any refusal means "not in this form"
            return False

    if fits(item):
        return item, hidden
    # Drop as little as possible: one setting first, then build up from the minimum.
    for key in optional:
        candidate = {k: v for k, v in item.items() if k != key}
        if fits(candidate):
            return candidate, [*hidden, key]
    kept = {k: v for k, v in item.items() if k not in optional}
    for key in optional:
        if fits({**kept, key: item[key]}):
            kept[key] = item[key]
    dropped = [*hidden, *(k for k in optional if k not in kept)]
    return (kept, dropped) if fits(kept) else (None, [])


def _records(
    export: TenantExport, inventory: Mapping[str, Any], families: set[str], notes: bool
) -> None:
    folders = {**inventory["folders"], "/": {"uid": "/", "path": "no folder"}}
    groups: dict[tuple[str, str], list[LiveRecord]] = {}
    for row in inventory["records"]:
        family = PAM if row.resource_type.startswith("pam") else VAULT
        marker = row.marker or {}
        if row.title.startswith(_SIDECAR_PREFIX) or str(marker.get("resource_type")).startswith(
            "sharing_"
        ):
            continue  # Keeper Manifest's own ownership notes
        if family not in families:
            continue
        reason = None
        if marker:
            owner = marker.get("manifest") if is_accepted_manager(marker.get("manager")) else None
            reason = f"already managed by {owner or marker.get('manager')}"
        elif row.owned is not True:
            reason = "owned by another account; export it from that account"
        elif not row.title:
            reason = "the record has no title"
        elif row.folder_uid is not None and row.folder_uid not in folders:
            reason = "its folder could not be read"
        elif row.folder_uid is None and family == PAM:
            reason = "PAM records must be in a folder; move it, then export again"
        elif family == PAM and row.resource_type not in _PAM_TYPES:
            reason = "PAM configurations are referenced by UID, not exported"
        if reason:
            export.skip(family, row.title, reason, row.keeper_uid)
            continue
        home = folders[row.folder_uid]["root_uid"] if row.folder_uid else "/"
        groups.setdefault((family, home), []).append(row)
    if inventory.get("legacy_records"):
        export.skip(
            VAULT, f"{inventory['legacy_records']} legacy records", "convert them to typed records"
        )
    ordered = sorted(groups.items(), key=lambda kv: (kv[0][0], _cf(folders[kv[0][1]]["path"])))
    for (family, root_uid), rows in ordered:
        root = folders[root_uid]
        made = (
            _vault_file(export, rows, root, notes=notes)
            if family == VAULT
            else _pam_file(export, rows, root)
        )
        if made:
            export.files.append(made)


def _record_refs(export: TenantExport, inventory: Mapping[str, Any]) -> dict[str, str]:
    refs = {
        row.keeper_uid: str(row.marker["uid_ref"])
        for row in inventory["records"]
        if row.marker and row.marker.get("uid_ref")
    }
    if not any(made.family == VAULT for made in export.files):
        # Exporting shares alone: use the handles that a records export would give.
        refs.update(
            (row.keeper_uid, _ref("rec", row.title, row.keeper_uid))
            for row in inventory["records"]
            if not row.marker and row.owned and not row.resource_type.startswith("pam")
        )
    for made in export.files:
        for record in made.document.get("records") or []:
            refs[record["keeper_uid"]] = record["uid_ref"]
    return refs


def _sharing(export: TenantExport, inventory: Mapping[str, Any]) -> None:
    rows = inventory.get("sharing") or []
    record_refs = _record_refs(export, inventory)
    folders, shared, share_folders, share_records = [], [], [], []
    shared_refs: dict[str, str] = {}
    paths: dict[tuple[str, str], int] = {}
    for row in rows:
        paths[row.resource_type, row.title] = paths.get((row.resource_type, row.title), 0) + 1
    for row in rows:
        if row.resource_type not in {"sharing_folder", "sharing_shared_folder"}:
            continue
        if row.payload.get("_native_owner_verified") is not True:
            export.skip(
                SHARING, row.title, "folder ownership could not be confirmed", row.keeper_uid
            )
        elif paths[row.resource_type, row.title] > 1:
            export.skip(SHARING, row.title, "another folder has the same path", row.keeper_uid)
        elif row.resource_type == "sharing_folder":
            folders.append(
                {"uid_ref": _ref("folder", row.title, row.keeper_uid), "path": row.payload["path"]}
            )
        else:
            ref = _ref("sf", row.title, row.keeper_uid)
            shared_refs[row.keeper_uid] = ref
            defaults = {
                key.removeprefix("default_"): value
                for key, value in row.payload.items()
                if key.startswith("default_")
            }
            shared.append(
                {
                    "uid_ref": ref,
                    "path": row.payload["path"],
                    **({"defaults": defaults} if defaults else {}),
                }
            )
    for row in rows:
        if row.resource_type == "sharing_share_folder":
            parent = shared_refs.get(row.payload["_shared_folder_uid"])
            if parent is None:
                continue
            grantee = dict(row.payload["grantee"])
            name = grantee.get("user_email") or grantee["team_uid_ref"]
            if grantee["kind"] == "team":
                grantee["team_uid_ref"] = f"keeper-enterprise:teams:team.{name}"
            share_folders.append(
                {
                    "kind": "grantee",
                    "uid_ref": _share_ref(parent, name),
                    "shared_folder_uid_ref": f"keeper-vault-sharing:shared_folders:{parent}",
                    "grantee": grantee,
                    "permissions": {
                        key: row.payload[key] for key in ("manage_records", "manage_users")
                    },
                    **_expiry(row),
                }
            )
        elif row.resource_type == "sharing_record_share":
            record_uid = row.keeper_uid.partition(":")[0]
            if record_uid not in record_refs:
                export.skip(SHARING, row.title, "its record is not in this export")
                continue
            share_records.append(
                {
                    "uid_ref": _share_ref(record_refs[record_uid], row.payload["user_email"]),
                    "record_uid_ref": f"keeper-vault:records:{record_refs[record_uid]}",
                    "user_email": row.payload["user_email"],
                    "permissions": {key: row.payload[key] for key in ("can_edit", "can_share")},
                    **_expiry(row),
                }
            )
    document: dict[str, Any] = {"schema": SHARING}
    for key, value in (
        ("folders", folders),
        ("shared_folders", shared),
        ("share_records", share_records),
        ("share_folders", share_folders),
    ):
        if value:
            document[key] = value
    _add(export, "sharing.yaml", SHARING, document, load_sharing_manifest)


def _expiry(row: LiveRecord) -> dict[str, str]:
    return {"expires_at": row.payload["expires_at"]} if row.payload.get("expires_at") else {}


def _share_ref(parent: str, grantee: str) -> str:
    tail = re.sub(r"[^A-Za-z0-9_.-]+", "-", grantee)
    return f"{parent[-70:].lstrip('.-_')}:{tail}"[:128]


def _add(export: TenantExport, path: str, family: str, document: dict[str, Any], load: Any) -> None:
    objects = sum(len(v) for v in document.values() if isinstance(v, list))
    if not objects:
        return
    try:
        load(document)
    except Exception as exc:  # noqa: BLE001 - report, and keep exporting the rest
        export.skip(family, path, f"the live data does not form a valid manifest: {_short(exc)}")
        return
    export.files.append(ExportFile(path=path, family=family, document=document, objects=objects))


def _ksm(export: TenantExport, inventory: Mapping[str, Any]) -> None:
    live = inventory.get("ksm") or {}
    record_refs = _record_refs(export, inventory)
    apps, shares, app_refs = [], [], {}
    for app in live.get("apps") or []:
        uid = str(app["keeper_uid"])
        owner = (app.get("marker") or {}).get("manifest") or live["claimed"].get(uid)
        if owner:
            export.skip(KSM, app["name"], f"already managed by {owner}", uid)
        elif uid not in live["owned"]:
            export.skip(KSM, app["name"], "owned by another account", uid)
        else:
            ref = _ref("app", app["name"], uid)
            app_refs[f"keeper-ksm:apps:{app['uid_ref']}"] = f"keeper-ksm:apps:{ref}"
            apps.append({"uid_ref": ref, "name": app["name"]})
    for share in live.get("record_shares") or []:
        app_ref = app_refs.get(str(share["app_uid_ref"]))
        if app_ref is None:
            continue
        row = {"app_uid_ref": app_ref, "editable": bool(share.get("editable"))}
        if share.get("shared_folder_uid_ref"):
            row["shared_folder_uid_ref"] = share["shared_folder_uid_ref"]
        else:
            leaf = str(share["record_uid_ref"]).rpartition(":")[2]
            row["record_uid_ref"] = f"keeper-vault:records:{record_refs.get(leaf, leaf)}"
        shares.append(row)
    if apps:
        document = {"schema": KSM, "apps": apps, **({"record_shares": shares} if shares else {})}
        _add(export, "ksm.yaml", KSM, document, load_ksm_manifest)


def _enterprise(export: TenantExport, inventory: Mapping[str, Any]) -> None:
    live = inventory.get("enterprise")
    if not live:
        return
    name = "enterprise"
    document: dict[str, Any] = {"schema": ENTERPRISE, "name": name}
    for block in ("nodes", "roles", "teams", "users", "aliases"):
        rows = []
        for source in live.get(block) or []:
            owner = live["claimed"].get(str(source.get("keeper_uid")))
            if owner:
                export.skip(
                    ENTERPRISE,
                    str(source.get("name") or source.get("email")),
                    f"already managed by {owner}",
                )
                continue
            row = {
                k: v
                for k, v in source.items()
                if k not in {"keeper_uid", "marker", "manager"} and not str(k).startswith("_")
            }
            # The root node and the built-in admin role are named, never claimed.
            if block == "nodes" and not row.get("parent_uid_ref"):
                row["external"] = True
            if block == "roles" and _cf(str(row.get("name"))) == "keeper administrator":
                row["external"] = True
            rows.append(row)
        if rows:
            document[block] = rows
    try:
        manifest = load_enterprise_manifest(document)
        for ref, change in _drift(
            compute_enterprise_diff(manifest, live, manifest_name=name)
        ).items():
            export.skip(
                ENTERPRISE,
                change.title,
                f"review before apply: {change.reason or 'differs'} ({ref})",
            )
    except Exception as exc:  # noqa: BLE001 - reported by _add as well
        export.skip(ENTERPRISE, name, _short(exc))
        return
    _add(export, "enterprise.yaml", ENTERPRISE, document, load_enterprise_manifest)


def _msp(export: TenantExport, inventory: Mapping[str, Any]) -> None:
    from keeper_manifest.core.domains.msp.msp_diff import _UNLIMITED_SEATS  # noqa: PLC0415

    def seats(value: Any) -> int:
        return _UNLIMITED_SEATS if int(value) < 0 else int(value)

    rows = []
    for company in inventory.get("managed_companies") or []:
        if company.get("marker"):
            export.skip(MSP, company["name"], f"already managed by {company.get('manager')}")
            continue
        row = {"name": company["name"], "plan": company["plan"], "seats": seats(company["seats"])}
        if company.get("file_plan"):
            row["file_plan"] = company["file_plan"]
        if company.get("addons"):
            row["addons"] = [{**a, "seats": seats(a["seats"])} for a in company["addons"]]
        rows.append(row)
    if not rows:
        return
    document = {"schema": MSP, "name": "msp", "managed_companies": rows}

    def load(doc: dict[str, Any]) -> Any:
        manifest = load_msp_manifest(doc)
        for change in _drift(
            compute_msp_diff(manifest, list(inventory["managed_companies"]))
        ).values():
            export.skip(
                MSP, change.title, "review before apply: the exported form differs from live"
            )
        return manifest

    _add(export, "msp.yaml", MSP, document, load)


def build_tenant_export(
    inventory: Mapping[str, Any], families: Iterable[str] = FAMILIES, *, notes: bool = False
) -> TenantExport:
    wanted = set(families)
    export = TenantExport()
    if ENTERPRISE in wanted:
        _enterprise(export, inventory)
    if MSP in wanted:
        _msp(export, inventory)
    # Shares and KSM refer to records, so the records are always worked out.
    if wanted & {VAULT, PAM, SHARING, KSM}:
        _records(export, inventory, wanted & {VAULT, PAM}, notes)
    if SHARING in wanted:
        _sharing(export, inventory)
    if KSM in wanted:
        _ksm(export, inventory)
    for family, reason in (inventory.get("unavailable") or {}).items():
        export.skip(family, "(all)", f"could not be read: {reason}")
    return export
