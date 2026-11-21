"""Alias normalization + manifest<->Commander PAM JSON round-trip.

The declarative manifest is richer than Commander's native PAM import/export
format. ``to_pam_import_json`` projects that richer manifest onto the JSON
shape Commander 17.x actually consumes:

    {
      "project": "...",
      "shared_folder_resources": {...},
      "shared_folder_users": {...},
      "pam_configuration": {...},
      "pam_data": {"resources": [...], "users": [...]},
    }

``from_pam_import_json`` performs the inverse lift, accepting both the native
Commander shape and the older SDK-internal shape used by early offline tests.
"""

from __future__ import annotations

import copy
import json
from collections.abc import Callable, Mapping
from typing import Any

# RBI connection fields that map to Commander repeated flags; manifest may use
# newline-separated scalars (YAML) while discover readback may return str or list.
_RBI_LIST_SHAPED_CONNECTION_FIELDS = frozenset(
    {"autofill_targets", "allowed_url_patterns", "allowed_resource_url_patterns"}
)


def _normalize_rbi_repeatable_item(item: Any) -> str:
    if isinstance(item, Mapping):
        return json.dumps(dict(item), sort_keys=True, separators=(",", ":"))
    return str(item).strip()


def normalize_rbi_repeatable_connection_list(value: Any) -> list[str] | None:
    """Canonical list[str] for RBI repeatable connection fields (diff + model).

    Order is preserved (Commander repeated flags are order-sensitive). Empty
    inputs become None so overlay diff treats them like absent unless the
    manifest explicitly sets ``[]``. Object entries (e.g. structured
    ``autofill_targets`` items matching the Rust schema) are canonically
    JSON-serialized so diff and Commander serialization stay deterministic.
    """
    if value is None:
        return None
    if isinstance(value, list):
        out = [
            norm
            for x in value
            if x is not None and (norm := _normalize_rbi_repeatable_item(x))
        ]
        return out
    if isinstance(value, str):
        s = value.strip()
        if not s:
            return None
        if "\n" in s or "\r" in s:
            lines = [ln.strip() for ln in s.replace("\r\n", "\n").split("\n") if ln.strip()]
            return lines if lines else None
        return [s]
    s = _normalize_rbi_repeatable_item(value)
    return [s] if s else None


def normalize_rbi_connection_dict_inplace(conn: dict[str, Any]) -> None:
    """Normalize list-shaped RBI connection keys on a plain dict (e.g. discover merge)."""
    for key in _RBI_LIST_SHAPED_CONNECTION_FIELDS:
        if key not in conn:
            continue
        norm = normalize_rbi_repeatable_connection_list(conn[key])
        if norm is None:
            del conn[key]
        else:
            conn[key] = norm


# ----------------------------------------------------------------------------
# alias table (input-only; canonical output always uses the value)

_FIELD_ALIASES: dict[str, str] = {
    "hostname": "host",
    "pam_config": "pam_configuration_uid_ref",
    "pam_config_uid_ref": "pam_configuration_uid_ref",
    "pam_config_uid": "pam_configuration_uid_ref",
    "pam_configuration_uid": "pam_configuration_uid_ref",
    "gateway_uid": "gateway_uid_ref",
    "gateway": "gateway_uid_ref",
    "administrative_credentials": "administrative_credentials_uid_ref",
    "admin_credentials_uid_ref": "administrative_credentials_uid_ref",
    "launch_credentials": "launch_credentials_uid_ref",
    "autofill_credentials": "autofill_credentials_uid_ref",
    "sftp_user_credentials": "sftp_user_credentials_uid_ref",
    "sftp_resource": "sftp_resource_uid_ref",
    "pam_directory": "pam_directory_uid_ref",
    "dom_administrative_credential": "dom_administrative_credential_uid_ref",
    "dom_administrative_credentials_uid_ref": "dom_administrative_credential_uid_ref",
}


def _rename(mapping: dict[str, Any]) -> dict[str, Any]:
    renamed: dict[str, Any] = {}
    for key, value in mapping.items():
        canonical = _FIELD_ALIASES.get(key, key)
        if isinstance(value, dict):
            renamed[canonical] = _rename(value)
        elif isinstance(value, list):
            renamed[canonical] = [
                _rename(item) if isinstance(item, dict) else item for item in value
            ]
        else:
            renamed[canonical] = value
    return renamed


def _assert_profile_reference_aliases_unique(document: dict[str, Any]) -> None:
    """Reject profile reference aliases before renaming can discard intent."""
    if document.get("schema") != "pam-connection-profile.v1":
        return
    profiles = document.get("profiles")
    if not isinstance(profiles, list):
        return
    for index, profile in enumerate(profiles):
        if not isinstance(profile, dict):
            continue
        seen: set[str] = set()
        for field in profile:
            canonical = _FIELD_ALIASES.get(field, field)
            if canonical not in {"pam_configuration_uid_ref", "launch_credentials_uid_ref"}:
                continue
            if canonical in seen:
                from keeper_manifest.core.errors import SchemaError

                raise SchemaError(
                    reason=f"profile reference alias collision at profiles/{index}: {canonical}",
                    next_action="keep exactly one spelling of each profile reference field",
                )
            seen.add(canonical)


def canonicalize(document: dict[str, Any]) -> dict[str, Any]:
    """Apply alias rewrites on a manifest dict, returning a new dict."""
    _assert_profile_reference_aliases_unique(document)
    return _rename(copy.deepcopy(document))


# ----------------------------------------------------------------------------
# manifest -> pam_import JSON

# Declarative-only keys that must not leak into Commander's pam_import payload.
_DECLARATIVE_ONLY_KEYS = {"uid_ref"}

# Fields whose value is a uid_ref pointer. Commander's pam_import accepts
# by-title strings for the same fields under a slightly different name (the
# trailing ``_uid_ref`` is dropped). We rewrite each one to the target's
# human-readable identity (title for records, name for gateways, etc.).
_REF_FIELD_MAP = {
    "pam_configuration_uid_ref": ("pam_configuration", "title"),
    "gateway_uid_ref": ("gateway", "name"),
    "administrative_credentials_uid_ref": ("administrative_credentials", "title"),
    "launch_credentials_uid_ref": ("launch_credentials", "title"),
    "autofill_credentials_uid_ref": ("autofill_credentials", "title"),
    "sftp_user_credentials_uid_ref": ("sftp_user_credentials", "title"),
    "sftp_resource_uid_ref": ("sftp_resource", "title"),
    "pam_directory_uid_ref": ("pam_directory", "title"),
    "dom_administrative_credential_uid_ref": ("dom_administrative_credential", "title"),
}


_PAM_CONFIG_TYPE_ENVIRONMENT_MAP = {
    "pamNetworkConfiguration": "local",
    "pamAwsConfiguration": "aws",
    "pamAzureConfiguration": "azure",
    "pamDomainConfiguration": "domain",
    "pamGcpConfiguration": "gcp",
    "pamGoogleCloudConfiguration": "gcp",
    "pamGitHubConfiguration": "github",
    "pamHashiCorpConfiguration": "hashicorp",
    "pamOciConfiguration": "oci",
}


def _lift_pam_configuration_item(cfg: dict[str, Any]) -> dict[str, Any]:
    item = dict(cfg)
    config_type = item.pop("config_type", None)
    if not item.get("environment") and isinstance(config_type, str):
        environment = _PAM_CONFIG_TYPE_ENVIRONMENT_MAP.get(config_type)
        if environment:
            item["environment"] = environment
        else:
            item["config_type"] = config_type
    return item


def _build_lookup(manifest: dict[str, Any]) -> dict[str, tuple[str, str]]:
    """Map each uid_ref to (title_or_name, kind)."""
    lookup: dict[str, tuple[str, str]] = {}
    for gateway in manifest.get("gateways") or []:
        if gateway.get("uid_ref"):
            lookup[gateway["uid_ref"]] = (gateway.get("name", ""), "gateway")
    for cfg in manifest.get("pam_configurations") or []:
        if cfg.get("uid_ref"):
            lookup[cfg["uid_ref"]] = (cfg.get("title", ""), "pam_configuration")
    for res in manifest.get("resources") or []:
        if res.get("uid_ref"):
            lookup[res["uid_ref"]] = (res.get("title", ""), res.get("type", "resource"))
        for user in res.get("users") or []:
            if user.get("uid_ref"):
                lookup[user["uid_ref"]] = (user.get("title", ""), user.get("type", "pamUser"))
    for user in manifest.get("users") or []:
        if user.get("uid_ref"):
            lookup[user["uid_ref"]] = (user.get("title", ""), user.get("type", "pamUser"))
    return lookup


def _rewrite_refs(node: Any, lookup: dict[str, tuple[str, str]]) -> Any:
    if isinstance(node, dict):
        rewritten: dict[str, Any] = {}
        for key, value in node.items():
            if key in _DECLARATIVE_ONLY_KEYS:
                continue
            # Declarative-only; Commander pam_import does not accept tunnel_settings.
            if key == "tunnel_settings":
                continue
            # Routed via ``pam workflow create|update`` after import, not pam_import JSON.
            if key == "workflow_settings":
                continue
            if key == "jit_settings" and isinstance(value, dict):
                rewritten[key] = _rewrite_jit_settings_refs(value, lookup)
                continue
            if key in _REF_FIELD_MAP and isinstance(value, str):
                new_key = _REF_FIELD_MAP[key][0]
                title = lookup.get(value, (value,))[0] or value
                rewritten[new_key] = title
                continue
            if key == "additional_credentials_uid_refs" and isinstance(value, list):
                rewritten["additional_credentials"] = [
                    lookup.get(ref, (ref,))[0] or ref for ref in value if isinstance(ref, str)
                ]
                continue
            rewritten[key] = _rewrite_refs(value, lookup)
        return rewritten
    if isinstance(node, list):
        return [_rewrite_refs(item, lookup) for item in node]
    return node


def _rewrite_jit_settings_refs(
    settings: dict[str, Any],
    lookup: dict[str, tuple[str, str]],
) -> dict[str, Any]:
    rewritten: dict[str, Any] = {}
    for key, value in settings.items():
        if key in _DECLARATIVE_ONLY_KEYS:
            continue
        if key == "pam_directory_uid_ref" and isinstance(value, str):
            rewritten["pam_directory_record"] = lookup.get(value, (value,))[0] or value
            continue
        rewritten[key] = _rewrite_refs(value, lookup)
    return rewritten


def to_pam_import_json(manifest: dict[str, Any]) -> dict[str, Any]:
    """Render a manifest dict as Commander's native PAM project JSON."""
    canonical = canonicalize(manifest)
    lookup = _build_lookup(canonical)

    out: dict[str, Any] = {"project": canonical.get("name")}

    shared_folders = canonical.get("shared_folders")
    if isinstance(shared_folders, dict):
        resources_folder = shared_folders.get("resources")
        users_folder = shared_folders.get("users")
        if isinstance(resources_folder, dict):
            out["shared_folder_resources"] = _rewrite_refs(resources_folder, lookup)
        if isinstance(users_folder, dict):
            out["shared_folder_users"] = _rewrite_refs(users_folder, lookup)

    pam_configurations = canonical.get("pam_configurations")
    if isinstance(pam_configurations, list) and pam_configurations:
        pam_configuration = _rewrite_refs(pam_configurations[0], lookup)
        gateway_name = pam_configuration.pop("gateway", None)
        if isinstance(gateway_name, str) and gateway_name.strip():
            pam_configuration["gateway_name"] = gateway_name
        out["pam_configuration"] = pam_configuration

    pam_data: dict[str, Any] = {}
    if "resources" in canonical:
        pam_data["resources"] = _rewrite_refs(canonical["resources"], lookup)
    if "users" in canonical:
        pam_data["users"] = _rewrite_refs(canonical["users"], lookup)
    if pam_data:
        out["pam_data"] = pam_data
    return out


# ----------------------------------------------------------------------------
# pam_import JSON -> manifest


def _pam_import_lift_shared_folders(
    doc: dict[str, Any], assign_ref: Callable[[str, str], str]
) -> dict[str, Any]:
    shared_folders: dict[str, Any] = {}
    if isinstance(doc.get("shared_folder_resources"), dict):
        item = dict(doc["shared_folder_resources"])
        item.setdefault("uid_ref", assign_ref("resources", "sf"))
        shared_folders["resources"] = item
    if isinstance(doc.get("shared_folder_users"), dict):
        item = dict(doc["shared_folder_users"])
        item.setdefault("uid_ref", assign_ref("users", "sf"))
        shared_folders["users"] = item
    return shared_folders


def _pam_import_make_assign_ref(used: set[str]) -> Callable[[str, str], str]:
    def assign_ref(seed: str, prefix: str) -> str:
        base = _slugify(seed) or prefix
        candidate = f"{prefix}.{base}"
        idx = 1
        while candidate in used:
            idx += 1
            candidate = f"{prefix}.{base}-{idx}"
        used.add(candidate)
        return candidate

    return assign_ref


def _pam_import_lift_shared_folders_section(
    doc: dict[str, Any],
    out: dict[str, Any],
    assign_ref: Callable[[str, str], str],
) -> None:
    if "shared_folders" in doc:
        out["shared_folders"] = doc["shared_folders"]
    else:
        shared_folders = _pam_import_lift_shared_folders(doc, assign_ref)
        if shared_folders:
            out["shared_folders"] = shared_folders


def normalize_lifted_collection(
    doc: dict[str, Any],
    pam_data: dict[str, Any] | None,
    out: dict[str, Any],
    assign_ref: Callable[[str, str], str],
    *,
    key: str,
    prefix: str,
    seed_keys: tuple[str, ...],
    default_seed: str,
) -> None:
    """Consolidated helper to lift a collection of items into the target manifest."""
    if key in doc:
        source = doc[key]
    elif pam_data is not None and isinstance(pam_data.get(key), list):
        source = pam_data[key]
    elif key == "gateways" and isinstance(doc.get("pam_configuration"), dict):
        gateway_name = str(doc["pam_configuration"].get("gateway_name", "")).strip()
        if gateway_name:
            source = [{"name": gateway_name}]
        else:
            return
    else:
        return

    out[key] = []
    for item in source:
        node = dict(item)
        seed = next((str(node.get(k)) for k in seed_keys if node.get(k)), default_seed)
        node.setdefault("uid_ref", assign_ref(seed, prefix))
        if key == "gateways":
            node.setdefault("mode", "reference_existing")
        elif key == "resources":
            _pam_import_lift_nested_users(node, assign_ref)
        out[key].append(node)


def _pam_import_lift_gateways(
    doc: dict[str, Any],
    out: dict[str, Any],
    assign_ref: Callable[[str, str], str],
) -> None:
    normalize_lifted_collection(
        doc,
        None,
        out,
        assign_ref,
        key="gateways",
        prefix="gw",
        seed_keys=("name",),
        default_seed="gateway",
    )


def _pam_import_lift_pam_configurations(
    doc: dict[str, Any],
    out: dict[str, Any],
    assign_ref: Callable[[str, str], str],
) -> None:
    if "pam_configurations" in doc:
        out["pam_configurations"] = []
        for cfg in doc["pam_configurations"]:
            item = _lift_pam_configuration_item(cfg)
            seed = item.get("title") or item.get("environment") or "pamcfg"
            item.setdefault("uid_ref", assign_ref(seed, "pc"))
            out["pam_configurations"].append(item)
    elif isinstance(doc.get("pam_configuration"), dict):
        item = _lift_pam_configuration_item(doc["pam_configuration"])
        gateway_name = item.pop("gateway_name", None)
        seed = item.get("title") or item.get("environment") or "pamcfg"
        item.setdefault("uid_ref", assign_ref(seed, "pc"))
        if gateway_name and out.get("gateways"):
            item["gateway_uid_ref"] = out["gateways"][0]["uid_ref"]
        out["pam_configurations"] = [item]


def _pam_import_lift_nested_users(
    item: dict[str, Any],
    assign_ref: Callable[[str, str], str],
) -> None:
    if "users" not in item:
        return
    users = []
    for user in item["users"]:
        uitem = dict(user)
        seed = uitem.get("title") or uitem.get("login") or "user"
        uitem.setdefault("uid_ref", assign_ref(seed, "usr"))
        users.append(uitem)
    item["users"] = users


def _pam_import_lift_resources(
    doc: dict[str, Any],
    pam_data: dict[str, Any],
    out: dict[str, Any],
    assign_ref: Callable[[str, str], str],
) -> None:
    normalize_lifted_collection(
        doc,
        pam_data,
        out,
        assign_ref,
        key="resources",
        prefix="res",
        seed_keys=("title",),
        default_seed="resource",
    )


def _pam_import_lift_users(
    doc: dict[str, Any],
    pam_data: dict[str, Any],
    out: dict[str, Any],
    assign_ref: Callable[[str, str], str],
) -> None:
    normalize_lifted_collection(
        doc,
        pam_data,
        out,
        assign_ref,
        key="users",
        prefix="usr",
        seed_keys=("title", "login"),
        default_seed="user",
    )


def from_pam_import_json(document: dict[str, Any], *, name: str | None = None) -> dict[str, Any]:
    """Lift a Commander export into a declarative manifest.

    ``uid_ref`` values are synthesised from titles so the lifted manifest can
    be fed back into validate/plan without further editing. Callers are
    expected to refine the slugs.
    """
    doc = canonicalize(document)
    out: dict[str, Any] = {
        "version": doc.get("version", "1"),
        "name": name or doc.get("project") or doc.get("name") or "exported",
    }

    assign_ref = _pam_import_make_assign_ref(set())

    if "projects" in doc:
        out["projects"] = doc["projects"]

    _pam_import_lift_shared_folders_section(doc, out, assign_ref)
    normalize_lifted_collection(
        doc,
        None,
        out,
        assign_ref,
        key="gateways",
        prefix="gw",
        seed_keys=("name",),
        default_seed="gateway",
    )
    _pam_import_lift_pam_configurations(doc, out, assign_ref)

    raw_pam = doc.get("pam_data")
    pam_data: dict[str, Any] = raw_pam if isinstance(raw_pam, dict) else {}

    normalize_lifted_collection(
        doc,
        pam_data,
        out,
        assign_ref,
        key="resources",
        prefix="res",
        seed_keys=("title",),
        default_seed="resource",
    )
    normalize_lifted_collection(
        doc,
        pam_data,
        out,
        assign_ref,
        key="users",
        prefix="usr",
        seed_keys=("title", "login"),
        default_seed="user",
    )

    return out


def _slugify(value: str) -> str:
    import re

    value = value.strip().lower()
    value = re.sub(r"[^a-z0-9]+", "-", value)
    value = value.strip("-")
    return value or "item"
