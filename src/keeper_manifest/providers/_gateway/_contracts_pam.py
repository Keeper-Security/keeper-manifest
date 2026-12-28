"""Sealed contracts, intents, ownership helpers, and readback verifiers for PAM operations."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from keeper_manifest.core.errors import CapabilityError, OwnershipError
from keeper_manifest.providers._gateway._contract_base import (
    _MISSING,
    EffectFieldProjection,
    FolderScopeMode,
    ResultContract,
    SealedIntent,
    SealedOperationContract,
    UncertainWriteEffectError,
    _assert_raw_tenant_matches_scope,
    _entry_digest,
    _entry_name,
    _entry_size,
    _extract_record_cache,
    _extract_single_record,
    _MissingSentinel,
    _normalize_optional_non_empty_str,
    _parse_data_unencrypted,
    _precondition_target_uid,
    _require_native_token,
    _require_non_empty_str,
    _require_sha256_hex,
    _require_single_filename,
    _resolve_static_target_uid,
    _verify_effect_projections,
    _verify_intent_scope_precondition,
)
from keeper_manifest.providers._gateway._contracts_vault import (
    _record_in_shared_folder_caches,
    _validate_private_shares_payload,
    require_owned_record,
)
from keeper_manifest.providers._gateway.scope import ImmutableStartupScope


@dataclass(frozen=True, kw_only=True)
class ScriptUploadReadbackSnapshot:
    """Typed raw PAM rotation script readback carrying pre/post script refs and digest."""

    params: Any
    pre_script_refs: frozenset[str]
    verified_sha256: str | None = None
    verified_file_uid: str | None = None
    verified_size: int | None = None

    @property
    def record_cache(self) -> Any:
        if isinstance(self.params, Mapping):
            return self.params.get("record_cache")
        return getattr(self.params, "record_cache", None)


@dataclass(frozen=True, kw_only=True)
class ArchiveLinkReadbackSnapshot:
    """Typed raw readback snapshot for ``PamRotationScriptArchiveLinkIntent``."""

    params: Any
    verified_script_sha256: str | None = None

    @property
    def record_cache(self) -> Any:
        if isinstance(self.params, Mapping):
            return self.params.get("record_cache")
        return getattr(self.params, "record_cache", None)


@dataclass(frozen=True, kw_only=True)
class RotationReadbackSnapshot:
    """Typed raw PAM rotation readback carrying backend params plus TunnelDAG ACL edges.

    In pinned Commander, ``params.record_rotation_cache`` has no ``rotation_profile``
    or ``admin_uid`` key; both live on PAM TunnelDAG ACL edges (matching
    ``pam_import/update_compare.py`` and ``TunnelGraph.py``). Passing
    ``acl_edges=None`` signals that ACL edges were NOT observed, so any request
    for ``rotation_profile`` or ``admin_uid`` fails closed with
    :class:`UncertainWriteEffectError`.
    """

    params: Any
    acl_edges: tuple[Any, ...] | None = None


@dataclass(frozen=True, kw_only=True)
class PamRotationEditIntent(SealedIntent):
    """Typed intent for ``pam rotation edit`` bound to a native pamUser UID."""

    target_uid: str
    config_uid: str | None = None
    resource_uid: str | None = None
    admin_uid: str | None = None
    rotation_profile: str | None = None
    schedule_json: str | None = None
    schedule_cron: str | None = None
    on_demand: bool = False
    pwd_complexity: str | None = None
    enabled: bool | None = None
    schedule_only: bool = False
    force: bool = True

    def __post_init__(self) -> None:
        object.__setattr__(
            self, "target_uid", _require_native_token(self.target_uid, field_name="target_uid")
        )
        for attr in ("config_uid", "resource_uid", "admin_uid"):
            raw = getattr(self, attr)
            if raw is not None:
                object.__setattr__(self, attr, _require_native_token(raw, field_name=attr))
        for attr in ("rotation_profile", "schedule_cron", "pwd_complexity"):
            object.__setattr__(
                self, attr, _normalize_optional_non_empty_str(getattr(self, attr), field_name=attr)
            )
        if self.schedule_json is not None:
            raw_sj = _require_non_empty_str(self.schedule_json, field_name="schedule_json")
            try:
                parsed = json.loads(raw_sj)
            except (ValueError, TypeError) as exc:
                raise ValueError("schedule_json must be valid JSON") from exc
            if not isinstance(parsed, (dict, list)):
                raise ValueError("schedule_json must decode to a JSON object or list")
            object.__setattr__(
                self, "schedule_json", json.dumps(parsed, sort_keys=True, separators=(",", ":"))
            )
        if self.enabled is not None and not isinstance(self.enabled, bool):
            raise TypeError("enabled must be a bool or None")
        for attr in ("on_demand", "schedule_only", "force"):
            if not isinstance(getattr(self, attr), bool):
                raise TypeError(f"{attr} must be a bool")


@dataclass(frozen=True, kw_only=True)
class PamRotationScriptAddIntent(SealedIntent):
    """Typed intent for ``pam rotation script add`` bound to target and script native UIDs."""

    target_uid: str
    script_uid: str

    def __post_init__(self) -> None:
        object.__setattr__(
            self, "target_uid", _require_native_token(self.target_uid, field_name="target_uid")
        )
        object.__setattr__(
            self, "script_uid", _require_native_token(self.script_uid, field_name="script_uid")
        )


@dataclass(frozen=True, kw_only=True)
class PamRotationScriptUploadIntent(SealedIntent):
    """Typed intent for ``pam rotation script add --script=<staged>`` bound to immutable bytes.

    Carries no mutable filesystem path; ``dispatch_sealed_transport`` stages
    verified ``canonical_bytes`` inside a private ``0700`` temporary root with
    ``0400`` read-only permissions for the duration of the command.
    """

    target_uid: str
    expected_name: str
    expected_size: int
    expected_sha256: str
    script_command: str | None = None
    add_credentials: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(
            self, "target_uid", _require_native_token(self.target_uid, field_name="target_uid")
        )
        object.__setattr__(
            self,
            "expected_name",
            _require_single_filename(self.expected_name, field_name="expected_name"),
        )
        if isinstance(self.expected_size, bool) or not isinstance(self.expected_size, int):
            raise TypeError("expected_size must be an int")
        if self.expected_size <= 0:
            raise ValueError("expected_size must be > 0")
        digest = _require_non_empty_str(self.expected_sha256, field_name="expected_sha256").lower()
        if len(digest) != 64 or any(ch not in "0123456789abcdef" for ch in digest):
            raise ValueError("expected_sha256 must be a 64-character lowercase hex SHA-256 digest")
        object.__setattr__(self, "expected_sha256", digest)
        object.__setattr__(
            self,
            "script_command",
            _normalize_optional_non_empty_str(self.script_command, field_name="script_command"),
        )
        if not isinstance(self.add_credentials, tuple):
            raise TypeError("add_credentials must be a tuple of canonical UID strings")
        validated_creds = tuple(
            _require_native_token(cred, field_name="add_credentials")
            for cred in self.add_credentials
        )
        object.__setattr__(self, "add_credentials", validated_creds)


@dataclass(frozen=True, kw_only=True)
class PamRotationScriptDeleteIntent(SealedIntent):
    """Typed intent for ``pam rotation script delete --script=<fileRef> -- <uid>``.

    Unlinks a single script field entry by exact canonical ``fileRef`` UID only
    (never by filename/title). Does NOT delete the underlying ``FileRecord``
    from the vault.
    """

    target_uid: str
    script_file_ref: str

    def __post_init__(self) -> None:
        object.__setattr__(
            self, "target_uid", _require_native_token(self.target_uid, field_name="target_uid")
        )
        object.__setattr__(
            self,
            "script_file_ref",
            _require_native_token(self.script_file_ref, field_name="script_file_ref"),
        )


@dataclass(frozen=True, kw_only=True)
class PamRotationScriptArchiveLinkIntent(SealedIntent):
    """Typed intent linking a replaced script ``FileRecord`` into a private v3 archive record.

    ``target_uid`` is the operator-owned, private, unshared v3 archive record UID.
    Only ``fields[type="fileRef"]`` may be appended with ``script_file_ref``; all
    existing ``fileRef`` entries and all non-``fileRef`` fields must remain unchanged.
    """

    target_uid: str
    parent_user_uid: str
    script_file_ref: str
    prior_file_refs: tuple[str, ...] = ()
    prior_non_fileref_sha256: str
    expected_script_sha256: str

    def __post_init__(self) -> None:
        archive_uid = _require_native_token(self.target_uid, field_name="target_uid")
        user_uid = _require_native_token(self.parent_user_uid, field_name="parent_user_uid")
        if archive_uid == user_uid:
            raise ValueError("target_uid (archive_record_uid) must not equal parent_user_uid")
        object.__setattr__(self, "target_uid", archive_uid)
        object.__setattr__(self, "parent_user_uid", user_uid)
        object.__setattr__(
            self,
            "script_file_ref",
            _require_native_token(self.script_file_ref, field_name="script_file_ref"),
        )
        if not isinstance(self.prior_file_refs, tuple):
            raise TypeError("prior_file_refs must be a tuple of canonical UID strings")
        normalized_prior = tuple(
            sorted(
                {
                    _require_native_token(ref, field_name="prior_file_refs")
                    for ref in self.prior_file_refs
                }
            )
        )
        object.__setattr__(self, "prior_file_refs", normalized_prior)
        object.__setattr__(
            self,
            "prior_non_fileref_sha256",
            _require_sha256_hex(
                self.prior_non_fileref_sha256, field_name="prior_non_fileref_sha256"
            ),
        )
        object.__setattr__(
            self,
            "expected_script_sha256",
            _require_sha256_hex(self.expected_script_sha256, field_name="expected_script_sha256"),
        )


def _extract_rotation_entry(raw: Any, target_uid: str, *, label: str) -> Mapping[str, Any]:
    if raw is None or isinstance(raw, bool):
        raise CapabilityError(
            reason=f"{label}: raw readback missing or invalid (got {type(raw).__name__})",
            next_action="fetch a fresh raw record_rotation_cache snapshot and re-verify",
        )
    rot_cache: Any
    if isinstance(raw, Mapping):
        if "record_rotation_cache" in raw:
            rot_cache = raw.get("record_rotation_cache")
        elif "record_cache" in raw:
            # Presence in record_cache alone is NEVER proof of rotation settings.
            raise CapabilityError(
                reason=f"{label}: raw readback missing record_rotation_cache (presence-only denied)",
                next_action="sync record_rotation_cache from backend before verifying rotation",
            )
        else:
            rot_cache = {target_uid: raw}
    else:
        rot_cache = getattr(raw, "record_rotation_cache", None)
    if not isinstance(rot_cache, Mapping):
        raise CapabilityError(
            reason=f"{label}: raw readback missing record_rotation_cache mapping",
            next_action="sync record_rotation_cache from backend before verifying rotation",
        )
    entry = rot_cache.get(target_uid)
    if not isinstance(entry, Mapping):
        raise CapabilityError(
            reason=f"{label}: target {target_uid!r} missing from record_rotation_cache",
            next_action="inspect PAM rotation settings in Keeper before retrying",
        )
    raw_uid = entry.get("record_uid")
    if raw_uid is None or str(raw_uid) != target_uid:
        raise CapabilityError(
            reason=(
                f"{label}: rotation record_uid {raw_uid!r} did not match "
                f"expected target UID {target_uid!r}"
            ),
            next_action="refuse mismatched rotation payload and inspect exact UID",
        )
    return entry


def _rotation_edge_attr(edge: Any, name: str) -> Any:
    if isinstance(edge, Mapping):
        if name in edge:
            return edge[name]
        if name == "tail":
            return edge.get("tail_uid")
        if name == "head":
            return edge.get("head_uid")
        if name == "contents":
            return edge.get("content")
        return None
    if hasattr(edge, name):
        return getattr(edge, name)
    if name == "tail":
        return getattr(edge, "tail_uid", None)
    if name == "head":
        return getattr(edge, "head_uid", None)
    if name == "contents":
        return getattr(edge, "content_as_dict", None) or getattr(edge, "content", None)
    return None


def _is_active_acl_edge(edge: Any) -> bool:
    if _rotation_edge_attr(edge, "active") is False:
        return False
    edge_type = _rotation_edge_attr(edge, "edge_type")
    if edge_type is None:
        return True
    et_name = getattr(edge_type, "name", None)
    if isinstance(et_name, str):
        return et_name.casefold() == "acl"
    return str(edge_type).strip().casefold() == "acl"


def _derive_rotation_profile_from_acl_edges(
    acl_edges: tuple[Any, ...],
    *,
    user_uid: str,
    config_uid: str,
    resource_uid: str,
) -> str | _MissingSentinel:
    """Derive PAM rotation profile using pinned Commander's exact ACL-edge rules.

    Mirrors ``keepercommander/commands/pam_import/update_compare.py``
    (``vault_rotation_profile``) and ``supershell/app.py``:
    - ``user -> config`` with ``is_iam_user`` -> ``iam_saas`` or ``iam_user``
    - ``user -> config`` with ``rotation_settings.noop`` -> ``saas`` or ``scripts_only``
    - ``user -> resource`` with ``rotation_settings.saas_record_uid_list`` -> ``general_saas``
    - ``user -> resource`` with ``belongs_to`` (and no overriding config edge) -> ``general``
    """
    if config_uid:
        for edge in acl_edges:
            if not _is_active_acl_edge(edge):
                continue
            if (
                _rotation_edge_attr(edge, "tail") != user_uid
                or _rotation_edge_attr(edge, "head") != config_uid
            ):
                continue
            contents = _rotation_edge_attr(edge, "contents")
            if not isinstance(contents, Mapping):
                contents = {}
            settings = contents.get("rotation_settings")
            if not isinstance(settings, Mapping):
                settings = {}
            if contents.get("is_iam_user"):
                return "iam_saas" if settings.get("saas_record_uid_list") else "iam_user"
            if settings.get("noop"):
                return "saas" if settings.get("saas_record_uid_list") else "scripts_only"
    if resource_uid:
        has_belongs_to = False
        for edge in acl_edges:
            if not _is_active_acl_edge(edge):
                continue
            if (
                _rotation_edge_attr(edge, "tail") != user_uid
                or _rotation_edge_attr(edge, "head") != resource_uid
            ):
                continue
            contents = _rotation_edge_attr(edge, "contents")
            if not isinstance(contents, Mapping):
                contents = {}
            settings = contents.get("rotation_settings")
            if isinstance(settings, Mapping) and settings.get("saas_record_uid_list"):
                return "general_saas"
            if contents.get("belongs_to"):
                has_belongs_to = True
        if has_belongs_to:
            return "general"
    return _MISSING


def _extract_admin_uids_from_acl_edges(
    acl_edges: tuple[Any, ...],
    *,
    resource_uid: str,
) -> tuple[str, ...] | _MissingSentinel:
    """Extract admin pamUser UIDs from active ``admin -> resource`` ACL edges."""
    if not resource_uid:
        return _MISSING
    admins: set[str] = set()
    for edge in acl_edges:
        if not _is_active_acl_edge(edge):
            continue
        if _rotation_edge_attr(edge, "head") != resource_uid:
            continue
        contents = _rotation_edge_attr(edge, "contents")
        if not isinstance(contents, Mapping):
            continue
        if contents.get("is_admin") is True:
            tail = _rotation_edge_attr(edge, "tail")
            if isinstance(tail, str) and tail.strip():
                admins.add(tail.strip())
    if not admins:
        return _MISSING
    return tuple(sorted(admins))


def _parse_complexity_str(raw: str) -> tuple[int, int, int, int, int, str | None] | None:
    parts = [p.strip() for p in raw.split(",", 5)]
    if len(parts) not in {5, 6}:
        return None
    try:
        nums = tuple(int(p) for p in parts[:5])
    except ValueError:
        return None
    special_chars = parts[5] if len(parts) == 6 else None
    return (nums[0], nums[1], nums[2], nums[3], nums[4], special_chars)


def _parse_complexity_dict(stored: Mapping[str, Any]) -> tuple[int, int, int, int, int, str] | None:
    try:
        return (
            int(stored.get("length", 0)),
            int(stored.get("caps", 0)),
            int(stored.get("lowercase", 0)),
            int(stored.get("digits", 0)),
            int(stored.get("special", 0)),
            str(stored.get("specialChars", "")),
        )
    except (TypeError, ValueError):
        return None


def _decrypt_pwd_complexity_with_commander(
    encoded_ciphertext: str, record_key: bytes
) -> dict[str, Any] | None:
    """Decrypt pinned Commander base64-url AES-v2 ``pwd_complexity`` bytes."""
    from cryptography.exceptions import InvalidTag  # noqa: PLC0415

    from keeper_manifest.providers._commander_facade import commander_module  # noqa: PLC0415

    utils_mod = commander_module("keepercommander.utils")
    crypto_mod = commander_module("keepercommander.crypto")
    encrypted = utils_mod.base64_url_decode(encoded_ciphertext)
    if not encrypted:
        return None
    try:
        decrypted = crypto_mod.decrypt_aes_v2(encrypted, record_key)
    except InvalidTag:
        return None
    parsed = json.loads(decrypted.decode("utf-8"))
    return dict(parsed) if isinstance(parsed, Mapping) else None


def _compare_pwd_complexity(
    requested: str, observed: Any, _intent: Any, ctx: Mapping[str, Any]
) -> bool:
    """Compare requested complexity string against raw ``record_rotation_cache.pwd_complexity``.

    When ``record_key`` is present on the target record in ``record_cache``, strictly
    decrypts via pinned Commander ``crypto.decrypt_aes_v2`` (matching
    ``discoveryrotation.py:855-858,956-957``); decryption or parse failures fail closed.
    When ``record_key`` is absent (synthetic cache without key material), compares exact
    normalized plaintext only.
    """
    if not isinstance(observed, str) or not observed.strip():
        return False
    expected = _parse_complexity_str(requested)
    if expected is None:
        return False
    record_key = ctx.get("record_key")
    if isinstance(record_key, (bytes, bytearray)) and len(record_key) > 0:
        try:
            decrypted = _decrypt_pwd_complexity_with_commander(observed, bytes(record_key))
        except (CapabilityError, ImportError, AttributeError, ValueError, TypeError):
            return False
        if decrypted is None:
            return False
        actual = _parse_complexity_dict(decrypted)
        if actual is None:
            return False
        if actual[:5] != expected[:5]:
            return False
        if expected[5] is not None and actual[5] != expected[5]:
            return False
        return True
    actual_plain = _parse_complexity_str(observed)
    if actual_plain is None:
        return observed.strip() == requested.strip()
    if actual_plain[:5] != expected[:5]:
        return False
    if expected[5] is not None and actual_plain[5] != expected[5]:
        return False
    return True


def _parse_rotation_schedule_raw(raw_sched: Any) -> Any:
    if isinstance(raw_sched, str):
        stripped = raw_sched.strip()
        if not stripped:
            return ""
        try:
            return json.loads(stripped)
        except (ValueError, TypeError):
            return _MISSING
    return raw_sched


def _schedule_matches_cron(observed: Any, cron_expr: str) -> bool:
    if observed is _MISSING or observed is None:
        return False
    entries = observed if isinstance(observed, list) else [observed]
    target = cron_expr.strip()
    for item in entries:
        if not isinstance(item, Mapping):
            continue
        stype = str(item.get("type") or "").strip().upper()
        scron = str(item.get("cron") or "").strip()
        if stype == "CRON" and scron == target:
            return True
    return False


def _schedule_is_on_demand(observed: Any) -> bool:
    if observed is _MISSING:
        return False
    return observed == "" or observed == [] or observed is None


# -- 2. PamRotationEditIntent ----------------------------------------------


def _build_pam_rotation_edit_cmd(intent: PamRotationEditIntent) -> tuple[str, ...]:
    sched_count = sum(
        (
            bool(intent.schedule_json),
            bool(intent.schedule_cron),
            bool(intent.on_demand),
        )
    )
    if sched_count > 1:
        raise CapabilityError(
            reason=(
                "operation pam.rotation.edit received conflicting schedule fields: "
                "at most one of schedule_json, schedule_cron, or on_demand may be set"
            ),
            resource_type="pamUser",
            next_action="specify at most one rotation schedule mode before retrying",
        )
    argv = ["pam", "rotation", "edit", f"--record={intent.target_uid}"]
    if intent.config_uid:
        argv.append(f"--config={intent.config_uid}")
    if intent.resource_uid:
        argv.append(f"--resource={intent.resource_uid}")
    if intent.admin_uid:
        argv.append(f"--admin-user={intent.admin_uid}")
    if intent.rotation_profile:
        argv.extend(["--rotation-profile", intent.rotation_profile])
    if intent.schedule_json:
        argv.extend(["--schedulejson", intent.schedule_json])
    elif intent.schedule_cron:
        argv.extend(["--schedulecron", intent.schedule_cron])
    elif intent.on_demand:
        argv.append("--on-demand")
    if intent.pwd_complexity:
        argv.extend(["--complexity", intent.pwd_complexity])
    if intent.enabled is True:
        argv.append("--enable")
    elif intent.enabled is False:
        argv.append("--disable")
    if intent.schedule_only:
        argv.append("--schedule-only")
    if intent.force:
        argv.append("--force")
    return tuple(argv)


_SUPPORTED_ROTATION_PROFILES: frozenset[str] = frozenset(
    {"general", "iam_user", "scripts_only", "saas"}
)


def _extract_rotation_profile(
    ctx: Mapping[str, Any], intent: PamRotationEditIntent, target_uid: str, _raw: Any
) -> Any:
    acl_edges = ctx.get("acl_edges")
    if acl_edges is None:
        return _MISSING
    entry = ctx["entry"]
    config_uid = str(intent.config_uid or entry.get("configuration_uid") or "").strip()
    resource_uid = str(intent.resource_uid or entry.get("resource_uid") or "").strip()
    if resource_uid and config_uid and resource_uid == config_uid:
        resource_uid = ""
    return _derive_rotation_profile_from_acl_edges(
        acl_edges,
        user_uid=target_uid,
        config_uid=config_uid,
        resource_uid=resource_uid,
    )


def _extract_rotation_admin(
    ctx: Mapping[str, Any], intent: PamRotationEditIntent, _target_uid: str, _raw: Any
) -> Any:
    acl_edges = ctx.get("acl_edges")
    if acl_edges is None:
        return _MISSING
    entry = ctx["entry"]
    resource_uid = str(intent.resource_uid or entry.get("resource_uid") or "").strip()
    return _extract_admin_uids_from_acl_edges(acl_edges, resource_uid=resource_uid)


_PAM_ROTATION_EDIT_PROJECTIONS: tuple[EffectFieldProjection, ...] = (
    EffectFieldProjection(
        intent_field="config_uid",
        readback_key="record_rotation_cache.configuration_uid",
        is_requested=lambda i: i.config_uid is not None,
        extract=lambda ctx, _i, _t, _r: (
            ctx["entry"]["configuration_uid"]
            if "configuration_uid" in ctx["entry"] and ctx["entry"]["configuration_uid"] is not None
            else _MISSING
        ),
        compare=lambda req, obs, _i, _c: obs == req,
    ),
    EffectFieldProjection(
        intent_field="resource_uid",
        readback_key="record_rotation_cache.resource_uid",
        is_requested=lambda i: i.resource_uid is not None,
        extract=lambda ctx, _i, _t, _r: (
            ctx["entry"]["resource_uid"]
            if "resource_uid" in ctx["entry"] and ctx["entry"]["resource_uid"] is not None
            else _MISSING
        ),
        compare=lambda req, obs, _i, _c: obs == req,
    ),
    EffectFieldProjection(
        intent_field="admin_uid",
        readback_key="tunnel_dag.acl[head=resource_uid].is_admin",
        is_requested=lambda i: i.admin_uid is not None,
        extract=_extract_rotation_admin,
        compare=lambda req, obs, _i, _c: isinstance(obs, tuple) and req in obs,
    ),
    EffectFieldProjection(
        intent_field="rotation_profile",
        readback_key="tunnel_dag.acl[user->config|user->resource]",
        is_requested=lambda i: i.rotation_profile is not None,
        extract=_extract_rotation_profile,
        compare=lambda req, obs, _i, _c: req in _SUPPORTED_ROTATION_PROFILES and obs == req,
    ),
    EffectFieldProjection(
        intent_field="schedule_json",
        readback_key="record_rotation_cache.schedule",
        is_requested=lambda i: i.schedule_json is not None,
        extract=lambda ctx, _i, _t, _r: (
            _parse_rotation_schedule_raw(ctx["entry"]["schedule"])
            if "schedule" in ctx["entry"] and ctx["entry"]["schedule"] is not None
            else _MISSING
        ),
        compare=lambda req, obs, _i, _c: obs == json.loads(req),
    ),
    EffectFieldProjection(
        intent_field="schedule_cron",
        readback_key="record_rotation_cache.schedule[type=CRON].cron",
        is_requested=lambda i: i.schedule_cron is not None and i.schedule_json is None,
        extract=lambda ctx, _i, _t, _r: (
            _parse_rotation_schedule_raw(ctx["entry"]["schedule"])
            if "schedule" in ctx["entry"] and ctx["entry"]["schedule"] is not None
            else _MISSING
        ),
        compare=lambda req, obs, _i, _c: _schedule_matches_cron(obs, req),
    ),
    EffectFieldProjection(
        intent_field="on_demand",
        readback_key="record_rotation_cache.schedule",
        is_requested=lambda i: (
            i.on_demand is True and i.schedule_json is None and i.schedule_cron is None
        ),
        extract=lambda ctx, _i, _t, _r: (
            _parse_rotation_schedule_raw(ctx["entry"]["schedule"])
            if "schedule" in ctx["entry"]
            else _MISSING
        ),
        compare=lambda _req, obs, _i, _c: _schedule_is_on_demand(obs),
    ),
    EffectFieldProjection(
        intent_field="pwd_complexity",
        readback_key="record_rotation_cache.pwd_complexity",
        is_requested=lambda i: i.pwd_complexity is not None,
        extract=lambda ctx, _i, _t, _r: (
            ctx["entry"]["pwd_complexity"]
            if "pwd_complexity" in ctx["entry"] and ctx["entry"]["pwd_complexity"] is not None
            else _MISSING
        ),
        compare=_compare_pwd_complexity,
    ),
    EffectFieldProjection(
        intent_field="enabled",
        readback_key="record_rotation_cache.disabled",
        is_requested=lambda i: i.enabled is not None,
        extract=lambda ctx, _i, _t, _r: (
            ctx["entry"]["disabled"]
            if "disabled" in ctx["entry"] and type(ctx["entry"]["disabled"]) is bool
            else _MISSING
        ),
        compare=lambda req, obs, _i, _c: type(obs) is bool and obs is (not req),
    ),
    EffectFieldProjection(
        intent_field="schedule_only",
        readback_key="record_rotation_cache.schedule",
        is_requested=lambda i: i.schedule_only is True,
        extract=lambda ctx, _i, _t, _r: True if "schedule" in ctx["entry"] else _MISSING,
        compare=lambda _req, obs, _i, _c: obs is True,
    ),
)


def _verify_pam_rotation_edit_raw(
    intent: PamRotationEditIntent,
    scope: ImmutableStartupScope,
    target_uid: str,
    raw: Any,
) -> None:
    underlying = raw
    acl_edges: tuple[Any, ...] | None = None
    if isinstance(raw, RotationReadbackSnapshot):
        underlying = raw.params
        acl_edges = tuple(raw.acl_edges) if raw.acl_edges is not None else None
    _assert_raw_tenant_matches_scope(underlying, scope, label="pam-rotation-edit")
    entry = _extract_rotation_entry(underlying, target_uid, label="pam-rotation-edit")
    # Require at least one concrete rotation field beyond record_uid so stub dicts fail closed.
    meaningful_keys = {
        "disabled",
        "resource_uid",
        "configuration_uid",
        "schedule",
        "pwd_complexity",
        "rotation_profile",
    }
    if not any(entry.get(k) is not None for k in meaningful_keys):
        raise UncertainWriteEffectError(
            reason=(
                f"pam-rotation-edit: raw rotation entry for {target_uid!r} contains no "
                "verifiable rotation settings"
            ),
            resource_type="pamUser",
            next_action="inspect PAM rotation settings in Keeper before retrying",
        )
    rec_cache = _extract_record_cache(underlying)
    record_key: bytes | None = None
    if isinstance(rec_cache, Mapping):
        raw_rec = rec_cache.get(target_uid)
        if isinstance(raw_rec, Mapping):
            rk = raw_rec.get("record_key_unencrypted")
            if rk is None:
                rk = raw_rec.get("record_key")
            if isinstance(rk, (bytes, bytearray)) and len(rk) > 0:
                record_key = bytes(rk)
    contract = _PAM_ROTATION_EDIT_CONTRACT
    _verify_effect_projections(
        contract,
        intent,
        target_uid,
        {"entry": entry, "acl_edges": acl_edges, "record_key": record_key},
        underlying,
    )


# -- 3. PamRotationScriptAddIntent -----------------------------------------


def _build_pam_rotation_script_add_cmd(_intent: PamRotationScriptAddIntent) -> tuple[str, ...]:
    raise CapabilityError(
        reason=(
            "operation pam.rotation.script.add cannot attach by script_uid: pinned "
            "keepercommander.commands.discoveryrotation.PAMScriptAddCommand requires "
            "--script <file path> and has no --script-uid flag"
        ),
        resource_type="pamUser",
        next_action=(
            "migrate rotation_scripts[].script_uid to scripts[].file (local script file "
            "uploaded via staged PAMScriptAddCommand --script) before retrying"
        ),
    )


def _extract_script_entries(rec: Mapping[str, Any]) -> tuple[bool, list[dict[str, Any]]]:
    """Extract normalized script field dicts from a raw Keeper v3 record mapping."""
    entries: list[dict[str, Any]] = []
    saw_container = False

    # Real Keeper Commander v3 shape: data_unencrypted.fields[type == 'script'].value[*]
    data = _parse_data_unencrypted(rec)
    if data is not None:
        fields = data.get("fields")
        if isinstance(fields, list):
            for field_entry in fields:
                if not isinstance(field_entry, Mapping) or field_entry.get("type") != "script":
                    continue
                values = field_entry.get("value")
                if not isinstance(values, list):
                    continue
                saw_container = True
                for val in values:
                    if isinstance(val, Mapping):
                        entries.append(dict(val))
                    elif isinstance(val, str) and val:
                        entries.append({"fileRef": val})

    # Direct normalized raw record shape: rec['rotation_scripts']
    scripts = rec.get("rotation_scripts")
    if isinstance(scripts, list):
        saw_container = True
        for item in scripts:
            if isinstance(item, Mapping):
                entries.append(dict(item))
            elif isinstance(item, str) and item:
                entries.append({"fileRef": item})

    return saw_container, entries


def extract_script_entries(
    rec: Mapping[str, Any] | None,
) -> tuple[bool, list[dict[str, Any]]]:
    """Public wrapper returning normalized script entries from a raw pamUser record."""
    if not isinstance(rec, Mapping):
        return False, []
    return _extract_script_entries(rec)


def parse_script_file_metadata(file_rec: Mapping[str, Any]) -> dict[str, Any] | None:
    """Parse raw FileRecord metadata, returning ``None`` if ``data_unencrypted`` is corrupt."""
    if file_rec.get("data_unencrypted") is not None:
        parsed = _parse_data_unencrypted(file_rec)
        if parsed is None:
            return None
        return parsed
    return dict(file_rec)


def extract_script_file_refs(rec: Mapping[str, Any] | None) -> frozenset[str]:
    """Return the set of ``fileRef`` / ``script_uid`` strings on a raw pamUser record."""
    if not isinstance(rec, Mapping):
        return frozenset()
    _saw, entries = _extract_script_entries(rec)
    refs: set[str] = set()
    for entry in entries:
        uid = entry.get("fileRef") or entry.get("script_uid")
        if isinstance(uid, str) and uid:
            refs.add(uid)
    return frozenset(refs)


def _extract_rotation_script_uids(
    ctx: Mapping[str, Any], _intent: PamRotationScriptAddIntent, _target_uid: str, _raw: Any
) -> Any:
    rec = ctx["rec"]
    saw_container, entries = _extract_script_entries(rec)
    script_uids = [
        str(uid)
        for entry in entries
        for uid in (entry.get("fileRef") or entry.get("script_uid"),)
        if isinstance(uid, str) and uid
    ]
    if not saw_container or not script_uids:
        return _MISSING
    return tuple(script_uids)


_PAM_ROTATION_SCRIPT_ADD_PROJECTIONS: tuple[EffectFieldProjection, ...] = (
    EffectFieldProjection(
        intent_field="script_uid",
        readback_key="unobservable:PAMScriptAddCommand.--script-uid",
        is_requested=lambda _i: True,
        extract=_extract_rotation_script_uids,
        compare=lambda req, obs, _i, _c: isinstance(obs, tuple) and req in obs,
        backend_observable=False,
        description=(
            "Pinned keepercommander.commands.discoveryrotation.PAMScriptAddCommand "
            "requires --script <file path> and has no --script-uid flag; "
            "migrate rotation_scripts[].script_uid to scripts[].file"
        ),
    ),
)


def _verify_pam_rotation_script_add_raw(
    intent: PamRotationScriptAddIntent,
    scope: ImmutableStartupScope,
    target_uid: str,
    raw: Any,
) -> None:
    _assert_raw_tenant_matches_scope(raw, scope, label="pam-rotation-script-add")
    rec = _extract_single_record(raw, target_uid, label="pam-rotation-script-add")
    contract = _PAM_ROTATION_SCRIPT_ADD_CONTRACT
    _verify_effect_projections(contract, intent, target_uid, {"rec": rec}, raw)


# -- 3b. PamRotationScriptUploadIntent -------------------------------------


def _build_pam_rotation_script_upload_cmd(
    intent: PamRotationScriptUploadIntent,
) -> tuple[str, ...]:
    argv: list[str] = [
        "pam",
        "rotation",
        "script",
        "add",
        f"--script={intent.expected_name}",
    ]
    for cred_uid in intent.add_credentials:
        argv.append(f"--add-credential={cred_uid}")
    if intent.script_command is not None:
        argv.append(f"--script-command={intent.script_command}")
    argv.extend(["--", intent.target_uid])
    return tuple(argv)


def _extract_script_upload_name(
    ctx: Mapping[str, Any], _intent: PamRotationScriptUploadIntent, _target_id: str, _raw: Any
) -> Any:
    file_meta = ctx.get("file_meta")
    if not isinstance(file_meta, Mapping):
        return _MISSING
    name = _entry_name(file_meta)
    return name if name is not None else _MISSING


def _extract_script_upload_size(
    ctx: Mapping[str, Any], _intent: PamRotationScriptUploadIntent, _target_id: str, _raw: Any
) -> Any:
    file_meta = ctx.get("file_meta")
    meta_size: Any = _MISSING
    if isinstance(file_meta, Mapping):
        raw_size = _entry_size(file_meta)
        if raw_size is not _MISSING:
            if isinstance(raw_size, bool):
                meta_size = raw_size
            else:
                try:
                    meta_size = int(raw_size)
                except (ValueError, TypeError):
                    meta_size = raw_size
    snap_size = ctx.get("snapshot_size")
    if meta_size is not _MISSING and snap_size is not None and meta_size != snap_size:
        return _MISSING
    if snap_size is not None:
        return snap_size
    return meta_size


def _extract_script_upload_digest(
    ctx: Mapping[str, Any], _intent: PamRotationScriptUploadIntent, _target_id: str, _raw: Any
) -> Any:
    file_meta = ctx.get("file_meta")
    meta_digest = _entry_digest(file_meta) if isinstance(file_meta, Mapping) else _MISSING
    snap_digest = ctx.get("snapshot_digest")
    if meta_digest is not _MISSING and snap_digest is not None and meta_digest != snap_digest:
        return _MISSING
    if isinstance(snap_digest, str) and snap_digest:
        return snap_digest
    return meta_digest


def _extract_script_upload_command(
    ctx: Mapping[str, Any], _intent: PamRotationScriptUploadIntent, _target_id: str, _raw: Any
) -> Any:
    entry = ctx.get("script_entry")
    if not isinstance(entry, Mapping) or "command" not in entry:
        return _MISSING
    cmd = entry.get("command")
    return cmd if isinstance(cmd, str) else _MISSING


def _extract_script_upload_credentials(
    ctx: Mapping[str, Any], _intent: PamRotationScriptUploadIntent, _target_id: str, _raw: Any
) -> Any:
    entry = ctx.get("script_entry")
    if not isinstance(entry, Mapping) or "recordRef" not in entry:
        return _MISSING
    refs = entry.get("recordRef")
    if not isinstance(refs, (list, tuple)):
        return _MISSING
    if not all(isinstance(r, str) and r for r in refs):
        return _MISSING
    return tuple(refs)


_PAM_ROTATION_SCRIPT_UPLOAD_PROJECTIONS: tuple[EffectFieldProjection, ...] = (
    EffectFieldProjection(
        intent_field="expected_name",
        readback_key="script.fileRef->FileRecord.name",
        is_requested=lambda _i: True,
        extract=_extract_script_upload_name,
        compare=lambda req, obs, _i, _c: isinstance(obs, str) and obs == req,
    ),
    EffectFieldProjection(
        intent_field="expected_size",
        readback_key="script.fileRef->FileRecord.size|snapshot.verified_size",
        is_requested=lambda _i: True,
        extract=_extract_script_upload_size,
        compare=lambda req, obs, _i, _c: not isinstance(obs, bool) and obs == req,
    ),
    EffectFieldProjection(
        intent_field="expected_sha256",
        readback_key="script.fileRef->FileRecord.stream_sha256",
        is_requested=lambda _i: True,
        extract=_extract_script_upload_digest,
        compare=lambda req, obs, _i, _c: isinstance(obs, str) and obs == req,
    ),
    EffectFieldProjection(
        intent_field="script_command",
        readback_key="script[*].command",
        is_requested=lambda i: i.script_command is not None,
        extract=_extract_script_upload_command,
        compare=lambda req, obs, _i, _c: isinstance(obs, str) and obs == req,
    ),
    EffectFieldProjection(
        intent_field="add_credentials",
        readback_key="script[*].recordRef",
        is_requested=lambda i: bool(i.add_credentials),
        extract=_extract_script_upload_credentials,
        compare=lambda req, obs, _i, _c: isinstance(obs, tuple) and set(req).issubset(set(obs)),
    ),
)


def _verify_pam_rotation_script_upload_raw(
    intent: PamRotationScriptUploadIntent,
    scope: ImmutableStartupScope,
    target_uid: str,
    raw: Any,
) -> None:
    if not isinstance(raw, ScriptUploadReadbackSnapshot):
        raise UncertainWriteEffectError(
            reason=(
                f"pam-rotation-script-add: expected ScriptUploadReadbackSnapshot for "
                f"{target_uid!r}; cannot verify newly created script fileRef"
            ),
            resource_type="pamUser",
            next_action="inspect PAM rotation scripts in Keeper before retrying",
        )
    underlying = raw.params
    _assert_raw_tenant_matches_scope(underlying, scope, label="pam-rotation-script-add")
    try:
        rec = _extract_single_record(underlying, target_uid, label="pam-rotation-script-add")
    except CapabilityError as exc:
        raise UncertainWriteEffectError(
            reason=exc.reason,
            resource_type="pamUser",
            next_action="inspect PAM rotation scripts in Keeper before retrying",
        ) from exc

    saw_container, entries = _extract_script_entries(rec)
    if not saw_container:
        raise UncertainWriteEffectError(
            reason=(
                f"pam-rotation-script-add: raw readback omitted script field on {target_uid!r}; "
                "write effect is uncertain"
            ),
            resource_type="pamUser",
            next_action="inspect PAM rotation scripts in Keeper before retrying",
        )

    post_refs = {
        str(uid)
        for entry in entries
        for uid in (entry.get("fileRef") or entry.get("script_uid"),)
        if isinstance(uid, str) and uid
    }
    new_refs = post_refs - raw.pre_script_refs
    if len(new_refs) != 1:
        raise UncertainWriteEffectError(
            reason=(
                f"pam-rotation-script-add: expected exactly 1 newly created script fileRef on "
                f"{target_uid!r}, observed {len(new_refs)}"
            ),
            resource_type="pamUser",
            next_action="inspect PAM rotation scripts in Keeper before retrying",
        )
    new_file_uid = next(iter(new_refs))
    if raw.verified_file_uid is not None and raw.verified_file_uid != new_file_uid:
        raise UncertainWriteEffectError(
            reason=(
                f"pam-rotation-script-add: snapshot file_uid {raw.verified_file_uid!r} did not "
                f"match newly created fileRef {new_file_uid!r}"
            ),
            resource_type="pamUser",
            next_action="inspect PAM rotation scripts in Keeper before retrying",
        )
    matching_entries = [
        entry
        for entry in entries
        if (entry.get("fileRef") or entry.get("script_uid")) == new_file_uid
    ]
    if len(matching_entries) != 1:
        raise UncertainWriteEffectError(
            reason=(
                f"pam-rotation-script-add: ambiguous duplicate script entries for "
                f"fileRef {new_file_uid!r} on {target_uid!r}"
            ),
            resource_type="pamUser",
            next_action="inspect PAM rotation scripts in Keeper before retrying",
        )

    rec_cache = _extract_record_cache(underlying)
    file_rec = rec_cache.get(new_file_uid) if isinstance(rec_cache, Mapping) else None
    if not isinstance(file_rec, Mapping):
        raise UncertainWriteEffectError(
            reason=(
                f"pam-rotation-script-add: newly created FileRecord {new_file_uid!r} missing "
                f"from raw record_cache for {target_uid!r}"
            ),
            resource_type="pamUser",
            next_action="inspect PAM rotation scripts in Keeper before retrying",
        )
    raw_file_uid = file_rec.get("record_uid")
    if raw_file_uid is not None and str(raw_file_uid) != new_file_uid:
        raise UncertainWriteEffectError(
            reason=(
                f"pam-rotation-script-add: FileRecord record_uid {raw_file_uid!r} did not "
                f"match expected {new_file_uid!r}"
            ),
            resource_type="pamUser",
            next_action="inspect PAM rotation scripts in Keeper before retrying",
        )
    file_meta = _parse_data_unencrypted(file_rec) or dict(file_rec)

    snapshot_digest: str | None = None
    if isinstance(raw.verified_sha256, str) and raw.verified_sha256.strip():
        snapshot_digest = raw.verified_sha256.strip().lower()
    snapshot_size: int | None = None
    if raw.verified_size is not None:
        if isinstance(raw.verified_size, bool) or not isinstance(raw.verified_size, int):
            raise UncertainWriteEffectError(
                reason="pam-rotation-script-add: invalid snapshot verified_size type",
                resource_type="pamUser",
                next_action="inspect PAM rotation scripts in Keeper before retrying",
            )
        snapshot_size = raw.verified_size

    contract = _PAM_ROTATION_SCRIPT_UPLOAD_CONTRACT
    _verify_effect_projections(
        contract,
        intent,
        target_uid,
        {
            "script_entry": matching_entries[0],
            "file_meta": file_meta,
            "snapshot_digest": snapshot_digest,
            "snapshot_size": snapshot_size,
        },
        underlying,
    )


# -- 3c. PamRotationScriptDeleteIntent -------------------------------------


def _build_pam_rotation_script_delete_cmd(
    intent: PamRotationScriptDeleteIntent,
) -> tuple[str, ...]:
    return (
        "pam",
        "rotation",
        "script",
        "delete",
        f"--script={intent.script_file_ref}",
        "--",
        intent.target_uid,
    )


def require_owned_script_link(
    params: Any,
    *,
    parent_uid: str,
    file_uid: str,
) -> None:
    """Authorize read, no-op, or unlink of one exact linked script ``fileRef``.

    This helper models **parent-link authority only** — it does **NOT** prove,
    return, or cache transferable child ``FileRecord`` ownership (for example,
    it must never be used to authorize ``FileRecord`` mutation/deletion or
    ``--adopt`` on a shared/foreign file).

    Contract:
    - Always requires ``parent_uid`` (``pamUser``) to carry explicit ``owner is True``
      in ``params.record_owner_cache``.
    - Always requires both ``parent_uid`` and ``file_uid`` to exist as mappings in
      live ``params.record_cache``, with ``file_uid`` linked in ``parent_uid``'s
      live ``script`` field entries (``_extract_script_entries``).
    - When ``record_owner_cache.get(file_uid)`` is present, requires ``owner is True``
      (explicit ``owner=False`` or non-True always fails closed with ``OwnershipError``).
    - When ``record_owner_cache.get(file_uid)`` is absent (``None``), allows
      link-scoped read/no-op/unlink strictly when
      ``record_cache[file_uid].get("version") == 4`` (v4 ``FileRecord``) and
      ``meta_data_cache.get(file_uid)`` (if present) does not report
      ``owner is False``.
    - Returns ``None`` strictly; callers receive no transferable ownership token.
    """
    if params is None:
        raise PermissionError("script link verification requires live session params")
    owner_cache = getattr(params, "record_owner_cache", None)
    parent_owner = owner_cache.get(parent_uid) if isinstance(owner_cache, Mapping) else None
    if getattr(parent_owner, "owner", None) is not True:
        raise OwnershipError(
            reason=(
                f"pamUser {parent_uid!r} native ownership is unverified; "
                f"cannot authorize script link to FileRecord {file_uid!r}"
            ),
            live_identifier=parent_uid,
        )
    rec_cache = _extract_record_cache(params)
    file_rec = rec_cache.get(file_uid) if isinstance(rec_cache, Mapping) else None
    if not isinstance(file_rec, Mapping):
        raise OwnershipError(
            reason=f"script FileRecord {file_uid!r} is absent from live record_cache",
            live_identifier=file_uid,
        )
    raw_file_uid = file_rec.get("record_uid")
    if raw_file_uid is not None and str(raw_file_uid) != file_uid:
        raise OwnershipError(
            reason=(
                f"script FileRecord record_uid {raw_file_uid!r} did not match "
                f"expected fileRef {file_uid!r}"
            ),
            live_identifier=file_uid,
        )
    parent_rec = rec_cache.get(parent_uid) if isinstance(rec_cache, Mapping) else None
    if not isinstance(parent_rec, Mapping):
        raise OwnershipError(
            reason=(
                f"pamUser {parent_uid!r} is absent from live record_cache; "
                f"cannot authorize script link to FileRecord {file_uid!r}"
            ),
            live_identifier=parent_uid,
        )
    _saw, parent_entries = _extract_script_entries(parent_rec)
    linked_refs = {
        str(uid)
        for entry in parent_entries
        for uid in (entry.get("fileRef") or entry.get("script_uid"),)
        if isinstance(uid, str) and uid
    }
    if file_uid not in linked_refs:
        raise OwnershipError(
            reason=(
                f"script FileRecord {file_uid!r} is not linked from owned "
                f"pamUser {parent_uid!r} script field"
            ),
            live_identifier=file_uid,
        )
    file_owner = owner_cache.get(file_uid) if isinstance(owner_cache, Mapping) else None
    if file_owner is not None:
        if getattr(file_owner, "owner", None) is not True:
            raise OwnershipError(
                reason=f"script FileRecord {file_uid!r} native ownership is unverified",
                live_identifier=file_uid,
            )
        return None
    meta_cache = getattr(params, "meta_data_cache", None)
    meta_entry = meta_cache.get(file_uid) if isinstance(meta_cache, Mapping) else None
    meta_owner = (
        meta_entry.get("owner")
        if isinstance(meta_entry, Mapping)
        else getattr(meta_entry, "owner", None)
    )
    if meta_owner is False:
        raise OwnershipError(
            reason=(
                f"script FileRecord {file_uid!r} native ownership is unverified "
                "(meta_data_cache reports owner=False)"
            ),
            live_identifier=file_uid,
        )
    version = file_rec.get("version")
    if isinstance(version, bool) or version != 4:
        raise OwnershipError(
            reason=f"script FileRecord {file_uid!r} native ownership is unverified",
            live_identifier=file_uid,
        )
    return None


def _precondition_pam_rotation_script_delete(
    intent: PamRotationScriptDeleteIntent,
    scope: ImmutableStartupScope,
    params: Any,
) -> None:
    _verify_intent_scope_precondition(intent, scope, params)
    require_owned_script_link(
        params,
        parent_uid=intent.target_uid,
        file_uid=intent.script_file_ref,
    )


def _extract_script_delete_status(
    ctx: Mapping[str, Any],
    intent: PamRotationScriptDeleteIntent,
    _target_uid: str,
    _raw: Any,
) -> Any:
    rec = ctx.get("rec")
    if not isinstance(rec, Mapping):
        return _MISSING
    saw_container, entries = _extract_script_entries(rec)
    if not saw_container:
        return _MISSING
    refs = {
        str(uid)
        for entry in entries
        for uid in (entry.get("fileRef") or entry.get("script_uid"),)
        if isinstance(uid, str) and uid
    }
    return "PRESENT" if intent.script_file_ref in refs else "ABSENT"


_PAM_ROTATION_SCRIPT_DELETE_PROJECTIONS: tuple[EffectFieldProjection, ...] = (
    EffectFieldProjection(
        intent_field="script_file_ref",
        readback_key="script[*].fileRef.absence",
        is_requested=lambda _i: True,
        extract=_extract_script_delete_status,
        compare=lambda _req, obs, _i, _c: obs == "ABSENT",
    ),
)


def _verify_pam_rotation_script_delete_raw(
    intent: PamRotationScriptDeleteIntent,
    scope: ImmutableStartupScope,
    target_uid: str,
    raw: Any,
) -> None:
    _assert_raw_tenant_matches_scope(raw, scope, label="pam-rotation-script-delete")
    try:
        rec = _extract_single_record(raw, target_uid, label="pam-rotation-script-delete")
    except CapabilityError as exc:
        raise UncertainWriteEffectError(
            reason=exc.reason,
            resource_type="pamUser",
            next_action="inspect PAM rotation scripts in Keeper before retrying",
        ) from exc
    contract = _PAM_ROTATION_SCRIPT_DELETE_CONTRACT
    _verify_effect_projections(contract, intent, target_uid, {"rec": rec}, raw)


# -- 3d. PamRotationScriptArchiveLinkIntent --------------------------------


def require_private_unshared_archive_record(params: Any, archive_record_uid: str) -> None:
    """Fail closed unless *archive_record_uid* is an owned, private, unshared v3 TypedRecord."""
    require_owned_record(params, archive_record_uid)
    rec_cache = _extract_record_cache(params)
    assert isinstance(rec_cache, Mapping)
    rec = rec_cache[archive_record_uid]
    assert isinstance(rec, Mapping)
    version = rec.get("version")
    if isinstance(version, bool) or version != 3:
        raise CapabilityError(
            reason=(
                f"archive record {archive_record_uid!r} must be a v3 TypedRecord "
                f"(got version={version!r})"
            ),
            resource_type="archive_record",
            next_action="select an operator-owned private, unshared v3 record UID",
        )
    if rec.get("shared") is True:
        raise CapabilityError(
            reason=(
                f"archive record {archive_record_uid!r} is marked shared=True; "
                "script archive target must be private and unshared"
            ),
            resource_type="archive_record",
            next_action="select a private, unshared v3 record owned only by the signed-in account",
        )
    if _record_in_shared_folder_caches(params, archive_record_uid, rec):
        raise CapabilityError(
            reason=(
                f"archive record {archive_record_uid!r} resides in or is linked to a shared "
                "folder; script archive target must be private and unshared"
            ),
            resource_type="archive_record",
            next_action="select a private, unshared v3 record outside all shared folders",
        )
    is_live = bool(getattr(params, "session_token", None))
    if is_live:
        from keeper_manifest.providers._commander_facade import (  # noqa: PLC0415
            keeper_api_module,
        )

        try:
            api = keeper_api_module()
            get_shares = getattr(api, "get_record_shares", None)
        except Exception as exc:  # noqa: BLE001
            raise CapabilityError(
                reason=(
                    f"archive record {archive_record_uid!r}: unable to load Commander API to "
                    f"verify live share permissions ({type(exc).__name__})"
                ),
                resource_type="archive_record",
                next_action="verify Keeper session connectivity and retry",
            ) from exc
        if not callable(get_shares):
            raise CapabilityError(
                reason=(
                    f"archive record {archive_record_uid!r}: api.get_record_shares unavailable; "
                    "cannot verify live share permissions"
                ),
                resource_type="archive_record",
                next_action="upgrade keepercommander and retry",
            )
        # Commander's get_record_shares skips records with cached 'shares'; pop so fetch is fresh.
        if isinstance(rec, dict):
            rec.pop("shares", None)
        try:
            get_shares(params, [archive_record_uid])
        except Exception as exc:  # noqa: BLE001
            raise CapabilityError(
                reason=(
                    f"archive record {archive_record_uid!r}: fresh share verification failed "
                    f"({type(exc).__name__})"
                ),
                resource_type="archive_record",
                next_action="verify Keeper session connectivity and archive record shares",
            ) from exc
        refreshed_cache = _extract_record_cache(params)
        refreshed_rec = (
            refreshed_cache.get(archive_record_uid)
            if isinstance(refreshed_cache, Mapping)
            else None
        )
        if not isinstance(refreshed_rec, Mapping) or "shares" not in refreshed_rec:
            raise CapabilityError(
                reason=(
                    f"archive record {archive_record_uid!r}: fresh get_record_shares did not "
                    "return share permissions; failing closed"
                ),
                resource_type="archive_record",
                next_action="verify archive record share status in Keeper before retrying",
            )
        _validate_private_shares_payload(
            refreshed_rec.get("shares"),
            archive_record_uid=archive_record_uid,
            is_live=True,
        )
        return
    if "shares" in rec and rec.get("shares") is not None:
        _validate_private_shares_payload(
            rec.get("shares"),
            archive_record_uid=archive_record_uid,
            is_live=False,
        )


def snapshot_archive_record_state(rec: Any) -> tuple[frozenset[str], str]:
    """Return ``(file_ref_set, canonical_non_fileref_sha256)`` for a v3 archive record."""
    if not isinstance(rec, Mapping):
        raise CapabilityError(
            reason="archive record snapshot missing or not a mapping",
            resource_type="archive_record",
            next_action="refresh vault state via sync_down and verify archive record UID",
        )
    version = rec.get("version")
    if isinstance(version, bool) or version != 3:
        raise CapabilityError(
            reason=f"archive record must be a v3 TypedRecord (got version={version!r})",
            resource_type="archive_record",
            next_action="select an operator-owned private, unshared v3 record UID",
        )
    data = _parse_data_unencrypted(rec)
    if data is None:
        raise CapabilityError(
            reason="archive record data_unencrypted is missing or unreadable",
            resource_type="archive_record",
            next_action="inspect the archive record in Keeper before retrying",
        )
    raw_fields = data.get("fields")
    if raw_fields is None:
        raw_fields = []
    if not isinstance(raw_fields, list):
        raise CapabilityError(
            reason="archive record fields payload is not a list",
            resource_type="archive_record",
            next_action="inspect the archive record in Keeper before retrying",
        )
    file_refs: set[str] = set()
    non_fileref_fields: list[Any] = []
    for entry in raw_fields:
        if isinstance(entry, Mapping) and entry.get("type") == "fileRef":
            vals = entry.get("value")
            if vals is None:
                continue
            if not isinstance(vals, list):
                raise CapabilityError(
                    reason="archive record fileRef field value is not a list",
                    resource_type="archive_record",
                    next_action="inspect the archive record fileRef field in Keeper",
                )
            for item in vals:
                if not isinstance(item, str) or not item.strip():
                    raise CapabilityError(
                        reason="archive record fileRef field contains an invalid entry",
                        resource_type="archive_record",
                        next_action="inspect the archive record fileRef field in Keeper",
                    )
                file_refs.add(item.strip())
        else:
            non_fileref_fields.append(entry)
    raw_custom = data.get("custom")
    if raw_custom is None:
        raw_custom = []
    if not isinstance(raw_custom, list):
        raise CapabilityError(
            reason="archive record custom payload is not a list",
            resource_type="archive_record",
            next_action="inspect the archive record in Keeper before retrying",
        )
    canonical_obj: dict[str, Any] = {
        k: v for k, v in data.items() if k not in {"fields", "custom", "title", "notes", "type"}
    }
    canonical_obj["type"] = data.get("type") if data.get("type") is not None else ""
    canonical_obj["title"] = data.get("title") if data.get("title") is not None else ""
    canonical_obj["notes"] = data.get("notes") if data.get("notes") is not None else ""
    canonical_obj["fields"] = non_fileref_fields
    canonical_obj["custom"] = raw_custom
    digest = hashlib.sha256(
        json.dumps(canonical_obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    return frozenset(file_refs), digest


def _build_pam_rotation_script_archive_link_cmd(
    intent: PamRotationScriptArchiveLinkIntent,
) -> tuple[str, ...]:
    return ("archive-link", "--file-ref", intent.script_file_ref, "--", intent.target_uid)


def _precondition_pam_rotation_script_archive_link(
    intent: PamRotationScriptArchiveLinkIntent,
    scope: ImmutableStartupScope,
    params: Any,
) -> None:
    _verify_intent_scope_precondition(intent, scope, params)
    require_owned_script_link(
        params,
        parent_uid=intent.parent_user_uid,
        file_uid=intent.script_file_ref,
    )
    require_owned_record(params, intent.target_uid)
    require_private_unshared_archive_record(params, intent.target_uid)


_PAM_ROTATION_SCRIPT_ARCHIVE_LINK_PROJECTIONS: tuple[EffectFieldProjection, ...] = (
    EffectFieldProjection(
        intent_field="script_file_ref",
        readback_key="archive_record.fileRef.contains",
        is_requested=lambda _i: True,
        extract=lambda ctx, _i, _t, _r: ctx.get("archive_file_refs", _MISSING),
        compare=lambda req, obs, _i, _c: isinstance(obs, frozenset) and req in obs,
    ),
    EffectFieldProjection(
        intent_field="prior_file_refs",
        readback_key="archive_record.fileRef.exact_set",
        is_requested=lambda _i: True,
        extract=lambda ctx, _i, _t, _r: ctx.get("archive_file_refs", _MISSING),
        compare=lambda req, obs, intent, _c: (
            isinstance(obs, frozenset) and obs == (frozenset(req) | {intent.script_file_ref})
        ),
    ),
    EffectFieldProjection(
        intent_field="prior_non_fileref_sha256",
        readback_key="archive_record.non_fileref_canonical_sha256",
        is_requested=lambda _i: True,
        extract=lambda ctx, _i, _t, _r: ctx.get("archive_non_fileref_sha256", _MISSING),
        compare=lambda req, obs, _i, _c: isinstance(obs, str) and obs == req,
    ),
    EffectFieldProjection(
        intent_field="expected_script_sha256",
        readback_key="script.fileRef->FileRecord.stream_sha256",
        is_requested=lambda _i: True,
        extract=lambda ctx, _i, _t, _r: ctx.get("script_stream_sha256", _MISSING),
        compare=lambda req, obs, _i, _c: isinstance(obs, str) and obs == req,
    ),
)


def _verify_pam_rotation_script_archive_link_raw(
    intent: PamRotationScriptArchiveLinkIntent,
    scope: ImmutableStartupScope,
    target_uid: str,
    raw: Any,
) -> None:
    if not isinstance(raw, ArchiveLinkReadbackSnapshot):
        raise UncertainWriteEffectError(
            reason=(
                f"pam-rotation-script-archive-link: expected ArchiveLinkReadbackSnapshot for "
                f"{target_uid!r}; cannot verify archive link"
            ),
            resource_type="archive_record",
            next_action="inspect the archive record and rotation scripts in Keeper before retrying",
        )
    underlying = raw.params
    try:
        _assert_raw_tenant_matches_scope(
            underlying, scope, label="pam-rotation-script-archive-link"
        )
        require_private_unshared_archive_record(underlying, target_uid)
        archive_rec = _extract_single_record(
            underlying, target_uid, label="pam-rotation-script-archive-link"
        )
        post_refs, post_hash = snapshot_archive_record_state(archive_rec)
    except UncertainWriteEffectError:
        raise
    except (CapabilityError, OwnershipError, PermissionError) as exc:
        raise UncertainWriteEffectError(
            reason=f"pam-rotation-script-archive-link: {exc}",
            resource_type="archive_record",
            next_action="inspect the archive record and rotation scripts in Keeper before retrying",
        ) from exc
    rec_cache = _extract_record_cache(underlying)
    if not isinstance(rec_cache, Mapping) or not isinstance(
        rec_cache.get(intent.script_file_ref), Mapping
    ):
        raise UncertainWriteEffectError(
            reason=(
                f"pam-rotation-script-archive-link: script FileRecord {intent.script_file_ref!r} "
                "missing from fresh record_cache after archive link"
            ),
            resource_type="archive_record",
            next_action="inspect the archive record and rotation scripts in Keeper before retrying",
        )
    script_sha: Any = _MISSING
    if isinstance(raw.verified_script_sha256, str) and raw.verified_script_sha256.strip():
        script_sha = raw.verified_script_sha256.strip().lower()
    contract = _PAM_ROTATION_SCRIPT_ARCHIVE_LINK_CONTRACT
    _verify_effect_projections(
        contract,
        intent,
        target_uid,
        {
            "archive_file_refs": post_refs,
            "archive_non_fileref_sha256": post_hash,
            "script_stream_sha256": script_sha,
        },
        underlying,
    )


_PAM_ROTATION_EDIT_CONTRACT = SealedOperationContract(
    intent_type=PamRotationEditIntent,
    operation_name="pam.rotation.edit",
    result_contract=ResultContract.SILENT_MUTATION,
    transport_kind="vault_cli",
    lease_kind="write",
    verb="pam-rotation-edit",
    build_command=_build_pam_rotation_edit_cmd,
    verify_precondition=_precondition_target_uid,
    resolve_target_id=_resolve_static_target_uid,
    verify_raw_readback=_verify_pam_rotation_edit_raw,
    folder_scope_mode=FolderScopeMode.TARGET_IN_PIN,
    resolve_folder_scope=lambda intent: (
        FolderScopeMode.TARGET_IN_PIN,
        "record",
        (intent.target_uid,),
    ),
    effect_projections=_PAM_ROTATION_EDIT_PROJECTIONS,
    non_effect_fields=frozenset({"target_uid", "force"}),
    default_action="update",
    resource_type="pamUser",
    family="keeper-vault.v1",
    next_action="inspect PAM rotation settings in Keeper before retrying",
)

_PAM_ROTATION_SCRIPT_ADD_CONTRACT = SealedOperationContract(
    intent_type=PamRotationScriptAddIntent,
    operation_name="pam.rotation.script.add",
    result_contract=ResultContract.SILENT_MUTATION,
    transport_kind="vault_cli",
    lease_kind="write",
    verb="pam-rotation-script-add",
    build_command=_build_pam_rotation_script_add_cmd,
    verify_precondition=_precondition_target_uid,
    resolve_target_id=_resolve_static_target_uid,
    verify_raw_readback=_verify_pam_rotation_script_add_raw,
    folder_scope_mode=FolderScopeMode.TARGET_IN_PIN,
    resolve_folder_scope=lambda intent: (
        FolderScopeMode.TARGET_IN_PIN,
        "record",
        (intent.target_uid,),
    ),
    effect_projections=_PAM_ROTATION_SCRIPT_ADD_PROJECTIONS,
    non_effect_fields=frozenset({"target_uid"}),
    default_action="update",
    resource_type="pamUser",
    family="keeper-vault.v1",
    next_action=("migrate rotation_scripts[].script_uid to scripts[].file before retrying"),
)

_PAM_ROTATION_SCRIPT_UPLOAD_CONTRACT = SealedOperationContract(
    intent_type=PamRotationScriptUploadIntent,
    operation_name="pam.rotation.script.upload",
    result_contract=ResultContract.SILENT_MUTATION,
    transport_kind="vault_cli",
    lease_kind="write",
    verb="pam-rotation-script-add",
    build_command=_build_pam_rotation_script_upload_cmd,
    verify_precondition=_precondition_target_uid,
    resolve_target_id=_resolve_static_target_uid,
    verify_raw_readback=_verify_pam_rotation_script_upload_raw,
    folder_scope_mode=FolderScopeMode.TARGET_IN_PIN,
    resolve_folder_scope=lambda intent: (
        FolderScopeMode.TARGET_IN_PIN,
        "record",
        (intent.target_uid,),
    ),
    effect_projections=_PAM_ROTATION_SCRIPT_UPLOAD_PROJECTIONS,
    non_effect_fields=frozenset({"target_uid"}),
    default_action="update",
    requires_ownership=True,
    resource_type="pamUser",
    family="keeper-vault.v1",
    next_action="inspect PAM rotation scripts in Keeper before retrying",
)

_PAM_ROTATION_SCRIPT_DELETE_CONTRACT = SealedOperationContract(
    intent_type=PamRotationScriptDeleteIntent,
    operation_name="pam.rotation.script.delete",
    result_contract=ResultContract.SILENT_MUTATION,
    transport_kind="vault_cli",
    lease_kind="write",
    verb="pam-rotation-script-delete",
    build_command=_build_pam_rotation_script_delete_cmd,
    verify_precondition=_precondition_pam_rotation_script_delete,
    resolve_target_id=_resolve_static_target_uid,
    verify_raw_readback=_verify_pam_rotation_script_delete_raw,
    folder_scope_mode=FolderScopeMode.TARGET_IN_PIN,
    resolve_folder_scope=lambda intent: (
        FolderScopeMode.TARGET_IN_PIN,
        "record",
        (intent.target_uid,),
    ),
    effect_projections=_PAM_ROTATION_SCRIPT_DELETE_PROJECTIONS,
    non_effect_fields=frozenset({"target_uid"}),
    default_action="update",
    requires_ownership=True,
    resource_type="pamUser",
    family="keeper-vault.v1",
    next_action="inspect PAM rotation scripts in Keeper before retrying",
)

_PAM_ROTATION_SCRIPT_ARCHIVE_LINK_CONTRACT = SealedOperationContract(
    intent_type=PamRotationScriptArchiveLinkIntent,
    operation_name="pam.rotation.script.archive_link",
    result_contract=ResultContract.SILENT_MUTATION,
    transport_kind="vault_record_archive_link_sdk",
    lease_kind="write",
    verb="pam-rotation-script-archive-link",
    build_command=_build_pam_rotation_script_archive_link_cmd,
    verify_precondition=_precondition_pam_rotation_script_archive_link,
    resolve_target_id=_resolve_static_target_uid,
    verify_raw_readback=_verify_pam_rotation_script_archive_link_raw,
    folder_scope_mode=FolderScopeMode.TARGET_IN_PIN,
    resolve_folder_scope=lambda intent: (
        FolderScopeMode.TARGET_IN_PIN,
        "record",
        (intent.target_uid, intent.parent_user_uid),
    ),
    effect_projections=_PAM_ROTATION_SCRIPT_ARCHIVE_LINK_PROJECTIONS,
    non_effect_fields=frozenset({"target_uid", "parent_user_uid"}),
    default_action="update",
    requires_ownership=True,
    require_unshared=True,
    resource_type="archive_record",
    family="keeper-vault.v1",
    next_action="inspect the archive record and rotation scripts in Keeper before retrying",
)

PAM_CONTRACTS: dict[type[SealedIntent], SealedOperationContract] = {
    PamRotationEditIntent: _PAM_ROTATION_EDIT_CONTRACT,
    PamRotationScriptAddIntent: _PAM_ROTATION_SCRIPT_ADD_CONTRACT,
    PamRotationScriptUploadIntent: _PAM_ROTATION_SCRIPT_UPLOAD_CONTRACT,
    PamRotationScriptDeleteIntent: _PAM_ROTATION_SCRIPT_DELETE_CONTRACT,
    PamRotationScriptArchiveLinkIntent: _PAM_ROTATION_SCRIPT_ARCHIVE_LINK_CONTRACT,
}

__all__ = [
    "PAM_CONTRACTS",
    "ArchiveLinkReadbackSnapshot",
    "PamRotationEditIntent",
    "PamRotationScriptAddIntent",
    "PamRotationScriptArchiveLinkIntent",
    "PamRotationScriptDeleteIntent",
    "PamRotationScriptUploadIntent",
    "RotationReadbackSnapshot",
    "ScriptUploadReadbackSnapshot",
    "extract_script_entries",
    "extract_script_file_refs",
    "parse_script_file_metadata",
    "require_owned_script_link",
    "require_private_unshared_archive_record",
    "snapshot_archive_record_state",
]
