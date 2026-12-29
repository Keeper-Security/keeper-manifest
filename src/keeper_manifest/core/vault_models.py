"""Typed models for ``keeper-vault.v1`` manifests (PAM parity program PR-V1).

Slice 1 per ``docs/VAULT_L1_DESIGN.md``: ``records[]`` are typed rows; today L1
accepts ``login`` plus lightweight ``file`` placeholders for planner smoke tests.
Graph over ``uid_ref`` / ``folder_ref`` lives in :mod:`keeper_manifest.core.vault_graph`.

Load via :func:`~keeper_manifest.core.manifest.load_declarative_manifest` (or
:func:`load_vault_manifest` after :func:`~keeper_manifest.core.schema.validate_manifest`).
:func:`~keeper_manifest.core.manifest.load_manifest` is **PAM-only** and refuses this family.
CLI + providers ship in ``keeper_manifest/cli`` and ``keeper_manifest.providers`` - see
``docs/VAULT_L1_DESIGN.md`` §8.
"""

from __future__ import annotations

import base64
import hashlib
import os
from collections.abc import Mapping, Sequence
from typing import Any, Literal, TypeAlias

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import SchemaError
from keeper_manifest.core.record_type_aliases import (
    RECORD_TYPE_ALIASES as _VAULT_RECORD_TYPE_ALIASES,
)

VAULT_FAMILY: Literal["keeper-vault.v1"] = "keeper-vault.v1"

PROPERTY_FILE_RECORD_TYPE = "propertyFile"
PROPERTY_FILE_FIELD_TYPE = "keyValuePairs"
PROPERTY_VALUE_REDACTED = "<redacted>"
PROPERTY_VALUE_REDACTED_CHANGED = "<redacted:changed>"
PROPERTY_VALUE_REDACTED_SET = "<redacted:set>"
PROPERTY_VALUE_REDACTION_SENTINELS: frozenset[str] = frozenset(
    {
        PROPERTY_VALUE_REDACTED,
        PROPERTY_VALUE_REDACTED_CHANGED,
        PROPERTY_VALUE_REDACTED_SET,
        "***redacted***",
    }
)

VAULT_L2_TYPED_RECORD_TYPES = frozenset(
    {
        "bankAccount",
        "address",
        "paymentCard",
        "contact",
        "ssnCard",
        "healthInsurance",
        "photo",
        "file",
        "generalNote",
        # native Keeper v3 credential record types
        "sshKeys",
        "databaseCredentials",
        "serverCredentials",
        "softwareLicense",
        "passport",
        "driverLicense",
        "membership",
    }
)
VAULT_SUPPORTED_RECORD_TYPES = frozenset({"login"}) | VAULT_L2_TYPED_RECORD_TYPES

# PAM record types belong in PAM manifests, not vault manifests. Explicitly
# blocked even under the open custom-type policy so operators get a clear error.
_VAULT_PAM_BLOCKED_RECORD_TYPES: frozenset[str] = frozenset(
    {
        "pamUser",
        "pamMachine",
        "pamDatabase",
        "pamDirectory",
        "pamRemoteBrowser",
        "pamCloudResource",
        "pamNetworkConfiguration",
        "pamGitHubConfiguration",
        "pamHashiCorpConfiguration",
    }
)
_VAULT_PAM_CANONICAL_BY_LOWER: dict[str, str] = {
    t.lower(): t for t in _VAULT_PAM_BLOCKED_RECORD_TYPES
}

_VAULT_COMMANDER_RECORD_TYPE_ALIASES = {
    "paymentCard": "bankCard",
    "generalNote": "encryptedNotes",
}
_VAULT_FIELD_TYPE_ALIASES = {
    "file_ref": "fileRef",
    "secret_question": "securityQuestion",  # nosec B105
}
_VAULT_L2_ALLOWED_FIELD_TYPES = {
    "bankAccount": frozenset(
        {"bankAccount", "name", "login", "password", "url", "fileRef", "secret", "text"}
    ),
    "address": frozenset({"address", "fileRef"}),
    "paymentCard": frozenset({"paymentCard", "text", "pinCode", "address", "fileRef"}),
    "contact": frozenset({"name", "text", "email", "phone", "address", "fileRef"}),
    "ssnCard": frozenset({"secret", "name", "fileRef", "text"}),
    "healthInsurance": frozenset(
        {"secret", "name", "login", "password", "url", "fileRef", "securityQuestion", "text"}
    ),
    "photo": frozenset({"fileRef"}),
    "file": frozenset({"fileRef"}),
    "generalNote": frozenset({"multiline", "text", "fileRef"}),
    # Keeper standard templates (legacy migration validate.py _STD_RECORD_TYPE_ID_TO_NAME)
    # sshKeys: SSH key pair with optional host/login/password context
    "sshKeys": frozenset({"keyPair", "host", "login", "password", "text"}),
    # databaseCredentials: database host + auth
    "databaseCredentials": frozenset({"host", "login", "password", "text"}),
    # serverCredentials: server host + auth + url
    "serverCredentials": frozenset({"host", "login", "password", "url", "text"}),
    # softwareLicense: license key + expiration + free-form notes (Keeper stock template)
    "softwareLicense": frozenset({"secret", "text", "multiline", "date"}),
    # passport: identity document fields (Keeper stock includes date, address, phone)
    "passport": frozenset({"name", "text", "secret", "date", "address", "phone"}),
    # driverLicense: identity document fields (Keeper stock includes date, address, phone)
    "driverLicense": frozenset({"name", "text", "secret", "date", "address", "phone"}),
    # membership: membership/loyalty card fields
    "membership": frozenset({"name", "text", "secret"}),
}


def normalize_vault_record_type(record_type: Any) -> str:
    """Return the manifest-facing Keeper vault record type name."""
    raw = str(record_type or "").strip()
    return _VAULT_RECORD_TYPE_ALIASES.get(raw, raw)


def get_allowed_field_types(record_type: str) -> frozenset[str] | None:
    """Return allowed field types for a record type, or None for custom types (open).

    Returns ``None`` when the type is custom/unknown - callers should allow any
    field type rather than raising a validation error.
    """
    return _VAULT_L2_ALLOWED_FIELD_TYPES.get(record_type)


def commander_vault_record_type(record_type: Any) -> str:
    """Return the Commander v3 record-type name for a manifest record type."""
    normalized = normalize_vault_record_type(record_type)
    return _VAULT_COMMANDER_RECORD_TYPE_ALIASES.get(normalized, normalized)


def normalize_vault_field_type(field_type: Any) -> str:
    """Return the canonical Keeper typed-field name used for profile checks."""
    raw = str(field_type or "").strip()
    return _VAULT_FIELD_TYPE_ALIASES.get(raw, raw)


class _VaultModel(BaseModel):
    """Permissive leaf blocks so schema growth does not break reads."""

    model_config = ConfigDict(extra="allow", populate_by_name=True, str_strip_whitespace=True)


class _StrictVaultModel(BaseModel):
    """Strict typed leaf blocks for manifest-owned Keeper field values."""

    model_config = ConfigDict(extra="forbid", populate_by_name=True, str_strip_whitespace=True)


VaultJsonScalar: TypeAlias = str | int | float | bool | None
VaultCustomValue: TypeAlias = (
    VaultJsonScalar
    | list[VaultJsonScalar]
    | dict[str, VaultJsonScalar]
    | list[dict[str, VaultJsonScalar]]
)


class VaultSecurityQuestionValue(_StrictVaultModel):
    question: str
    answer: str | None = None


class VaultNameValue(_StrictVaultModel):
    first: str | None = None
    middle: str | None = None
    last: str | None = None


class VaultAddressValue(_StrictVaultModel):
    street1: str | None = None
    street2: str | None = None
    city: str | None = None
    state: str | None = None
    zip: str | None = None
    country: str | None = None


class VaultPhoneValue(_StrictVaultModel):
    region: str | None = None
    number: str | None = None
    ext: str | None = None
    type: str | None = None


class VaultPaymentCardValue(_StrictVaultModel):
    cardNumber: str | None = None
    cardExpirationDate: str | None = None
    cardSecurityCode: str | None = None


class VaultBankAccountValue(_StrictVaultModel):
    accountType: str | None = None
    routingNumber: str | None = None
    accountNumber: str | None = None
    otherType: str | None = None


class VaultKeyPairValue(_StrictVaultModel):
    publicKey: str | None = None
    privateKey: str | None = None


class VaultHostValue(_StrictVaultModel):
    hostName: str | None = None
    port: int | str | None = None


class VaultFileRefValue(_StrictVaultModel):
    uid_ref: str | None = None
    keeper_uid: str | None = None
    name: str | None = None
    title: str | None = None
    mime_type: str | None = None
    size: int | None = None
    content_sha256: str | None = None


VaultFieldValue: TypeAlias = (
    VaultJsonScalar
    | VaultSecurityQuestionValue
    | VaultNameValue
    | VaultAddressValue
    | VaultPhoneValue
    | VaultPaymentCardValue
    | VaultBankAccountValue
    | VaultKeyPairValue
    | VaultHostValue
    | VaultFileRefValue
)


class VaultTypedField(_StrictVaultModel):
    """Manifest-owned Keeper typed field entry.

    ``fields`` and ``custom`` still store plain dictionaries on ``VaultRecord``
    for backwards compatibility, but both lists validate through this model.
    """

    type: Literal[
        "login",
        "password",
        "url",
        "email",
        "phone",
        "address",
        "secret_question",
        "securityQuestion",
        "multiline",
        "text",
        "secret",
        "pinCode",
        "name",
        "paymentCard",
        "bankAccount",
        "keyPair",
        "host",
        "file_ref",
        "fileRef",
    ]
    value: list[VaultFieldValue] = Field(default_factory=list)
    label: str | None = None
    value_ksm_ref: str | None = None
    value_env_ref: str | None = None
    generate: bool | None = None


class VaultCustomKeyValue(_StrictVaultModel):
    """Free-form custom key/value row accepted in ``records[].custom[]``."""

    key: str
    value: VaultCustomValue


class PropertyPair(BaseModel):
    """One variable entry inside a ``propertyFile`` ``keyValuePairs`` group.

    Whitespace is preserved verbatim so values and notes round-trip faithfully.
    """

    model_config = ConfigDict(extra="forbid", populate_by_name=True, str_strip_whitespace=False)

    key: str
    value: str
    notes: str = ""

    @field_validator("key")
    @classmethod
    def _validate_key(cls, value: str) -> str:
        if not value:
            raise ValueError("property pair key must be a non-empty string")
        return value


class PropertyGroup(BaseModel):
    """One variable group inside a ``propertyFile`` ``keyValuePairs`` field."""

    model_config = ConfigDict(extra="forbid", populate_by_name=True, str_strip_whitespace=False)

    id: str | None = None
    name: str = ""
    pairs: list[PropertyPair] = Field(default_factory=list)

    @field_validator("id")
    @classmethod
    def _validate_id(cls, value: str | None) -> str | None:
        if value is None:
            return None
        if not value or not value.strip() or "#" in value:
            raise ValueError("property group id must be a non-empty string without '#'")
        return value


def _generate_property_group_id(used_ids: set[str]) -> str:
    while True:
        candidate = base64.urlsafe_b64encode(os.urandom(16)).rstrip(b"=").decode("ascii")
        if candidate not in used_ids:
            used_ids.add(candidate)
            return candidate


def _empty_property_group(group_id: str | None = None) -> dict[str, Any]:
    return {"id": group_id, "name": "", "pairs": []}


def normalize_property_groups(
    groups: Sequence[Mapping[str, Any] | PropertyGroup] | None,
) -> list[dict[str, Any]]:
    """Validate and normalize ``property_groups``, retaining at least one group."""
    if not groups:
        return [_empty_property_group()]
    out: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    for index, raw in enumerate(groups):
        group = raw if isinstance(raw, PropertyGroup) else PropertyGroup.model_validate(raw)
        if group.id is not None:
            if group.id in seen_ids:
                raise ValueError(f"property_groups[{index}]: duplicate group id {group.id!r}")
            seen_ids.add(group.id)
        out.append(
            {
                "id": group.id,
                "name": group.name,
                "pairs": [
                    {"key": pair.key, "value": pair.value, "notes": pair.notes}
                    for pair in group.pairs
                ],
            }
        )
    return out


def parse_property_groups_from_value(value: Any) -> list[dict[str, Any]]:
    """Parse Vault 18.7.0 ``keyValuePairs`` field value into normalized group dicts.

    Mirrors Vault/Commander read semantics: malformed entries and repeated ids
    are skipped, and at least one group is always retained.
    """
    if not isinstance(value, list):
        return [_empty_property_group()]
    seen_ids: set[str] = set()
    blocks: list[dict[str, Any]] = []
    for element in value:
        if not isinstance(element, Mapping):
            continue
        block_id = element.get("id")
        raw_pairs = element.get("pairs")
        if (
            not isinstance(block_id, str)
            or not block_id
            or not block_id.strip()
            or "#" in block_id
            or block_id in seen_ids
            or not isinstance(raw_pairs, list)
        ):
            continue
        name = element.get("name")
        pairs: list[dict[str, str]] = []
        for raw_pair in raw_pairs:
            if not isinstance(raw_pair, Mapping) or not isinstance(raw_pair.get("key"), str):
                continue
            p_val = raw_pair.get("value")
            p_notes = raw_pair.get("notes")
            pairs.append(
                {
                    "key": raw_pair["key"],
                    "value": p_val if isinstance(p_val, str) else "",
                    "notes": p_notes if isinstance(p_notes, str) else "",
                }
            )
        seen_ids.add(block_id)
        blocks.append(
            {
                "id": block_id,
                "name": name if isinstance(name, str) else "",
                "pairs": pairs,
            }
        )
    return blocks or [_empty_property_group()]


def parse_property_groups_from_record_item(item: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Extract and merge Vault 18.7.0 ``keyValuePairs`` groups from fields/custom."""
    combined_values: list[Any] = []
    for section_key in ("fields", "custom"):
        section = item.get(section_key)
        if not isinstance(section, list):
            continue
        for field_entry in section:
            if (
                isinstance(field_entry, Mapping)
                and field_entry.get("type") == PROPERTY_FILE_FIELD_TYPE
            ):
                raw_val = field_entry.get("value")
                if isinstance(raw_val, list):
                    combined_values.extend(raw_val)
    return parse_property_groups_from_value(combined_values)


def has_key_value_pairs_field(entries: Any) -> bool:
    """Return True if *entries* contains any ``keyValuePairs`` typed field."""
    if not isinstance(entries, list):
        return False
    return any(
        isinstance(entry, Mapping) and entry.get("type") == PROPERTY_FILE_FIELD_TYPE
        for entry in entries
    )


def strip_key_value_pairs_fields(entries: Any) -> list[Any]:
    """Return a copy of *entries* with any ``keyValuePairs`` typed fields removed."""
    if not isinstance(entries, list):
        return []
    return [
        entry
        for entry in entries
        if not (isinstance(entry, Mapping) and entry.get("type") == PROPERTY_FILE_FIELD_TYPE)
    ]


def reconcile_property_group_ids(
    existing_groups: Sequence[Mapping[str, Any]] | None,
    desired_groups: Sequence[Mapping[str, Any] | PropertyGroup] | None,
    *,
    generate_id: bool = True,
) -> list[dict[str, Any]]:
    """Preserve immutable existing group ``id``s when reconciling desired groups.

    Matching order:
      1. Exact ``id`` match against unconsumed existing groups.
      2. Unique ``name`` fallback (exact match first, then ``casefold()``) for
         desired groups that omit ``id``.
      3. Fresh unique UID for unmatched groups when ``generate_id`` is True.

    Always retains at least one group (reusing the first existing group's ``id``
    when clearing all groups so Desktop mounts keep their anchor ID).
    """
    existing = [
        dict(g)
        for g in (existing_groups or [])
        if isinstance(g, Mapping) and isinstance(g.get("id"), str) and g["id"].strip()
    ]
    if not desired_groups:
        anchor_id = existing[0]["id"] if existing else None
        if anchor_id is None and generate_id:
            anchor_id = _generate_property_group_id(set())
        return [_empty_property_group(anchor_id)]

    normalized = normalize_property_groups(desired_groups)
    existing_by_id = {str(g["id"]): idx for idx, g in enumerate(existing)}
    consumed: set[int] = set()
    assigned_ids: list[str | None] = [None] * len(normalized)
    used_ids: set[str] = {str(g["id"]) for g in existing}

    # Pass 1: exact explicit ID match.
    for idx, group in enumerate(normalized):
        explicit_id = group["id"]
        if explicit_id is None:
            continue
        assigned_ids[idx] = explicit_id
        used_ids.add(explicit_id)
        ex_idx = existing_by_id.get(explicit_id)
        if ex_idx is not None:
            consumed.add(ex_idx)

    # Pass 2: unique name fallback for groups omitting ID.
    for idx, group in enumerate(normalized):
        if assigned_ids[idx] is not None:
            continue
        name = group["name"]
        exact_matches = [
            ex_idx
            for ex_idx, ex in enumerate(existing)
            if ex_idx not in consumed and str(ex.get("name") or "") == name
        ]
        if len(exact_matches) == 1:
            ex_idx = exact_matches[0]
            assigned_ids[idx] = str(existing[ex_idx]["id"])
            consumed.add(ex_idx)
            continue
        if len(exact_matches) > 1:
            continue
        lowered = name.casefold()
        ci_matches = [
            ex_idx
            for ex_idx, ex in enumerate(existing)
            if ex_idx not in consumed and str(ex.get("name") or "").casefold() == lowered
        ]
        if len(ci_matches) == 1:
            ex_idx = ci_matches[0]
            assigned_ids[idx] = str(existing[ex_idx]["id"])
            consumed.add(ex_idx)

    # Pass 3: generate fresh unique IDs for any remaining unmatched groups.
    out: list[dict[str, Any]] = []
    for idx, group in enumerate(normalized):
        gid = assigned_ids[idx]
        if gid is None and generate_id:
            gid = _generate_property_group_id(used_ids)
        out.append({"id": gid, "name": group["name"], "pairs": group["pairs"]})
    return out


def _sha256_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def property_groups_digest_signature(
    groups: Sequence[Mapping[str, Any]] | None,
    *,
    include_ids: bool,
) -> list[tuple[str | None, str, list[tuple[str, str, str]]]]:
    """Build a secret-free digest signature for comparing ``property_groups``."""
    normalized = normalize_property_groups(groups)
    sig: list[tuple[str | None, str, list[tuple[str, str, str]]]] = []
    for group in normalized:
        sig.append(
            (
                group["id"] if include_ids else None,
                group["name"],
                [
                    (pair["key"], _sha256_text(pair["value"]), pair["notes"])
                    for pair in group["pairs"]
                ],
            )
        )
    return sig


def property_groups_equal(
    live_groups: Sequence[Mapping[str, Any]] | None,
    desired_groups: Sequence[Mapping[str, Any]] | None,
) -> bool:
    """Compare live and desired ``property_groups`` via SHA-256 value digests.

    When desired omits a group ``id``, live ``id``s are ignored if names/pairs
    match so plans stay NOOP after apply. When desired specifies an explicit
    ``id``, that ``id`` must match the live group ``id``.
    """
    live_norm = normalize_property_groups(live_groups)
    desired_norm = normalize_property_groups(desired_groups)
    if len(live_norm) != len(desired_norm):
        return False
    for live_g, des_g in zip(live_norm, desired_norm, strict=True):
        if des_g["id"] is not None and live_g["id"] != des_g["id"]:
            return False
        if live_g["name"] != des_g["name"]:
            return False
        if len(live_g["pairs"]) != len(des_g["pairs"]):
            return False
        for lp, dp in zip(live_g["pairs"], des_g["pairs"], strict=True):
            if lp["key"] != dp["key"] or lp["notes"] != dp["notes"]:
                return False
            if _sha256_text(lp["value"]) != _sha256_text(dp["value"]):
                return False
    return True


def redact_property_groups(
    groups: Sequence[Mapping[str, Any]] | None,
    *,
    compare_to: Sequence[Mapping[str, Any]] | None = None,
    is_create: bool = False,
) -> list[dict[str, Any]]:
    """Return a deep copy of *groups* with every ``pair.value`` redacted.

    Uses SHA-256 digest comparison when *compare_to* is provided so diffs show
    ``<redacted:changed>`` for modified values without ever exposing plaintext.
    """
    normalized = normalize_property_groups(groups)
    base_digests: list[tuple[str | None, str, dict[str, list[str]]]] = []
    if compare_to is not None:
        for base_g in normalize_property_groups(compare_to):
            by_key: dict[str, list[str]] = {}
            for pair in base_g["pairs"]:
                by_key.setdefault(pair["key"], []).append(_sha256_text(pair["value"]))
            base_digests.append((base_g["id"], base_g["name"], by_key))

    consumed_base: set[int] = set()
    out: list[dict[str, Any]] = []
    for idx, group in enumerate(normalized):
        matched_base: dict[str, list[str]] | None = None
        if compare_to is not None:
            base_idx: int | None = None
            if group["id"] is not None:
                base_idx = next(
                    (
                        i
                        for i, (bid, _, _) in enumerate(base_digests)
                        if i not in consumed_base and bid == group["id"]
                    ),
                    None,
                )
            if base_idx is None:
                name_hits = [
                    i
                    for i, (_, bname, _) in enumerate(base_digests)
                    if i not in consumed_base and bname == group["name"]
                ]
                if len(name_hits) == 1:
                    base_idx = name_hits[0]
            if base_idx is None and idx < len(base_digests) and idx not in consumed_base:
                base_idx = idx
            if base_idx is not None:
                consumed_base.add(base_idx)
                matched_base = {k: list(v) for k, v in base_digests[base_idx][2].items()}

        redacted_pairs: list[dict[str, str]] = []
        for pair in group["pairs"]:
            if is_create:
                marker = PROPERTY_VALUE_REDACTED_SET
            elif compare_to is not None:
                digest = _sha256_text(pair["value"])
                candidates = matched_base.get(pair["key"]) if matched_base is not None else None
                if candidates and digest in candidates:
                    candidates.remove(digest)
                    marker = PROPERTY_VALUE_REDACTED
                else:
                    marker = PROPERTY_VALUE_REDACTED_CHANGED
            else:
                marker = PROPERTY_VALUE_REDACTED
            redacted_pairs.append({"key": pair["key"], "value": marker, "notes": pair["notes"]})
        out.append({"id": group["id"], "name": group["name"], "pairs": redacted_pairs})
    return out


def property_groups_contain_redacted_sentinel(
    groups: Sequence[Mapping[str, Any]] | None,
) -> bool:
    """Return True if any ``pair.value`` is a redaction sentinel."""
    if not isinstance(groups, Sequence) or isinstance(groups, (str, bytes)):
        return False
    for group in groups:
        if not isinstance(group, Mapping):
            continue
        for pair in group.get("pairs") or []:
            if (
                isinstance(pair, Mapping)
                and pair.get("value") in PROPERTY_VALUE_REDACTION_SENTINELS
            ):
                return True
    return False


def collect_property_group_secrets(groups: Sequence[Mapping[str, Any]] | None) -> set[str]:
    """Return all non-empty ``pair.value`` strings for error/log redaction."""
    secrets: set[str] = set()
    if not isinstance(groups, Sequence) or isinstance(groups, (str, bytes)):
        return secrets
    for group in groups:
        if not isinstance(group, Mapping):
            continue
        for pair in group.get("pairs") or []:
            if not isinstance(pair, Mapping):
                continue
            val = pair.get("value")
            if isinstance(val, str) and val and val not in PROPERTY_VALUE_REDACTION_SENTINELS:
                secrets.add(val)
    return secrets


def resolve_property_groups_secret_refs(
    groups: Sequence[Mapping[str, Any] | PropertyGroup] | None,
    *,
    resolver: Any | None = None,
) -> tuple[list[dict[str, Any]], set[str]]:
    """Resolve ``env:`` and ``ksm:`` references inside ``pair.value`` entries.

    Plain literal values pass through unchanged. Redaction sentinels are
    rejected so plans can never accidentally overwrite Vault secrets.
    """
    from keeper_manifest.core.credential_refs import (  # noqa: PLC0415
        CredentialResolver,
        EnvRef,
        KsmRef,
    )
    from keeper_manifest.core.errors import CapabilityError  # noqa: PLC0415

    normalized = normalize_property_groups(groups)
    if property_groups_contain_redacted_sentinel(normalized):
        raise CapabilityError(
            reason="refusing to write redacted sentinel into propertyFile keyValuePairs",
            next_action="hydrate property_groups from the manifest source before applying",
        )
    active_resolver = resolver
    resolved_secrets: set[str] = set()
    out: list[dict[str, Any]] = []
    for group in normalized:
        resolved_pairs: list[dict[str, str]] = []
        for pair in group["pairs"]:
            raw_val = pair["value"]
            lowered = raw_val.lower()
            if lowered.startswith("env:"):
                var_name = raw_val[4:].strip()
                if not var_name:
                    raise CapabilityError(
                        reason=(
                            f"propertyFile key {pair['key']!r} has empty env: secret reference"
                        ),
                        next_action="supply env:<VAR_NAME> with a non-empty variable name",
                    )
                if active_resolver is None:
                    active_resolver = CredentialResolver()
                resolved_val = str(active_resolver.resolve(EnvRef(var_name=var_name)))
                if resolved_val in PROPERTY_VALUE_REDACTION_SENTINELS:
                    raise CapabilityError(
                        reason="refusing to write redacted sentinel into propertyFile keyValuePairs",
                        next_action="supply a real secret value for env: reference before applying",
                    )
                if resolved_val:
                    resolved_secrets.add(resolved_val)
            elif lowered.startswith("ksm:"):
                spec = raw_val[4:].strip()
                parts = spec.split(":", 2)
                uid = parts[0].strip() if parts else ""
                if not uid:
                    raise CapabilityError(
                        reason=(
                            f"propertyFile key {pair['key']!r} has empty ksm: secret reference"
                        ),
                        next_action="supply ksm:<record_uid>[:<field_type>[:<label>]]",
                    )
                field_type = parts[1].strip() if len(parts) > 1 and parts[1].strip() else "password"
                label = parts[2].strip() if len(parts) > 2 and parts[2].strip() else None
                if active_resolver is None:
                    active_resolver = CredentialResolver()
                resolved_val = str(
                    active_resolver.resolve(KsmRef(uid=uid, field_type=field_type, label=label))
                )
                if resolved_val in PROPERTY_VALUE_REDACTION_SENTINELS:
                    raise CapabilityError(
                        reason="refusing to write redacted sentinel into propertyFile keyValuePairs",
                        next_action="supply a real secret value for ksm: reference before applying",
                    )
                if resolved_val:
                    resolved_secrets.add(resolved_val)
            else:
                resolved_val = raw_val
                if resolved_val:
                    resolved_secrets.add(resolved_val)
            resolved_pairs.append(
                {"key": pair["key"], "value": resolved_val, "notes": pair["notes"]}
            )
        out.append({"id": group["id"], "name": group["name"], "pairs": resolved_pairs})
    return out, resolved_secrets


def _validate_typed_fields(fields: list[dict[str, Any]], *, allow_custom_kv: bool) -> None:
    for field in fields:
        try:
            VaultTypedField.model_validate(field)
            continue
        except ValidationError:
            if not allow_custom_kv:
                raise
        VaultCustomKeyValue.model_validate(field)


class VaultRecord(_VaultModel):
    """One ``records[]`` entry (see ``keeper-vault.v1`` schema ``$defs.record``)."""

    uid_ref: str
    type: str
    title: str
    folder_ref: str | None = None
    notes: str | None = None
    labels: bool | None = None
    fields: list[dict[str, Any]] = Field(default_factory=list)
    custom: list[dict[str, Any]] = Field(default_factory=list)
    property_groups: list[PropertyGroup] | None = None
    keeper_uid: str | None = None

    @field_validator("type", mode="before")
    @classmethod
    def _normalize_type(cls, record_type: Any) -> str:
        return normalize_vault_record_type(record_type)

    @field_validator("fields")
    @classmethod
    def _validate_fields(cls, fields: list[dict[str, Any]]) -> list[dict[str, Any]]:
        _validate_typed_fields(fields, allow_custom_kv=False)
        return fields

    @field_validator("custom")
    @classmethod
    def _validate_custom(cls, custom: list[dict[str, Any]]) -> list[dict[str, Any]]:
        _validate_typed_fields(custom, allow_custom_kv=True)
        return custom

    @model_validator(mode="after")
    def _validate_property_groups(self) -> VaultRecord:
        if self.property_groups is None:
            return self
        if self.type != PROPERTY_FILE_RECORD_TYPE:
            raise ValueError(
                f"property_groups is only valid when type is {PROPERTY_FILE_RECORD_TYPE!r}, "
                f"got {self.type!r}"
            )
        if not self.property_groups:
            self.property_groups = [PropertyGroup(id=None, name="", pairs=[])]
            return self
        seen_ids: set[str] = set()
        for index, group in enumerate(self.property_groups):
            if group.id is not None:
                if group.id in seen_ids:
                    raise ValueError(f"property_groups[{index}]: duplicate group id {group.id!r}")
                seen_ids.add(group.id)
        return self

    @model_validator(mode="after")
    def _validate_l2_field_profile(self) -> VaultRecord:
        allowed = _VAULT_L2_ALLOWED_FIELD_TYPES.get(self.type)
        if allowed is None or not self.fields:
            return self
        field_types = [
            normalize_vault_field_type(field.get("type"))
            for field in self.fields
            if isinstance(field, dict)
        ]
        bad = sorted({field_type for field_type in field_types if field_type not in allowed})
        if bad:
            allowed_text = ", ".join(sorted(allowed))
            raise ValueError(
                f"keeper-vault L2 record type {self.type!r} does not allow "
                f"fields[] type(s): {bad}; allowed fields: {allowed_text}"
            )
        return self


class VaultSharedFolder(_VaultModel):
    """Offline model for a future Commander shared-folder write surface."""

    title: str
    uid_ref: str
    manager: str
    members: list[dict[str, Any]] = Field(default_factory=list)
    permissions: dict[str, bool] = Field(
        default_factory=lambda: {"manage_records": False, "manage_users": False}
    )

    @field_validator("members")
    @classmethod
    def _validate_members(cls, members: list[dict[str, Any]]) -> list[dict[str, Any]]:
        allowed_roles = {"read", "edit", "manage"}
        out: list[dict[str, Any]] = []
        for member in members:
            if not isinstance(member, dict):
                raise ValueError("shared-folder member must be an object")
            email = member.get("email")
            role = member.get("role")
            if not isinstance(email, str) or not email:
                raise ValueError("shared-folder member requires email")
            if role not in allowed_roles:
                raise ValueError("shared-folder member role must be read, edit, or manage")
            out.append({"email": email, "role": role})
        return out

    @field_validator("permissions")
    @classmethod
    def _validate_permissions(cls, permissions: dict[str, bool]) -> dict[str, bool]:
        required = {"manage_records", "manage_users"}
        missing = required - set(permissions)
        if missing:
            raise ValueError("shared-folder permissions require manage_records and manage_users")
        out: dict[str, bool] = {}
        for key, value in permissions.items():
            if key not in required:
                raise ValueError(
                    "shared-folder permissions only support manage_records and manage_users"
                )
            if not isinstance(value, bool):
                raise ValueError("shared-folder permission flags must be booleans")
            out[key] = value
        return out


class VaultManifestV1(_VaultModel):
    """Top-level ``keeper-vault.v1`` manifest (slice 1).

    JSON key remains ``schema`` (alias). Python attribute is ``vault_schema`` so
    we do not shadow :meth:`pydantic.BaseModel.schema`.
    """

    vault_schema: Literal["keeper-vault.v1"] = Field(default=VAULT_FAMILY, alias="schema")
    records: list[VaultRecord] = Field(default_factory=list)
    shared_folders: list[VaultSharedFolder] = Field(default_factory=list)
    record_types: list[dict[str, Any]] = Field(default_factory=list)
    attachments: list[dict[str, Any]] = Field(default_factory=list)
    keeper_fill: dict[str, Any] | None = None

    @model_validator(mode="after")
    def _l1_login_slice(self) -> VaultManifestV1:
        """``docs/VAULT_L1_DESIGN.md`` §1 plus L2 typed-record allow-list.

        Known PAM types are explicitly rejected (use PAM manifests instead).
        Custom/admin-defined types (not in ``VAULT_SUPPORTED_RECORD_TYPES`` and
        not a PAM type) pass through with an open field profile.
        """
        from keeper_manifest.core.errors import SchemaError  # noqa: PLC0415

        for record in self.records:
            if record.type.strip().lower() in _VAULT_PAM_CANONICAL_BY_LOWER:
                raise SchemaError(
                    f"record type '{record.type}' is a PAM type and cannot appear "
                    "in a keeper-vault.v1 manifest - use a PAM manifest instead",
                )
        return self

    def iter_uid_refs(self) -> list[tuple[str, str]]:
        """Return ``(uid_ref, record_type)`` for each record (graph prelude)."""
        return [(r.uid_ref, r.type) for r in self.records]


def _shared_folder_diff_payload(folder: VaultSharedFolder) -> dict[str, Any]:
    payload = folder.model_dump(mode="python")
    payload["members"] = sorted(
        payload["members"],
        key=lambda member: str(member.get("email") or "").casefold(),
    )
    return payload


def diff_shared_folder(before: VaultSharedFolder, after: VaultSharedFolder) -> Change:
    """Diff two shared-folder models as one offline planner row."""
    before_payload = _shared_folder_diff_payload(before)
    after_payload = _shared_folder_diff_payload(after)
    diff_fields = [
        key
        for key in ("title", "manager", "members", "permissions")
        if before_payload.get(key) != after_payload.get(key)
    ]
    if not diff_fields:
        return Change(
            kind=ChangeKind.NOOP,
            uid_ref=after.uid_ref,
            resource_type="shared_folder",
            title=after.title,
        )
    return Change(
        kind=ChangeKind.UPDATE,
        uid_ref=after.uid_ref,
        resource_type="shared_folder",
        title=after.title,
        before={key: before_payload.get(key) for key in diff_fields},
        after={key: after_payload.get(key) for key in diff_fields},
    )


SharedFolder = VaultSharedFolder


def diff_shared_folders(before: VaultSharedFolder, after: VaultSharedFolder) -> list[Change]:
    """List-shaped wrapper for callers expecting planner rows."""
    return [diff_shared_folder(before, after)]


def load_vault_manifest(document: dict[str, Any]) -> VaultManifestV1:
    """Validate with JSON Schema + semantic rules, then parse as :class:`VaultManifestV1`.

    Raises :class:`SchemaError` if the document is not ``keeper-vault.v1`` or
    fails validation / L1 slice rules.
    """
    from keeper_manifest.core.schema import PAM_FAMILY, validate_manifest

    family = validate_manifest(document)
    if family == PAM_FAMILY:
        raise SchemaError(
            reason="document is a pam-environment manifest, not keeper-vault.v1",
            next_action="use load_manifest() for PAM or fix top-level schema:",
        )
    if family != VAULT_FAMILY:
        raise SchemaError(
            reason=f"expected {VAULT_FAMILY!r}, got {family!r}",
            next_action="set schema: keeper-vault.v1 on the manifest",
        )
    try:
        return VaultManifestV1.model_validate(document)
    except ValueError as exc:
        raise SchemaError(
            reason=str(exc),
            next_action="fix records to match L1 rules in docs/VAULT_L1_DESIGN.md",
        ) from exc
