"""Change classification and strategy dispatch helpers for declarative resources."""

from __future__ import annotations

import sys
from collections.abc import Mapping, Sequence
from typing import Any

from keeper_manifest.core.diff import Change, ChangeKind, DiffStrategy
from keeper_manifest.core.errors import CollisionError, OwnershipError
from keeper_manifest.core.interfaces import LiveRecord, TrashObservation
from keeper_manifest.core.metadata import (
    MANAGER_NAME as _DEFAULT_MANAGER_NAME,
)
from keeper_manifest.core.metadata import (
    MARKER_VERSION,
    is_accepted_manager,
)

from ._diff_fields import (
    _field_diff,
    _field_diff_pam_configuration,
    _field_diff_pam_remote_browser,
    _field_diff_pam_settings_resource,
    _field_diff_pam_user,
    _field_diff_vault_login,
    _normalize_vault_login_custom_before_after,
)

ConflictError = CollisionError


def _get_manager_name() -> str:
    diff_mod = sys.modules.get("keeper_manifest.core.diff")
    if diff_mod is not None and hasattr(diff_mod, "MANAGER_NAME"):
        return str(getattr(diff_mod, "MANAGER_NAME"))
    return _DEFAULT_MANAGER_NAME


_MANAGED_TYPES = (
    "gateway",
    "pam_configuration",
    "pamMachine",
    "pamDatabase",
    "pamDirectory",
    "pamRemoteBrowser",
    "pamUser",
    "login",
)


def _index_live(
    live_records: list[LiveRecord],
) -> tuple[dict[str, LiveRecord], dict[tuple[str, str], list[LiveRecord]]]:
    """Return two lookup dicts over live records: by marker uid_ref, by (type, title)."""
    by_uid_ref: dict[str, LiveRecord] = {}
    by_title: dict[tuple[str, str], list[LiveRecord]] = {}
    for live in live_records:
        marker_uid_ref = (live.marker or {}).get("uid_ref") if live.marker else None
        if marker_uid_ref:
            by_uid_ref[marker_uid_ref] = live
        by_title.setdefault((live.resource_type, live.title), []).append(live)
    return by_uid_ref, by_title


def _trashed_row_uid(row: Mapping[str, Any]) -> str:
    return str(
        row.get("keeper_uid")
        or row.get("record_uid")
        or row.get("Record UID")
        or row.get("uid")
        or ""
    ).strip()


def _trashed_row_title(row: Mapping[str, Any]) -> str:
    return str(row.get("title") or row.get("Name") or row.get("name") or "")


def _trashed_row_type(row: Mapping[str, Any]) -> str:
    return str(row.get("record_type") or row.get("Record Type") or row.get("type") or "").strip()


def _index_trashed_by_uid_ref(
    trashed_records: Sequence[Mapping[str, Any]] | None,
) -> dict[str, dict[str, Any]]:
    """Index trashed records carrying a ``uid_ref`` marker for Trash-conflict checks."""
    out: dict[str, dict[str, Any]] = {}
    if not trashed_records:
        return out
    for row in trashed_records:
        if not isinstance(row, Mapping):
            continue
        marker_raw = row.get("marker")
        marker = dict(marker_raw) if isinstance(marker_raw, Mapping) else {}
        uid_ref = str(marker.get("uid_ref") or row.get("uid_ref") or "").strip()
        keeper_uid = _trashed_row_uid(row)
        if uid_ref and keeper_uid:
            out.setdefault(uid_ref, {"keeper_uid": keeper_uid, "marker": marker})
    return out


def _index_trashed_lookup(
    trashed_records: Sequence[Mapping[str, Any]] | None,
) -> tuple[
    dict[str, dict[str, Any]], dict[str, dict[str, Any]], dict[tuple[str, str], dict[str, Any]]
]:
    """Index trashed records by marker ``uid_ref``, ``keeper_uid``, and unchecked ``(type, title)``."""
    from keeper_manifest.core.vault_models import normalize_vault_record_type

    by_uid_ref = _index_trashed_by_uid_ref(trashed_records)
    by_uid: dict[str, dict[str, Any]] = {}
    by_type_title: dict[tuple[str, str], dict[str, Any]] = {}
    if not trashed_records:
        return by_uid_ref, by_uid, by_type_title
    for row in trashed_records:
        if not isinstance(row, Mapping):
            continue
        keeper_uid = _trashed_row_uid(row)
        if not keeper_uid:
            continue
        marker_raw = row.get("marker")
        marker = dict(marker_raw) if isinstance(marker_raw, Mapping) else {}
        by_uid.setdefault(keeper_uid, {"keeper_uid": keeper_uid, "marker": marker})
        if marker or row.get("marker_checked"):
            continue
        title = _trashed_row_title(row)
        raw_type = _trashed_row_type(row)
        if title:
            norm_type = normalize_vault_record_type(raw_type) if raw_type else ""
            by_type_title.setdefault(
                (norm_type, title),
                {"keeper_uid": keeper_uid, "marker": marker},
            )
    return by_uid_ref, by_uid, by_type_title


def _match_trashed_record(
    *,
    uid_ref: str,
    resource_type: str,
    title: str,
    payload: Mapping[str, Any],
    trashed_by_uid_ref: Mapping[str, dict[str, Any]],
    trashed_by_uid: Mapping[str, dict[str, Any]],
    trashed_by_type_title: Mapping[tuple[str, str], dict[str, Any]],
) -> dict[str, Any] | None:
    if uid_ref and uid_ref in trashed_by_uid_ref:
        return trashed_by_uid_ref[uid_ref]
    explicit_uid = str(payload.get("keeper_uid") or "").strip()
    if explicit_uid and explicit_uid in trashed_by_uid:
        return trashed_by_uid[explicit_uid]
    if title:
        from keeper_manifest.core.vault_models import normalize_vault_record_type

        norm_type = normalize_vault_record_type(resource_type)
        hit = trashed_by_type_title.get((norm_type, title))
        if hit is not None:
            return hit
        return trashed_by_type_title.get(("", title))
    return None


def _classify_desired_records(
    desired: list[tuple[str, str, str, dict[str, Any]]],
    live_records: list[LiveRecord],
    *,
    manifest_name: str,
    adopt: bool,
    vault_login_diff: bool = False,
    pre_marker_uid_refs: frozenset[str] | set[str] | None = None,
    trashed_records: Sequence[Mapping[str, Any]] | None = None,
    trash_observation: TrashObservation | None = None,
) -> tuple[list[Change], set[str]]:
    """Match the whole desired set before classifying, with one live UID per row.

    Title fallback may rename an old handle, but cannot claim a record whose
    handle is still declared elsewhere in this manifest. Ambiguous candidates
    and competing claims remain protected from orphan deletion.
    """
    by_uid_ref, by_title = _index_live(live_records)
    desired_refs = {row[0] for row in desired}
    matches: list[LiveRecord | None] = []
    conflicts: dict[int, str] = {}
    protected: set[str] = set()
    claims: dict[str, list[int]] = {}
    for index, (uid_ref, resource_type, title, payload) in enumerate(desired):
        live = by_uid_ref.get(uid_ref)
        if live is None:
            candidates = [
                candidate
                for candidate in by_title.get((resource_type, title), [])
                if not (
                    (candidate_ref := (candidate.marker or {}).get("uid_ref"))
                    and candidate_ref != uid_ref
                    and candidate_ref in desired_refs
                )
            ]
            if len(candidates) > 1 and payload.get("keeper_uid"):
                # Two live records share this title; the manifest names one exactly.
                exact = [c for c in candidates if c.keeper_uid == payload["keeper_uid"]]
                candidates = exact or candidates
            if len(candidates) > 1:
                uids = sorted(candidate.keeper_uid for candidate in candidates)
                conflicts[index] = f"ambiguous title match for '{title}': {', '.join(uids)}"
                protected.update(uids)
            elif candidates:
                live = candidates[0]
        matches.append(live)
        if live is not None:
            claims.setdefault(live.keeper_uid, []).append(index)

    for keeper_uid, indices in claims.items():
        if len(indices) > 1:
            refs = sorted(desired[index][0] for index in indices)
            reason = (
                f"live record {keeper_uid} matches multiple desired uid_refs: {', '.join(refs)}"
            )
            for index in indices:
                conflicts[index] = reason
            protected.add(keeper_uid)

    uid_ref_to_keeper_uid = {
        ref: rec.keeper_uid for ref, rec in by_uid_ref.items() if ref and rec.keeper_uid
    }
    effective_trashed: Sequence[Mapping[str, Any]] | None = trashed_records
    trash_unavailable_reason: str | None = None
    if trash_observation is not None:
        if trash_observation.verified:
            effective_trashed = trash_observation.records
        else:
            effective_trashed = None
            trash_unavailable_reason = (
                str(trash_observation.error or "").strip() or "Trash discovery unavailable"
            )
    trashed_by_uid_ref, trashed_by_uid, trashed_by_type_title = _index_trashed_lookup(
        effective_trashed
    )
    changes: list[Change] = []
    for index, (uid_ref, resource_type, title, payload) in enumerate(desired):
        live = matches[index]
        trashed_hit = (
            _match_trashed_record(
                uid_ref=uid_ref,
                resource_type=resource_type,
                title=title,
                payload=payload,
                trashed_by_uid_ref=trashed_by_uid_ref,
                trashed_by_uid=trashed_by_uid,
                trashed_by_type_title=trashed_by_type_title,
            )
            if live is None and index not in conflicts
            else None
        )
        if index in conflicts:
            change = Change(
                kind=ChangeKind.CONFLICT,
                uid_ref=uid_ref or None,
                resource_type=resource_type,
                title=title,
                keeper_uid=live.keeper_uid if live is not None else None,
                reason=conflicts[index],
            )
        elif trashed_hit is not None:
            trashed_uid = trashed_hit["keeper_uid"]
            change = Change(
                kind=ChangeKind.CONFLICT,
                uid_ref=uid_ref or None,
                resource_type=resource_type,
                title=title,
                keeper_uid=trashed_uid,
                reason=(
                    f"managed record '{uid_ref}' ({trashed_uid}) is in Keeper Trash; "
                    f"run `keeper trash restore {trashed_uid}` to restore it, or restore and "
                    "permanently delete it (note: `keeper trash purge` empties the entire Trash "
                    "bin) before recreating"
                ),
            )
        else:
            change = _classify_desired(
                uid_ref=uid_ref,
                resource_type=resource_type,
                title=title,
                payload=payload,
                live=live,
                by_title=by_title,
                adopt=adopt,
                vault_login_diff=vault_login_diff,
                manifest_name=manifest_name,
                pre_marker_uid_refs=pre_marker_uid_refs,
                uid_ref_to_keeper_uid=uid_ref_to_keeper_uid,
            )
            if change.kind is ChangeKind.CREATE and trash_unavailable_reason is not None:
                from keeper_manifest.core.redact import redact

                safe_reason = str(redact(trash_unavailable_reason))
                change = Change(
                    kind=ChangeKind.CONFLICT,
                    uid_ref=change.uid_ref,
                    resource_type=change.resource_type,
                    title=change.title,
                    reason=(
                        "cannot verify record is absent from Keeper Trash; "
                        f"refusing to CREATE without verified Trash observation ({safe_reason})"
                    ),
                )
        changes.append(change)
        if live is not None:
            protected.add(live.keeper_uid)
    return changes, protected


def _redact_property_file_payload(
    payload: dict[str, Any],
    *,
    compare_to: dict[str, Any] | None = None,
    is_create: bool = False,
) -> dict[str, Any]:
    """Return a copy of *payload* with ``property_groups`` and ``keyValuePairs`` redacted."""
    from keeper_manifest.core.vault_models import (
        has_key_value_pairs_field,
        parse_property_groups_from_record_item,
        redact_property_groups,
        strip_key_value_pairs_fields,
    )

    out = dict(payload)
    has_pg = "property_groups" in out and out["property_groups"] is not None
    has_kv_fields = has_key_value_pairs_field(out.get("fields"))
    has_kv_custom = has_key_value_pairs_field(out.get("custom"))
    if has_pg or has_kv_fields or has_kv_custom:
        source_groups = (
            out["property_groups"] if has_pg else parse_property_groups_from_record_item(out)
        )
        base_groups = None
        if compare_to is not None:
            base_has_pg = (
                "property_groups" in compare_to and compare_to["property_groups"] is not None
            )
            if base_has_pg:
                base_groups = compare_to["property_groups"]
            elif has_key_value_pairs_field(compare_to.get("fields")) or has_key_value_pairs_field(
                compare_to.get("custom")
            ):
                base_groups = parse_property_groups_from_record_item(compare_to)
        out["property_groups"] = redact_property_groups(
            source_groups,
            compare_to=base_groups,
            is_create=is_create,
        )
    if has_kv_fields:
        out["fields"] = strip_key_value_pairs_fields(out.get("fields"))
    if has_kv_custom:
        out["custom"] = strip_key_value_pairs_fields(out.get("custom"))
    return out


def _is_property_file_payload(resource_type: str, *payloads: Mapping[str, Any]) -> bool:
    if resource_type == "propertyFile":
        return True
    from keeper_manifest.core.vault_models import has_key_value_pairs_field

    return any(
        "property_groups" in p
        or has_key_value_pairs_field(p.get("fields"))
        or has_key_value_pairs_field(p.get("custom"))
        for p in payloads
    )


def _classify_create_change(
    *,
    uid_ref: str,
    resource_type: str,
    title: str,
    payload: dict[str, Any],
) -> Change:
    after = (
        _redact_property_file_payload(payload, is_create=True)
        if _is_property_file_payload(resource_type, payload)
        else payload
    )
    return Change(
        kind=ChangeKind.CREATE,
        uid_ref=uid_ref or None,
        resource_type=resource_type,
        title=title,
        after=after,
    )


def _classify_foreign_marker_conflict(
    *,
    uid_ref: str,
    resource_type: str,
    title: str,
    live: LiveRecord,
    marker: Mapping[str, Any],
) -> Change | None:
    manager = marker.get("manager")
    if marker and not is_accepted_manager(manager, expected=_get_manager_name()):
        return Change(
            kind=ChangeKind.CONFLICT,
            uid_ref=uid_ref or None,
            resource_type=resource_type,
            title=title,
            keeper_uid=live.keeper_uid,
            reason=(
                f"record managed by '{manager}', refusing to touch"
                if manager
                else "record carries a malformed ownership marker missing manager; refusing to touch"
            ),
        )
    return None


def _raise_unsupported_marker_version(
    *,
    marker: Mapping[str, Any],
    uid_ref: str,
    resource_type: str,
    live: LiveRecord,
) -> None:
    if marker and marker.get("version") not in (None, MARKER_VERSION):
        raise OwnershipError(
            reason=f"marker version {marker.get('version')} not supported by core v{MARKER_VERSION}",
            uid_ref=uid_ref,
            resource_type=resource_type,
            live_identifier=live.keeper_uid,
            next_action="upgrade the declarative core or rewrite the marker",
        )


def _extract_row_revision(row: Mapping[str, Any]) -> int | str | None:
    """Return a valid provider revision from a raw live row mapping, or ``None``."""
    rev = row.get("revision")
    if isinstance(rev, str) and rev.strip():
        return rev
    if isinstance(rev, int) and not isinstance(rev, bool):
        return rev
    return None


def _classify_adoption_or_title_conflict(
    *,
    uid_ref: str,
    resource_type: str,
    title: str,
    payload: dict[str, Any],
    live: LiveRecord,
    by_title: dict[tuple[str, str], list[LiveRecord]],
    adopt: bool,
    marker: Mapping[str, Any],
    pre_marker_uid_refs: frozenset[str] | set[str] | None = None,
) -> Change | None:
    if not marker and any(
        candidate is live for candidate in by_title.get((resource_type, title), [])
    ):
        if pre_marker_uid_refs and uid_ref and uid_ref in pre_marker_uid_refs:
            before_val = (
                _redact_property_file_payload(live.payload)
                if _is_property_file_payload(resource_type, live.payload, payload)
                else live.payload
            )
            after_val = (
                _redact_property_file_payload(payload, compare_to=live.payload)
                if _is_property_file_payload(resource_type, live.payload, payload)
                else payload
            )
            return Change(
                kind=ChangeKind.UPDATE,
                uid_ref=uid_ref,
                resource_type=resource_type,
                title=title,
                keeper_uid=live.keeper_uid,
                before=before_val,
                after=after_val,
                reason="retry: attach missing ownership marker from incomplete apply",
                revision=live.revision,
            )
        if not adopt:
            return Change(
                kind=ChangeKind.CONFLICT,
                uid_ref=uid_ref or None,
                resource_type=resource_type,
                title=title,
                keeper_uid=live.keeper_uid,
                reason="unmanaged record with matching title; pass --adopt or use an import workflow to claim it",
            )
        before_val = (
            _redact_property_file_payload(live.payload)
            if _is_property_file_payload(resource_type, live.payload, payload)
            else live.payload
        )
        after_val = (
            _redact_property_file_payload(payload, compare_to=live.payload)
            if _is_property_file_payload(resource_type, live.payload, payload)
            else payload
        )
        return Change(
            kind=ChangeKind.UPDATE,
            uid_ref=uid_ref or None,
            resource_type=resource_type,
            title=title,
            keeper_uid=live.keeper_uid,
            before=before_val,
            after=after_val,
            reason="adoption: write ownership marker",
            revision=live.revision,
        )
    return None


class LoginDiffStrategy:
    def __init__(self, vault_login_diff: bool = False) -> None:
        self.vault_login_diff = vault_login_diff

    def compute_fields(
        self, live: dict[str, Any], desired: dict[str, Any], **kwargs: Any
    ) -> list[str]:
        if self.vault_login_diff:
            return _field_diff_vault_login(live, desired)
        return _field_diff(live, desired)


class PamRemoteBrowserDiffStrategy:
    def compute_fields(
        self, live: dict[str, Any], desired: dict[str, Any], **kwargs: Any
    ) -> list[str]:
        return _field_diff_pam_remote_browser(
            live,
            desired,
            uid_ref_to_keeper_uid=kwargs.get("uid_ref_to_keeper_uid"),
        )


class PamSettingsResourceDiffStrategy:
    def compute_fields(
        self, live: dict[str, Any], desired: dict[str, Any], **kwargs: Any
    ) -> list[str]:
        return _field_diff_pam_settings_resource(
            live,
            desired,
            uid_ref_to_keeper_uid=kwargs.get("uid_ref_to_keeper_uid"),
        )


class PamUserDiffStrategy:
    def compute_fields(
        self, live: dict[str, Any], desired: dict[str, Any], **kwargs: Any
    ) -> list[str]:
        return _field_diff_pam_user(
            live, desired, marker=kwargs.get("marker"), uid_ref=kwargs.get("uid_ref", "")
        )


class PamConfigurationDiffStrategy:
    def compute_fields(
        self, live: dict[str, Any], desired: dict[str, Any], **kwargs: Any
    ) -> list[str]:
        return _field_diff_pam_configuration(live, desired)


class PropertyFileDiffStrategy:
    def compute_fields(
        self, live: dict[str, Any], desired: dict[str, Any], **kwargs: Any
    ) -> list[str]:
        from keeper_manifest.core.vault_models import (
            has_key_value_pairs_field,
            parse_property_groups_from_record_item,
            property_groups_equal,
            strip_key_value_pairs_fields,
        )

        live_cmp = dict(live)
        desired_cmp = dict(desired)
        live_groups = live_cmp.pop("property_groups", None)
        desired_groups = desired_cmp.pop("property_groups", None)
        if live_groups is None and (
            has_key_value_pairs_field(live_cmp.get("fields"))
            or has_key_value_pairs_field(live_cmp.get("custom"))
        ):
            live_groups = parse_property_groups_from_record_item(live_cmp)
        if has_key_value_pairs_field(live_cmp.get("fields")):
            live_cmp["fields"] = strip_key_value_pairs_fields(live_cmp.get("fields"))
        if has_key_value_pairs_field(live_cmp.get("custom")):
            live_cmp["custom"] = strip_key_value_pairs_fields(live_cmp.get("custom"))
        if has_key_value_pairs_field(desired_cmp.get("fields")):
            desired_cmp["fields"] = strip_key_value_pairs_fields(desired_cmp.get("fields"))
        if has_key_value_pairs_field(desired_cmp.get("custom")):
            desired_cmp["custom"] = strip_key_value_pairs_fields(desired_cmp.get("custom"))

        changed = _field_diff_vault_login(live_cmp, desired_cmp)
        if desired_groups is not None and not property_groups_equal(live_groups, desired_groups):
            changed.append("property_groups")
        return sorted(set(changed))


class DefaultDiffStrategy:
    def compute_fields(
        self, live: dict[str, Any], desired: dict[str, Any], **kwargs: Any
    ) -> list[str]:
        return _field_diff(live, desired)


_RESOURCE_DIFF_STRATEGIES: dict[str, type[DiffStrategy]] = {
    "pamRemoteBrowser": PamRemoteBrowserDiffStrategy,
    "pamMachine": PamSettingsResourceDiffStrategy,
    "pamDatabase": PamSettingsResourceDiffStrategy,
    "pamDirectory": PamSettingsResourceDiffStrategy,
    "pamUser": PamUserDiffStrategy,
    "pam_configuration": PamConfigurationDiffStrategy,
    "propertyFile": PropertyFileDiffStrategy,
}


def _compute_diff_fields_for_resource(
    *,
    resource_type: str,
    live: LiveRecord,
    payload: dict[str, Any],
    vault_login_diff: bool,
    uid_ref: str,
    uid_ref_to_keeper_uid: Mapping[str, str] | None = None,
) -> list[str]:
    if resource_type == "login" or (
        vault_login_diff and resource_type not in _RESOURCE_DIFF_STRATEGIES
    ):
        strategy: DiffStrategy = LoginDiffStrategy(vault_login_diff=vault_login_diff)
    else:
        strategy_cls = _RESOURCE_DIFF_STRATEGIES.get(resource_type, DefaultDiffStrategy)
        strategy = strategy_cls()
    return strategy.compute_fields(
        live.payload,
        payload,
        marker=live.marker,
        uid_ref=uid_ref,
        uid_ref_to_keeper_uid=uid_ref_to_keeper_uid,
    )


def _classify_desired(
    *,
    uid_ref: str,
    resource_type: str,
    title: str,
    payload: dict[str, Any],
    live: LiveRecord | None,
    by_title: dict[tuple[str, str], list[LiveRecord]],
    adopt: bool,
    vault_login_diff: bool = False,
    manifest_name: str | None = None,
    pre_marker_uid_refs: frozenset[str] | set[str] | None = None,
    uid_ref_to_keeper_uid: Mapping[str, str] | None = None,
) -> Change:
    """Classify ONE desired resource against its best live match.

    Branches in order:
      * no live match → CREATE
      * foreign marker → CONFLICT (never adopt)
      * unsupported marker version → raise OwnershipError
      * unmanaged title collision → CONFLICT (or UPDATE with adoption
        reason when ``adopt`` is set)
      * field drift → UPDATE; otherwise NOOP
    """
    if live is None:
        return _classify_create_change(
            uid_ref=uid_ref,
            resource_type=resource_type,
            title=title,
            payload=payload,
        )

    if getattr(live, "owned", None) is False:
        # Ownership is checked before the marker: a forged marker on a record the
        # logged-in user does not own must not let us adopt or update it.
        return Change(
            kind=ChangeKind.CONFLICT,
            uid_ref=uid_ref or None,
            resource_type=resource_type,
            title=title,
            keeper_uid=live.keeper_uid,
            reason="record is not owned by the logged-in user; refusing to adopt or update it",
        )

    marker = live.marker or {}
    # Commander discovery supplies native owner evidence independently of the
    # editable marker. Other providers need not expose this Commander metadata.
    if (
        "_vault_owner_verified" in live.payload
        and live.payload["_vault_owner_verified"] is not True
    ):
        return Change(
            kind=ChangeKind.CONFLICT,
            uid_ref=uid_ref or None,
            resource_type=resource_type,
            title=title,
            keeper_uid=live.keeper_uid,
            reason="native record ownership is unverified; marker/adopt is not proof",
        )
    conflict = _classify_foreign_marker_conflict(
        uid_ref=uid_ref,
        resource_type=resource_type,
        title=title,
        live=live,
        marker=marker,
    )
    if conflict is not None:
        return conflict
    _raise_unsupported_marker_version(
        marker=marker,
        uid_ref=uid_ref,
        resource_type=resource_type,
        live=live,
    )
    owner_manifest = marker.get("manifest")
    if (
        marker
        and manifest_name
        and "manifest" in marker
        and (
            not isinstance(owner_manifest, str)
            or not owner_manifest.strip()
            or owner_manifest != manifest_name
        )
    ):
        return Change(
            kind=ChangeKind.CONFLICT,
            uid_ref=uid_ref or None,
            resource_type=resource_type,
            title=title,
            keeper_uid=live.keeper_uid,
            reason=(
                f"record owned by manifest '{owner_manifest}', refusing to claim it for '{manifest_name}'"
                if owner_manifest
                else f"record carries ownership marker missing manifest name; refusing to claim it for '{manifest_name}'"
            ),
        )
    adoption = _classify_adoption_or_title_conflict(
        uid_ref=uid_ref,
        resource_type=resource_type,
        title=title,
        payload=payload,
        live=live,
        by_title=by_title,
        adopt=adopt,
        marker=marker,
        pre_marker_uid_refs=pre_marker_uid_refs,
    )
    if adoption is not None:
        return adoption

    diff_fields = _compute_diff_fields_for_resource(
        resource_type=resource_type,
        live=live,
        payload=payload,
        vault_login_diff=vault_login_diff,
        uid_ref=uid_ref,
        uid_ref_to_keeper_uid=uid_ref_to_keeper_uid,
    )
    if not diff_fields:
        return Change(
            kind=ChangeKind.NOOP,
            uid_ref=uid_ref or None,
            resource_type=resource_type,
            title=title,
            keeper_uid=live.keeper_uid,
        )
    before = {k: live.payload.get(k) for k in diff_fields}
    after = {k: payload.get(k) for k in diff_fields}
    if _is_property_file_payload(resource_type, before, after):
        before = _redact_property_file_payload(before)
        after = _redact_property_file_payload(after, compare_to=live.payload)
    if vault_login_diff and resource_type == "login":
        _normalize_vault_login_custom_before_after(before, after)
    return Change(
        kind=ChangeKind.UPDATE,
        uid_ref=uid_ref or None,
        resource_type=resource_type,
        title=title,
        keeper_uid=live.keeper_uid,
        before=before,
        after=after,
        revision=live.revision,
    )


def _classify_orphans(
    live_records: list[LiveRecord],
    *,
    matched: set[str],
    manifest_name: str,
    allow_delete: bool,
    reference_only_uid_refs: set[str] | None = None,
) -> list[Change]:
    """Emit DELETE / CONFLICT rows for records that went unmatched.

    Only this-manifest-managed records are considered. Foreign-managed
    and unmanaged records silently fall through - the SDK refuses to
    remove anything it did not create.

    ``reference_only_uid_refs`` is the set of uid_refs declared as
    ``mode: reference_existing`` in the manifest. These records are
    never created or deleted by keeper-manifest - they are external
    anchors. If a previously-managed record carries one of these
    uid_refs we emit NOOP instead of CONFLICT/DELETE so that
    transitioning from ``mode: create`` → ``mode: reference_existing``
    never triggers accidental deletion.
    """
    ref_only = reference_only_uid_refs or set()
    out: list[Change] = []
    for live in live_records:
        if live.keeper_uid in matched:
            continue
        marker = live.marker or {}
        if not is_accepted_manager(marker.get("manager"), expected=_get_manager_name()):
            continue
        if manifest_name and (
            not isinstance(marker.get("manifest"), str)
            or not str(marker.get("manifest")).strip()
            or marker.get("manifest") != manifest_name
        ):
            continue
        _raise_unsupported_marker_version(
            marker=marker,
            uid_ref=str(marker.get("uid_ref") or ""),
            resource_type=live.resource_type,
            live=live,
        )
        # Never delete or flag as conflict records that are now reference_existing
        # (e.g. when a pam_configuration migrates from mode: create → mode: reference_existing).
        if marker.get("uid_ref") in ref_only:
            out.append(
                Change(
                    kind=ChangeKind.NOOP,
                    uid_ref=marker.get("uid_ref"),
                    resource_type=live.resource_type,
                    title=live.title,
                    keeper_uid=live.keeper_uid,
                    reason="reference_existing anchor - not managed by keeper-manifest",
                )
            )
            continue
        if getattr(live, "owned", None) is False or (
            "_vault_owner_verified" in live.payload
            and live.payload["_vault_owner_verified"] is not True
        ):
            out.append(
                Change(
                    kind=ChangeKind.CONFLICT,
                    uid_ref=marker.get("uid_ref"),
                    resource_type=live.resource_type,
                    title=live.title,
                    keeper_uid=live.keeper_uid,
                    reason="native record ownership is unverified; marker is not proof",
                )
            )
            continue
        if allow_delete:
            delete_before = (
                _redact_property_file_payload(live.payload)
                if _is_property_file_payload(live.resource_type, live.payload)
                else live.payload
            )
            out.append(
                Change(
                    kind=ChangeKind.DELETE,
                    uid_ref=marker.get("uid_ref"),
                    resource_type=live.resource_type,
                    title=live.title,
                    keeper_uid=live.keeper_uid,
                    before=delete_before,
                    revision=live.revision,
                )
            )
        else:
            out.append(
                Change(
                    kind=ChangeKind.CONFLICT,
                    uid_ref=marker.get("uid_ref"),
                    resource_type=live.resource_type,
                    title=live.title,
                    keeper_uid=live.keeper_uid,
                    reason="managed record missing from manifest; pass --allow-delete to remove",
                )
            )
    return out


def _raise_live_record_collisions(
    live_records: list[LiveRecord], *, named_uids: frozenset[str] = frozenset()
) -> None:
    """Reject ambiguous live-record matches before diffing desired state.

    ``named_uids`` are records the manifest names by ``keeper_uid``. Those are
    exact, so a shared title is only a problem when some record is not named.
    """
    marker_matches: dict[tuple[str | None, str], list[LiveRecord]] = {}
    title_matches: dict[tuple[str, str], list[LiveRecord]] = {}

    for live in live_records:
        if getattr(live, "owned", None) is False:
            continue
        if live.payload.get("_vault_owner_verified") is False:
            continue
        marker = live.marker or {}
        marker_uid_ref = marker.get("uid_ref") if marker else None
        if marker_uid_ref and is_accepted_manager(
            marker.get("manager"), expected=_get_manager_name()
        ):
            marker_manifest = marker.get("manifest")
            manifest_key = (
                marker_manifest.strip()
                if isinstance(marker_manifest, str) and marker_manifest.strip()
                else None
            )
            marker_matches.setdefault((manifest_key, str(marker_uid_ref)), []).append(live)
        title_matches.setdefault((live.resource_type, live.title), []).append(live)

    for (_manifest_key, uid_ref), matches in marker_matches.items():
        if len(matches) < 2:
            continue
        raise CollisionError(
            reason=f"live tenant has {len(matches)} records claiming uid_ref='{uid_ref}'",
            uid_ref=uid_ref,
            next_action="reconcile the duplicate ownership markers manually before re-running apply",
            context={"live_identifiers": [live.keeper_uid for live in matches]},
        )

    for (resource_type, title), matches in title_matches.items():
        if len(matches) < 2:
            continue
        marker_uids = [(live.marker or {}).get("uid_ref") for live in matches]
        if all(uid for uid in marker_uids) and len(set(marker_uids)) == len(marker_uids):
            continue
        if all(uid or live.keeper_uid in named_uids for uid, live in zip(marker_uids, matches)):
            continue
        reason = f"duplicate titles found for '{title}' - cannot safely resolve; rename one"
        if not any(marker_uids):
            reason = (
                f"{reason}; live tenant has {len(matches)} {resource_type} "
                f"records titled '{title}' with no ownership markers"
            )
        raise ConflictError(
            reason=reason,
            uid_ref=None,
            resource_type=resource_type,
            next_action="rename one duplicate title before planning",
            context={"live_identifiers": [live.keeper_uid for live in matches]},
        )


def extract_live_collection(
    live: Mapping[str, Any] | None,
    allowed_keys: tuple[str, ...],
    error_message: str,
) -> dict[str, dict[str, Any]]:
    """Index a live snapshot collection by uid_ref/name/id, raising NotImplementedError on unknown keys."""
    if not live:
        return {}
    if not isinstance(live, Mapping) or not any(k in live for k in allowed_keys):
        raise NotImplementedError(error_message)
    indexed: dict[str, dict[str, Any]] = {}
    for key in allowed_keys:
        raw = live.get(key)
        if isinstance(raw, Mapping):
            # Support both dict-of-dicts and single-object blocks (e.g. webhook)
            if any(isinstance(v, Mapping) for v in raw.values()) and not any(
                k in raw for k in ("uid_ref", "name", "source", "finding_rules")
            ):
                for k, v in raw.items():
                    if isinstance(v, Mapping):
                        indexed[str(k)] = dict(v)
            else:
                indexed[key] = dict(raw)
                for id_key in ("uid_ref", "name", "source", "network_uid"):
                    val = raw.get(id_key)
                    if val not in (None, ""):
                        indexed[str(val)] = dict(raw)
        elif isinstance(raw, list):
            for item in raw:
                if isinstance(item, Mapping):
                    row = dict(item)
                    for id_key in (
                        "uid_ref",
                        "name",
                        "server_name",
                        "mcp_server_id",
                        "spiffe_id",
                        "practice_id",
                        "article",
                        "control_id",
                        "repo",
                        "framework",
                        "uid",
                        "record_uid",
                        "network_uid",
                        "queue_id",
                        "cnappQueueId",
                    ):
                        val = row.get(id_key)
                        if val not in (None, ""):
                            indexed[str(val)] = row
                elif isinstance(item, str) and item:
                    indexed[item] = {"value": item, "repo": item, "framework": item}
    return indexed


def owned_artifact_orphan_changes(
    changes: list[Change],
    live_index: Mapping[str, dict[str, Any]],
    *,
    manifest_name: str,
    allow_delete: bool,
) -> list[Change]:
    """Remove only scoped provider-verified policy artifacts absent from desired rows."""
    desired_refs = {change.uid_ref for change in changes}
    seen: set[str] = set()
    result: list[Change] = []
    for row in live_index.values():
        uid = str(row.get("keeper_uid") or "")
        ref = row.get("uid_ref")
        resource_type = row.get("_artifact_resource_type")
        if (
            not row.get("_policy_artifact")
            or not uid
            or not ref
            or not resource_type
            or uid in seen
            or ref in desired_refs
        ):
            continue
        seen.add(uid)
        result.append(
            Change(
                kind=ChangeKind.DELETE if allow_delete else ChangeKind.SKIP,
                uid_ref=str(ref),
                resource_type=str(resource_type),
                title=str(row.get("name") or row.get("repo") or ref),
                keeper_uid=uid,
                before=dict(row),
                manifest_name=manifest_name,
                reason=None
                if allow_delete
                else "owned policy artifact absent from desired state; allow-delete required",
                revision=_extract_row_revision(row) if allow_delete else None,
            )
        )
    return result


def classify_live_item_change(
    *,
    uid_ref: str,
    resource_type: str,
    title: str,
    payload: dict[str, Any],
    manifest_name: str,
    live_index: Mapping[str, dict[str, Any]],
    match_keys: tuple[str, ...] = (),
) -> Change:
    """Return CREATE, NOOP, or UPDATE Change against ``live_index``."""
    live_row: dict[str, Any] | None = live_index.get(uid_ref)
    if live_row is None:
        for mk in (*match_keys, title):
            if mk and mk in live_index:
                live_row = live_index[mk]
                break
    if live_row is None:
        return Change(
            kind=ChangeKind.CREATE,
            uid_ref=uid_ref,
            resource_type=resource_type,
            title=title,
            before={},
            after=payload,
            manifest_name=manifest_name,
        )
    keeper_uid = (
        str(
            live_row.get("keeper_uid")
            or live_row.get("record_uid")
            or live_row.get("app_uid")
            or live_row.get("uid")
            or ""
        )
        or None
    )
    compared = [k for k in payload if k not in ("uid_ref", "mode")]
    matches = not compared or all(live_row.get(k) == payload[k] for k in compared)
    if matches:
        return Change(
            kind=ChangeKind.NOOP,
            uid_ref=uid_ref,
            resource_type=resource_type,
            title=title,
            keeper_uid=keeper_uid,
            before=dict(live_row),
            after=payload,
            reason="no drift",
            manifest_name=manifest_name,
        )
    return Change(
        kind=ChangeKind.UPDATE,
        uid_ref=uid_ref,
        resource_type=resource_type,
        title=title,
        keeper_uid=keeper_uid,
        before=dict(live_row),
        after=payload,
        manifest_name=manifest_name,
        revision=_extract_row_revision(live_row),
    )
