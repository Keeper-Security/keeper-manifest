"""Desired-vs-live diff for ``keeper-email.v1`` outbound email configs."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.diff_helpers import _field_delta, _normalise_value
from keeper_manifest.core.domains.integrations.models_email import OutboundEmailManifestV1
from keeper_manifest.core.metadata import MARKER_VERSION, is_accepted_manager

_DELETE_SKIP_REASON = "unmanaged email config; pass allow_delete=True to remove"


def compute_email_diff(
    manifest: OutboundEmailManifestV1,
    live: Mapping[str, Any] | None = None,
    *,
    manifest_name: str | None = None,
    allow_delete: bool = False,
) -> list[Change]:
    """Classify desired email configs against an offline live snapshot.

    ``live`` is a mapping of config ``name`` -> live config payload (e.g. from
    ``email-config list --format json``). ``None`` means an empty tenant, so
    every declared config is a CREATE.
    """
    manifest_name = manifest_name or manifest.name or "keeper-email"
    live_index = _index_live(live)
    matched_names: set[str] = set()
    changes: list[Change] = []
    for config in manifest.configs:
        desired_payload = _normalise_payload(
            config.model_dump(mode="python", exclude_none=True, by_alias=True)
        )
        candidates = [
            (name, payload)
            for name, payload in live_index.items()
            if isinstance(payload.get("_ownership"), Mapping)
            and payload["_ownership"].get("manifest") == manifest_name
            and payload["_ownership"].get("uid_ref") == config.uid_ref
        ]
        named = [
            (name, payload)
            for name, payload in live_index.items()
            if name.casefold() == config.name.casefold()
        ]
        if (
            len(candidates) > 1
            or len(named) > 1
            or (candidates and named and candidates[0][0] != named[0][0])
        ):
            matched_names.update(name for name, payload in candidates + named)
            changes.append(
                Change(
                    ChangeKind.CONFLICT,
                    config.uid_ref,
                    "email_config",
                    config.name,
                    after=desired_payload,
                    manifest_name=manifest_name,
                    reason="ambiguous email ownership identity or target name",
                )
            )
            continue
        match = candidates[0] if candidates else (named[0] if named else None)
        if match is None:
            changes.append(
                Change(
                    ChangeKind.CREATE,
                    config.uid_ref,
                    "email_config",
                    config.name,
                    before={},
                    after=desired_payload,
                    manifest_name=manifest_name,
                )
            )
            continue
        name, live_payload = match
        matched_names.add(name)
        uid = str(live_payload.get("record_uid") or "") or None
        marker = live_payload.get("_ownership")
        if marker is not None or uid:
            if not _owned_email_payload(live_payload, manifest_name, config.uid_ref):
                changes.append(
                    Change(
                        ChangeKind.CONFLICT,
                        config.uid_ref,
                        "email_config",
                        config.name,
                        keeper_uid=uid,
                        before=live_payload,
                        after=desired_payload,
                        manifest_name=manifest_name,
                        reason="email record ownership identity is unverified or belongs to another manifest",
                    )
                )
                continue
        if "secret_ref" in desired_payload and "secret_ref" not in live_payload:
            changes.append(
                Change(
                    ChangeKind.CONFLICT,
                    config.uid_ref,
                    "email_config",
                    config.name,
                    keeper_uid=uid,
                    before=live_payload,
                    after=desired_payload,
                    manifest_name=manifest_name,
                    reason="email secret reference has no verified last-applied metadata; safely adopt the configuration before updating",
                )
            )
            continue
        comparable = {key: value for key, value in desired_payload.items() if key != "uid_ref"}
        before, after = _field_delta(
            {key: live_payload.get(key) for key in comparable}, comparable, "_identity"
        )
        kind = ChangeKind.UPDATE if before or after else ChangeKind.NOOP
        changes.append(
            Change(
                kind,
                config.uid_ref,
                "email_config",
                config.name,
                keeper_uid=uid,
                before=live_payload,
                after=desired_payload,
                manifest_name=manifest_name,
                reason="no drift" if kind is ChangeKind.NOOP else None,
            )
        )
    for name, payload in live_index.items():
        if name in matched_names:
            continue
        owned = _owned_email_payload(payload, manifest_name)
        kind = ChangeKind.DELETE if owned and allow_delete else ChangeKind.SKIP
        marker = payload.get("_ownership") or {}
        changes.append(
            Change(
                kind,
                str(marker.get("uid_ref") or name),
                "email_config",
                name,
                keeper_uid=str(payload.get("record_uid") or "") or None,
                before=payload,
                manifest_name=manifest_name,
                reason=None
                if kind is ChangeKind.DELETE
                else "email config lacks verified current-manifest ownership or explicit deletion consent",
            )
        )

    return changes


def _owned_email_payload(
    payload: Mapping[str, Any], manifest_name: str, uid_ref: str | None = None
) -> bool:
    marker = payload.get("_ownership")
    marker_manifest = marker.get("manifest") if isinstance(marker, Mapping) else None
    return (
        isinstance(marker, Mapping)
        and is_accepted_manager(marker.get("manager"))
        and marker.get("version") == MARKER_VERSION
        and isinstance(marker_manifest, str)
        and bool(marker_manifest.strip())
        and marker_manifest == manifest_name
        and bool(marker.get("uid_ref"))
        and (uid_ref is None or marker.get("uid_ref") == uid_ref)
        and payload.get("_current_owner") is True
        and bool(payload.get("record_uid"))
    )


def _normalise_payload(payload: Mapping[str, Any]) -> dict[str, Any]:
    return {key: _normalise_value(value) for key, value in payload.items() if value is not None}


def _index_live(live: Mapping[str, Any] | None) -> dict[str, dict[str, Any]]:
    if not live:
        return {}
    out: dict[str, dict[str, Any]] = {}
    for name, payload in live.items():
        if isinstance(payload, Mapping):
            out[str(name)] = _normalise_payload(payload)
    return out


__all__ = ["compute_email_diff"]
