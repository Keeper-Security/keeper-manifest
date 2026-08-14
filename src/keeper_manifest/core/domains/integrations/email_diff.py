"""Desired-vs-live diff for ``keeper-email.v1`` outbound email configs."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.diff_helpers import _field_delta, _normalise_value
from keeper_manifest.core.domains.integrations.models_email import OutboundEmailManifestV1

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
    desired = {
        config.name: _normalise_payload(
            config.model_dump(mode="python", exclude_none=True, by_alias=True)
        )
        for config in manifest.configs
    }
    live_index = _index_live(live)

    changes: list[Change] = []
    for config in manifest.configs:
        name = config.name
        desired_payload = desired[name]
        live_payload = live_index.get(name)
        if live_payload is None:
            changes.append(
                Change(
                    kind=ChangeKind.CREATE,
                    uid_ref=config.uid_ref,
                    resource_type="email_config",
                    title=name,
                    before={},
                    after=desired_payload,
                    manifest_name=manifest_name,
                )
            )
            continue
        before, after = _field_delta(live_payload, desired_payload, "name")
        if before or after:
            changes.append(
                Change(
                    kind=ChangeKind.UPDATE,
                    uid_ref=config.uid_ref,
                    resource_type="email_config",
                    title=name,
                    before=before,
                    after=after,
                    manifest_name=manifest_name,
                )
            )
            continue
        changes.append(
            Change(
                kind=ChangeKind.NOOP,
                uid_ref=config.uid_ref,
                resource_type="email_config",
                title=name,
                before=live_payload,
                after=desired_payload,
                reason="no drift",
                manifest_name=manifest_name,
            )
        )

    for name, live_payload in live_index.items():
        if name in desired:
            continue
        kind = ChangeKind.DELETE if allow_delete else ChangeKind.SKIP
        changes.append(
            Change(
                kind=kind,
                uid_ref=name,
                resource_type="email_config",
                title=name,
                before=live_payload,
                reason=None if allow_delete else _DELETE_SKIP_REASON,
                manifest_name=manifest_name,
            )
        )
    return changes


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
