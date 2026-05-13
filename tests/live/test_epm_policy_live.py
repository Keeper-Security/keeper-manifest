"""Live smoke for epm-policy.v1 Commander apply wiring."""

from __future__ import annotations

import json
from typing import Any

import pytest

from keeper_manifest.core.diff import Change, ChangeKind

from .helpers import commander_provider, live_plan, unique_name


def _policy_rows(params: Any) -> list[dict[str, Any]]:
    from keepercommander.commands.pedm.pedm_admin import PedmPolicyListCommand

    raw = PedmPolicyListCommand().execute(params, format="json") or "[]"
    payload = json.loads(raw)
    assert isinstance(payload, list)
    return [row for row in payload if isinstance(row, dict)]


def _policy_exists(params: Any, policy_name: str) -> bool:
    return any(row.get("policy_name") == policy_name for row in _policy_rows(params))


def _delete_policy(provider: Any, policy_name: str) -> None:
    delete = Change(
        kind=ChangeKind.DELETE,
        uid_ref=policy_name,
        resource_type="epm_policy_rule",
        title=policy_name,
        keeper_uid=policy_name,
        before={"name": policy_name},
    )
    provider.apply_epm_policy_plan(live_plan("epm-policy-live-delete", delete))


@pytest.mark.live(requires=())
def test_epm_policy_add_and_delete(keeper_manifest_params: Any) -> None:
    """Add an EPM elevation policy, verify, delete."""

    policy_name = unique_name("keeper-manifest-live-epm-policy")
    provider = commander_provider(
        keeper_manifest_params,
        {"schema": "epm-policy.v1", "name": "epm-live", "version": "1", "policies": []},
    )
    created = False
    try:
        create = Change(
            kind=ChangeKind.CREATE,
            uid_ref=policy_name,
            resource_type="epm_policy_rule",
            title=policy_name,
            after={
                "name": policy_name,
                "policy_type": "elevation",
                "control": ["audit"],
                "status": "monitor",
                "enable": False,
                "user_filter": ["*"],
                "machine_filter": ["*"],
                "app_filter": ["*"],
            },
        )
        outcomes = provider.apply_epm_policy_plan(live_plan("epm-policy-live-add", create))
        assert [outcome.action for outcome in outcomes] == ["create"]
        created = True
        assert _policy_exists(keeper_manifest_params, policy_name)

        _delete_policy(provider, policy_name)
        created = False
        assert not _policy_exists(keeper_manifest_params, policy_name)
    finally:
        if created:
            _delete_policy(provider, policy_name)
