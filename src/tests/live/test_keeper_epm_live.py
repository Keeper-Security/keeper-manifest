"""Live smoke for keeper-epm.v1 policy rows (PEDM apply via wrapper manifest)."""

from __future__ import annotations

from typing import Any

import pytest

from keeper_manifest.core.diff import Change, ChangeKind

from .helpers import commander_provider, live_plan, unique_name
from .test_epm_policy_live import _delete_policy, _policy_exists


@pytest.mark.live(requires=())
def test_keeper_epm_policy_add_and_delete(keeper_manifest_params: Any) -> None:
    """Add a keeper-epm.v1 policy row, verify, delete."""

    policy_name = unique_name("keeper-manifest-live-keeper-epm")
    provider = commander_provider(
        keeper_manifest_params,
        {"schema": "keeper-epm.v1", "policies": []},
    )
    created = False
    try:
        create = Change(
            kind=ChangeKind.CREATE,
            uid_ref="pol-live-wrapper",
            resource_type="epm_policy",
            title=policy_name,
            after={
                "name": policy_name,
                "elevation_type": "auto",
                "default_effect": "audit",
                "status": "monitor",
                "enable": False,
                "target_users": ["*"],
                "application_patterns": ["*"],
            },
        )
        outcomes = provider.apply_epm_policy_plan(live_plan("keeper-epm-live-add", create))
        assert [outcome.action for outcome in outcomes] == ["create"]
        created = True
        assert _policy_exists(keeper_manifest_params, policy_name)

        _delete_policy(provider, policy_name)
        created = False
        assert not _policy_exists(keeper_manifest_params, policy_name)
    finally:
        if created:
            _delete_policy(provider, policy_name)
