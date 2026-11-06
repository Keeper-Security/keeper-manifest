from __future__ import annotations

import sys
import types

import pytest

from keeper_manifest.core.diff import ChangeKind
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.models_policy import PasswordPolicy, PolicyManifestV1, compute_policy_diff
from keeper_manifest.core.planner import build_plan
from keeper_manifest.core.schema import load_schema_for_family
from keeper_manifest.providers.commander_cli import CommanderCliProvider
from keeper_manifest.providers.mock import MockProvider


def _policy_manifest() -> PolicyManifestV1:
    return PolicyManifestV1(
        name="keeper-policy",
        password_policies=(
            PasswordPolicy(
                uid_ref="policy.password.admin",
                name="Admin password minimum",
                role_uid_ref="keeper-enterprise:roles:Admins",
                min_length=20,
                min_digits=2,
            ),
        ),
    )


def test_keeper_policy_schema_loads() -> None:
    blob = load_schema_for_family("keeper-policy.v1")

    assert blob["title"]
    assert blob["properties"]["schema"]["const"] == "keeper-policy.v1"
    assert blob["x-keeper-live-proof"]["status"] in (
        "partial",
        "wired",
        "partial-live",
        "live-proven",
        "supported",
    )


def test_keeper_policy_dry_run_produces_plan() -> None:
    changes = compute_policy_diff(_policy_manifest(), live=None, manifest_name="keeper-policy")
    plan = build_plan("keeper-policy", changes, [change.uid_ref or "" for change in changes])

    outcomes = MockProvider("keeper-policy").apply_policy_plan(plan, dry_run=True)

    assert [change.kind for change in plan.changes] == [ChangeKind.CREATE]
    assert outcomes[0].action == "create"
    assert outcomes[0].details["dry_run"] is True
    assert outcomes[0].uid_ref == "policy.password.admin"


def test_keeper_policy_apply_raises_capability_error_without_live(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    commands_mod = types.ModuleType("keepercommander.commands")
    enterprise_mod = types.ModuleType("keepercommander.commands.enterprise")
    monkeypatch.setitem(sys.modules, "keepercommander.commands", commands_mod)
    monkeypatch.setitem(sys.modules, "keepercommander.commands.enterprise", enterprise_mod)

    changes = compute_policy_diff(_policy_manifest(), live=None, manifest_name="keeper-policy")
    plan = build_plan("keeper-policy", changes, [change.uid_ref or "" for change in changes])
    provider = CommanderCliProvider.__new__(CommanderCliProvider)

    with pytest.raises(CapabilityError) as exc_info:
        provider.apply_policy_plan(plan, dry_run=False)

    assert "EnterpriseRoleCommand" in exc_info.value.reason
