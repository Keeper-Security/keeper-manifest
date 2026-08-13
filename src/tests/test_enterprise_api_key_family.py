from __future__ import annotations

import sys
import types

import pytest

from keeper_manifest.core.diff import ChangeKind
from keeper_manifest.core.enterprise_api_key_diff import compute_enterprise_api_key_diff
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.models_enterprise_api_key import EnterpriseApiKeyManifestV1
from keeper_manifest.core.planner import build_plan
from keeper_manifest.core.schema import load_schema_for_family
from keeper_manifest.providers.commander_cli import CommanderCliProvider


def _api_key_manifest() -> EnterpriseApiKeyManifestV1:
    return EnterpriseApiKeyManifestV1.model_validate(
        {
            "schema": "keeper-enterprise-api-key.v1",
            "api_keys": [
                {
                    "uid_ref": "api.siem",
                    "name": "SIEM API",
                    "roles": [{"name": "SIEM", "action": "read_write"}],
                    "expires": "30d",
                }
            ],
        }
    )


def test_enterprise_api_key_schema_const() -> None:
    blob = load_schema_for_family("keeper-enterprise-api-key.v1")

    assert blob["title"]
    assert blob["properties"]["schema"]["const"] == "keeper-enterprise-api-key.v1"
    assert blob["x-keeper-live-proof"]["status"] in (
        "partial",
        "wired",
        "partial-live",
        "live-proven",
    )


def test_enterprise_api_key_model_validation_commander_spec() -> None:
    manifest = _api_key_manifest()

    assert manifest.enterprise_api_key_schema == "keeper-enterprise-api-key.v1"
    assert manifest.api_keys[0].roles[0].commander_spec() == "SIEM:2"


def test_enterprise_api_key_dry_run_produces_plan() -> None:
    changes = compute_enterprise_api_key_diff(_api_key_manifest(), {"api_keys": []})
    plan = build_plan("enterprise-api-key", changes, [change.uid_ref or "" for change in changes])

    assert [change.kind for change in plan.changes] == [ChangeKind.CREATE]
    assert plan.changes[0].resource_type == "enterprise_api_key"
    assert plan.changes[0].after["expires"] == "30d"


def test_enterprise_api_key_apply_raises_capability_error_without_live(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    module = types.ModuleType("keepercommander.commands.enterprise_api_keys")
    monkeypatch.setitem(sys.modules, "keepercommander.commands.enterprise_api_keys", module)
    changes = compute_enterprise_api_key_diff(_api_key_manifest(), {"api_keys": []})
    plan = build_plan("enterprise-api-key", changes, [change.uid_ref or "" for change in changes])
    provider = CommanderCliProvider.__new__(CommanderCliProvider)

    with pytest.raises(CapabilityError) as exc_info:
        provider.apply_enterprise_api_key_plan(plan, dry_run=False)

    assert "ApiKeyGenerateCommand" in exc_info.value.reason
