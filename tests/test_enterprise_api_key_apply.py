"""keeper-enterprise-api-key.v1 schema, diff, and Commander apply tests."""

from __future__ import annotations

import sys
import types
from typing import Any

import pytest

import keeper_manifest.providers.commander_cli as commander_cli
from keeper_manifest.core import ChangeKind, build_plan
from keeper_manifest.core.enterprise_api_key_diff import compute_enterprise_api_key_diff
from keeper_manifest.core.manifest import load_declarative_manifest_string
from keeper_manifest.core.models_enterprise_api_key import EnterpriseApiKeyManifestV1
from keeper_manifest.core.schema import validate_manifest
from keeper_manifest.providers.commander_cli import CommanderCliProvider


def _manifest() -> EnterpriseApiKeyManifestV1:
    return EnterpriseApiKeyManifestV1.model_validate(
        {
            "schema": "keeper-enterprise-api-key.v1",
            "api_keys": [
                {
                    "uid_ref": "siem-api",
                    "name": "SIEM API",
                    "roles": [
                        {"name": "SIEM", "action": "read_write"},
                        {"name": "CSPM", "action": "read"},
                    ],
                    "expires": "30d",
                }
            ],
        }
    )


def _live_row(*, roles: str = "SIEM:2,CSPM:1") -> dict[str, Any]:
    return {
        "token_id": 12345,
        "enterprise_id": 999,
        "name": "SIEM API",
        "status": "Active",
        "issued_date": "2026-05-16 10:00:00",
        "expiration_date": "2026-06-15 10:00:00",
        "roles": roles,
    }


def _plan(changes: list[Any]):
    return build_plan("api-key-test", changes, [c.uid_ref or c.title for c in changes])


def test_enterprise_api_key_schema_validation_and_typed_load() -> None:
    document = {
        "schema": "keeper-enterprise-api-key.v1",
        "api_keys": [
            {
                "uid_ref": "billing-api",
                "name": "Billing API",
                "roles": [{"name": "BILLING", "action": "read"}],
            }
        ],
    }

    assert validate_manifest(document) == "keeper-enterprise-api-key.v1"

    loaded = load_declarative_manifest_string(
        """
schema: keeper-enterprise-api-key.v1
api_keys:
  - uid_ref: billing-api
    name: Billing API
    roles:
      - name: BILLING
        action: read
""",
        suffix=".yaml",
    )

    assert isinstance(loaded, EnterpriseApiKeyManifestV1)
    assert loaded.api_keys[0].roles[0].commander_spec() == "BILLING:1"


def test_enterprise_api_key_diff_create_when_new_key() -> None:
    changes = compute_enterprise_api_key_diff(_manifest(), {"api_keys": []})

    assert [change.kind for change in changes] == [ChangeKind.CREATE]
    assert changes[0].resource_type == "enterprise_api_key"
    assert changes[0].after["roles"] == [
        {"name": "SIEM", "action": "read_write"},
        {"name": "CSPM", "action": "read"},
    ]


def test_enterprise_api_key_diff_noop_when_matching() -> None:
    changes = compute_enterprise_api_key_diff(_manifest(), {"api_keys": [_live_row()]})

    assert [change.kind for change in changes] == [ChangeKind.NOOP]
    assert changes[0].keeper_uid == "12345"


def test_enterprise_api_key_diff_conflict_when_roles_differ() -> None:
    changes = compute_enterprise_api_key_diff(
        _manifest(),
        {"api_keys": [_live_row(roles="SIEM:1,CSPM:1")]},
    )

    assert [change.kind for change in changes] == [ChangeKind.CONFLICT]
    assert "immutable" in (changes[0].reason or "")


def test_enterprise_api_key_apply_create_calls_generate_with_roles(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[dict[str, Any]] = []

    class FakeGenerate:
        def execute(self, params: object, **kwargs: Any) -> str:
            calls.append({"params": params, **kwargs})
            return '{"token_id": 777, "token": "secret-token"}'

    class FakeRevoke:
        def execute(self, params: object, **kwargs: Any) -> None:
            raise AssertionError(f"unexpected revoke: {params!r} {kwargs!r}")

    _install_fake_api_key_module(monkeypatch, generate=FakeGenerate, revoke=FakeRevoke)
    provider = _provider(monkeypatch)
    changes = compute_enterprise_api_key_diff(_manifest(), {"api_keys": []})

    outcomes = provider.apply_enterprise_api_key_plan(_plan(changes), dry_run=False)

    assert calls == [
        {
            "params": "PARAMS",
            "name": "SIEM API",
            "roles": "SIEM:2,CSPM:1",
            "expires": "30d",
            "format": "json",
        }
    ]
    assert outcomes[0].keeper_uid == "777"
    assert outcomes[0].details["token"] == "***REDACTED***"


def test_enterprise_api_key_apply_delete_calls_revoke_force(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[dict[str, Any]] = []

    class FakeGenerate:
        def execute(self, params: object, **kwargs: Any) -> None:
            raise AssertionError(f"unexpected generate: {params!r} {kwargs!r}")

    class FakeRevoke:
        def execute(self, params: object, **kwargs: Any) -> None:
            calls.append({"params": params, **kwargs})

    _install_fake_api_key_module(monkeypatch, generate=FakeGenerate, revoke=FakeRevoke)
    provider = _provider(monkeypatch)
    changes = compute_enterprise_api_key_diff(
        EnterpriseApiKeyManifestV1.model_validate(
            {"schema": "keeper-enterprise-api-key.v1", "api_keys": []}
        ),
        {"api_keys": [_live_row()]},
        allow_delete=True,
    )

    outcomes = provider.apply_enterprise_api_key_plan(_plan(changes), dry_run=False)

    assert calls == [{"params": "PARAMS", "token_id": 12345, "force": True}]
    assert outcomes[0].action == "delete"


def test_enterprise_api_key_apply_dry_run_emits_no_commander_calls(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class FakeGenerate:
        def execute(self, params: object, **kwargs: Any) -> None:
            raise AssertionError(f"unexpected generate: {params!r} {kwargs!r}")

    class FakeRevoke:
        def execute(self, params: object, **kwargs: Any) -> None:
            raise AssertionError(f"unexpected revoke: {params!r} {kwargs!r}")

    _install_fake_api_key_module(monkeypatch, generate=FakeGenerate, revoke=FakeRevoke)
    provider = _provider(monkeypatch)
    changes = compute_enterprise_api_key_diff(_manifest(), {"api_keys": []})

    outcomes = provider.apply_enterprise_api_key_plan(_plan(changes), dry_run=True)

    assert outcomes[0].action == "create"
    assert outcomes[0].details["dry_run"] is True


def _provider(monkeypatch: pytest.MonkeyPatch) -> CommanderCliProvider:
    monkeypatch.setattr(commander_cli.shutil, "which", lambda _bin: "/usr/bin/keeper")
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_mixins.enterprise_api_key."
        "_ensure_keepercommander_version_for_apply",
        lambda: None,
    )
    provider = CommanderCliProvider(folder_uid=None)
    monkeypatch.setattr(provider, "_get_keeper_params", lambda: "PARAMS")
    monkeypatch.setattr(provider, "_with_keeper_session_refresh", lambda fn: fn())
    return provider


def _install_fake_api_key_module(
    monkeypatch: pytest.MonkeyPatch,
    *,
    generate: type,
    revoke: type,
) -> None:
    module = types.ModuleType("keepercommander.commands.enterprise_api_keys")

    class FakeList:
        def execute(self, params: object, **kwargs: Any) -> list[dict[str, Any]]:
            return []

    module.ApiKeyListCommand = FakeList
    module.ApiKeyGenerateCommand = generate
    module.ApiKeyRevokeCommand = revoke
    monkeypatch.setitem(sys.modules, "keepercommander.commands.enterprise_api_keys", module)
