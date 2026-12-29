"""keeper-enterprise-api-key.v1 schema, diff, and Commander apply tests."""

from __future__ import annotations

import json
import sys
import types
from pathlib import Path
from typing import Any

import pytest

import keeper_manifest.providers.commander_cli as commander_cli
from keeper_manifest.core import ChangeKind, build_plan
from keeper_manifest.core.diff import Change
from keeper_manifest.core.enterprise_api_key_diff import compute_enterprise_api_key_diff
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.manifest import load_declarative_manifest_string
from keeper_manifest.core.metadata import encode_marker
from keeper_manifest.core.models_enterprise_api_key import EnterpriseApiKeyManifestV1
from keeper_manifest.core.schema import validate_manifest
from keeper_manifest.providers._commander_handlers.enterprise_api_key import EnterpriseApiKeyHandler
from keeper_manifest.providers.commander_cli import CommanderCliProvider

_SCHEMA_PATH = (
    Path(__file__).resolve().parents[2]
    / "src"
    / "keeper_manifest"
    / "core"
    / "schemas"
    / "enterprise-api-key"
    / "keeper-enterprise-api-key.v1.schema.json"
)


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


def test_enterprise_api_key_live_proof_status_wired() -> None:
    live_proof = json.loads(_SCHEMA_PATH.read_text(encoding="utf-8"))["x-keeper-live-proof"]

    assert live_proof["status"] in ("wired", "live-proven")
    assert live_proof["notes"].startswith(
        "Enterprise API key lifecycle wired via ApiKeyGenerateCommand/ApiKeyRevokeCommand."
    )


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
            "integrations": "SIEM:2,CSPM:1",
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
    revoked = False

    class FakeGenerate:
        def execute(self, params: object, **kwargs: Any) -> None:
            raise AssertionError(f"unexpected generate: {params!r} {kwargs!r}")

    class FakeRevoke:
        def execute(self, params: object, **kwargs: Any) -> None:
            nonlocal revoked
            calls.append({"params": params, **kwargs})
            revoked = True

    class FakeList:
        def execute(self, params: object, **kwargs: Any) -> list[dict[str, Any]]:
            row = _live_row()
            if revoked:
                row["status"] = "Revoked"
                row["active"] = False
            return [row]

    _install_fake_api_key_module(monkeypatch, generate=FakeGenerate, revoke=FakeRevoke)
    sys.modules["keepercommander.commands.enterprise_api_keys"].ApiKeyListCommand = FakeList  # type: ignore[attr-defined]
    provider = _provider(monkeypatch)
    owned_row = {
        **_live_row(),
        "marker": encode_marker(
            uid_ref="SIEM API",
            manifest="keeper-enterprise-api-key",
            resource_type="enterprise_api_key",
        ),
    }
    changes = compute_enterprise_api_key_diff(
        EnterpriseApiKeyManifestV1.model_validate(
            {"schema": "keeper-enterprise-api-key.v1", "api_keys": []}
        ),
        {"api_keys": [owned_row]},
        allow_delete=True,
    )

    outcomes = provider.apply_enterprise_api_key_plan(_plan(changes), dry_run=False)

    assert calls == [{"params": "PARAMS", "name": "SIEM API", "force": True}]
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


def test_enterprise_api_key_discover_normalises_json_rows(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class FakeList:
        def execute(self, params: object, **kwargs: Any) -> str:
            assert params == "PARAMS"
            assert kwargs == {"format": "json"}
            return '{"tokens": [[777, 999, "SIEM API", "Active", "issued", "expires", "SIEM:1"]]}'

    module = types.ModuleType("keepercommander.commands.enterprise_api_keys")
    module.ApiKeyListCommand = FakeList
    monkeypatch.setitem(sys.modules, "keepercommander.commands.enterprise_api_keys", module)
    provider = _provider(monkeypatch)

    rows = provider.discover_enterprise_api_keys()

    assert rows == [
        {
            "token_id": 777,
            "enterprise_id": 999,
            "name": "SIEM API",
            "status": "Active",
            "issued_date": "issued",
            "expiration_date": "expires",
            "roles": "SIEM:1",
        }
    ]


def test_enterprise_api_key_handler_discover_normalises_json_rows(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class FakeList:
        def execute(self, params: object, **kwargs: Any) -> str:
            assert params == "PARAMS"
            assert kwargs == {"format": "json"}
            return '{"tokens": [[777, 999, "SIEM API", "Active", "issued", "expires", "SIEM:1"]]}'

    module = types.ModuleType("keepercommander.commands.enterprise_api_keys")
    module.ApiKeyListCommand = FakeList
    monkeypatch.setitem(sys.modules, "keepercommander.commands.enterprise_api_keys", module)
    handler = EnterpriseApiKeyHandler(
        get_keeper_params=lambda: "PARAMS",
        with_keeper_session_refresh=lambda fn: fn(),
    )

    assert handler.discover_enterprise_api_keys()[0]["name"] == "SIEM API"


def test_enterprise_api_key_discover_aliases_match_diff_by_name(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class FakeList:
        def execute(self, params: object, **kwargs: Any) -> str:
            assert params == "PARAMS"
            assert kwargs == {"format": "json"}
            return json.dumps(
                {
                    "api_keys": [
                        {
                            "enterprisePublicApiTokenId": 777,
                            "enterpriseId": 999,
                            "keyName": "SIEM API",
                            "status": "Active",
                            "integrations": [
                                {
                                    "apiIntegrationTypeName": "SIEM",
                                    "actionType": "read_write",
                                },
                                {
                                    "apiIntegrationTypeName": "CSPM",
                                    "actionType": "read",
                                },
                            ],
                        }
                    ]
                }
            )

    module = types.ModuleType("keepercommander.commands.enterprise_api_keys")
    module.ApiKeyListCommand = FakeList
    monkeypatch.setitem(sys.modules, "keepercommander.commands.enterprise_api_keys", module)
    provider = _provider(monkeypatch)

    rows = provider.discover_enterprise_api_keys()
    changes = compute_enterprise_api_key_diff(_manifest(), {"api_keys": rows})

    assert rows[0]["name"] == "SIEM API"
    assert rows[0]["token_id"] == "777"
    assert changes[0].kind is ChangeKind.NOOP


def test_enterprise_api_key_discover_command_failure_raises_capability_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class FakeList:
        def execute(self, params: object, **kwargs: Any) -> None:
            raise RuntimeError("list failed")

    module = types.ModuleType("keepercommander.commands.enterprise_api_keys")
    module.ApiKeyListCommand = FakeList
    monkeypatch.setitem(sys.modules, "keepercommander.commands.enterprise_api_keys", module)
    provider = _provider(monkeypatch)

    with pytest.raises(CapabilityError, match="public-api-key list failed"):
        provider.discover_enterprise_api_keys()


def test_enterprise_api_key_create_missing_command_raises_capability_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    module = types.ModuleType("keepercommander.commands.enterprise_api_keys")
    module.ApiKeyRevokeCommand = object
    monkeypatch.setitem(sys.modules, "keepercommander.commands.enterprise_api_keys", module)
    provider = _provider(monkeypatch)
    changes = compute_enterprise_api_key_diff(_manifest(), {"api_keys": []})

    with pytest.raises(CapabilityError, match="create requires ApiKeyGenerateCommand"):
        provider.apply_enterprise_api_key_plan(_plan(changes), dry_run=False)


def test_enterprise_api_key_delete_requires_numeric_token_id(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider = _provider(monkeypatch)
    missing = Change(
        kind=ChangeKind.DELETE,
        uid_ref="api.missing",
        resource_type="enterprise_api_key",
        title="missing",
        before={},
    )
    non_numeric = Change(
        kind=ChangeKind.DELETE,
        uid_ref="api.bad",
        resource_type="enterprise_api_key",
        title="bad",
        before={"token_id": "abc"},
    )

    with pytest.raises(CapabilityError, match="DELETE requires token_id"):
        provider.apply_enterprise_api_key_plan(_plan([missing]), dry_run=True)
    with pytest.raises(CapabilityError, match="token_id must be numeric"):
        provider.apply_enterprise_api_key_plan(_plan([non_numeric]), dry_run=True)


def test_enterprise_api_key_conflict_noop_and_skip_rows_are_returned(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class _RawPlan:
        changes: list[Change]

        def __init__(self, changes: list[Change]) -> None:
            self.changes = changes

        def ordered(self) -> list[Change]:
            return list(self.changes)

    provider = _provider(monkeypatch)
    changes = [
        Change(
            kind=ChangeKind.CONFLICT,
            uid_ref="api.conflict",
            resource_type="enterprise_api_key",
            title="conflict",
            reason="immutable mismatch",
        ),
        Change(
            kind=ChangeKind.NOOP,
            uid_ref="api.noop",
            resource_type="enterprise_api_key",
            title="noop",
            keeper_uid="111",
        ),
        Change(
            kind=ChangeKind.SKIP,
            uid_ref="api.skip",
            resource_type="enterprise_api_key",
            title="skip",
            keeper_uid="222",
        ),
    ]

    outcomes = provider.apply_enterprise_api_key_plan(_RawPlan(changes), dry_run=True)  # type: ignore[arg-type]

    assert [outcome.action for outcome in outcomes] == ["conflict", "noop", "noop"]
    assert outcomes[0].details["reason"] == "immutable mismatch"
    assert outcomes[2].details == {"dry_run": True, "skipped": "skip"}


def _provider(monkeypatch: pytest.MonkeyPatch) -> CommanderCliProvider:
    monkeypatch.setattr(
        commander_cli, "resolve_safe_keeper_executable", lambda _bin: "/usr/bin/keeper"
    )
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
