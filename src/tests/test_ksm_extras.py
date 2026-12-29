"""KSM declarative extras apply coverage without live tenant access."""

from __future__ import annotations

import json
import sys
import types
from typing import Any

import pytest
from keepercommander.params import RecordOwner

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.ksm_diff import compute_ksm_diff
from keeper_manifest.core.ksm_graph import ksm_apply_order
from keeper_manifest.core.models_ksm import load_ksm_manifest
from keeper_manifest.core.planner import Plan, build_plan
from keeper_manifest.providers import KsmMockProvider, commander_cli
from keeper_manifest.providers.commander_cli import CommanderCliProvider
from tests._fakes.commander import FakeKeeperParams, FakeKsmCommand

APP = "AAAAAAAAAAAAAAAAAAAAAA"
CLIENT_ID = "DDDDDDDDDDDDDDDDDDDDDA"
REC_UID = "CCCCCCCCCCCCCCCCCCCCCA"  # pragma: allowlist secret


def _owned_params(title: str = "API Service") -> FakeKeeperParams:
    params = FakeKeeperParams()
    params.add_app(uid=APP, title=title)
    return params


class _ExtrasKsmCommand(FakeKsmCommand):
    remove_client_calls: list[dict[str, Any]] = []
    remove_all_client_calls: list[dict[str, Any]] = []
    remove_share_calls: list[dict[str, Any]] = []
    clients_state: list[tuple[str, str]] = [(CLIENT_ID, "bootstrap")]
    shares_state: dict[str, bool] = {REC_UID: False}

    @classmethod
    def reset(cls) -> None:
        super().reset()
        cls.remove_client_calls = []
        cls.remove_all_client_calls = []
        cls.remove_share_calls = []
        cls.clients_state = [(CLIENT_ID, "bootstrap")]
        cls.shares_state = {REC_UID: False}

    @staticmethod
    def resolve_secret_uids(_params: FakeKeeperParams, secret_uids: list[str]) -> list[str]:
        return list(secret_uids)

    @classmethod
    def get_app_info(cls, _params: FakeKeeperParams, app_uids: list[str] | str) -> list[Any]:
        uids = [app_uids] if isinstance(app_uids, str) else list(app_uids)
        return [
            types.SimpleNamespace(
                appRecordUid=uid,
                shares=[
                    types.SimpleNamespace(secretUid=suid, editable=edit)
                    for suid, edit in cls.shares_state.items()
                ],
                clients=[
                    types.SimpleNamespace(clientId=cid, id=cname)
                    for cid, cname in cls.clients_state
                ],
            )
            for uid in uids
        ]

    @classmethod
    def remove_client(
        cls,
        params: FakeKeeperParams,
        app_name_or_uid: str,
        client_names_and_hashes: list[str],
        force: bool = False,
    ) -> None:
        cls.remove_client_calls.append(
            {
                "app_name_or_uid": app_name_or_uid,
                "client_names_and_hashes": list(client_names_and_hashes),
                "force": force,
            }
        )
        cls.clients_state = [
            (cid, cname) for cid, cname in cls.clients_state if cid not in client_names_and_hashes
        ]

    @classmethod
    def remove_all_clients(
        cls,
        params: FakeKeeperParams,
        app_name_or_uid: str,
        force: bool,
    ) -> None:
        cls.remove_all_client_calls.append({"app_name_or_uid": app_name_or_uid, "force": force})

    @classmethod
    def add_client(
        cls,
        params: FakeKeeperParams,
        app_name_or_uid: str,
        count: int,
        unlock_ip: bool,
        first_access_expire_on: int,
        access_expire_in_min: int | None,
        *,
        client_name: str | None = None,
        config_init: str | None = None,
        silent: bool = True,
        client_type: int = 1,
    ) -> list[dict[str, str]]:
        cls.add_client_calls.append(
            {
                "app_name_or_uid": app_name_or_uid,
                "count": count,
                "unlock_ip": unlock_ip,
                "first_access_expire_on": first_access_expire_on,
                "access_expire_in_min": access_expire_in_min,
                "client_name": client_name,
                "config_init": config_init,
                "silent": silent,
                "client_type": client_type,
            }
        )
        out: list[dict[str, str]] = []
        for idx in range(count):
            cls.clients_state.append((f"new-client-{idx}", client_name or "cli"))
            row = {"deviceToken": f"fake-device-token-{idx}"}
            if config_init:
                row["config"] = f"fake-bootstrap-token-{idx}"
            else:
                row["oneTimeToken"] = f"US:fake-bootstrap-token-{idx}"
            out.append(row)
        return out

    @classmethod
    def remove_share(
        cls,
        params: FakeKeeperParams,
        app_name_or_uid: str,
        secret_uids: list[str],
    ) -> None:
        cls.remove_share_calls.append(
            {
                "app_name_or_uid": app_name_or_uid,
                "secret_uids": list(secret_uids),
            }
        )
        for suid in secret_uids:
            cls.shares_state.pop(suid, None)


def _install_fake_ksm_module(
    monkeypatch,
    command: type[Any] = _ExtrasKsmCommand,
    *,
    owned_app_uids: tuple[str, ...] = (),
) -> None:
    keepercommander_module = types.ModuleType("keepercommander")
    api_module = types.ModuleType("keepercommander.api")
    commands_module = types.ModuleType("keepercommander.commands")
    ksm_module = types.ModuleType("keepercommander.commands.ksm")
    setattr(keepercommander_module, "__path__", [])
    setattr(commands_module, "__path__", [])

    def sync_down(params):
        params.sync_calls += 1
        # Explicit independent native-owner fixture, never inferred from markers.
        params.record_owner_cache = {uid: RecordOwner(True, b"self") for uid in owned_app_uids}

    api_module.sync_down = sync_down
    setattr(keepercommander_module, "api", api_module)
    setattr(keepercommander_module, "commands", commands_module)
    setattr(commands_module, "ksm", ksm_module)
    ksm_module.KSMCommand = command
    monkeypatch.setitem(sys.modules, "keepercommander", keepercommander_module)
    monkeypatch.setitem(sys.modules, "keepercommander.api", api_module)
    monkeypatch.setitem(sys.modules, "keepercommander.commands", commands_module)
    monkeypatch.setitem(sys.modules, "keepercommander.commands.ksm", ksm_module)


def _provider(params: FakeKeeperParams) -> CommanderCliProvider:
    provider = CommanderCliProvider.__new__(CommanderCliProvider)
    provider._keeper_params = params
    provider._keeper_login_attempted = False
    provider._ksm_app_rows_cache = None
    provider._with_keeper_session_refresh = lambda operation: operation()
    provider._get_keeper_params = lambda: params
    return provider


def _apply(provider: CommanderCliProvider, change: Change, *, dry_run: bool = False):
    return provider.apply_ksm_plan(Plan("ksm", [change], []), dry_run=dry_run)


@pytest.fixture(autouse=True)
def _commander_apply_gate(monkeypatch) -> None:
    monkeypatch.setattr(commander_cli, "_ensure_keepercommander_version_for_apply", lambda: None)
    _ExtrasKsmCommand.reset()


def test_ksm_client_model_accepts_registration_defaults() -> None:
    manifest = load_ksm_manifest(
        {
            "schema": "keeper-ksm.v1",
            "apps": [{"uid_ref": "app.api", "name": "API Service"}],
            "clients": [
                {
                    "uid_ref": "client.bootstrap",
                    "app_uid_ref": "keeper-ksm:apps:app.api",
                }
            ],
        }
    )

    assert manifest.clients[0].count == 1
    assert manifest.clients[0].first_access_expires_in_min == 60
    assert ("client.bootstrap", "ksm_client") in manifest.iter_uid_refs()


def test_ksm_mock_provider_applies_client_create_and_replans_noop() -> None:
    manifest = load_ksm_manifest(
        {
            "schema": "keeper-ksm.v1",
            "apps": [{"uid_ref": "app.api", "name": "API Service"}],
            "clients": [
                {
                    "uid_ref": "client.bootstrap",
                    "app_uid_ref": "keeper-ksm:apps:app.api",
                    "name": "bootstrap",
                    "unlock_ip": True,
                }
            ],
        }
    )
    provider = KsmMockProvider("ksm")
    changes = compute_ksm_diff(manifest, provider.discover_ksm_state(), manifest_name="ksm")
    plan = build_plan("ksm", changes, ksm_apply_order(manifest))

    outcomes = provider.apply_ksm_plan(plan)
    replan = build_plan(
        "ksm",
        compute_ksm_diff(manifest, provider.discover_ksm_state(), manifest_name="ksm"),
        ksm_apply_order(manifest),
    )

    assert [outcome.action for outcome in outcomes] == ["create", "create"]
    assert provider.discover_ksm_state()["clients"][0]["uid_ref"] == "client.bootstrap"
    assert replan.is_clean


def test_ksm_mock_provider_deletes_client_when_allowed() -> None:
    manifest = load_ksm_manifest(
        {
            "schema": "keeper-ksm.v1",
            "apps": [{"uid_ref": "app.api", "name": "API Service"}],
        }
    )
    provider = KsmMockProvider("ksm")
    provider.seed_ksm_state(
        {
            "apps": [{"uid_ref": "app.api", "name": "API Service"}],
            "clients": [
                {
                    "uid_ref": "client.bootstrap",
                    "app_uid_ref": "keeper-ksm:apps:app.api",
                    "name": "bootstrap",
                }
            ],
        }
    )
    changes = compute_ksm_diff(
        manifest,
        provider.discover_ksm_state(),
        manifest_name="ksm",
        allow_delete=True,
    )
    plan = build_plan("ksm", changes, ksm_apply_order(manifest))

    provider.apply_ksm_plan(plan)

    assert provider.discover_ksm_state()["clients"] == []


def test_apply_ksm_client_create_calls_add_client_without_exposing_token(monkeypatch) -> None:
    params = _owned_params()
    _install_fake_ksm_module(monkeypatch, owned_app_uids=(APP,))
    provider = _provider(params)
    change = Change(
        kind=ChangeKind.CREATE,
        uid_ref="client.bootstrap",
        resource_type="ksm_client",
        title="bootstrap",
        after={
            "app_uid_ref": "keeper-ksm:apps:AAAAAAAAAAAAAAAAAAAAAA",
            "name": "bootstrap",
            "count": 2,
            "unlock_ip": True,
            "first_access_expires_in_min": 30,
            "access_expires_in_min": 120,
            "config_init": "json",
        },
    )

    outcomes = _apply(provider, change)

    assert outcomes[0].action == "create"
    assert _ExtrasKsmCommand.add_client_calls == [
        {
            "app_name_or_uid": "AAAAAAAAAAAAAAAAAAAAAA",
            "count": 2,
            "unlock_ip": True,
            "first_access_expire_on": 30,
            "access_expire_in_min": 120,
            "client_name": "bootstrap",
            "config_init": "json",
            "silent": True,
            "client_type": 1,
        }
    ]
    assert outcomes[0].details["tokens_created"] == 2
    assert "fake-bootstrap-token" not in json.dumps(outcomes[0].details)


def test_apply_ksm_client_create_dry_run_does_not_call_commander(monkeypatch) -> None:
    params = FakeKeeperParams()
    _install_fake_ksm_module(monkeypatch)
    provider = _provider(params)
    change = Change(
        kind=ChangeKind.CREATE,
        uid_ref="client.bootstrap",
        resource_type="ksm_client",
        title="bootstrap",
        after={"app_uid_ref": "keeper-ksm:apps:AAAAAAAAAAAAAAAAAAAAAA", "name": "bootstrap"},
    )

    outcomes = _apply(provider, change, dry_run=True)

    assert outcomes[0].details["dry_run"] is True
    assert outcomes[0].details["first_access_expire_on"] == 60
    assert _ExtrasKsmCommand.add_client_calls == []


def test_apply_ksm_client_create_requires_app_ref(monkeypatch) -> None:
    _install_fake_ksm_module(monkeypatch)
    provider = _provider(FakeKeeperParams())
    change = Change(
        kind=ChangeKind.CREATE,
        uid_ref="client.bootstrap",
        resource_type="ksm_client",
        title="bootstrap",
        after={"name": "bootstrap"},
    )

    with pytest.raises(CapabilityError) as excinfo:
        _apply(provider, change)

    assert "clients[].app_uid_ref" in (excinfo.value.next_action or "")


def test_apply_ksm_client_delete_calls_remove_client(monkeypatch) -> None:
    params = _owned_params()
    _install_fake_ksm_module(monkeypatch, owned_app_uids=(APP,))
    provider = _provider(params)
    change = Change(
        kind=ChangeKind.DELETE,
        uid_ref="client.bootstrap",
        resource_type="ksm_client",
        title="bootstrap",
        keeper_uid=f"AAAAAAAAAAAAAAAAAAAAAA|{CLIENT_ID}",
        before={
            "app_uid_ref": "keeper-ksm:apps:AAAAAAAAAAAAAAAAAAAAAA",
            "client_id": CLIENT_ID,
        },
    )

    outcomes = _apply(provider, change)

    assert outcomes[0].action == "delete"
    assert _ExtrasKsmCommand.remove_client_calls == [
        {
            "app_name_or_uid": "AAAAAAAAAAAAAAAAAAAAAA",
            "client_names_and_hashes": [CLIENT_ID],
            "force": True,
        }
    ]


def test_apply_ksm_client_delete_all_uses_remove_all_clients(monkeypatch) -> None:
    _install_fake_ksm_module(monkeypatch, owned_app_uids=(APP,))
    provider = _provider(_owned_params())
    change = Change(
        kind=ChangeKind.DELETE,
        uid_ref="client.all",
        resource_type="ksm_client",
        title="all clients",
        before={"app_uid_ref": "keeper-ksm:apps:AAAAAAAAAAAAAAAAAAAAAA", "client_id": "all"},
    )

    with pytest.raises(CapabilityError):
        _apply(provider, change)

    assert _ExtrasKsmCommand.remove_all_client_calls == []
    assert _ExtrasKsmCommand.remove_client_calls == []


def test_apply_ksm_client_delete_requires_identifier(monkeypatch) -> None:
    _install_fake_ksm_module(monkeypatch)
    provider = _provider(FakeKeeperParams())
    change = Change(
        kind=ChangeKind.DELETE,
        uid_ref="client.missing",
        resource_type="ksm_client",
        title="missing",
        before={"app_uid_ref": "keeper-ksm:apps:AAAAAAAAAAAAAAAAAAAAAA"},
    )

    with pytest.raises(CapabilityError) as excinfo:
        _apply(provider, change)

    assert "client_id/client_name" in (excinfo.value.next_action or "")


def test_apply_ksm_record_share_delete_calls_remove_share(monkeypatch) -> None:
    _install_fake_ksm_module(monkeypatch, owned_app_uids=(APP,))
    provider = _provider(_owned_params())
    change = Change(
        kind=ChangeKind.DELETE,
        uid_ref="share:keeper-ksm:apps:app.api:keeper-vault:records:rec.db",
        resource_type="ksm_record_share",
        title="app -> rec",
        keeper_uid=f"AAAAAAAAAAAAAAAAAAAAAA|{REC_UID}",
        before={
            "app_uid_ref": "keeper-ksm:apps:AAAAAAAAAAAAAAAAAAAAAA",
            "record_uid_ref": f"keeper-vault:records:{REC_UID}",
        },
    )

    outcomes = _apply(provider, change)

    assert outcomes[0].action == "delete"
    assert _ExtrasKsmCommand.remove_share_calls == [
        {"app_name_or_uid": "AAAAAAAAAAAAAAAAAAAAAA", "secret_uids": [REC_UID]}
    ]


def test_apply_ksm_record_share_delete_dry_run_resolves_shared_folder_ref(
    monkeypatch,
) -> None:
    _install_fake_ksm_module(monkeypatch)
    provider = _provider(FakeKeeperParams())
    change = Change(
        kind=ChangeKind.DELETE,
        uid_ref="share:keeper-ksm:apps:app.api:keeper-vault:shared-folders:sf.ops",
        resource_type="ksm_record_share",
        title="app -> shared folder",
        before={
            "app_uid_ref": "keeper-ksm:apps:AAAAAAAAAAAAAAAAAAAAAA",
            "shared_folder_uid_ref": "keeper-vault:shared-folders:SF_UID",
        },
    )

    outcomes = _apply(provider, change, dry_run=True)

    assert outcomes[0].details == {
        "dry_run": True,
        "app_uid": "AAAAAAAAAAAAAAAAAAAAAA",
        "secret_uid": "SF_UID",
    }
    assert _ExtrasKsmCommand.remove_share_calls == []


def test_apply_ksm_record_share_delete_requires_secret_uid(monkeypatch) -> None:
    _install_fake_ksm_module(monkeypatch)
    provider = _provider(FakeKeeperParams())
    change = Change(
        kind=ChangeKind.DELETE,
        uid_ref="share.missing",
        resource_type="ksm_record_share",
        title="missing",
        before={"app_uid_ref": "keeper-ksm:apps:AAAAAAAAAAAAAAAAAAAAAA"},
    )

    with pytest.raises(CapabilityError) as excinfo:
        _apply(provider, change)

    assert "app and secret UIDs" in excinfo.value.reason


def test_ksm_client_update_rotation_refuses_unsupported_client_update(monkeypatch) -> None:
    _install_fake_ksm_module(monkeypatch)
    provider = _provider(FakeKeeperParams())
    change = Change(
        kind=ChangeKind.UPDATE,
        uid_ref="client.bootstrap",
        resource_type="ksm_client",
        title="bootstrap",
        before={"app_uid_ref": "keeper-ksm:apps:AAAAAAAAAAAAAAAAAAAAAA", "client_id": "CLIENT_ID"},
        after={"rotate": True},
    )

    with pytest.raises(CapabilityError) as excinfo:
        _apply(provider, change)

    assert "KSM client update/edit is unsupported" in excinfo.value.reason


def test_ksm_access_record_update_reports_missing_ip_update(monkeypatch) -> None:
    _install_fake_ksm_module(monkeypatch)
    provider = _provider(FakeKeeperParams())
    change = Change(
        kind=ChangeKind.UPDATE,
        uid_ref="access.api",
        resource_type="ksm_access_record",
        title="access",
        before={"allowed_ips": ["198.51.100.10/32"]},
        after={"allowed_ips": ["198.51.100.11/32"]},
    )

    with pytest.raises(CapabilityError) as excinfo:
        _apply(provider, change)

    assert "`secrets-manager access update --allowed-ip`" in (excinfo.value.next_action or "")


def test_ksm_secret_folder_update_reports_missing_secret_move(monkeypatch) -> None:
    _install_fake_ksm_module(monkeypatch)
    provider = _provider(FakeKeeperParams())
    change = Change(
        kind=ChangeKind.UPDATE,
        uid_ref="secret.db",
        resource_type="ksm_secret_metadata",
        title="db",
        before={"folder_uid_ref": "keeper-vault:folders:old"},
        after={"folder_uid_ref": "keeper-vault:folders:new"},
    )

    with pytest.raises(CapabilityError) as excinfo:
        _apply(provider, change)

    assert "`secrets-manager secret move`" in (excinfo.value.next_action or "")


def test_ksm_master_key_rotation_reports_missing_rotate_key(monkeypatch) -> None:
    _install_fake_ksm_module(monkeypatch)
    provider = _provider(FakeKeeperParams())
    change = Change(
        kind=ChangeKind.UPDATE,
        uid_ref="app.api",
        resource_type="ksm_master_key_rotation",
        title="API Service",
        after={"rotate": True},
    )

    with pytest.raises(CapabilityError) as excinfo:
        _apply(provider, change)

    assert "`secrets-manager app rotate-key`" in (excinfo.value.next_action or "")


def test_ksm_diff_no_conflict_for_same_client_name_in_different_apps() -> None:
    """Identically-named clients in different apps must not produce CONFLICT rows.

    Before the ksm_diff._key_for fix the key was ``clients:{uid_ref}`` which
    caused two apps each owning a client named 'cursor' to collide and emit a
    false-positive 'duplicate live KSM key' CONFLICT row.  The corrected key is
    ``clients:{app_uid_ref}:{uid_ref}`` which is unique per app.
    """
    from keeper_manifest.core.ksm_diff import compute_ksm_diff

    # Desired: a new app with no clients
    manifest = load_ksm_manifest(
        {
            "schema": "keeper-ksm.v1",
            "apps": [{"uid_ref": "app.new", "name": "New App"}],
        }
    )
    # Live: two existing apps each with a client named 'cursor'
    live_state = {
        "apps": [
            {
                "uid_ref": "app.alpha",
                "name": "Alpha App",
                "keeper_uid": "APP_ALPHA",
            },
            {
                "uid_ref": "app.beta",
                "name": "Beta App",
                "keeper_uid": "APP_BETA",
            },
        ],
        "clients": [
            {
                "uid_ref": "cursor",
                "name": "cursor",
                "app_uid_ref": "keeper-ksm:apps:app.alpha",
                "keeper_uid": "APP_ALPHA|CLIENT_ALPHA",
            },
            {
                "uid_ref": "cursor",
                "name": "cursor",
                "app_uid_ref": "keeper-ksm:apps:app.beta",
                "keeper_uid": "APP_BETA|CLIENT_BETA",
            },
        ],
        "tokens": [],
        "record_shares": [],
        "config_outputs": [],
    }

    changes = compute_ksm_diff(manifest, live_state, manifest_name="test")
    conflicts = [c for c in changes if c.kind is ChangeKind.CONFLICT]

    assert conflicts == [], f"Expected no conflicts but got: {[c.reason for c in conflicts]}"


def test_ksm_diff_no_conflict_for_intra_app_duplicates_in_unmanaged_apps() -> None:
    """True intra-app duplicates in apps NOT referenced by the manifest are silent.

    When an existing vault app has two clients with the same name (a data
    quality issue), that duplicate must not block apply of a completely unrelated
    new app.  Only duplicates whose key overlaps with the desired manifest should
    become CONFLICT rows.
    """
    from keeper_manifest.core.ksm_diff import compute_ksm_diff

    # Desired: a new, unrelated app with a single record share - no clients
    manifest = load_ksm_manifest(
        {
            "schema": "keeper-ksm.v1",
            "apps": [{"uid_ref": "app.portal", "name": "Portal App"}],
        }
    )
    # Live: an unmanaged app with a genuine intra-app duplicate client
    live_state = {
        "apps": [
            {
                "uid_ref": "app.legacy",
                "name": "Legacy App",
                "keeper_uid": "APP_LEGACY",
            },
        ],
        "clients": [
            {
                "uid_ref": "cursor",
                "name": "cursor",
                "app_uid_ref": "keeper-ksm:apps:app.legacy",
                "keeper_uid": "APP_LEGACY|CLIENT_1",
            },
            {
                "uid_ref": "cursor",
                "name": "cursor",
                "app_uid_ref": "keeper-ksm:apps:app.legacy",
                "keeper_uid": "APP_LEGACY|CLIENT_2",
            },
        ],
        "tokens": [],
        "record_shares": [],
        "config_outputs": [],
    }

    changes = compute_ksm_diff(manifest, live_state, manifest_name="test")
    conflicts = [c for c in changes if c.kind is ChangeKind.CONFLICT]

    assert conflicts == [], (
        f"Unmanaged-app duplicates should not block apply but got: {[c.reason for c in conflicts]}"
    )


def test_ksm_diff_client_count_field_does_not_cause_spurious_update() -> None:
    """count/expiry fields are creation-only; they must not produce an UPDATE change.

    Regression for the "KSM client update has no editable fields" CapabilityError
    that occurs when a manifest declares count=1 (the schema default) and the live
    vault does not return that field in its readback - causing a delta that the edit
    argv builder cannot satisfy.
    """
    from keeper_manifest.core.ksm_diff import compute_ksm_diff

    manifest = load_ksm_manifest(
        {
            "schema": "keeper-ksm.v1",
            "apps": [{"uid_ref": "app.mcp", "name": "keeper-mcp-cursor"}],
            "clients": [
                {
                    "uid_ref": "client.mcp",
                    "app_uid_ref": "keeper-ksm:apps:app.mcp",
                    "name": "cursor-mcp-device",
                    "unlock_ip": True,
                    "count": 1,
                    "first_access_expires_in_min": 60,
                    "access_expires_in_min": 525600,
                }
            ],
        }
    )
    # Live: app and client exist - client readback includes Commander-internal
    # identifiers (client_id, short_id) and mirrors creation-time fields from
    # the desired payload; none of these should surface as drift.
    live_state = {
        "apps": [{"uid_ref": "app.mcp", "name": "keeper-mcp-cursor", "keeper_uid": "APP_MCP"}],
        "clients": [
            {
                "uid_ref": "client.mcp",
                "name": "cursor-mcp-device",
                "app_uid_ref": "keeper-ksm:apps:app.mcp",
                "unlock_ip": True,
                "client_id": "CaMccLluD6rXXXXXXXXXXX",
                "short_id": "mcp1",
                "keeper_uid": "APP_MCP|CaMccLluD6rXXXXXXXXXXX",
            }
        ],
        "tokens": [],
        "record_shares": [],
        "config_outputs": [],
    }

    changes = compute_ksm_diff(manifest, live_state, manifest_name="test")
    client_changes = [c for c in changes if c.resource_type == "ksm_client"]
    assert len(client_changes) == 1
    assert client_changes[0].kind is ChangeKind.NOOP, (
        f"client should be NOOP when only count/expiry differ but got "
        f"{client_changes[0].kind}: before={client_changes[0].before} after={client_changes[0].after}"
    )


def test_ksm_apply_record_share_resolves_noop_app_uid(monkeypatch) -> None:
    """Record share CREATEs must resolve a pre-existing (NOOP) app's uid_ref to its live UID.

    Regression for "Application 'ksm.demo.cursor-mcp' not found" - the apply
    engine was using the raw uid_ref leaf as the Commander app identifier when
    the app already existed (NOOP) and was not in app_uid_by_uid_ref.
    """
    share_add_calls: list[dict] = []

    class _ShareTrackingKsmCommand(_ExtrasKsmCommand):
        @staticmethod
        def resolve_secret_uids(params, secret_uids):
            return secret_uids

        @staticmethod
        def share_secret(*, params, app_uid, master_key, secret_uids, is_editable=False):
            share_add_calls.append({"app_uid": app_uid, "record_uids": secret_uids})

        @staticmethod
        def update_secrets_user_permissions(params, app_uid):
            pass

    _install_fake_ksm_module(monkeypatch, command=_ShareTrackingKsmCommand, owned_app_uids=(APP,))
    _ExtrasKsmCommand.reset()

    provider = _provider(_owned_params())
    # Stub the sharing resolver so uid_refs get resolved to fake Keeper UIDs.
    _UID_MAP = {"vault.demo.ci-token": REC_UID}
    provider._sharing_resolve_record_ref = lambda ref: _UID_MAP.get(ref, ref)

    # Manifest: add record shares to an app that already exists in the vault
    manifest = load_ksm_manifest(
        {
            "schema": "keeper-ksm.v1",
            "apps": [{"uid_ref": "app.mcp", "name": "keeper-mcp-cursor"}],
            "record_shares": [
                {
                    "app_uid_ref": "keeper-ksm:apps:app.mcp",
                    "record_uid_ref": "keeper-vault:records:vault.demo.ci-token",
                    "editable": False,
                }
            ],
        }
    )
    # Live: app exists (NOOP) with a real Keeper UID; share does not exist yet
    live_ksm = {
        "apps": [
            {
                "uid_ref": "app.mcp",
                "name": "keeper-mcp-cursor",
                "keeper_uid": "AAAAAAAAAAAAAAAAAAAAAA",
            }
        ],
        "clients": [],
        "tokens": [],
        "record_shares": [],
        "config_outputs": [],
    }

    from keeper_manifest.core.ksm_diff import compute_ksm_diff

    changes = compute_ksm_diff(manifest, live_ksm, manifest_name="test")
    plan = Plan(manifest_name="test", changes=changes)

    provider.apply_ksm_plan(plan, dry_run=False)

    assert len(share_add_calls) == 1, f"Expected 1 share add, got: {share_add_calls}"
    assert share_add_calls[0]["app_uid"] == "AAAAAAAAAAAAAAAAAAAAAA", (
        f"app_uid must be live Keeper UID, not uid_ref leaf; got: {share_add_calls[0]['app_uid']}"
    )
    assert share_add_calls[0]["record_uids"] == [REC_UID], (
        f"record uid must be resolved from uid_ref via marker; "
        f"got: {share_add_calls[0]['record_uids']}"
    )


def test_ksm_event_query_reports_missing_machine_readable_audit(monkeypatch) -> None:
    _install_fake_ksm_module(monkeypatch)
    provider = _provider(FakeKeeperParams())
    change = Change(
        kind=ChangeKind.CREATE,
        uid_ref="event.query",
        resource_type="ksm_event_query",
        title="KSM events",
        after={"since": "2026-05-01T00:00:00Z"},
    )

    with pytest.raises(CapabilityError) as excinfo:
        _apply(provider, change)

    assert "`secrets-manager event list --format json`" in (excinfo.value.next_action or "")
