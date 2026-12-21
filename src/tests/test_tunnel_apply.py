"""Tests for ``keeper-tunnel.v1`` apply routing."""

from __future__ import annotations

import importlib
import json
import sys
import types
from pathlib import Path
from typing import Any

import click
import pytest

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.models_tunnel import TunnelManifestV1
from keeper_manifest.core.planner import Plan
from keeper_manifest.providers import MockProvider
from keeper_manifest.providers._commander_handlers.tunnel import TunnelHandler
from keeper_manifest.providers.commander_cli import CommanderCliProvider

cli_main = importlib.import_module("keeper_manifest.cli.main")


def _build_cli_plan(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    manifest_text: str,
    provider: object,
) -> Plan:
    manifest_path = tmp_path / "manifest.yaml"
    manifest_path.write_text(manifest_text)
    monkeypatch.setattr(cli_main, "_make_provider", lambda *args, **kwargs: provider)
    with click.Context(cli_main.main) as ctx:
        cli_main.dispatch_main(ctx, "commander", None)
        return cli_main._build_plan(ctx, manifest_path, allow_delete=False)


def _plan(*changes: Change) -> Plan:
    return Plan(
        manifest_name="keeper-tunnel",
        changes=list(changes),
        order=[change.uid_ref or "" for change in changes],
    )


REC_UID = "TunnelRecUidCanonical1"
REC_1 = "TunnelRecUidCanonicalA"
REC_2 = "TunnelRecUidCanonicalB"
CFG_UID = "TunnelCfgUidCanonical1"


def _owned_tunnel_params() -> Any:
    return types.SimpleNamespace(
        record_cache={
            REC_UID: {"record_uid": REC_UID},
            REC_1: {"record_uid": REC_1},
            REC_2: {"record_uid": REC_2},
            CFG_UID: {"record_uid": CFG_UID},
        },
        record_owner_cache={
            REC_UID: types.SimpleNamespace(owner=True),
            REC_1: types.SimpleNamespace(owner=True),
            REC_2: types.SimpleNamespace(owner=True),
            CFG_UID: types.SimpleNamespace(owner=True),
        },
    )


def _provider(monkeypatch: pytest.MonkeyPatch) -> CommanderCliProvider:
    provider = CommanderCliProvider(folder_uid=None, manifest_source={"schema": "keeper-tunnel.v1"})
    params = _owned_tunnel_params()
    monkeypatch.setattr(provider, "_get_keeper_params", lambda: params)
    monkeypatch.setattr(provider, "_with_keeper_session_refresh", lambda fn: fn())
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_facade.keeper_api_module",
        lambda: types.SimpleNamespace(sync_down=lambda _p: None),
    )
    return provider


def _install_fake_tunnel_module(
    monkeypatch: pytest.MonkeyPatch,
    calls: list[tuple[str, Any, dict[str, Any]]],
) -> None:
    class FakePAMTunnelEditCommand:
        def execute(self, params: Any, **kwargs: Any) -> None:
            calls.append(("tunnel", params, kwargs))

    class FakePAMConnectionEditCommand:
        def execute(self, params: Any, **kwargs: Any) -> None:
            calls.append(("connection", params, kwargs))

    class FakePAMTunnelListCommand:
        def execute(self, params: Any, **kwargs: Any) -> str:
            tunnels = []
            for _kind, _p, kw in calls:
                rec = kw.get("record")
                if not rec:
                    continue
                if kw.get("disable_tunneling") is True or kw.get("connections") == "off":
                    continue
                tunnels.append({"record_uid": rec, "enabled": True})
            return json.dumps({"tunnels": tunnels})

    monkeypatch.setitem(
        sys.modules,
        "keepercommander.commands.tunnel_and_connections",
        types.SimpleNamespace(
            PAMTunnelEditCommand=FakePAMTunnelEditCommand,
            PAMConnectionEditCommand=FakePAMConnectionEditCommand,
            PAMTunnelListCommand=FakePAMTunnelListCommand,
        ),
    )


def test_mock_apply_tunnel_returns_outcomes() -> None:
    provider = MockProvider("keeper-tunnel")
    change = Change(
        kind=ChangeKind.CREATE,
        uid_ref="tunnel.db",
        resource_type="tunnel_config",
        title="DB tunnel",
        after={"record_uid": REC_UID, "enable_tunneling": True},
    )

    outcomes = provider.apply_tunnel_m_plan(_plan(change), dry_run=False)

    assert len(outcomes) == 1
    assert outcomes[0].uid_ref == "tunnel.db"
    assert outcomes[0].action == "create"
    assert outcomes[0].details["mock"] is True
    assert outcomes[0].details["family"] == "keeper-tunnel.v1"


def test_discover_tunnel_configs_parses_list_json(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[Any, dict[str, Any]]] = []

    class FakePAMTunnelListCommand:
        def execute(self, params: Any, **kwargs: Any) -> str:
            calls.append((params, kwargs))
            return json.dumps(
                {
                    "tunnels": [
                        {
                            "record_uid": REC_UID,
                            "name": "SSH Admin Tunnel",
                            "protocol": "ssh",
                            "enabled": True,
                        }
                    ]
                }
            )

    monkeypatch.setitem(
        sys.modules,
        "keepercommander.commands.tunnel_and_connections",
        types.SimpleNamespace(PAMTunnelListCommand=FakePAMTunnelListCommand),
    )
    provider = _provider(monkeypatch)
    params = provider._get_keeper_params()

    live = provider.discover_tunnel_configs(
        TunnelManifestV1.model_validate(
            {
                "schema": "keeper-tunnel.v1",
                "tunnels": [
                    {
                        "uid_ref": "tunnel.ssh-admin",
                        "name": "SSH Admin Tunnel",
                        "protocol": "ssh",
                    }
                ],
            }
        )
    )

    assert calls == [(params, {"format": "json"})]
    assert live == {
        REC_UID: {
            "record_uid": REC_UID,
            "name": "SSH Admin Tunnel",
            "protocol": "ssh",
            "enabled": True,
        }
    }


def test_tunnel_handler_discover_parses_list_json(monkeypatch: pytest.MonkeyPatch) -> None:
    class FakePAMTunnelListCommand:
        def execute(self, params: Any, **kwargs: Any) -> str:
            assert params == "PARAMS"
            assert kwargs == {"format": "json"}
            return json.dumps({"tunnels": [{"record_uid": REC_UID, "name": "SSH Admin"}]})

    monkeypatch.setitem(
        sys.modules,
        "keepercommander.commands.tunnel_and_connections",
        types.SimpleNamespace(PAMTunnelListCommand=FakePAMTunnelListCommand),
    )
    handler = TunnelHandler(get_keeper_params=lambda: "PARAMS")

    assert handler.discover_tunnel_configs(object()) == {
        REC_UID: {"record_uid": REC_UID, "name": "SSH Admin"}
    }


def test_plan_uses_tunnel_discover_snapshot(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    class Provider:
        def discover_tunnel_configs(self, manifest_source: object) -> dict[str, object]:
            assert isinstance(manifest_source, TunnelManifestV1)
            return {
                "tunnel.ssh-admin": {
                    "uid_ref": "tunnel.ssh-admin",
                    "name": "SSH Admin Tunnel",
                    "protocol": "ssh",
                    "enabled": True,
                },
                "binding.ssh-admin-gateway": {
                    "uid_ref": "binding.ssh-admin-gateway",
                    "tunnel_uid_ref": "keeper-tunnel:tunnels:tunnel.ssh-admin",
                    "gateway_uid_ref": "gw.lab",
                },
                "host.ssh-admin": {
                    "uid_ref": "host.ssh-admin",
                    "tunnel_uid_ref": "keeper-tunnel:tunnels:tunnel.ssh-admin",
                    "host": "admin.internal.example.com",
                    "port": 22,
                },
            }

        def unsupported_capabilities(self, _manifest: object) -> list[str]:
            return []

    plan = _build_cli_plan(
        monkeypatch,
        tmp_path,
        """
schema: keeper-tunnel.v1
tunnels:
  - uid_ref: tunnel.ssh-admin
    name: SSH Admin Tunnel
    protocol: ssh
gateway_bindings:
  - uid_ref: binding.ssh-admin-gateway
    tunnel_uid_ref: keeper-tunnel:tunnels:tunnel.ssh-admin
    gateway_uid_ref: gw.lab
host_mappings:
  - uid_ref: host.ssh-admin
    tunnel_uid_ref: keeper-tunnel:tunnels:tunnel.ssh-admin
    host: admin.internal.example.com
    port: 22
""",
        Provider(),
    )

    assert [change.kind for change in plan.changes] == [
        ChangeKind.NOOP,
        ChangeKind.NOOP,
        ChangeKind.NOOP,
    ]


def test_commander_apply_calls_tunnel_edit_command(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[tuple[str, Any, dict[str, Any]]] = []
    _install_fake_tunnel_module(monkeypatch, calls)
    provider = _provider(monkeypatch)
    params = provider._get_keeper_params()
    change = Change(
        kind=ChangeKind.UPDATE,
        uid_ref="tunnel.db",
        resource_type="tunnel_config",
        title="DB tunnel",
        before={"record_uid": REC_UID, "enable_tunneling": False},
        after={
            "record_uid": REC_UID,
            "enable_tunneling": True,
            "configuration": CFG_UID,
            "tunneling_override_port": 15432,
        },
    )

    outcomes = provider.apply_tunnel_m_plan(_plan(change), dry_run=False)

    assert outcomes[0].action == "update"
    assert outcomes[0].keeper_uid == REC_UID
    assert calls == [
        (
            "tunnel",
            params,
            {
                "record": REC_UID,
                "enable_tunneling": True,
                "config": CFG_UID,
                "tunneling_override_port": 15432,
                "silent": True,
            },
        )
    ]


def test_commander_apply_calls_connection_edit_command(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[tuple[str, Any, dict[str, Any]]] = []
    _install_fake_tunnel_module(monkeypatch, calls)
    provider = _provider(monkeypatch)
    params = provider._get_keeper_params()
    change = Change(
        kind=ChangeKind.UPDATE,
        uid_ref="connection.db",
        resource_type="connection_config",
        title="DB connection",
        after={
            "record_uid": REC_UID,
            "protocol": "postgresql",
            "connections_override_port": 15432,
        },
    )

    outcomes = provider.apply_tunnel_m_plan(_plan(change), dry_run=False)

    assert outcomes[0].action == "update"
    assert calls == [
        (
            "connection",
            params,
            {
                "record": REC_UID,
                "protocol": "postgresql",
                "connections_override_port": 15432,
                "silent": True,
            },
        )
    ]


def test_missing_record_uid_raises_capability_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider = _provider(monkeypatch)
    change = Change(
        kind=ChangeKind.CREATE,
        uid_ref="tunnel.symbolic",
        resource_type="tunnel_config",
        title="Symbolic tunnel",
        after={"enable_tunneling": True},
    )

    with pytest.raises(CapabilityError) as exc_info:
        provider.apply_tunnel_m_plan(_plan(change), dry_run=False)

    assert "record_uid" in exc_info.value.reason
    assert exc_info.value.next_action == "set record_uid to the PAM resource record UID"


def test_dry_run_does_not_call_commander(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[str, Any, dict[str, Any]]] = []
    _install_fake_tunnel_module(monkeypatch, calls)
    provider = _provider(monkeypatch)
    change = Change(
        kind=ChangeKind.CREATE,
        uid_ref="tunnel.db",
        resource_type="tunnel_config",
        title="DB tunnel",
        after={
            "record_uid": REC_UID,
            "enable_tunneling": False,
            "configuration": CFG_UID,
        },
    )

    outcomes = provider.apply_tunnel_m_plan(_plan(change), dry_run=True)

    assert calls == []
    assert outcomes[0].action == "create"
    assert outcomes[0].keeper_uid == REC_UID
    assert outcomes[0].details["dry_run"] is True


def test_tunnel_delete_requires_allow_delete(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[str, Any, dict[str, Any]]] = []
    _install_fake_tunnel_module(monkeypatch, calls)
    provider = _provider(monkeypatch)
    change = Change(
        kind=ChangeKind.DELETE,
        uid_ref="tunnel.db",
        resource_type="tunnel_config",
        title="DB tunnel",
        before={"record_uid": REC_UID, "enable_tunneling": True},
    )
    plan = _plan(change)

    with pytest.raises(CapabilityError, match="allow_delete"):
        provider.apply_tunnel_m_plan(plan, dry_run=False)
    assert calls == []


def test_tunnel_and_connection_delete_force_disable_when_allowed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[tuple[str, Any, dict[str, Any]]] = []
    _install_fake_tunnel_module(monkeypatch, calls)
    provider = _provider(monkeypatch)
    changes = [
        Change(
            kind=ChangeKind.DELETE,
            uid_ref="tunnel.db",
            resource_type="tunnel_config",
            title="DB tunnel",
            before={"record_uid": REC_1, "enable_tunneling": True},
        ),
        Change(
            kind=ChangeKind.DELETE,
            uid_ref="conn.db",
            resource_type="connection_config",
            title="DB conn",
            before={"record_uid": REC_2, "connections": "on"},
        ),
    ]
    plan = _plan(*changes)
    plan.allow_delete = True

    outcomes = provider.apply_tunnel_m_plan(plan, dry_run=False)

    assert [o.action for o in outcomes] == ["delete", "delete"]
    calls_by_kind = {kind: kw for kind, _params, kw in calls}
    assert set(calls_by_kind) == {"tunnel", "connection"}
    assert "enable_tunneling" not in calls_by_kind["tunnel"]
    assert calls_by_kind["tunnel"]["disable_tunneling"] is True
    assert calls_by_kind["connection"]["connections"] == "off"
