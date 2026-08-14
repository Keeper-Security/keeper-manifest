"""Commander in-process PAM gateway lifecycle helpers."""

from __future__ import annotations

import argparse
import sys
import types
from typing import Any

from keeper_manifest.providers.commander_cli import CommanderCliProvider
from tests._fakes.commander import FakeKeeperParams


class _FakeApi:
    @staticmethod
    def sync_down(params: FakeKeeperParams) -> None:
        params.sync_calls += 1


class _FakeGatewayCommand:
    calls: list[dict[str, Any]] = []

    @classmethod
    def reset(cls) -> None:
        cls.calls = []

    def execute(self, params: FakeKeeperParams, **kwargs: Any) -> str:
        self.__class__.calls.append({"params": params, "kwargs": kwargs})
        return "gateway-result"


class _FakeGatewayNew(_FakeGatewayCommand):
    def get_parser(self) -> argparse.ArgumentParser:
        parser = argparse.ArgumentParser(prog="pam gateway new")
        parser.add_argument("--name", dest="gateway_name", required=True)
        parser.add_argument("--application", dest="ksm_app", required=True)
        parser.add_argument("--return_value", dest="return_value", action="store_true")
        parser.add_argument("--config-init", dest="config_init", choices=["json", "b64"])
        parser.add_argument("--token-expires-in-min", dest="token_expire_in_min", type=int)
        return parser


class _FakeGatewayEdit(_FakeGatewayCommand):
    def get_parser(self) -> argparse.ArgumentParser:
        parser = argparse.ArgumentParser(prog="pam gateway edit")
        parser.add_argument("--gateway", dest="gateway", required=True)
        parser.add_argument("--name", dest="gateway_name")
        parser.add_argument("--node-id", dest="node_id")
        return parser


class _FakeGatewayRemove(_FakeGatewayCommand):
    def get_parser(self) -> argparse.ArgumentParser:
        parser = argparse.ArgumentParser(prog="pam gateway remove")
        parser.add_argument("--gateway", dest="gateway", required=True)
        return parser


def _install_fake_gateway_module(monkeypatch) -> None:
    keepercommander_module = types.ModuleType("keepercommander")
    api_module = types.ModuleType("keepercommander.api")
    commands_module = types.ModuleType("keepercommander.commands")
    discovery_module = types.ModuleType("keepercommander.commands.discoveryrotation")
    setattr(keepercommander_module, "__path__", [])
    setattr(commands_module, "__path__", [])
    api_module.sync_down = _FakeApi.sync_down
    discovery_module.PAMCreateGatewayCommand = _FakeGatewayNew
    discovery_module.PAMEditGatewayCommand = _FakeGatewayEdit
    discovery_module.PAMGatewayRemoveCommand = _FakeGatewayRemove
    monkeypatch.setitem(sys.modules, "keepercommander", keepercommander_module)
    monkeypatch.setitem(sys.modules, "keepercommander.api", api_module)
    monkeypatch.setitem(sys.modules, "keepercommander.commands", commands_module)
    monkeypatch.setitem(
        sys.modules,
        "keepercommander.commands.discoveryrotation",
        discovery_module,
    )


def _provider(params: FakeKeeperParams) -> CommanderCliProvider:
    provider = CommanderCliProvider.__new__(CommanderCliProvider)
    provider._keeper_params = params
    provider._keeper_login_attempted = False
    provider._with_keeper_session_refresh = lambda operation: operation()
    provider._get_keeper_params = lambda: params
    return provider


def test_pam_gateway_new_uses_commander_command_parser(monkeypatch) -> None:
    params = FakeKeeperParams()
    _install_fake_gateway_module(monkeypatch)
    _FakeGatewayNew.reset()
    provider = _provider(params)

    result = provider._pam_gateway_new("New Gateway", "Gateway App")

    assert result == "gateway-result"
    assert _FakeGatewayNew.calls[0]["kwargs"] == {
        "gateway_name": "New Gateway",
        "ksm_app": "Gateway App",
        "return_value": True,
        "config_init": "b64",
        "token_expire_in_min": None,
    }
    assert params.sync_calls == 1


def test_pam_gateway_edit_and_remove_use_expected_argv_shape(monkeypatch) -> None:
    params = FakeKeeperParams()
    _install_fake_gateway_module(monkeypatch)
    _FakeGatewayEdit.reset()
    _FakeGatewayRemove.reset()
    provider = _provider(params)

    provider._pam_gateway_edit(gateway="GW_UID", name="Renamed Gateway", node_id="123")
    provider._pam_gateway_remove("GW_UID")

    assert _FakeGatewayEdit.calls[0]["kwargs"] == {
        "gateway": "GW_UID",
        "gateway_name": "Renamed Gateway",
        "node_id": "123",
    }
    assert _FakeGatewayRemove.calls[0]["kwargs"] == {"gateway": "GW_UID"}


def test_pam_gateway_new_triggers_sync(monkeypatch) -> None:
    """_pam_gateway_new must trigger a sync_down after creation."""
    params = FakeKeeperParams()
    _install_fake_gateway_module(monkeypatch)
    _FakeGatewayNew.reset()
    provider = _provider(params)

    provider._pam_gateway_new("Sync Gateway", "Sync App")

    assert params.sync_calls == 1


def test_pam_gateway_edit_optional_node_id_is_none(monkeypatch) -> None:
    """_pam_gateway_edit must pass node_id=None when not provided."""
    params = FakeKeeperParams()
    _install_fake_gateway_module(monkeypatch)
    _FakeGatewayEdit.reset()
    provider = _provider(params)

    provider._pam_gateway_edit(gateway="GW2", name="Renamed")

    assert _FakeGatewayEdit.calls[0]["kwargs"]["node_id"] is None
    assert _FakeGatewayEdit.calls[0]["kwargs"]["gateway_name"] == "Renamed"


def test_pam_gateway_remove_calls_exactly_once(monkeypatch) -> None:
    """_pam_gateway_remove must call the remove command exactly once."""
    params = FakeKeeperParams()
    _install_fake_gateway_module(monkeypatch)
    _FakeGatewayRemove.reset()
    provider = _provider(params)

    provider._pam_gateway_remove("GW_REMOVE")
    provider._pam_gateway_remove("GW_REMOVE_2")

    assert len(_FakeGatewayRemove.calls) == 2
    gateways = [c["kwargs"]["gateway"] for c in _FakeGatewayRemove.calls]
    assert gateways == ["GW_REMOVE", "GW_REMOVE_2"]


def test_msp_gateway_ksm_client_type(monkeypatch) -> None:
    """BUG-14 regression: _pam_gateway_new must use config_init='b64' so Commander
    internally selects the DISCOVERY_AND_ROTATION_CONTROLLER client type.

    Using 'secrets-manager client add' (client_type=REGULAR) causes HTTP 401 when
    the PAM gateway container authenticates with Keeper.  The correct path is
    'pam gateway new --config-init b64' which forces the controller client type.
    """
    params = FakeKeeperParams()
    _install_fake_gateway_module(monkeypatch)
    _FakeGatewayNew.reset()
    provider = _provider(params)

    provider._pam_gateway_new("GW-HEALTHCARE-01", "PAM-App")

    assert len(_FakeGatewayNew.calls) == 1, "gateway new must be called exactly once"
    kwargs = _FakeGatewayNew.calls[0]["kwargs"]
    assert kwargs.get("config_init") == "b64", (
        "BUG-14: must pass config_init='b64' to pam gateway new so Commander "
        "selects DISCOVERY_AND_ROTATION_CONTROLLER - using config_init=None or "
        "'json' results in a REGULAR KSM client and HTTP 401 on gateway startup."
    )
    assert kwargs.get("return_value") is True, (
        "return_value must be True for gateway config capture"
    )
