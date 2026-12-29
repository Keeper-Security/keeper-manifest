"""Regression tests for 2026-11-21 dogfood Batch 1 fixes:
PY-05, MSP-03, PY-06, PY-07, PY-17/MSP-04, MSP-07.
"""

from __future__ import annotations

import json
import sys
import types
from types import SimpleNamespace
from typing import Any

import pytest

from keeper_manifest.core.redact import REDACTED, redact, redact_command_output
from keeper_manifest.providers._commander.provider_helpers import (
    _durable_context_for_bundle,
    _with_resolved_mc,
)
from keeper_manifest.providers._commander_mixins import auth_as_user
from keeper_manifest.providers.commander_cli import CommanderCliProvider


def test_py05_durable_context_for_bundle_accepts_mc_params_and_scopes_identity() -> None:
    """PY-05: _durable_context_for_bundle accepts mc_params passed by _with_mc_context."""
    parent_params = SimpleNamespace(
        account_uid="msp-parent-uid",
        server="keepersecurity.com",
        rest_context=SimpleNamespace(server_base="https://keepersecurity.com/api/rest/"),
        enterprise={"enterprise_id": 326664},
    )
    mc_params_a = SimpleNamespace(
        account_uid="mc-admin-uid",
        server="keepersecurity.com",
        rest_context=SimpleNamespace(server_base="https://keepersecurity.com/api/rest/"),
        enterprise={"enterprise_id": 358193},
    )
    mc_params_b = SimpleNamespace(
        account_uid="mc-admin-uid",
        server="keepersecurity.com",
        rest_context=SimpleNamespace(server_base="https://keepersecurity.com/api/rest/"),
        enterprise={"enterprise_id": 358194},
    )

    class _FakeProvider:
        def __init__(self, mc_map: dict[str, Any]) -> None:
            self._mc_map = mc_map
            self.switched: list[Any] = []

        def _get_keeper_params(self) -> Any:
            return parent_params

        def _with_mc_context(self, mc: Any, fn: Any) -> Any:
            self.switched.append(mc)
            return fn(self._mc_map[str(mc)])

    prov = _FakeProvider({"358193": mc_params_a, "358194": mc_params_b})
    bundle_a = SimpleNamespace(enterprise=SimpleNamespace(target_mc=358193))
    bundle_b = SimpleNamespace(enterprise=SimpleNamespace(target_mc=358194))

    ctx_a = _durable_context_for_bundle(prov, bundle_a, "commander")
    ctx_b = _durable_context_for_bundle(prov, bundle_b, "commander")

    assert prov.switched == [358193, 358194]
    assert ctx_a.principal == "mc-admin-uid"
    assert ctx_a.tenant_id == "358193"
    assert ctx_a.target_mc == "358193"
    assert ctx_a.account_binding_verified is True
    assert ctx_a.key() != ctx_b.key()


def test_py05_with_resolved_mc_supports_zero_arg_and_one_arg_callbacks() -> None:
    mc_obj = SimpleNamespace(enterprise={"enterprise_id": 99})

    class _FakeProvider:
        def _with_mc_context(self, mc: Any, fn: Any) -> Any:
            return fn(mc_obj)

    bundle = SimpleNamespace(enterprise=SimpleNamespace(target_mc="demo-mc"))
    assert _with_resolved_mc(_FakeProvider(), bundle, "commander", lambda: "zero") == "zero"
    assert _with_resolved_mc(_FakeProvider(), bundle, "commander", lambda p: p) is mc_obj


def test_msp03_enterprise_info_session_expired_refreshes_and_retries(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """MSP-03: session_token_expired during query_enterprise triggers refresh + retry."""
    attempts = {"query": 0, "invalidate": 0}

    params_list = [
        SimpleNamespace(enterprise={}),
        SimpleNamespace(enterprise={"enterprise_name": "Acme MC"}),
    ]

    fake_api = types.ModuleType("keepercommander.api")

    def fake_query_enterprise(p: Any) -> None:
        attempts["query"] += 1
        if attempts["query"] == 1:
            print("KeeperApiError: session_token_expired", file=sys.stderr)
            p.enterprise = {}
        else:
            p.enterprise = {"enterprise_name": "Acme MC"}

    fake_api.query_enterprise = fake_query_enterprise  # type: ignore[attr-defined]

    fake_ent_mod = types.ModuleType("keepercommander.commands.enterprise")

    class _FakeEnterpriseInfoCommand:
        def get_parser(self) -> Any:
            import argparse

            p = argparse.ArgumentParser()
            p.add_argument("--format", default="json")
            return p

        def execute(self, p: Any, **_kw: Any) -> str:
            _ = p.enterprise["enterprise_name"]
            return json.dumps([{"name": "root"}])

    fake_ent_mod.EnterpriseInfoCommand = _FakeEnterpriseInfoCommand  # type: ignore[attr-defined]

    kc_mod = types.ModuleType("keepercommander")
    kc_mod.__path__ = []  # type: ignore[attr-defined]
    kc_mod.api = fake_api  # type: ignore[attr-defined]
    cmds_mod = types.ModuleType("keepercommander.commands")
    cmds_mod.__path__ = []  # type: ignore[attr-defined]
    cmds_mod.enterprise = fake_ent_mod  # type: ignore[attr-defined]
    kc_mod.commands = cmds_mod  # type: ignore[attr-defined]

    monkeypatch.setitem(sys.modules, "keepercommander", kc_mod)
    monkeypatch.setitem(sys.modules, "keepercommander.api", fake_api)
    monkeypatch.setitem(sys.modules, "keepercommander.commands", cmds_mod)
    monkeypatch.setitem(sys.modules, "keepercommander.commands.enterprise", fake_ent_mod)

    provider = CommanderCliProvider.__new__(CommanderCliProvider)
    idx = {"i": 0}

    def fake_get_params() -> Any:
        i = min(idx["i"], len(params_list) - 1)
        return params_list[i]

    def fake_invalidate() -> None:
        attempts["invalidate"] += 1
        idx["i"] += 1

    monkeypatch.setattr(provider, "_get_keeper_params", fake_get_params)
    monkeypatch.setattr(provider, "_invalidate_keeper_params", fake_invalidate)
    monkeypatch.setattr(provider, "_scrub_cmd_text", lambda _args, text: text)

    out = provider._run_enterprise_info_in_process(
        ["enterprise-info", "--format", "json"], command="enterprise-info"
    )
    assert json.loads(out) == [{"name": "root"}]
    assert attempts["query"] == 2
    assert attempts["invalidate"] == 1


def test_py06_switch_to_mc_restores_server_and_retries_after_throttle(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """PY-06: SwitchToMcCommand restores msp_params.server and retries once on NoneType+str / throttle."""
    kc_mod = types.ModuleType("keepercommander")
    kc_mod.__path__ = []  # type: ignore[attr-defined]
    cmds_mod = types.ModuleType("keepercommander.commands")
    cmds_mod.__path__ = []  # type: ignore[attr-defined]
    msp_mod = types.ModuleType("keepercommander.commands.msp")
    api_mod = types.ModuleType("keepercommander.api")

    api_mod.query_enterprise = lambda p: setattr(p, "enterprise", {"managed_companies": []})  # type: ignore[attr-defined]
    msp_mod.current_mc_id = None  # type: ignore[attr-defined]
    msp_mod.mc_params_dict = {}  # type: ignore[attr-defined]
    msp_mod.msp_params = None  # type: ignore[attr-defined]

    mc_params_obj = SimpleNamespace(enterprise={"enterprise_id": 777})
    state = {"calls": 0, "servers_seen": [], "invalidated": 0}

    class _FakeSwitchToMc:
        def execute(self, params: Any, **kwargs: Any) -> None:
            state["calls"] += 1
            state["servers_seen"].append(params.server)
            if state["calls"] == 1:
                params.server = None
                raise TypeError("unsupported operand type(s) for +: 'NoneType' and 'str'")
            assert params.server == "keepersecurity.com"
            msp_mod.current_mc_id = 777
            msp_mod.mc_params_dict[777] = mc_params_obj

    class _FakeSwitchToMsp:
        def execute(self, params: Any, **kwargs: Any) -> None:
            msp_mod.current_mc_id = None

    msp_mod.SwitchToMcCommand = _FakeSwitchToMc  # type: ignore[attr-defined]
    msp_mod.SwitchToMspCommand = _FakeSwitchToMsp  # type: ignore[attr-defined]
    kc_mod.commands = cmds_mod  # type: ignore[attr-defined]
    kc_mod.api = api_mod  # type: ignore[attr-defined]
    cmds_mod.msp = msp_mod  # type: ignore[attr-defined]

    monkeypatch.setitem(sys.modules, "keepercommander", kc_mod)
    monkeypatch.setitem(sys.modules, "keepercommander.api", api_mod)
    monkeypatch.setitem(sys.modules, "keepercommander.commands", cmds_mod)
    monkeypatch.setitem(sys.modules, "keepercommander.commands.msp", msp_mod)

    params_a = SimpleNamespace(
        server="keepersecurity.com",
        config={"server": "keepersecurity.com"},
        enterprise={"managed_companies": []},
    )
    params_b = SimpleNamespace(
        server=None,
        config={},
        enterprise={"managed_companies": []},
    )
    provider = CommanderCliProvider.__new__(CommanderCliProvider)
    monkeypatch.setattr(
        provider, "_get_keeper_params", lambda: params_a if state["invalidated"] == 0 else params_b
    )
    monkeypatch.setattr(
        provider,
        "_invalidate_keeper_params",
        lambda: state.__setitem__("invalidated", state["invalidated"] + 1),
    )

    got = provider._with_mc_context(777, lambda mc_p: mc_p)
    assert got is mc_params_obj
    assert state["calls"] == 2
    assert state["invalidated"] == 1
    assert state["servers_seen"] == ["keepersecurity.com", "keepersecurity.com"]


def test_py07_non_interactive_login_ui_approves_device_and_resumes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """PY-07: on_device_approval sends push, runs admin device approval, and calls step.resume()."""
    events: list[str] = []

    class _FakeLoginUi:
        pass

    class _FakeChannel:
        KeeperPush = "KEEPER_PUSH"

    class _FakeStep:
        def send_push(self, channel: Any) -> None:
            events.append(f"send_push:{channel}")

        def resume(self) -> None:
            events.append("resume")

    class _FakeFlow:
        def __init__(self, login_ui: Any) -> None:
            self._ui = login_ui

        def login(self, params: Any, *, new_password_if_reset_required: str) -> None:
            events.append(f"login:{params.user}")
            self._ui.on_device_approval(_FakeStep())

    kc_mod = types.ModuleType("keepercommander")
    kc_mod.__path__ = []  # type: ignore[attr-defined]
    auth_mod = types.ModuleType("keepercommander.auth")
    auth_mod.__path__ = []  # type: ignore[attr-defined]
    steps_mod = types.ModuleType("keepercommander.auth.login_steps")
    steps_mod.LoginUi = _FakeLoginUi  # type: ignore[attr-defined]
    steps_mod.DeviceApprovalChannel = _FakeChannel  # type: ignore[attr-defined]
    loginv3_mod = types.ModuleType("keepercommander.loginv3")
    loginv3_mod.LoginV3Flow = _FakeFlow  # type: ignore[attr-defined]
    api_mod = types.ModuleType("keepercommander.api")
    api_mod.query_enterprise = lambda p, force=False: events.append(f"query_enterprise:{force}")  # type: ignore[attr-defined]

    kc_mod.auth = auth_mod  # type: ignore[attr-defined]
    kc_mod.loginv3 = loginv3_mod  # type: ignore[attr-defined]
    kc_mod.api = api_mod  # type: ignore[attr-defined]
    auth_mod.login_steps = steps_mod  # type: ignore[attr-defined]

    monkeypatch.setitem(sys.modules, "keepercommander", kc_mod)
    monkeypatch.setitem(sys.modules, "keepercommander.auth", auth_mod)
    monkeypatch.setitem(sys.modules, "keepercommander.auth.login_steps", steps_mod)
    monkeypatch.setitem(sys.modules, "keepercommander.loginv3", loginv3_mod)
    monkeypatch.setitem(sys.modules, "keepercommander.api", api_mod)
    monkeypatch.setattr(
        auth_as_user,
        "_pre_approve_devices_for_user",
        lambda admin_p, email, *, device_id=None: events.append(f"approve:{email}"),
    )

    user_params = SimpleNamespace(user="mc-admin@augenblik.eu")
    admin_params = SimpleNamespace(enterprise={"users": []})

    auth_as_user._run_login_flow(
        user_params,
        new_password_if_reset_required="SuperStrong!123",  # pragma: allowlist secret
        admin_params=admin_params,
        target_email="mc-admin@augenblik.eu",
    )

    assert events == [
        "login:mc-admin@augenblik.eu",
        "send_push:KEEPER_PUSH",
        "query_enterprise:True",
        "approve:mc-admin@augenblik.eu",
        "resume",
    ]


def test_py07_on_device_approval_raises_when_no_admin_params(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class _FakeLoginUi:
        pass

    class _FakeFlow:
        def __init__(self, login_ui: Any) -> None:
            self._ui = login_ui

        def login(self, params: Any, *, new_password_if_reset_required: str) -> None:
            self._ui.on_device_approval(SimpleNamespace())

    kc_mod = types.ModuleType("keepercommander")
    kc_mod.__path__ = []  # type: ignore[attr-defined]
    auth_mod = types.ModuleType("keepercommander.auth")
    auth_mod.__path__ = []  # type: ignore[attr-defined]
    steps_mod = types.ModuleType("keepercommander.auth.login_steps")
    steps_mod.LoginUi = _FakeLoginUi  # type: ignore[attr-defined]
    loginv3_mod = types.ModuleType("keepercommander.loginv3")
    loginv3_mod.LoginV3Flow = _FakeFlow  # type: ignore[attr-defined]
    kc_mod.auth = auth_mod  # type: ignore[attr-defined]
    kc_mod.loginv3 = loginv3_mod  # type: ignore[attr-defined]
    auth_mod.login_steps = steps_mod  # type: ignore[attr-defined]

    monkeypatch.setitem(sys.modules, "keepercommander", kc_mod)
    monkeypatch.setitem(sys.modules, "keepercommander.auth", auth_mod)
    monkeypatch.setitem(sys.modules, "keepercommander.auth.login_steps", steps_mod)
    monkeypatch.setitem(sys.modules, "keepercommander.loginv3", loginv3_mod)

    with pytest.raises(RuntimeError, match="device_needs_approval"):
        auth_as_user._run_login_flow(
            SimpleNamespace(user="u@example.com"),
            new_password_if_reset_required="StrongPass!123",  # pragma: allowlist secret
        )


def test_py17_redact_preserves_booleans_policy_keys_and_counters() -> None:
    """PY-17 / MSP-04: Never over-redact booleans, 'true'/'false', or policy/counter keys."""
    payload = {
        "allow_rotate_credentials": True,
        "allow_secrets_manager": "true",  # pragma: allowlist secret
        "allow_something_else": "false",
        "minimum_master_password_length": 16,
        "tokens_created": 0,
        "secret_flag": "true",  # pragma: allowlist secret
        "token_enabled": "false",
        "real_secret": "supersecretvalue123",  # pragma: allowlist secret
        "password": "hunter2password",  # pragma: allowlist secret
    }
    redacted = redact(payload)
    assert redacted["allow_rotate_credentials"] is True
    assert redacted["allow_secrets_manager"] == "true"  # pragma: allowlist secret
    assert redacted["allow_something_else"] == "false"
    assert redacted["minimum_master_password_length"] == 16
    assert redacted["tokens_created"] == 0
    assert redacted["secret_flag"] == REDACTED  # pragma: allowlist secret
    assert redacted["token_enabled"] == REDACTED
    assert redacted["real_secret"] == REDACTED
    assert redacted["password"] == REDACTED

    rendered_json = json.dumps(
        {
            "allow_rotate_credentials": True,
            "allow_secrets_manager": True,
            "minimum_master_password_length": 16,
            "tokens_created": 0,
            "secret": "true",  # pragma: allowlist secret
            "token": "false",
        }
    )
    assert redact(rendered_json) == rendered_json
    assert redact_command_output(["--token", "true"], "status=true") == "status=true"
