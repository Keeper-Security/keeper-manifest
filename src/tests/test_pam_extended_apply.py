"""Commander apply coverage for ``keeper-pam-extended.v1`` discovery rules.

As of 2026-05-16 (session 3b):
- ``pam_extended_discovery_rule`` → PAMGatewayActionDiscoverRuleAddCommand
  (keepercommander.commands.discoveryrotation, Commander 18.0.0).
- ``pam_extended_rotation_schedule`` → upstream-gap; raises CapabilityError immediately
  (named schedule API absent in Commander 18.0.0).
"""

from __future__ import annotations

import sys
import types
from typing import Any
from unittest.mock import patch

import pytest

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.planner import Plan
from keeper_manifest.providers import commander_cli as commander_cli_mod
from keeper_manifest.providers.commander_cli import CommanderCliProvider


def _provider(monkeypatch: pytest.MonkeyPatch) -> CommanderCliProvider:
    monkeypatch.setattr(
        commander_cli_mod, "resolve_safe_keeper_executable", lambda _bin: "/usr/bin/keeper"
    )
    provider = CommanderCliProvider(
        folder_uid="folder-uid",
        manifest_source={"schema": "keeper-pam-extended.v1"},
    )
    provider._keeper_params = object()
    monkeypatch.setattr(
        commander_cli_mod,
        "_ensure_keepercommander_version_for_apply",
        lambda: None,
    )
    return provider


def _install_fake_discoveryrotation(
    monkeypatch: pytest.MonkeyPatch,
    calls: list[tuple[str, object, dict[str, Any]]],
    initial_rules: list[dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """Monkeypatch keepercommander.commands.discoveryrotation with fake add/remove/list commands."""
    import json

    rules: list[dict[str, Any]] = [dict(r) for r in (initial_rules or [])]

    class _FakeRuleList:
        def execute(self, params: object, **kwargs: Any) -> None:
            print(json.dumps({"rules": rules}))

    class _FakeRuleAdd:
        def execute(self, params: object, **kwargs: Any) -> None:
            calls.append(("rule_add", params, kwargs))
            new_id = f"RULE-ADDED-{len(rules) + 1}"
            rules.append(
                {
                    "rule_id": new_id,
                    "name": str(kwargs.get("name") or ""),
                    "action": str(kwargs.get("rule_action") or "add"),
                    "priority": kwargs.get("priority", 1),
                    "statement": str(kwargs.get("statement") or ""),
                }
            )

    class _FakeRuleRemove:
        def execute(self, params: object, **kwargs: Any) -> None:
            calls.append(("rule_remove", params, kwargs))
            rid = str(kwargs.get("rule_id") or "")
            rules[:] = [r for r in rules if str(r.get("rule_id") or "") != rid]

    fake_dr = types.SimpleNamespace(
        PAMGatewayActionDiscoverRuleListCommand=_FakeRuleList,
        PAMGatewayActionDiscoverRuleAddCommand=_FakeRuleAdd,
        PAMGatewayActionDiscoverRuleRemoveCommand=_FakeRuleRemove,
    )
    monkeypatch.setitem(sys.modules, "keepercommander.commands.discoveryrotation", fake_dr)

    # Also stub keepercommander.api so sync_down doesn't fail
    fake_api = types.SimpleNamespace(sync_down=lambda params: None)
    monkeypatch.setitem(sys.modules, "keepercommander", types.SimpleNamespace(api=fake_api))
    monkeypatch.setitem(sys.modules, "keepercommander.api", fake_api)
    return rules


def _install_fake_rule_update(
    monkeypatch: pytest.MonkeyPatch,
    calls: list[tuple[str, object, dict[str, Any]]],
    rules: list[dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """Monkeypatch keepercommander.commands.discover.rule_update with fake update + list commands."""
    import json

    live_rules: list[dict[str, Any]] = (
        rules
        if rules is not None
        else [
            {
                "rule_id": "RULE-123",
                "name": "SSH hosts",
                "action": "ignore",
                "priority": 2,
                "statement": "recordType == 'pamMachine' and ip in ['10.0.0.0/24']",
            }
        ]
    )

    class _FakeRuleList:
        def execute(self, params: object, **kwargs: Any) -> None:
            print(json.dumps({"rules": live_rules}))

    class _FakeRuleUpdate:
        def execute(self, params: object, **kwargs: Any) -> None:
            calls.append(("rule_update", params, kwargs))
            rid = str(kwargs.get("rule_id") or "")
            for r in live_rules:
                if str(r.get("rule_id") or "") == rid:
                    if "rule_action" in kwargs:
                        r["action"] = kwargs["rule_action"]
                    if "priority" in kwargs:
                        r["priority"] = kwargs["priority"]
                    if "name" in kwargs:
                        r["name"] = kwargs["name"]
                    if "statement" in kwargs:
                        r["statement"] = kwargs["statement"]

    fake_dr = sys.modules.get("keepercommander.commands.discoveryrotation")
    if fake_dr is None or not hasattr(fake_dr, "PAMGatewayActionDiscoverRuleListCommand"):
        monkeypatch.setitem(
            sys.modules,
            "keepercommander.commands.discoveryrotation",
            types.SimpleNamespace(PAMGatewayActionDiscoverRuleListCommand=_FakeRuleList),
        )
    else:
        monkeypatch.setattr(fake_dr, "PAMGatewayActionDiscoverRuleListCommand", _FakeRuleList)

    fake_update = types.SimpleNamespace(PAMGatewayActionDiscoverRuleUpdateCommand=_FakeRuleUpdate)
    monkeypatch.setitem(sys.modules, "keepercommander.commands.discover.rule_update", fake_update)

    fake_api = types.SimpleNamespace(sync_down=lambda params: None)
    monkeypatch.setitem(sys.modules, "keepercommander", types.SimpleNamespace(api=fake_api))
    monkeypatch.setitem(sys.modules, "keepercommander.api", fake_api)
    return live_rules


# ---------------------------------------------------------------------------
# rotation_schedule - upstream-gap fail-fast
# ---------------------------------------------------------------------------


def test_schedule_create_raises_capability_error(monkeypatch: pytest.MonkeyPatch) -> None:
    """rotation_schedule CREATE raises CapabilityError before any live state is touched."""
    provider = _provider(monkeypatch)
    plan = Plan(
        manifest_name="keeper-pam-extended",
        order=["rot.db"],
        changes=[
            Change(
                kind=ChangeKind.CREATE,
                uid_ref="rot.db",
                resource_type="pam_extended_rotation_schedule",
                title="DB nightly",
                after={"name": "DB nightly", "cron_expr": "0 2 * * *", "config_uid": "CFG_UID"},
            )
        ],
    )

    with pytest.raises(CapabilityError) as exc_info:
        provider.apply_pam_extended_plan(plan)

    assert "upstream-gap" in exc_info.value.reason
    assert "pam rotation edit" in (exc_info.value.next_action or "")


def test_schedule_delete_raises_capability_error(monkeypatch: pytest.MonkeyPatch) -> None:
    """rotation_schedule DELETE also raises CapabilityError (same fail-fast guard)."""
    provider = _provider(monkeypatch)
    plan = Plan(
        manifest_name="keeper-pam-extended",
        order=["rot.db"],
        changes=[
            Change(
                kind=ChangeKind.DELETE,
                uid_ref="rot.db",
                resource_type="pam_extended_rotation_schedule",
                title="DB nightly",
                before={"name": "DB nightly", "cron_expr": "0 2 * * *", "config_uid": "CFG"},
            )
        ],
    )

    with pytest.raises(CapabilityError) as exc_info:
        provider.apply_pam_extended_plan(plan)

    assert "upstream-gap" in exc_info.value.reason


def test_schedule_dry_run_also_raises_capability_error(monkeypatch: pytest.MonkeyPatch) -> None:
    """Fail-fast fires even on dry_run - operators should learn about the gap at plan time."""
    provider = _provider(monkeypatch)
    provider._keeper_params = None
    monkeypatch.setattr(
        provider,
        "_get_keeper_params",
        lambda: (_ for _ in ()).throw(AssertionError("dry-run must not open a Commander session")),
    )
    plan = Plan(
        manifest_name="keeper-pam-extended",
        order=["rot.db"],
        changes=[
            Change(
                kind=ChangeKind.CREATE,
                uid_ref="rot.db",
                resource_type="pam_extended_rotation_schedule",
                title="DB nightly",
                after={"name": "DB nightly", "cron_expr": "0 2 * * *", "config_uid": "CFG_UID"},
            )
        ],
    )

    with pytest.raises(CapabilityError) as exc_info:
        provider.apply_pam_extended_plan(plan, dry_run=True)

    assert "upstream-gap" in exc_info.value.reason


# ---------------------------------------------------------------------------
# discovery_rule - PAMGatewayActionDiscoverRuleAddCommand
# ---------------------------------------------------------------------------


def test_rule_create_calls_discoveryrotation_add_command(monkeypatch: pytest.MonkeyPatch) -> None:
    """CREATE routes to PAMGatewayActionDiscoverRuleAddCommand with auto-built statement."""
    calls: list[tuple[str, object, dict[str, Any]]] = []
    _install_fake_discoveryrotation(monkeypatch, calls)
    provider = _provider(monkeypatch)
    params = provider._keeper_params
    # Stub sync_down path used inside _run_pam_discovery_rule_in_process
    monkeypatch.setattr(provider, "_with_keeper_session_refresh", lambda fn: fn())

    plan = Plan(
        manifest_name="keeper-pam-extended",
        order=["disc.ssh"],
        changes=[
            Change(
                kind=ChangeKind.CREATE,
                uid_ref="disc.ssh",
                resource_type="pam_extended_discovery_rule",
                title="SSH hosts",
                after={
                    "name": "SSH hosts",
                    "target_cidr": "10.0.0.0/16",
                    "protocol": "ssh",
                    "gateway_uid_ref": "GW-TEST-01",
                    "rule_action": "add",
                    "priority": 1,
                },
            )
        ],
    )

    outcomes = provider.apply_pam_extended_plan(plan)

    assert outcomes[0].action == "create"
    assert len(calls) == 1
    action, call_params, kwargs = calls[0]
    assert action == "rule_add"
    assert call_params is params
    assert kwargs["gateway"] == "GW-TEST-01"
    assert kwargs["rule_action"] == "add"
    assert kwargs["priority"] == 1
    stmt = kwargs["statement"]
    assert "pamMachine" in stmt
    assert "10.0.0.0/16" in stmt


def test_rule_create_dry_run_emits_argv(monkeypatch: pytest.MonkeyPatch) -> None:
    """Dry run emits commander_argv pointing to pam action discover rule add."""
    provider = _provider(monkeypatch)
    plan = Plan(
        manifest_name="keeper-pam-extended",
        order=["disc.ssh"],
        changes=[
            Change(
                kind=ChangeKind.CREATE,
                uid_ref="disc.ssh",
                resource_type="pam_extended_discovery_rule",
                title="SSH hosts",
                after={
                    "name": "SSH hosts",
                    "target_cidr": "10.0.0.0/16",
                    "protocol": "ssh",
                    "gateway_uid_ref": "GW-TEST-01",
                    "rule_action": "add",
                    "priority": 1,
                },
            )
        ],
    )

    outcomes = provider.apply_pam_extended_plan(plan, dry_run=True)

    assert outcomes[0].action == "create"
    assert outcomes[0].details["dry_run"] is True
    argv = outcomes[0].details["commander_argv"]
    assert argv[:5] == ["pam", "action", "discover", "rule", "add"]
    assert "--gateway" in argv
    assert "GW-TEST-01" in argv
    stmt_idx = argv.index("--statement")
    stmt = argv[stmt_idx + 1]
    assert "pamMachine" in stmt
    assert "10.0.0.0/16" in stmt


def test_rule_create_database_protocol_uses_pamdatabase(monkeypatch: pytest.MonkeyPatch) -> None:
    """protocol=database maps to recordType == 'pamDatabase' in the statement."""
    calls: list[tuple[str, object, dict[str, Any]]] = []
    _install_fake_discoveryrotation(monkeypatch, calls)
    provider = _provider(monkeypatch)
    monkeypatch.setattr(provider, "_with_keeper_session_refresh", lambda fn: fn())

    plan = Plan(
        manifest_name="keeper-pam-extended",
        order=["disc.db"],
        changes=[
            Change(
                kind=ChangeKind.CREATE,
                uid_ref="disc.db",
                resource_type="pam_extended_discovery_rule",
                title="DB hosts",
                after={
                    "name": "DB hosts",
                    "target_cidr": "192.168.1.0/24",
                    "protocol": "database",
                    "gateway_uid_ref": "GW-TEST-01",
                },
            )
        ],
    )

    outcomes = provider.apply_pam_extended_plan(plan, dry_run=True)

    stmt = outcomes[0].details["commander_argv"][
        outcomes[0].details["commander_argv"].index("--statement") + 1
    ]
    assert "pamDatabase" in stmt
    assert "192.168.1.0/24" in stmt


def test_rule_create_no_gateway_raises_capability_error(monkeypatch: pytest.MonkeyPatch) -> None:
    """discovery_rule without gateway_uid_ref raises CapabilityError at apply time."""
    provider = _provider(monkeypatch)
    plan = Plan(
        manifest_name="keeper-pam-extended",
        order=["disc.ssh"],
        changes=[
            Change(
                kind=ChangeKind.CREATE,
                uid_ref="disc.ssh",
                resource_type="pam_extended_discovery_rule",
                title="SSH hosts",
                after={
                    "name": "SSH hosts",
                    "target_cidr": "10.0.0.0/16",
                    "protocol": "ssh",
                    # gateway_uid_ref intentionally omitted
                },
            )
        ],
    )

    with pytest.raises(CapabilityError) as exc_info:
        provider.apply_pam_extended_plan(plan, dry_run=True)

    assert "gateway_uid_ref" in exc_info.value.reason


def test_discovery_rule_update_with_rule_id(monkeypatch: pytest.MonkeyPatch) -> None:
    """UPDATE with rule_id routes to PAMGatewayActionDiscoverRuleUpdateCommand."""
    calls: list[tuple[str, object, dict[str, Any]]] = []
    _install_fake_rule_update(monkeypatch, calls)
    provider = _provider(monkeypatch)
    params = provider._keeper_params

    plan = Plan(
        manifest_name="keeper-pam-extended",
        order=["disc.ssh"],
        changes=[
            Change(
                kind=ChangeKind.UPDATE,
                uid_ref="disc.ssh",
                resource_type="pam_extended_discovery_rule",
                title="SSH hosts",
                before={
                    "name": "SSH hosts",
                    "target_cidr": "10.0.0.0/24",
                    "protocol": "ssh",
                    "credential_uid_ref": "CRED",
                    "gateway_uid_ref": "GW-TEST-01",
                    "rule_id": "RULE-123",
                    "rule_action": "ignore",
                    "priority": 2,
                },
                after={
                    "name": "SSH hosts",
                    "target_cidr": "10.0.1.0/24",
                    "protocol": "ssh",
                    "credential_uid_ref": "CRED",
                    "gateway_uid_ref": "GW-TEST-01",
                    "rule_id": "RULE-123",
                    "rule_action": "prompt",
                    "priority": 5,
                },
            )
        ],
    )

    with patch.object(provider, "_with_keeper_session_refresh", side_effect=lambda fn: fn()):
        outcomes = provider.apply_pam_extended_plan(plan)

    assert outcomes[0].action == "update"
    assert len(calls) == 1
    action, call_params, kwargs = calls[0]
    assert action == "rule_update"
    assert call_params is params
    assert kwargs["gateway"] == "GW-TEST-01"
    assert kwargs["rule_id"] == "RULE-123"
    assert kwargs["rule_action"] == "prompt"
    assert kwargs["priority"] == 5
    assert "pamMachine" in kwargs["statement"]
    assert "10.0.1.0/24" in kwargs["statement"]


def test_discovery_rule_update_without_rule_id(monkeypatch: pytest.MonkeyPatch) -> None:
    """UPDATE without rule_id raises CapabilityError with list guidance."""
    provider = _provider(monkeypatch)
    plan = Plan(
        manifest_name="keeper-pam-extended",
        order=["disc.ssh"],
        changes=[
            Change(
                kind=ChangeKind.UPDATE,
                uid_ref="disc.ssh",
                resource_type="pam_extended_discovery_rule",
                title="SSH hosts",
                after={
                    "name": "SSH hosts",
                    "target_cidr": "10.0.1.0/24",
                    "protocol": "ssh",
                    "credential_uid_ref": "CRED",
                    "gateway_uid_ref": "GW-TEST-01",
                },
            )
        ],
    )

    with pytest.raises(CapabilityError) as exc_info:
        provider.apply_pam_extended_plan(plan, dry_run=True)

    assert "requires rule_id" in exc_info.value.reason
    assert "pam action discover rule list --gateway <gateway>" in (exc_info.value.next_action or "")


def test_discovery_rule_delete_removes_by_name(monkeypatch: pytest.MonkeyPatch) -> None:
    """DELETE requires rule_id (refuses name-only delete) and plan.allow_delete=True."""
    calls: list[tuple[str, object, dict[str, Any]]] = []
    _install_fake_discoveryrotation(
        monkeypatch,
        calls,
        initial_rules=[{"rule_id": "RULE-DEL-1", "name": "SSH hosts"}],
    )
    provider = _provider(monkeypatch)
    params = provider._keeper_params
    no_id_plan = Plan(
        manifest_name="keeper-pam-extended",
        order=["disc.ssh"],
        allow_delete=True,
        changes=[
            Change(
                kind=ChangeKind.DELETE,
                uid_ref="disc.ssh",
                resource_type="pam_extended_discovery_rule",
                title="SSH hosts",
                before={
                    "name": "SSH hosts",
                    "credential_uid_ref": "CRED",
                    "gateway_uid_ref": "GW-TEST-01",
                },
            )
        ],
    )
    with pytest.raises(CapabilityError, match="requires rule_id"):
        provider.apply_pam_extended_plan(no_id_plan)
    assert calls == []

    plan = Plan(
        manifest_name="keeper-pam-extended",
        order=["disc.ssh"],
        allow_delete=True,
        changes=[
            Change(
                kind=ChangeKind.DELETE,
                uid_ref="disc.ssh",
                resource_type="pam_extended_discovery_rule",
                title="SSH hosts",
                keeper_uid="RULE-DEL-1",
                before={
                    "name": "SSH hosts",
                    "credential_uid_ref": "CRED",
                    "gateway_uid_ref": "GW-TEST-01",
                },
            )
        ],
    )

    with patch.object(provider, "_with_keeper_session_refresh", side_effect=lambda fn: fn()):
        outcomes = provider.apply_pam_extended_plan(plan)

    assert outcomes[0].action == "delete"
    assert calls == [
        (
            "rule_remove",
            params,
            {"gateway": "GW-TEST-01", "rule_id": "RULE-DEL-1"},
        )
    ]


def test_rule_delete_calls_discoveryrotation_remove_command(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """DELETE routes to PAMGatewayActionDiscoverRuleRemoveCommand with rule_id."""
    calls: list[tuple[str, object, dict[str, Any]]] = []
    _install_fake_discoveryrotation(
        monkeypatch,
        calls,
        initial_rules=[{"rule_id": "RULE-DEL-2", "name": "SSH hosts"}],
    )
    provider = _provider(monkeypatch)
    params = provider._keeper_params
    monkeypatch.setattr(provider, "_with_keeper_session_refresh", lambda fn: fn())

    plan = Plan(
        manifest_name="keeper-pam-extended",
        order=["disc.ssh"],
        allow_delete=True,
        changes=[
            Change(
                kind=ChangeKind.DELETE,
                uid_ref="disc.ssh",
                resource_type="pam_extended_discovery_rule",
                title="SSH hosts",
                keeper_uid="RULE-DEL-2",
                before={
                    "name": "SSH hosts",
                    "credential_uid_ref": "CRED",
                    "gateway_uid_ref": "GW-TEST-01",
                },
            )
        ],
    )

    outcomes = provider.apply_pam_extended_plan(plan)

    assert outcomes[0].action == "delete"
    assert len(calls) == 1
    action, call_params, kwargs = calls[0]
    assert action == "rule_remove"
    assert call_params is params
    assert kwargs["gateway"] == "GW-TEST-01"
    assert kwargs["rule_id"] == "RULE-DEL-2"


def test_pam_extended_apply_rejects_unknown_resource_type(monkeypatch: pytest.MonkeyPatch) -> None:
    """Commander pam-extended hooks only handle discovery_rules (schedules/gateway are upstream-gap)."""
    provider = _provider(monkeypatch)
    plan = Plan(
        manifest_name="keeper-pam-extended",
        order=["pam.ext.gateway"],
        changes=[
            Change(
                kind=ChangeKind.CREATE,
                uid_ref="pam.ext.gateway",
                resource_type="pam_extended_gateway_config",
                title="edge-gateway",
                after={
                    "gateway_uid_ref": "gw.edge",
                    "network_segment": "dmz",
                    "health_check_interval_s": 30,
                },
            )
        ],
    )

    with pytest.raises(CapabilityError):
        provider.apply_pam_extended_plan(plan)


def test_discover_pam_extended_queries_rule_list_and_update_uses_keeper_uid(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """discover_pam_extended reads rules via PAMGatewayActionDiscoverRuleListCommand and UPDATE uses keeper_uid."""
    import json

    class _FakeRuleList:
        def execute(self, _params: object, **kwargs: Any) -> None:
            assert kwargs.get("gateway") == "GW-TEST-01"
            assert kwargs.get("format") == "json"
            print(
                json.dumps(
                    {
                        "gateway": "GW-TEST-01",
                        "rules": [
                            {
                                "rule_id": "RULE-LIVE-99",
                                "name": "SSH hosts",
                                "action": "ADD",
                                "priority": 1,
                                "rule": "recordType == 'pamMachine' and ip in ['192.168.0.0/16']",
                            }
                        ],
                    }
                )
            )

    fake_dr = types.SimpleNamespace(PAMGatewayActionDiscoverRuleListCommand=_FakeRuleList)
    monkeypatch.setitem(sys.modules, "keepercommander.commands.discoveryrotation", fake_dr)

    provider = _provider(monkeypatch)
    manifest_source = {
        "schema": "keeper-pam-extended.v1",
        "discovery_rules": [
            {
                "uid_ref": "disc.ssh",
                "name": "SSH hosts",
                "target_cidr": "10.0.0.0/16",
                "protocol": "ssh",
                "gateway_uid_ref": "keeper-pam:gateways:GW-TEST-01",
                "rule_action": "add",
                "priority": 1,
            }
        ],
    }

    live = provider.discover_pam_extended(manifest_source)
    assert len(live["discovery_rules"]) == 1
    assert live["discovery_rules"][0]["keeper_uid"] == "RULE-LIVE-99"
    assert live["discovery_rules"][0].get("target_cidr") == "192.168.0.0/16"

    # Verify UPDATE falls back to keeper_uid when rule_id is not hardcoded in manifest
    calls: list[tuple[str, object, dict[str, Any]]] = []
    _install_fake_rule_update(
        monkeypatch,
        calls,
        rules=[
            {
                "rule_id": "RULE-LIVE-99",
                "name": "SSH hosts",
                "action": "add",
                "priority": 1,
                "statement": "recordType == 'pamMachine' and ip in ['192.168.0.0/16']",
            }
        ],
    )
    plan = Plan(
        manifest_name="keeper-pam-extended",
        order=["disc.ssh"],
        changes=[
            Change(
                kind=ChangeKind.UPDATE,
                uid_ref="disc.ssh",
                resource_type="pam_extended_discovery_rule",
                title="SSH hosts",
                keeper_uid="RULE-LIVE-99",
                before={"priority": 1},
                after={
                    "name": "SSH hosts",
                    "target_cidr": "10.0.0.0/16",
                    "protocol": "ssh",
                    "gateway_uid_ref": "GW-TEST-01",
                    "priority": 3,
                },
            )
        ],
    )
    with patch.object(provider, "_with_keeper_session_refresh", side_effect=lambda fn: fn()):
        outcomes = provider.apply_pam_extended_plan(plan)

    assert outcomes[0].action == "update"
    assert calls[0][2]["rule_id"] == "RULE-LIVE-99"
    assert calls[0][2]["priority"] == 3
