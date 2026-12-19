"""``apply_enterprise_plan`` ``target_mc`` framing tests - Block 4.

Verifies that ``manifest.target_mc`` (added to the keeper-enterprise.v1 schema in
Phase C2) routes the entire apply through ``self._with_mc_context``. Dry-run
short-circuits the switch.
"""

from __future__ import annotations

import sys
import types
from typing import Any

import pytest

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.models_enterprise import EnterpriseManifestV1
from keeper_manifest.core.planner import Plan
from keeper_manifest.providers import commander_cli
from keeper_manifest.providers.commander_cli import CommanderCliProvider


def _plan(*changes: Change) -> Plan:
    return Plan(
        manifest_name="target-mc-test",
        changes=list(changes),
        order=[c.uid_ref or "" for c in changes],
    )


def _create_user_change(email: str = "alice@example.com") -> Change:
    return Change(
        kind=ChangeKind.CREATE,
        uid_ref="u1",
        resource_type="enterprise_user",
        title=email,
        keeper_uid="",
        before=None,
        after={"uid_ref": "u1", "email": email},
    )


def _provider(monkeypatch: pytest.MonkeyPatch, msp_params: object) -> CommanderCliProvider:
    # Context-switch wiring has no native vault/sidecar transport.
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_handlers.enterprise.EnterpriseHandler"
        "._sync_enterprise_ownership_sidecar",
        lambda *args: None,
    )
    provider = CommanderCliProvider.__new__(CommanderCliProvider)
    monkeypatch.setattr(commander_cli, "_ensure_keepercommander_version_for_apply", lambda: None)
    monkeypatch.setattr(provider, "_get_keeper_params", lambda: msp_params)
    monkeypatch.setattr(provider, "_with_keeper_session_refresh", lambda operation: operation())
    return provider


def _install_enterprise_module(
    monkeypatch: pytest.MonkeyPatch,
    *,
    user_command: type[Any] | None = None,
) -> None:
    keepercommander_module = types.ModuleType("keepercommander")
    commands_module = types.ModuleType("keepercommander.commands")
    enterprise_module = types.ModuleType("keepercommander.commands.enterprise")
    api_module = types.ModuleType("keepercommander.api")
    keepercommander_module.__path__ = []  # type: ignore[attr-defined]
    commands_module.__path__ = []  # type: ignore[attr-defined]
    keepercommander_module.commands = commands_module  # type: ignore[attr-defined]
    keepercommander_module.api = api_module  # type: ignore[attr-defined]
    commands_module.enterprise = enterprise_module  # type: ignore[attr-defined]
    if user_command is not None:
        enterprise_module.EnterpriseUserCommand = user_command  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "keepercommander", keepercommander_module)
    monkeypatch.setitem(sys.modules, "keepercommander.commands", commands_module)
    monkeypatch.setitem(sys.modules, "keepercommander.commands.enterprise", enterprise_module)
    monkeypatch.setitem(sys.modules, "keepercommander.api", api_module)


def test_apply_enterprise_plan_with_target_mc_wraps_in_switch_context(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """When manifest.target_mc is set, the inner apply runs inside _with_mc_context."""
    msp_params = object()
    mc_params_obj = object()
    captured_kwargs: list[dict[str, Any]] = []

    class FakeUserCmd:
        def execute(self, params: object, **kwargs: Any) -> None:
            captured_kwargs.append({"params": params, **kwargs})

    _install_enterprise_module(monkeypatch, user_command=FakeUserCmd)
    provider = _provider(monkeypatch, msp_params)

    switch_calls: list[str | int] = []

    def fake_with_mc_context(mc: str | int, fn: Any) -> Any:
        switch_calls.append(mc)
        return fn(mc_params_obj)

    monkeypatch.setattr(provider, "_with_mc_context", fake_with_mc_context)

    manifest = EnterpriseManifestV1.model_validate(
        {"schema": "keeper-enterprise.v1", "target_mc": "acme-corp"}
    )

    outcomes = provider.apply_enterprise_plan(_plan(_create_user_change()), manifest, dry_run=False)

    assert switch_calls == ["acme-corp"], "target_mc must route through _with_mc_context"
    assert [o.action for o in outcomes] == ["create"]
    # The Commander command must have received the MC-scoped params, not msp_params.
    assert captured_kwargs and captured_kwargs[0]["params"] is mc_params_obj


def test_apply_enterprise_plan_without_target_mc_uses_msp_params_directly(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """When manifest.target_mc is None, no switch happens and msp_params reaches Commander."""
    msp_params = object()
    captured_kwargs: list[dict[str, Any]] = []

    class FakeUserCmd:
        def execute(self, params: object, **kwargs: Any) -> None:
            captured_kwargs.append({"params": params, **kwargs})

    _install_enterprise_module(monkeypatch, user_command=FakeUserCmd)
    provider = _provider(monkeypatch, msp_params)

    def _must_not_switch(*_a: Any, **_kw: Any) -> Any:
        raise AssertionError("_with_mc_context must not run when target_mc is unset")

    monkeypatch.setattr(provider, "_with_mc_context", _must_not_switch)

    manifest = EnterpriseManifestV1.model_validate({"schema": "keeper-enterprise.v1"})
    assert manifest.target_mc is None

    outcomes = provider.apply_enterprise_plan(_plan(_create_user_change()), manifest, dry_run=False)

    assert [o.action for o in outcomes] == ["create"]
    assert captured_kwargs and captured_kwargs[0]["params"] is msp_params


def test_apply_enterprise_plan_dry_run_with_target_mc_does_not_switch(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Dry-run short-circuits the switch - no live Commander state is touched."""
    msp_params = object()

    class _NeverCalled:
        def execute(self, *_a: Any, **_kw: Any) -> None:
            raise AssertionError("EnterpriseUserCommand must not run in dry_run")

    _install_enterprise_module(monkeypatch, user_command=_NeverCalled)
    provider = _provider(monkeypatch, msp_params)

    def _must_not_switch(*_a: Any, **_kw: Any) -> Any:
        raise AssertionError("_with_mc_context must not run in dry_run")

    monkeypatch.setattr(provider, "_with_mc_context", _must_not_switch)

    manifest = EnterpriseManifestV1.model_validate(
        {"schema": "keeper-enterprise.v1", "target_mc": "acme-corp"}
    )

    outcomes = provider.apply_enterprise_plan(_plan(_create_user_change()), manifest, dry_run=True)

    assert [o.action for o in outcomes] == ["create"]
    assert outcomes[0].details.get("dry_run") is True


def test_apply_enterprise_plan_with_integer_target_mc(monkeypatch: pytest.MonkeyPatch) -> None:
    """Integer mc_enterprise_id forms must reach _with_mc_context unmodified."""
    msp_params = object()
    mc_params_obj = object()

    class FakeUserCmd:
        def execute(self, params: object, **kwargs: Any) -> None:
            pass

    _install_enterprise_module(monkeypatch, user_command=FakeUserCmd)
    provider = _provider(monkeypatch, msp_params)

    seen: list[Any] = []

    def fake_with_mc_context(mc: str | int, fn: Any) -> Any:
        seen.append(mc)
        return fn(mc_params_obj)

    monkeypatch.setattr(provider, "_with_mc_context", fake_with_mc_context)

    manifest = EnterpriseManifestV1.model_validate(
        {"schema": "keeper-enterprise.v1", "target_mc": 329108}
    )

    provider.apply_enterprise_plan(_plan(_create_user_change()), manifest, dry_run=False)

    assert seen == [329108]
