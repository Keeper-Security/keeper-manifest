"""L083 - ``keeper-enterprise.v1`` apply wire: ``target_mc`` envelope + CLI dispatch.

ZZ2 Phase 2.4: role-attach apply failed with ``CommandError: enterprise-user: No such
user(s)`` when ``target_mc`` was set - MSP scope vs MC tenant mismatch on
``EnterpriseUserCommand`` unless the apply runs inside ``_with_mc_context``.

Regression coverage:

1. Provider: UPDATE (role attach) + ``target_mc`` wraps and passes MC-scoped params.
2. Provider: no ``target_mc`` → no ``_with_mc_context``.
3. Provider: ``_with_mc_context`` raises → error surfaces (CapabilityError path).
4. CLI + in-process shim: ``apply_enterprise_plan`` MUST receive ``manifest=`` keyword
   (parity with ``apply_ksm_plan`` / L082 admin-bootstrap dispatch discipline).
"""

from __future__ import annotations

import importlib
import textwrap
from pathlib import Path
from typing import Any

import pytest

from keeper_manifest.cli import main as cli_main_cmd
from keeper_manifest.cli.main import (
    EXIT_OK,
    ApplyOptions,
    _apply_manifest,
)
from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.models_enterprise import ENTERPRISE_FAMILY, EnterpriseManifestV1
from keeper_manifest.core.planner import Plan
from keeper_manifest.providers import commander_cli
from keeper_manifest.providers.commander_cli import CommanderCliProvider
from keeper_manifest.providers.mock import MockProvider

cli_main_module = importlib.import_module("keeper_manifest.cli.main")


def _attach_user_sidecar(params: Any, *, user_id: str = "1413508096851975") -> Any:
    import json
    import types

    from keeper_manifest.core.metadata import encode_marker
    from keeper_manifest.providers._commander import enterprise as ent_mod

    mname = "l083-target-mc-apply"
    params.record_cache = {
        "SC_1": {
            "data_unencrypted": json.dumps(
                {
                    "type": "general",
                    "title": ent_mod._enterprise_sidecar_title(params, mname),
                    "notes": json.dumps(
                        {
                            "kind": "km_sidecar_index",
                            "family": "keeper-enterprise.v1",
                            "enterprise_id": ent_mod._enterprise_sidecar_enterprise_id(params),
                            "manifest": mname,
                            "managed": {
                                "users": {
                                    user_id: {
                                        "uid_ref": "labadmin",
                                        "keeper_uid": user_id,
                                        "marker": encode_marker(
                                            uid_ref="labadmin",
                                            manifest=mname,
                                            resource_type="enterprise_user",
                                        ),
                                    }
                                }
                            },
                        }
                    ),
                }
            )
        }
    }
    params.record_owner_cache = {"SC_1": types.SimpleNamespace(owner=True, account="self")}
    return params


def _plan(*changes: Change) -> Plan:
    return Plan(
        manifest_name="l083-target-mc-apply",
        changes=list(changes),
        order=[c.uid_ref or "" for c in changes],
    )


def _provider(monkeypatch: pytest.MonkeyPatch, msp_params: object) -> CommanderCliProvider:
    # This fixture models command context switching, not a native vault snapshot.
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


def _update_user_role_attach_change() -> Change:
    """One UPDATE that only adds a role - shape of ZZ2 role-attach manifests."""
    return Change(
        kind=ChangeKind.UPDATE,
        uid_ref="labadmin",
        resource_type="enterprise_user",
        title="u@example.invalid",
        keeper_uid="1413508096851975",
        before={
            "uid_ref": "labadmin",
            "email": "u@example.invalid",
            "role_uid_refs": [],
            "team_uid_refs": [],
        },
        after={
            "uid_ref": "labadmin",
            "email": "u@example.invalid",
            "role_uid_refs": ["keeper-enterprise:roles:keeper-administrator"],
            "team_uid_refs": [],
        },
    )


def test_apply_enterprise_user_update_role_attach_with_target_mc_wraps_mc_context(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Role-attach UPDATE must run inside ``_with_mc_context`` when ``target_mc`` is set."""
    import sys
    import types

    msp_params = types.SimpleNamespace(enterprise={"users": [], "roles": [], "role_users": []})
    mc_params_obj = _attach_user_sidecar(
        types.SimpleNamespace(
            enterprise={
                "users": [
                    {"enterprise_user_id": 1413508096851975, "username": "u@example.invalid"}
                ],
                "roles": [{"role_id": 7701, "data": {"displayname": "Keeper Administrator"}}],
                "role_users": [],
                "managed_nodes": [{"role_id": 7701, "managed_node_id": 1}],
            }
        )
    )
    captured_params: list[object] = []

    keepercommander_module = types.ModuleType("keepercommander")
    commands_module = types.ModuleType("keepercommander.commands")
    enterprise_module = types.ModuleType("keepercommander.commands.enterprise")
    keepercommander_module.__path__ = []  # type: ignore[attr-defined]
    commands_module.__path__ = []  # type: ignore[attr-defined]
    keepercommander_module.commands = commands_module  # type: ignore[attr-defined]
    commands_module.enterprise = enterprise_module  # type: ignore[attr-defined]

    class FakeUserCmd:
        def execute(self, params: Any, **kwargs: Any) -> None:
            captured_params.append(params)
            for rid in kwargs.get("add_role") or []:
                params.enterprise["role_users"].append(
                    {"enterprise_user_id": 1413508096851975, "role_id": int(rid)}
                )

    enterprise_module.EnterpriseUserCommand = FakeUserCmd  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "keepercommander", keepercommander_module)
    monkeypatch.setitem(sys.modules, "keepercommander.commands", commands_module)
    monkeypatch.setitem(sys.modules, "keepercommander.commands.enterprise", enterprise_module)
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_handlers.enterprise.keeper_api_module",
        lambda: types.SimpleNamespace(execute_batch=None, query_enterprise=lambda _p: None),
    )

    provider = _provider(monkeypatch, msp_params)
    switch_calls: list[str | int] = []

    def fake_with_mc_context(mc: str | int, fn: Any) -> Any:
        switch_calls.append(mc)
        return fn(mc_params_obj)

    monkeypatch.setattr(provider, "_with_mc_context", fake_with_mc_context)

    manifest = EnterpriseManifestV1.model_validate(
        {"schema": ENTERPRISE_FAMILY, "target_mc": "acme-corp"}
    )
    role_noop = Change(
        kind=ChangeKind.NOOP,
        uid_ref="keeper-administrator",
        resource_type="enterprise_role",
        title="Keeper Administrator",
        keeper_uid="7701",
        before={"managed_node_uid_refs": ["keeper-enterprise:nodes:node.1"]},
        after={"uid_ref": "keeper-administrator", "name": "Keeper Administrator"},
        reason="external | role_id=7701",
    )

    outcomes = provider.apply_enterprise_plan(
        _plan(role_noop, _update_user_role_attach_change()),
        manifest,
        dry_run=False,
    )

    assert switch_calls == ["acme-corp"]
    assert [o.action for o in outcomes if o.uid_ref == "labadmin"] == ["update"]
    assert captured_params and captured_params[0] is mc_params_obj


def test_apply_enterprise_user_update_without_target_mc_skips_mc_context(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """No ``target_mc`` → MSP params go straight to ``EnterpriseUserCommand``."""
    import sys
    import types

    msp_params = _attach_user_sidecar(
        types.SimpleNamespace(
            enterprise={
                "users": [
                    {"enterprise_user_id": 1413508096851975, "username": "u@example.invalid"}
                ],
                "roles": [{"role_id": 7701, "data": {"displayname": "Keeper Administrator"}}],
                "role_users": [],
                "managed_nodes": [{"role_id": 7701, "managed_node_id": 1}],
            }
        )
    )
    captured_params: list[object] = []

    keepercommander_module = types.ModuleType("keepercommander")
    commands_module = types.ModuleType("keepercommander.commands")
    enterprise_module = types.ModuleType("keepercommander.commands.enterprise")
    keepercommander_module.__path__ = []  # type: ignore[attr-defined]
    commands_module.__path__ = []  # type: ignore[attr-defined]
    keepercommander_module.commands = commands_module  # type: ignore[attr-defined]
    commands_module.enterprise = enterprise_module  # type: ignore[attr-defined]

    class FakeUserCmd:
        def execute(self, params: Any, **kwargs: Any) -> None:
            captured_params.append(params)
            for rid in kwargs.get("add_role") or []:
                params.enterprise["role_users"].append(
                    {"enterprise_user_id": 1413508096851975, "role_id": int(rid)}
                )

    enterprise_module.EnterpriseUserCommand = FakeUserCmd  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "keepercommander", keepercommander_module)
    monkeypatch.setitem(sys.modules, "keepercommander.commands", commands_module)
    monkeypatch.setitem(sys.modules, "keepercommander.commands.enterprise", enterprise_module)
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_handlers.enterprise.keeper_api_module",
        lambda: types.SimpleNamespace(execute_batch=None, query_enterprise=lambda _p: None),
    )

    provider = _provider(monkeypatch, msp_params)

    def _must_not_switch(*_a: Any, **_kw: Any) -> Any:
        raise AssertionError("_with_mc_context must not run when target_mc is unset")

    monkeypatch.setattr(provider, "_with_mc_context", _must_not_switch)

    manifest = EnterpriseManifestV1.model_validate({"schema": ENTERPRISE_FAMILY})
    assert manifest.target_mc is None
    role_noop = Change(
        kind=ChangeKind.NOOP,
        uid_ref="keeper-administrator",
        resource_type="enterprise_role",
        title="Keeper Administrator",
        keeper_uid="7701",
        before={"managed_node_uid_refs": ["keeper-enterprise:nodes:node.1"]},
        after={"uid_ref": "keeper-administrator", "name": "Keeper Administrator"},
        reason="external | role_id=7701",
    )

    provider.apply_enterprise_plan(
        _plan(role_noop, _update_user_role_attach_change()),
        manifest,
        dry_run=False,
    )

    assert captured_params and captured_params[0] is msp_params


def test_apply_enterprise_target_mc_switch_failure_surfaces_capability_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Invalid / unreachable MC should surface a clear CapabilityError from the switch path."""

    def boom_switch(_mc: str | int, _fn: Any) -> Any:
        raise CapabilityError(
            reason="managed-company 'nosuch' did not load",
            next_action="verify msp-info lists the MC and permissions",
        )

    import sys
    import types

    msp_params = object()
    keepercommander_module = types.ModuleType("keepercommander")
    commands_module = types.ModuleType("keepercommander.commands")
    enterprise_module = types.ModuleType("keepercommander.commands.enterprise")
    keepercommander_module.__path__ = []  # type: ignore[attr-defined]
    commands_module.__path__ = []  # type: ignore[attr-defined]
    keepercommander_module.commands = commands_module  # type: ignore[attr-defined]
    commands_module.enterprise = enterprise_module  # type: ignore[attr-defined]

    class FakeUserCmd:
        def execute(self, *_a: Any, **_kw: Any) -> None:
            raise AssertionError("EnterpriseUserCommand must not run after switch failure")

    enterprise_module.EnterpriseUserCommand = FakeUserCmd  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "keepercommander", keepercommander_module)
    monkeypatch.setitem(sys.modules, "keepercommander.commands", commands_module)
    monkeypatch.setitem(sys.modules, "keepercommander.commands.enterprise", enterprise_module)

    provider = _provider(monkeypatch, msp_params)
    monkeypatch.setattr(provider, "_with_mc_context", boom_switch)

    manifest = EnterpriseManifestV1.model_validate(
        {"schema": ENTERPRISE_FAMILY, "target_mc": "nosuch"}
    )

    with pytest.raises(CapabilityError, match="managed-company 'nosuch' did not load"):
        provider.apply_enterprise_plan(
            _plan(_update_user_role_attach_change()),
            manifest,
            dry_run=False,
        )


def _enterprise_manifest_yaml(tmp_path: Path) -> Path:
    """Minimal ``keeper-enterprise.v1`` with ``target_mc`` + one user (mock plan → CREATE)."""
    body = textwrap.dedent(
        f"""\
        schema: {ENTERPRISE_FAMILY}
        target_mc: acme-corp
        users:
          - uid_ref: l083-cli-dispatch-user
            email: l083-cli-dispatch@example.invalid
        """
    )
    path = tmp_path / "l083-enterprise.yaml"
    path.write_text(body, encoding="utf-8")
    return path


class _EnterpriseDispatchSpy(MockProvider):
    """Records whether ``manifest=`` was passed as a keyword (KSM / L082 parity)."""

    def __init__(self, manifest_name: str) -> None:
        super().__init__(manifest_name)
        self.enterprise_apply_calls: int = 0
        self.enterprise_apply_records: list[dict[str, Any]] = []

    def apply_enterprise_plan(  # type: ignore[override]
        self,
        plan: Any,
        *args: Any,
        **kwargs: Any,
    ) -> list[Any]:
        self.enterprise_apply_calls += 1
        dry_run = bool(kwargs.pop("dry_run", False))
        manifest_in_kwargs = "manifest" in kwargs
        if manifest_in_kwargs:
            manifest = kwargs.pop("manifest")
        elif args:
            manifest = args[0]
            args = args[1:]
        else:
            manifest = None
        if args or kwargs:
            raise AssertionError(f"unexpected apply_enterprise_plan extras: {args!r} {kwargs!r}")
        self.enterprise_apply_records.append(
            {"manifest": manifest, "dry_run": dry_run, "manifest_in_kwargs": manifest_in_kwargs}
        )
        return super().apply_enterprise_plan(plan, manifest, dry_run=dry_run)


def test_cli_apply_enterprise_passes_manifest_keyword(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Click ``apply`` must call ``apply_enterprise_plan(..., manifest=bundle.enterprise, ...)``."""
    from click.testing import CliRunner

    manifest_path = _enterprise_manifest_yaml(tmp_path)
    spy = _EnterpriseDispatchSpy(ENTERPRISE_FAMILY)
    monkeypatch.setattr(cli_main_module, "MockProvider", lambda manifest_name: spy)

    result = CliRunner().invoke(
        cli_main_cmd,
        ["--provider", "mock", "apply", str(manifest_path), "--auto-approve"],
        catch_exceptions=False,
    )
    assert result.exit_code == EXIT_OK, result.output
    assert spy.enterprise_apply_calls == 1
    rec = spy.enterprise_apply_records[0]
    assert rec["manifest_in_kwargs"] is True
    assert rec["manifest"] is not None
    assert getattr(rec["manifest"], "target_mc", None) == "acme-corp"


def test_inprocess_shim_apply_enterprise_matches_cli_manifest_keyword(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """``_apply_manifest`` must pass ``manifest=`` the same way as click ``apply``."""
    manifest_path = _enterprise_manifest_yaml(tmp_path)
    spy = _EnterpriseDispatchSpy(ENTERPRISE_FAMILY)
    monkeypatch.setattr(cli_main_module, "MockProvider", lambda manifest_name: spy)

    exit_code = _apply_manifest(
        manifest_path,
        "mock",
        ApplyOptions(auto_approve=True),
    )
    assert exit_code == EXIT_OK
    assert spy.enterprise_apply_calls == 1
    rec = spy.enterprise_apply_records[0]
    assert rec["manifest_in_kwargs"] is True
    assert rec["manifest"] is not None
    assert getattr(rec["manifest"], "target_mc", None) == "acme-corp"
