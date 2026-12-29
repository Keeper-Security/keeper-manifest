"""keeper-enterprise.v1 plan/apply wiring tests (mock + Commander stub)."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from keeper_manifest.core import build_plan
from keeper_manifest.core.diff import ChangeKind
from keeper_manifest.core.enterprise_diff import compute_enterprise_diff
from keeper_manifest.core.enterprise_graph import build_enterprise_graph, enterprise_apply_order
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.models_enterprise import EnterpriseManifestV1
from keeper_manifest.providers import commander_cli
from keeper_manifest.providers.commander_cli import CommanderCliProvider
from keeper_manifest.providers.mock import MockProvider


@pytest.fixture(autouse=True)
def _command_wire_only(monkeypatch: pytest.MonkeyPatch) -> None:
    # These command stubs have no native vault transport. Dedicated sidecar
    # safety tests exercise ownership and persistence without this isolation.
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_handlers.enterprise.EnterpriseHandler"
        "._sync_enterprise_ownership_sidecar",
        lambda *args: None,
    )


def _manifest() -> EnterpriseManifestV1:
    raw = {
        "schema": "keeper-enterprise.v1",
        "nodes": [{"uid_ref": "n-root", "name": "Root"}],
        "teams": [
            {
                "uid_ref": "t1",
                "name": "Alpha",
                "node_uid_ref": "keeper-enterprise:nodes:n-root",
            },
        ],
    }
    m = EnterpriseManifestV1.model_validate(raw)
    build_enterprise_graph(m)
    return m


def test_enterprise_mock_plan_has_create_rows() -> None:
    manifest = _manifest()
    changes = compute_enterprise_diff(manifest, None, manifest_name="lab")
    creates = [c for c in changes if c.kind is ChangeKind.CREATE]
    assert len(creates) >= 2
    assert any(c.resource_type == "enterprise_team" for c in creates)


def test_enterprise_mock_apply_succeeds() -> None:
    manifest = _manifest()
    changes = compute_enterprise_diff(manifest, None, manifest_name="lab")
    order = enterprise_apply_order(manifest)
    plan = build_plan("lab", changes, order)
    prov = MockProvider("lab")
    out = prov.apply_enterprise_plan(plan, manifest, dry_run=False)
    assert any(o.action == "create" for o in out)
    assert all(o.action != "conflict" for o in out)


def test_enterprise_commander_apply_team_create_requires_native_readback(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    manifest = _manifest()
    changes = compute_enterprise_diff(manifest, None, manifest_name="lab")
    team_change = next(c for c in changes if c.resource_type == "enterprise_team")
    order = enterprise_apply_order(manifest)
    plan = build_plan("lab", [team_change], order)
    src = manifest.model_dump(mode="python", exclude_none=True, by_alias=True)
    prov = CommanderCliProvider(folder_uid=None, manifest_source=src)
    refresh_calls: list[object] = []

    def fake_refresh(self: CommanderCliProvider, operation: object) -> None:
        refresh_calls.append(operation)

    monkeypatch.setattr(commander_cli, "_ensure_keepercommander_version_for_apply", lambda: None)
    monkeypatch.setattr(CommanderCliProvider, "_with_keeper_session_refresh", fake_refresh)

    with pytest.raises(CapabilityError, match="exact native UID readback"):
        prov.apply_enterprise_plan(plan, manifest, dry_run=False)
    assert refresh_calls


def _update_change(resource_type: str, before: dict, after: dict) -> object:
    """Build a minimal ChangeKind.UPDATE Change object for testing."""
    from keeper_manifest.core.diff import Change, ChangeKind

    return Change(
        kind=ChangeKind.UPDATE,
        uid_ref=before.get("uid_ref") or after.get("uid_ref") or "",
        resource_type=resource_type,
        title=after.get("name") or "",
        keeper_uid=before.get("uid_ref") or "",
        before=before,
        after=after,
    )


def test_enterprise_commander_apply_team_update_wired(monkeypatch: pytest.MonkeyPatch) -> None:
    """Team UPDATE should reach EnterpriseTeamCommand (no CapabilityError)."""

    change = _update_change(
        "enterprise_team",
        before={"name": "Alpha", "uid_ref": "t1"},
        after={"name": "AlphaRenamed", "uid_ref": "t1", "restrict_edit": True},
    )
    manifest = _manifest()
    from keeper_manifest.core import build_plan
    from keeper_manifest.core.enterprise_graph import enterprise_apply_order

    order = enterprise_apply_order(manifest)
    plan = build_plan("lab", [change], order)
    src = manifest.model_dump(mode="python", exclude_none=True, by_alias=True)
    prov = CommanderCliProvider(folder_uid=None, manifest_source=src)
    refresh_calls: list[object] = []

    def fake_refresh(self: CommanderCliProvider, operation: object) -> None:
        refresh_calls.append(operation)

    monkeypatch.setattr(commander_cli, "_ensure_keepercommander_version_for_apply", lambda: None)
    monkeypatch.setattr(CommanderCliProvider, "_with_keeper_session_refresh", fake_refresh)

    outcomes = prov.apply_enterprise_plan(plan, manifest, dry_run=False)

    assert refresh_calls
    assert [out.action for out in outcomes] == ["update"]
    assert outcomes[0].details["team_name"] == "AlphaRenamed"


def test_enterprise_commander_apply_role_create_wired(monkeypatch: pytest.MonkeyPatch) -> None:
    """Role CREATE should reach EnterpriseRoleCommand with verified post-CREATE role readback."""
    from keeper_manifest.core.diff import Change, ChangeKind

    change = Change(
        kind=ChangeKind.CREATE,
        uid_ref="r1",
        resource_type="enterprise_role",
        title="Admins",
        keeper_uid="",
        before=None,
        after={"name": "Admins", "uid_ref": "r1", "node_uid_ref": "n-root"},
    )
    manifest = _manifest()
    from keeper_manifest.core import build_plan
    from keeper_manifest.core.enterprise_graph import enterprise_apply_order

    order = enterprise_apply_order(manifest)
    plan = build_plan("lab", [change], order)
    src = manifest.model_dump(mode="python", exclude_none=True, by_alias=True)
    prov = CommanderCliProvider(folder_uid=None, manifest_source=src)
    refresh_calls: list[object] = []
    fake_params = SimpleNamespace(enterprise={"roles": []})

    class _FakeRoleCmd:
        def execute(self, p: Any, **_kwargs: Any) -> None:
            p.enterprise["roles"].append({"role_id": 7001, "data": {"displayname": "Admins"}})

    import sys as _sys

    monkeypatch.setitem(
        _sys.modules,
        "keepercommander.commands.enterprise",
        type("FakeMod", (), {"EnterpriseRoleCommand": _FakeRoleCmd})(),
    )
    monkeypatch.setattr(commander_cli, "_ensure_keepercommander_version_for_apply", lambda: None)
    monkeypatch.setattr(CommanderCliProvider, "_get_keeper_params", lambda self: fake_params)
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_handlers.enterprise.keeper_api_module",
        lambda: SimpleNamespace(execute_batch=None, query_enterprise=lambda _p: None),
    )

    def fake_refresh(self: CommanderCliProvider, operation: Any) -> Any:
        refresh_calls.append(operation)
        return operation()

    monkeypatch.setattr(CommanderCliProvider, "_with_keeper_session_refresh", fake_refresh)

    outcomes = prov.apply_enterprise_plan(plan, manifest, dry_run=False)

    assert refresh_calls
    assert [out.action for out in outcomes] == ["create"]
    assert outcomes[0].details["role_name"] == "Admins"
    assert outcomes[0].keeper_uid == "7001"


def test_enterprise_commander_apply_node_create_resolves_canonical_parent_ref(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Node CREATE with canonical ``keeper-enterprise:nodes:<uid>`` parent must
    pass the parent node's *display name* to Commander, not the cross-ref slug.

    Commander's ``EnterpriseNodeCommand`` accepts an existing node's name (or
    numeric id) for ``parent`` and rejects unknown values with
    ``CommandError: enterprise-node: Cannot resolve parent node "<value>"``.
    Before this contract was pinned, the apply path forwarded the canonical
    cross-ref string (e.g. ``keeper-enterprise:nodes:msp-root``) verbatim, so
    every live apply against a manifest declaring an external root node + an
    internal child crashed at the first internal node CREATE. The Tier A
    lab verification manifest exposed this with parent ``msp-root`` (external) → child
    ``engineering`` (internal).

    The contract this test pins: when ``parent_uid_ref`` is the canonical
    cross-ref pointing to a manifest-declared node, the resolved Commander
    kwarg ``parent`` MUST equal that node's ``name`` field - even if the
    referenced node is ``external: true`` (since the live tenant only knows
    it by name).
    """
    from keeper_manifest.core.diff import Change, ChangeKind

    raw = {
        "schema": "keeper-enterprise.v1",
        "nodes": [
            {"uid_ref": "msp-root", "name": "Acme Demo Martin MSPlab", "external": True},
            {
                "uid_ref": "engineering",
                "name": "engineering",
                "parent_uid_ref": "keeper-enterprise:nodes:msp-root",
            },
        ],
    }
    manifest = EnterpriseManifestV1.model_validate(raw)
    build_enterprise_graph(manifest)

    change = Change(
        kind=ChangeKind.CREATE,
        uid_ref="engineering",
        resource_type="enterprise_node",
        title="engineering",
        keeper_uid="",
        before=None,
        after={
            "name": "engineering",
            "uid_ref": "engineering",
            "parent_uid_ref": "keeper-enterprise:nodes:msp-root",
        },
    )
    from keeper_manifest.core import build_plan
    from keeper_manifest.core.enterprise_graph import enterprise_apply_order

    order = enterprise_apply_order(manifest)
    plan = build_plan("lab", [change], order)
    src = manifest.model_dump(mode="python", exclude_none=True, by_alias=True)
    prov = CommanderCliProvider(folder_uid=None, manifest_source=src)

    captured_node_kwargs: list[dict[str, Any]] = []

    class _FakeNodeCommand:
        def execute(self, _params: object, **kwargs: Any) -> None:
            captured_node_kwargs.append(dict(kwargs))

    fake_kc_module = type("FakeMod", (), {"EnterpriseNodeCommand": _FakeNodeCommand})()

    import sys as _sys

    monkeypatch.setitem(
        _sys.modules,
        "keepercommander.commands.enterprise",
        fake_kc_module,
    )
    monkeypatch.setattr(commander_cli, "_ensure_keepercommander_version_for_apply", lambda: None)

    def _run_op(self: CommanderCliProvider, operation: object) -> None:
        operation()

    monkeypatch.setattr(CommanderCliProvider, "_with_keeper_session_refresh", _run_op)
    fake_params = SimpleNamespace(
        enterprise={"nodes": [{"node_id": 100, "data": {"displayname": "Acme Demo Martin MSPlab"}}]}
    )
    monkeypatch.setattr(CommanderCliProvider, "_get_keeper_params", lambda self: fake_params)
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_handlers.enterprise.keeper_api_module",
        lambda: SimpleNamespace(execute_batch=None, query_enterprise=lambda _p: None),
    )

    outcomes = prov.apply_enterprise_plan(plan, manifest, dry_run=False)

    assert [out.action for out in outcomes] == ["create"]
    assert captured_node_kwargs, "EnterpriseNodeCommand was never invoked"
    parent_kwarg = captured_node_kwargs[0].get("parent")
    assert parent_kwarg == "100", f"expected verified node_id; got {parent_kwarg!r}"


def test_enterprise_commander_apply_node_create_wired(monkeypatch: pytest.MonkeyPatch) -> None:
    """Node CREATE should reach EnterpriseNodeCommand (no CapabilityError)."""
    from keeper_manifest.core.diff import Change, ChangeKind

    change = Change(
        kind=ChangeKind.CREATE,
        uid_ref="n-engineering",
        resource_type="enterprise_node",
        title="Engineering",
        keeper_uid="",
        before=None,
        after={"name": "Engineering", "uid_ref": "n-engineering", "parent_uid_ref": "n-root"},
    )
    manifest = _manifest()
    from keeper_manifest.core import build_plan
    from keeper_manifest.core.enterprise_graph import enterprise_apply_order

    order = enterprise_apply_order(manifest)
    plan = build_plan("lab", [change], order)
    src = manifest.model_dump(mode="python", exclude_none=True, by_alias=True)
    prov = CommanderCliProvider(folder_uid=None, manifest_source=src)
    refresh_calls: list[object] = []

    def fake_refresh(self: CommanderCliProvider, operation: object) -> None:
        refresh_calls.append(operation)

    monkeypatch.setattr(commander_cli, "_ensure_keepercommander_version_for_apply", lambda: None)
    monkeypatch.setattr(CommanderCliProvider, "_with_keeper_session_refresh", fake_refresh)

    outcomes = prov.apply_enterprise_plan(plan, manifest, dry_run=False)

    assert refresh_calls
    assert [out.action for out in outcomes] == ["create"]
    assert outcomes[0].details["node_name"] == "Engineering"


def test_enterprise_commander_apply_user_update_role_uses_full_email(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """User UPDATE for role-attach must pass the *full email* to Commander, not
    the bare uid_ref, even when the email field is absent from change.before /
    change.after because ``_field_delta`` omits unchanged fields.

    Root cause: ``_field_delta`` compares live vs desired payload and only
    emits changed fields. When a role-assignment manifest declares users with
    ``role_uid_refs`` but leaves ``email`` the same as the live state, the email
    is absent from both ``change.before`` and ``change.after``. The apply path
    fell through to ``change.uid_ref`` (e.g. ``platform-engineer-user``
    without domain), causing Commander ``EnterpriseUserCommand`` to fail with
    ``User platform-engineer-user is not found`` because the user_lookup
    is keyed by the full username (= email).

    The contract this test pins: ``EnterpriseUserCommand`` receives the FULL
    email (``platform-engineer@example.com``) from ``change.title``
    (which carries the email for enterprise_user changes per ``_title_for``),
    not the bare uid_ref slug.

    Surfaced by live Phase 4 lab verification apply of
    ``demo/msp-lab/manifests/lab-verification/04-msp-role-assignments.yaml``.
    """
    raw = {
        "schema": "keeper-enterprise.v1",
        "nodes": [{"uid_ref": "msp-root", "name": "MSPlab", "external": True}],
        "users": [
            {
                "uid_ref": "platform-engineer-user",
                "email": "platform-engineer@example.com",
                "role_uid_refs": ["keeper-enterprise:roles:platform-engineer"],
            }
        ],
        "roles": [
            {
                "uid_ref": "platform-engineer",
                "name": "Platform Engineer",
                "node_uid_ref": "keeper-enterprise:nodes:msp-root",
                "external": True,
            }
        ],
    }
    manifest_obj = EnterpriseManifestV1.model_validate(raw)
    build_enterprise_graph(manifest_obj)

    # Simulate what compute_enterprise_diff produces: an UPDATE change where
    # email is NOT in before/after (unchanged field, omitted by _field_delta)
    # but title carries the full email.
    from keeper_manifest.core.diff import Change, ChangeKind

    change = Change(
        kind=ChangeKind.UPDATE,
        uid_ref="platform-engineer-user",
        resource_type="enterprise_user",
        title="platform-engineer@example.com",  # <- carries full email
        keeper_uid="1403011196780557",
        before={
            "name": "Platform Engineer",
            "node_uid_ref": "keeper-enterprise:nodes:node.1403011196780546",
            "role_uid_refs": None,
            # NOTE: no "email" key - matches _field_delta omitting unchanged fields
        },
        after={
            "name": None,
            "node_uid_ref": None,
            "role_uid_refs": ["keeper-enterprise:roles:platform-engineer"],
            # NOTE: no "email" key
        },
    )
    role_noop = Change(
        kind=ChangeKind.NOOP,
        uid_ref="platform-engineer",
        resource_type="enterprise_role",
        title="Platform Engineer",
        keeper_uid="9901",
        before={},
        after={"uid_ref": "platform-engineer", "name": "Platform Engineer"},
        reason="external: tenant-pre-existing object adopted by reference | role_id=9901",
    )
    from keeper_manifest.core import build_plan
    from keeper_manifest.core.enterprise_graph import enterprise_apply_order

    order = enterprise_apply_order(manifest_obj)
    plan = build_plan("lab", [role_noop, change], order)
    src = manifest_obj.model_dump(mode="python", exclude_none=True, by_alias=True)
    prov = CommanderCliProvider(folder_uid=None, manifest_source=src)

    import json

    from keeper_manifest.core.metadata import encode_marker
    from keeper_manifest.providers._commander import enterprise as ent_mod

    captured_user_kwargs: list[dict[str, Any]] = []
    fake_params = SimpleNamespace(
        enterprise={
            "users": [
                {
                    "enterprise_user_id": 1403011196780557,
                    "username": "platform-engineer@example.com",
                }
            ],
            "roles": [{"role_id": 9901, "data": {"displayname": "Platform Engineer"}}],
            "role_users": [],
            "managed_nodes": [],
        },
        record_cache={},
        record_owner_cache={},
    )
    _sc_title = ent_mod._enterprise_sidecar_title(fake_params, "lab")
    _sc_notes = json.dumps(
        {
            "kind": "km_sidecar_index",
            "family": "keeper-enterprise.v1",
            "enterprise_id": ent_mod._enterprise_sidecar_enterprise_id(fake_params),
            "manifest": "lab",
            "managed": {
                "users": {
                    "1403011196780557": {
                        "uid_ref": "platform-engineer-user",
                        "keeper_uid": "1403011196780557",
                        "marker": encode_marker(
                            uid_ref="platform-engineer-user",
                            manifest="lab",
                            resource_type="enterprise_user",
                        ),
                    }
                }
            },
        }
    )
    fake_params.record_cache["SC_1"] = {
        "data_unencrypted": json.dumps({"type": "general", "title": _sc_title, "notes": _sc_notes})
    }
    fake_params.record_owner_cache["SC_1"] = SimpleNamespace(owner=True, account="self")

    class _FakeUserCommand:
        def execute(self, params: Any, **kwargs: Any) -> None:
            captured_user_kwargs.append(dict(kwargs))
            for rid in kwargs.get("add_role") or []:
                params.enterprise["role_users"].append(
                    {"enterprise_user_id": 1403011196780557, "role_id": int(rid)}
                )

    import sys as _sys

    fake_ent_module = type("FakeMod", (), {"EnterpriseUserCommand": _FakeUserCommand})()
    monkeypatch.setitem(_sys.modules, "keepercommander.commands.enterprise", fake_ent_module)
    monkeypatch.setattr(commander_cli, "_ensure_keepercommander_version_for_apply", lambda: None)
    monkeypatch.setattr(CommanderCliProvider, "_get_keeper_params", lambda self: fake_params)
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_handlers.enterprise.keeper_api_module",
        lambda: SimpleNamespace(execute_batch=None, query_enterprise=lambda _p: None),
    )

    def _run_op(self: CommanderCliProvider, operation: object) -> None:
        operation()

    monkeypatch.setattr(CommanderCliProvider, "_with_keeper_session_refresh", _run_op)

    outcomes = prov.apply_enterprise_plan(plan, manifest_obj, dry_run=False)

    assert [out.action for out in outcomes if out.uid_ref == "platform-engineer-user"] == ["update"]
    assert captured_user_kwargs, "EnterpriseUserCommand was never invoked"
    email_kwarg = captured_user_kwargs[0].get("email") or []
    assert len(email_kwarg) == 1
    assert email_kwarg[0] == "platform-engineer@example.com", (
        f"expected full email from change.title; got {email_kwarg[0]!r}"
    )
    assert captured_user_kwargs[0].get("add_role") == ["9901"]


def test_enterprise_commander_apply_team_update_dry_run() -> None:
    """Team UPDATE dry_run should succeed without calling Commander."""
    change = _update_change(
        "enterprise_team",
        before={"name": "Alpha", "uid_ref": "t1"},
        after={"name": "AlphaRenamed", "uid_ref": "t1"},
    )
    manifest = _manifest()
    from keeper_manifest.core import build_plan
    from keeper_manifest.core.enterprise_graph import enterprise_apply_order

    order = enterprise_apply_order(manifest)
    plan = build_plan("lab", [change], order)
    src = manifest.model_dump(mode="python", exclude_none=True, by_alias=True)
    prov = CommanderCliProvider(folder_uid=None, manifest_source=src)

    outcomes = prov.apply_enterprise_plan(plan, manifest, dry_run=True)
    assert [out.action for out in outcomes] == ["update"]
    assert outcomes[0].details == {"dry_run": True, "team_name": "AlphaRenamed"}


def test_enterprise_commander_apply_user_create_resolves_symbolic_node_uid_ref(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Issue #14 regression: User CREATE with symbolic ``node_uid_ref`` (prefixed
    or bare) targeting a node created in the same manifest must resolve to the
    target node's display ``name`` before invoking ``EnterpriseUserCommand``.
    """
    import sys as _sys

    raw = {
        "schema": "keeper-enterprise.v1",
        "nodes": [
            {"uid_ref": "node.root", "name": "Acme Root", "external": True},
            {
                "uid_ref": "node.example.team",
                "name": "Example Team",
                "parent_uid_ref": "keeper-enterprise:nodes:node.root",
            },
        ],
        "users": [
            {
                "uid_ref": "user.alice",
                "email": "alice@example.com",
                "name": "Alice Example",
                "node_uid_ref": "keeper-enterprise:nodes:node.example.team",
            }
        ],
    }
    manifest_obj = EnterpriseManifestV1.model_validate(raw)
    build_enterprise_graph(manifest_obj)
    changes = compute_enterprise_diff(manifest_obj, None, manifest_name="issue14")
    order = enterprise_apply_order(manifest_obj)
    plan = build_plan("issue14", changes, order)
    src = manifest_obj.model_dump(mode="python", exclude_none=True, by_alias=True)
    prov = CommanderCliProvider(folder_uid=None, manifest_source=src)

    captured_node_kwargs: list[dict[str, Any]] = []
    captured_user_kwargs: list[dict[str, Any]] = []

    fake_params = SimpleNamespace(
        enterprise={"nodes": [{"node_id": 100, "data": {"displayname": "Acme Root"}}]}
    )

    class _FakeNodeCommand:
        def execute(self, p: Any, **kwargs: Any) -> None:
            captured_node_kwargs.append(dict(kwargs))
            p.enterprise["nodes"].append(
                {"node_id": 101, "data": {"displayname": kwargs["node"][0]}}
            )

    class _FakeUserCommand:
        def execute(self, _params: object, **kwargs: Any) -> None:
            captured_user_kwargs.append(dict(kwargs))

    fake_ent_module = type(
        "FakeMod",
        (),
        {
            "EnterpriseNodeCommand": _FakeNodeCommand,
            "EnterpriseUserCommand": _FakeUserCommand,
        },
    )()
    monkeypatch.setitem(_sys.modules, "keepercommander.commands.enterprise", fake_ent_module)
    monkeypatch.setattr(commander_cli, "_ensure_keepercommander_version_for_apply", lambda: None)
    monkeypatch.setattr(CommanderCliProvider, "_get_keeper_params", lambda self: fake_params)
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_handlers.enterprise.keeper_api_module",
        lambda: SimpleNamespace(execute_batch=None, query_enterprise=lambda _p: None),
    )

    def _run_op(self: CommanderCliProvider, operation: object) -> None:
        operation()

    monkeypatch.setattr(CommanderCliProvider, "_with_keeper_session_refresh", _run_op)

    outcomes = prov.apply_enterprise_plan(plan, manifest_obj, dry_run=False)
    assert any(o.action == "create" and o.uid_ref == "node.example.team" for o in outcomes)
    assert any(o.action == "create" and o.uid_ref == "user.alice" for o in outcomes)
    assert captured_node_kwargs and captured_node_kwargs[0].get("parent") == "100"
    assert captured_user_kwargs and captured_user_kwargs[0].get("node") == "101"
