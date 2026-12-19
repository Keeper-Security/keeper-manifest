"""Tests for the ``external: true`` adoption marker on ``$defs.role`` / ``$defs.node``.

Implements Option 3 from
``demo/msp-lab/evidence/19-mc-admin-roles-authoring-blocker-2026-05-14.md``.

Semantics under test:
* The schema accepts an optional ``external: bool`` (default ``false``) on every
  ``role`` and ``node`` row.
* The typed Pydantic loader exposes the same field on :class:`Role` and
  :class:`Node` with the same default.
* The closed-world reference graph still requires every ``role_uid_ref`` /
  ``node_uid_ref`` cited from elsewhere in the manifest to point at a declared
  ``roles[]`` / ``nodes[]`` row - ``external: true`` is *not* a closed-world
  bypass for inbound refs.
* The graph **does** relax outbound refs from external rows: an external role's
  ``node_uid_ref`` need not resolve to a declared internal node, and an external
  node's ``parent_uid_ref`` need not resolve to a declared internal node.
* The ``role_ref`` JSON Schema pattern is unchanged - ``role_uid_refs`` still
  carry the same ``keeper-enterprise:roles:<slug>`` form.
* The diff engine emits NOOP (never CREATE) for an external desired row that is
  absent from live; SKIP (never DELETE) for the disappearing-from-future case is
  the existing default for unmanaged rows.
* The apply path skips ``EnterpriseRoleCommand`` / ``EnterpriseNodeCommand`` for
  external rows, even if a CREATE plan row sneaks in.
* ``EnterpriseUserCommand --add-role`` receives the external role's ``name``
  verbatim, not the stripped ``uid_ref`` slug.

Blocks 1, 3, 5 of the dispatch - RED phases land here, GREEN after the schema /
loader / diff / apply edits.
"""

from __future__ import annotations

import sys
import types
from typing import Any

import pytest

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.enterprise_diff import compute_enterprise_diff
from keeper_manifest.core.enterprise_graph import build_enterprise_graph
from keeper_manifest.core.errors import RefError, SchemaError
from keeper_manifest.core.models_enterprise import (
    EnterpriseManifestV1,
    Node,
    Role,
    load_enterprise_manifest,
)
from keeper_manifest.core.planner import Plan
from keeper_manifest.core.schema import validate_manifest
from keeper_manifest.providers import commander_cli
from keeper_manifest.providers.commander_cli import CommanderCliProvider


def _doc_external_role_only() -> dict[str, Any]:
    """One external role + one user that references it. No nodes block."""
    return {
        "schema": "keeper-enterprise.v1",
        "roles": [
            {
                "uid_ref": "keeper-administrator",
                "name": "Keeper Administrator",
                "node_uid_ref": "keeper-enterprise:nodes:acme-corp-root",
                "external": True,
            }
        ],
        "nodes": [
            {
                "uid_ref": "acme-corp-root",
                "name": "Acme Corp",
                "external": True,
            }
        ],
        "users": [
            {
                "uid_ref": "acme-corp-admin",
                "email": "admin+acme-corp-admin@acme.com",
                "role_uid_refs": ["keeper-enterprise:roles:keeper-administrator"],
            }
        ],
    }


def _doc_minimal_internal_role() -> dict[str, Any]:
    """Backward-compat baseline: an internal role with the implicit external default."""
    return {
        "schema": "keeper-enterprise.v1",
        "nodes": [{"uid_ref": "node.root", "name": "Root"}],
        "roles": [
            {
                "uid_ref": "role.platform",
                "name": "Platform Admin",
                "node_uid_ref": "keeper-enterprise:nodes:node.root",
            }
        ],
    }


def test_role_external_field_loads_and_defaults_to_false() -> None:
    """``Role.external`` is parseable and defaults to ``False``."""
    document = _doc_minimal_internal_role()
    manifest = load_enterprise_manifest(document)

    assert isinstance(manifest, EnterpriseManifestV1)
    role = manifest.roles[0]
    assert isinstance(role, Role)
    assert role.external is False

    document_external = dict(document)
    document_external["roles"] = [{**document["roles"][0], "external": True}]
    manifest_external = load_enterprise_manifest(document_external)
    assert manifest_external.roles[0].external is True


def test_node_external_field_loads_and_defaults_to_false() -> None:
    """``Node.external`` is parseable and defaults to ``False``."""
    document = _doc_minimal_internal_role()
    manifest = load_enterprise_manifest(document)

    assert isinstance(manifest, EnterpriseManifestV1)
    node = manifest.nodes[0]
    assert isinstance(node, Node)
    assert node.external is False

    document_external = dict(document)
    document_external["nodes"] = [{**document["nodes"][0], "external": True}]
    manifest_external = load_enterprise_manifest(document_external)
    assert manifest_external.nodes[0].external is True


def test_external_role_does_not_require_internal_node_uid_ref() -> None:
    """An external role may point its ``node_uid_ref`` at an undeclared node."""
    document = {
        "schema": "keeper-enterprise.v1",
        "roles": [
            {
                "uid_ref": "keeper-administrator",
                "name": "Keeper Administrator",
                "node_uid_ref": "keeper-enterprise:nodes:tenant-pre-existing-root",
                "external": True,
            }
        ],
    }

    manifest = load_enterprise_manifest(document)
    graph = build_enterprise_graph(manifest)

    assert "keeper-administrator" in graph.nodes
    assert not graph.has_edge("keeper-administrator", "tenant-pre-existing-root")


def test_external_node_does_not_require_internal_parent_uid_ref() -> None:
    """An external node may point its ``parent_uid_ref`` at an undeclared parent."""
    document = {
        "schema": "keeper-enterprise.v1",
        "nodes": [
            {
                "uid_ref": "tenant-edge",
                "name": "Tenant Edge",
                "parent_uid_ref": "keeper-enterprise:nodes:tenant-pre-existing-root",
                "external": True,
            }
        ],
    }

    manifest = load_enterprise_manifest(document)
    graph = build_enterprise_graph(manifest)

    assert "tenant-edge" in graph.nodes
    assert not graph.has_edge("tenant-edge", "tenant-pre-existing-root")


def test_external_role_uid_ref_pattern_unchanged() -> None:
    """The ``role_ref`` schema pattern is identical - display names are still rejected."""
    document = {
        "schema": "keeper-enterprise.v1",
        "users": [
            {
                "uid_ref": "u1",
                "email": "u1@example.com",
                "role_uid_refs": ["Keeper Administrator"],
            }
        ],
    }

    with pytest.raises(SchemaError):
        validate_manifest(document)


def test_user_can_reference_external_role_via_normal_uid_ref() -> None:
    """Closed-world resolution still happens - the external row IS declared."""
    document = _doc_external_role_only()

    manifest = load_enterprise_manifest(document)
    graph = build_enterprise_graph(manifest)

    assert "keeper-administrator" in graph.nodes
    assert "acme-corp-admin" in graph.nodes
    assert graph.nodes["keeper-administrator"]["kind"] == "enterprise_role"


def test_external_role_cannot_be_referenced_without_being_declared() -> None:
    """``external: true`` is not a magic bypass - closed-world remains in force."""
    document = {
        "schema": "keeper-enterprise.v1",
        "users": [
            {
                "uid_ref": "u1",
                "email": "u1@example.com",
                "role_uid_refs": ["keeper-enterprise:roles:never-declared"],
            }
        ],
    }

    manifest = load_enterprise_manifest(document)
    with pytest.raises(RefError) as exc:
        build_enterprise_graph(manifest)

    assert "never-declared" in exc.value.reason


# ---------------------------------------------------------------------------
# Block 3 - diff engine + apply path
# ---------------------------------------------------------------------------


def _plan(*changes: Change) -> Plan:
    return Plan(
        manifest_name="external-marker-test",
        changes=list(changes),
        order=[change.uid_ref or "" for change in changes],
    )


def _provider(monkeypatch: pytest.MonkeyPatch) -> CommanderCliProvider:
    # Marker/external command routing tests do not model sidecar vault IO.
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_handlers.enterprise.EnterpriseHandler"
        "._sync_enterprise_ownership_sidecar",
        lambda *args: None,
    )
    provider = CommanderCliProvider.__new__(CommanderCliProvider)
    monkeypatch.setattr(commander_cli, "_ensure_keepercommander_version_for_apply", lambda: None)
    monkeypatch.setattr(provider, "_get_keeper_params", lambda: object())
    monkeypatch.setattr(provider, "_with_keeper_session_refresh", lambda operation: operation())
    return provider


def _install_enterprise_module(
    monkeypatch: pytest.MonkeyPatch,
    *,
    role_command: type[Any] | None = None,
    node_command: type[Any] | None = None,
    user_command: type[Any] | None = None,
) -> types.ModuleType:
    """Install a stub ``keepercommander.commands.enterprise`` for apply tests."""
    keepercommander = types.ModuleType("keepercommander")
    commands = types.ModuleType("keepercommander.commands")
    enterprise = types.ModuleType("keepercommander.commands.enterprise")
    keepercommander.__path__ = []  # type: ignore[attr-defined]
    commands.__path__ = []  # type: ignore[attr-defined]
    keepercommander.commands = commands  # type: ignore[attr-defined]
    commands.enterprise = enterprise  # type: ignore[attr-defined]

    if role_command is not None:
        enterprise.EnterpriseRoleCommand = role_command  # type: ignore[attr-defined]
    if node_command is not None:
        enterprise.EnterpriseNodeCommand = node_command  # type: ignore[attr-defined]
    if user_command is not None:
        enterprise.EnterpriseUserCommand = user_command  # type: ignore[attr-defined]

    monkeypatch.setitem(sys.modules, "keepercommander", keepercommander)
    monkeypatch.setitem(sys.modules, "keepercommander.commands", commands)
    monkeypatch.setitem(sys.modules, "keepercommander.commands.enterprise", enterprise)
    return enterprise


def test_diff_external_role_emits_noop_not_create_when_absent_internally() -> None:
    """An external role row never produces a CREATE - diff is a NOOP."""
    document = {
        "schema": "keeper-enterprise.v1",
        "roles": [
            {
                "uid_ref": "keeper-administrator",
                "name": "Keeper Administrator",
                "node_uid_ref": "keeper-enterprise:nodes:tenant-root",
                "external": True,
            }
        ],
    }
    manifest = load_enterprise_manifest(document)

    changes = compute_enterprise_diff(manifest, None, manifest_name="external-test")

    role_changes = [c for c in changes if c.resource_type == "enterprise_role"]
    assert len(role_changes) == 1
    role_change = role_changes[0]
    assert role_change.kind is ChangeKind.NOOP
    assert role_change.uid_ref == "keeper-administrator"
    # No CREATE should be emitted for an external row, ever.
    assert not any(
        c.kind is ChangeKind.CREATE and c.resource_type == "enterprise_role" for c in changes
    )


def test_diff_external_node_emits_noop_not_create_when_absent_internally() -> None:
    """Mirror of the role test - external nodes also resolve to NOOP."""
    document = {
        "schema": "keeper-enterprise.v1",
        "nodes": [
            {
                "uid_ref": "tenant-root",
                "name": "Tenant Root",
                "external": True,
            }
        ],
    }
    manifest = load_enterprise_manifest(document)

    changes = compute_enterprise_diff(manifest, None, manifest_name="external-test")

    node_changes = [c for c in changes if c.resource_type == "enterprise_node"]
    assert len(node_changes) == 1
    assert node_changes[0].kind is ChangeKind.NOOP
    assert node_changes[0].uid_ref == "tenant-root"


def test_diff_internal_role_unchanged_by_external_branch() -> None:
    """Backward compat: a row WITHOUT ``external`` still emits CREATE in empty live."""
    document = _doc_minimal_internal_role()
    manifest = load_enterprise_manifest(document)

    changes = compute_enterprise_diff(manifest, None, manifest_name="external-test")
    creates = [c for c in changes if c.kind is ChangeKind.CREATE]

    assert any(c.resource_type == "enterprise_role" for c in creates)
    assert any(c.resource_type == "enterprise_node" for c in creates)


def test_diff_external_role_apply_never_calls_enterprise_role_command(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Apply path must short-circuit external rows even on a stray CREATE plan row."""

    class _NeverRoleCmd:
        def execute(self, *_a: Any, **_kw: Any) -> None:
            raise AssertionError("EnterpriseRoleCommand must not run for external rows")

    class _NeverNodeCmd:
        def execute(self, *_a: Any, **_kw: Any) -> None:
            raise AssertionError("EnterpriseNodeCommand must not run for external rows")

    _install_enterprise_module(monkeypatch, role_command=_NeverRoleCmd, node_command=_NeverNodeCmd)
    provider = _provider(monkeypatch)
    document = _doc_external_role_only()
    manifest = load_enterprise_manifest(document)
    build_enterprise_graph(manifest)

    # Belt-and-suspenders: feed a CREATE row even though the diff would emit
    # NOOP. Apply must still skip the Commander call.
    role_create = Change(
        kind=ChangeKind.CREATE,
        uid_ref="keeper-administrator",
        resource_type="enterprise_role",
        title="Keeper Administrator",
        before={},
        after={
            "uid_ref": "keeper-administrator",
            "name": "Keeper Administrator",
            "node_uid_ref": "keeper-enterprise:nodes:acme-corp-root",
            "external": True,
        },
    )
    node_create = Change(
        kind=ChangeKind.CREATE,
        uid_ref="acme-corp-root",
        resource_type="enterprise_node",
        title="Acme Corp",
        before={},
        after={
            "uid_ref": "acme-corp-root",
            "name": "Acme Corp",
            "external": True,
        },
    )

    outcomes = provider.apply_enterprise_plan(
        _plan(role_create, node_create), manifest=manifest, dry_run=False
    )
    actions = [o.action for o in outcomes]
    assert all(a in {"noop", "adopt"} for a in actions), actions


# ---------------------------------------------------------------------------
# Block 5 - enterprise_user --add-role name resolution
# ---------------------------------------------------------------------------


def test_update_user_adds_external_role_passes_display_name_to_commander(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The display name (with whitespace) is forwarded verbatim, not the slug."""
    captured: list[dict[str, Any]] = []

    class FakeUserCmd:
        def execute(self, _params: object, **kwargs: Any) -> None:
            captured.append(dict(kwargs))

    _install_enterprise_module(monkeypatch, user_command=FakeUserCmd)
    provider = _provider(monkeypatch)

    manifest = load_enterprise_manifest(_doc_external_role_only())

    update_change = Change(
        kind=ChangeKind.UPDATE,
        uid_ref="acme-corp-admin",
        resource_type="enterprise_user",
        title="admin+acme-corp-admin@acme.com",
        keeper_uid="acme-corp-admin",
        before={
            "uid_ref": "acme-corp-admin",
            "email": "admin+acme-corp-admin@acme.com",
            "role_uid_refs": [],
        },
        after={
            "uid_ref": "acme-corp-admin",
            "email": "admin+acme-corp-admin@acme.com",
            "role_uid_refs": ["keeper-enterprise:roles:keeper-administrator"],
        },
    )

    provider.apply_enterprise_plan(_plan(update_change), manifest=manifest, dry_run=False)

    assert captured, "EnterpriseUserCommand was not called"
    kwargs = captured[0]
    assert kwargs.get("add_role") == ["Keeper Administrator"], kwargs
    assert "remove_role" not in kwargs


def test_update_user_adds_internal_role_still_passes_stripped_slug(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Backward compat: rows without ``external: true`` still pass the bare slug."""
    captured: list[dict[str, Any]] = []

    class FakeUserCmd:
        def execute(self, _params: object, **kwargs: Any) -> None:
            captured.append(dict(kwargs))

    _install_enterprise_module(monkeypatch, user_command=FakeUserCmd)
    provider = _provider(monkeypatch)

    document = {
        "schema": "keeper-enterprise.v1",
        "nodes": [{"uid_ref": "node.root", "name": "Root"}],
        "roles": [
            {
                "uid_ref": "msp-admin",
                "name": "MSP Admin",
                "node_uid_ref": "keeper-enterprise:nodes:node.root",
            }
        ],
        "users": [
            {
                "uid_ref": "u1",
                "email": "alice@example.com",
                "role_uid_refs": ["keeper-enterprise:roles:msp-admin"],
            }
        ],
    }
    manifest = load_enterprise_manifest(document)

    update_change = Change(
        kind=ChangeKind.UPDATE,
        uid_ref="u1",
        resource_type="enterprise_user",
        title="alice@example.com",
        keeper_uid="u1",
        before={"uid_ref": "u1", "email": "alice@example.com", "role_uid_refs": []},
        after={
            "uid_ref": "u1",
            "email": "alice@example.com",
            "role_uid_refs": ["keeper-enterprise:roles:msp-admin"],
        },
    )

    provider.apply_enterprise_plan(_plan(update_change), manifest=manifest, dry_run=False)

    assert captured and captured[0].get("add_role") == ["msp-admin"]
