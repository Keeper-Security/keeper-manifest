"""Regression tests for KEPM 2.5.1.60 policy types, controls, and full collection updates."""

from __future__ import annotations

import json
import sys
import types
from typing import Any

import pytest

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.domains.pam.epm_diff import compute_epm_policy_diff
from keeper_manifest.core.domains.pam.models_epm import load_epm_policy_manifest
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.planner import Plan
from keeper_manifest.providers import commander_cli
from keeper_manifest.providers._commander.epm import _epm_policy_type
from keeper_manifest.providers._commander_mixins.workflow_epm_epm import (
    _epm_policy_row_for_policy_manifest,
)
from keeper_manifest.providers.commander_cli import CommanderCliProvider


def _make_provider(
    monkeypatch: pytest.MonkeyPatch,
    *,
    session_token: str | None = "live-session-tok",
) -> tuple[CommanderCliProvider, Any]:
    provider = CommanderCliProvider.__new__(CommanderCliProvider)
    params = types.SimpleNamespace(
        enterprise={"nodes": []},
        session_token=session_token,
    )
    monkeypatch.setattr(commander_cli, "_ensure_keepercommander_version_for_apply", lambda: None)
    monkeypatch.setattr(provider, "_get_keeper_params", lambda: params)
    monkeypatch.setattr(provider, "_with_keeper_session_refresh", lambda op: op())
    provider._manifest_source = {"schema": "epm-policy.v1", "name": "kepm-251-suite"}
    return provider, params


def _install_mock_commander_pedm(
    monkeypatch: pytest.MonkeyPatch,
    plugin: Any,
    *,
    api_calls: list[tuple[str, Any]] | None = None,
) -> None:
    kc = types.ModuleType("keepercommander")
    api_mod = types.ModuleType("keepercommander.api")
    utils_mod = types.ModuleType("keepercommander.utils")
    cmds = types.ModuleType("keepercommander.commands")
    pedm_cmd_pkg = types.ModuleType("keepercommander.commands.pedm")
    pedm_admin = types.ModuleType("keepercommander.commands.pedm.pedm_admin")
    pedm_pkg = types.ModuleType("keepercommander.pedm")
    admin_plugin = types.ModuleType("keepercommander.pedm.admin_plugin")
    admin_types = types.ModuleType("keepercommander.pedm.admin_types")
    proto_pkg = types.ModuleType("keepercommander.proto")
    pedm_pb2 = types.ModuleType("keepercommander.proto.pedm_pb2")

    utils_mod.generate_uid = lambda: "GENERATED_UID_251"  # type: ignore[attr-defined]
    utils_mod.generate_aes_key = lambda: b"k" * 32  # type: ignore[attr-defined]
    utils_mod.base64_url_decode = lambda s: str(s).encode("utf-8")  # type: ignore[attr-defined]
    utils_mod.base64_url_encode = lambda b: b.decode("utf-8")  # type: ignore[attr-defined]

    class FakePedmStatusResponse:
        def __init__(self) -> None:
            self.add: list[Any] = []
            self.update: list[Any] = []
            self.remove: list[Any] = []

    def execute_router(_params: Any, endpoint: str, rq: Any, rs_type: Any = None) -> Any:
        if api_calls is not None:
            api_calls.append((endpoint, rq))
        return rs_type() if rs_type is not None else None

    api_mod.execute_router = execute_router  # type: ignore[attr-defined]

    class FakePedmPolicyMixin:
        @staticmethod
        def get_policy_filter(_plugin: Any, **kwargs: Any) -> dict[str, Any]:
            out: dict[str, Any] = {}
            if kwargs.get("user_filter"):
                out["UserCheck"] = list(kwargs["user_filter"])
            if kwargs.get("machine_filter"):
                out["MachineCheck"] = list(kwargs["machine_filter"])
            if kwargs.get("app_filter"):
                out["ApplicationCheck"] = list(kwargs["app_filter"])
            return out

    class FakePedmUtils:
        @staticmethod
        def resolve_single_policy(p: Any, target: str) -> Any:
            entity = p.policies.get_entity(target)
            assert entity is not None, f"missing policy {target}"
            return entity

        @staticmethod
        def resolve_existing_collections(
            p: Any, target: str, collection_type: int | None = None
        ) -> list[Any]:
            out = []
            for coll in p.collections.get_all_entities():
                if collection_type is not None and coll.collection_type != collection_type:
                    continue
                if coll.collection_uid == target or coll.collection_data.get("Name") == target:
                    out.append(coll)
            return out

    class FakePedmPolicy:
        def __init__(self, **kw: Any) -> None:
            self.__dict__.update(kw)

    class FakePedmUpdatePolicy:
        def __init__(self, **kw: Any) -> None:
            self.__dict__.update(kw)

    class FakeCollectionData:
        def __init__(self, **kw: Any) -> None:
            self.__dict__.update(kw)

    class FakeEntityStatus:
        def __init__(self, entity_uid: str = "", success: bool = True, message: str = "") -> None:
            self.entity_uid = entity_uid
            self.success = success
            self.message = message

    class FakeModifyStatus:
        @staticmethod
        def from_proto(_proto: Any) -> Any:
            return types.SimpleNamespace(add=[], update=[], remove=[])

    class FakeCollectionValue:
        def __init__(self) -> None:
            self.collectionUid: bytes = b""
            self.collectionType: int = 0
            self.encryptedData: bytes = b""

    class FakeCollectionRequest:
        def __init__(self) -> None:
            self.updateCollection: list[Any] = []

    class FakePedmPolicyAssignCommand:
        def execute(self, _params: Any, **kwargs: Any) -> None:
            plugin.assigned.append(kwargs)

    class FakePedmPolicyListCommand:
        def execute(self, _params: Any, **_kwargs: Any) -> str:
            return json.dumps([])

    pedm_admin.PedmPolicyMixin = FakePedmPolicyMixin  # type: ignore[attr-defined]
    pedm_admin.PedmUtils = FakePedmUtils  # type: ignore[attr-defined]
    pedm_admin.PedmPolicyAssignCommand = FakePedmPolicyAssignCommand  # type: ignore[attr-defined]
    pedm_admin.PedmPolicyListCommand = FakePedmPolicyListCommand  # type: ignore[attr-defined]

    admin_plugin.get_pedm_plugin = lambda _p: plugin  # type: ignore[attr-defined]
    admin_types.PedmPolicy = FakePedmPolicy  # type: ignore[attr-defined]
    admin_types.PedmUpdatePolicy = FakePedmUpdatePolicy  # type: ignore[attr-defined]
    admin_types.CollectionData = FakeCollectionData  # type: ignore[attr-defined]
    admin_types.EntityStatus = FakeEntityStatus  # type: ignore[attr-defined]
    admin_types.ModifyStatus = FakeModifyStatus  # type: ignore[attr-defined]

    pedm_pb2.CollectionValue = FakeCollectionValue  # type: ignore[attr-defined]
    pedm_pb2.CollectionRequest = FakeCollectionRequest  # type: ignore[attr-defined]
    pedm_pb2.PedmStatusResponse = FakePedmStatusResponse  # type: ignore[attr-defined]

    for pkg in (kc, cmds, pedm_cmd_pkg, pedm_pkg, proto_pkg):
        setattr(pkg, "__path__", [])
    kc.api = api_mod  # type: ignore[attr-defined]
    kc.utils = utils_mod  # type: ignore[attr-defined]
    kc.commands = cmds  # type: ignore[attr-defined]
    kc.pedm = pedm_pkg  # type: ignore[attr-defined]
    kc.proto = proto_pkg  # type: ignore[attr-defined]
    cmds.pedm = pedm_cmd_pkg  # type: ignore[attr-defined]
    pedm_cmd_pkg.pedm_admin = pedm_admin  # type: ignore[attr-defined]
    pedm_pkg.admin_plugin = admin_plugin  # type: ignore[attr-defined]
    pedm_pkg.admin_types = admin_types  # type: ignore[attr-defined]
    proto_pkg.pedm_pb2 = pedm_pb2  # type: ignore[attr-defined]

    mapping = {
        "keepercommander": kc,
        "keepercommander.api": api_mod,
        "keepercommander.utils": utils_mod,
        "keepercommander.commands": cmds,
        "keepercommander.commands.pedm": pedm_cmd_pkg,
        "keepercommander.commands.pedm.pedm_admin": pedm_admin,
        "keepercommander.pedm": pedm_pkg,
        "keepercommander.pedm.admin_plugin": admin_plugin,
        "keepercommander.pedm.admin_types": admin_types,
        "keepercommander.proto": proto_pkg,
        "keepercommander.proto.pedm_pb2": pedm_pb2,
    }
    for name, mod in mapping.items():
        monkeypatch.setitem(sys.modules, name, mod)


def test_epm_policy_schema_and_diff_support_kepm_2_5_1_types_and_zero_drift() -> None:
    manifest = load_epm_policy_manifest(
        {
            "schema": "epm-policy.v1",
            "name": "kepm-251-policies",
            "policies": [
                {
                    "uid_ref": "pol.agentic.elev",
                    "name": "Agentic Privilege Elevation Deny",
                    "policy_type": "agentic_privilege_elevation",
                    "control": ["deny"],
                    "status": "enforce",
                },
                {
                    "uid_ref": "pol.agentic.ai",
                    "name": "Agentic AI Launch Gate",
                    "policy_type": "agentic_ai",
                    "control": ["approval"],
                    "status": "monitor",
                },
                {
                    "uid_ref": "pol.agentic.access",
                    "name": "Agentic Access Subprocess Gate",
                    "policy_type": "agentic_access",
                    "control": ["operator_approval"],
                    "status": "monitor",
                },
                {
                    "uid_ref": "pol.keeper.update",
                    "name": "Keeper EPM Agent Update",
                    "policy_type": "keeper_update",
                    "control": ["allow"],
                    "status": "enforce",
                },
            ],
        }
    )

    live_rows = [
        {
            "policy_uid": "UID_AG_ELEV",
            "PolicyName": "Agentic Privilege Elevation Deny",
            "PolicyType": "AgenticPrivilegeElevation",
            "Status": "enforce",
            "Controls": ["DENY"],
            "marker": {
                "manager": "keeper-manifest",
                "manifest": "kepm-251-policies",
                "uid_ref": "pol.agentic.elev",
            },
        },
        {
            "policy_uid": "UID_AG_AI",
            "PolicyName": "Agentic AI Launch Gate",
            "PolicyType": "AgenticAi",
            "Status": "monitor",
            "Controls": ["APPROVAL"],
            "marker": {
                "manager": "keeper-manifest",
                "manifest": "kepm-251-policies",
                "uid_ref": "pol.agentic.ai",
            },
        },
        {
            "policy_uid": "UID_AG_ACC",
            "PolicyName": "Agentic Access Subprocess Gate",
            "PolicyType": "AgenticAccess",
            "Status": "monitor",
            "Controls": ["OPERATORAPPROVAL"],
            "marker": {
                "manager": "keeper-manifest",
                "manifest": "kepm-251-policies",
                "uid_ref": "pol.agentic.access",
            },
        },
        {
            "policy_uid": "UID_KUPD",
            "PolicyName": "Keeper EPM Agent Update",
            "PolicyType": "KeeperUpdate",
            "Status": "enforce",
            "Controls": ["ALLOW"],
            "marker": {
                "manager": "keeper-manifest",
                "manifest": "kepm-251-policies",
                "uid_ref": "pol.keeper.update",
            },
        },
    ]
    desired_by_name = {p.name: p.uid_ref or p.name for p in manifest.policies}
    live_map = {
        row["uid_ref"]: row
        for row in (
            _epm_policy_row_for_policy_manifest(
                r, desired_by_name=desired_by_name, manifest_name="kepm-251-policies"
            )
            for r in live_rows
        )
    }

    changes = compute_epm_policy_diff(manifest, live_map, manifest_name="kepm-251-policies")
    assert [c.kind for c in changes] == [ChangeKind.NOOP] * 4


def test_epm_policy_type_fails_closed_on_unknown_value() -> None:
    with pytest.raises(CapabilityError, match="unsupported EPM policy_type"):
        _epm_policy_type({"uid_ref": "bad", "policy_type": "totally_unknown_type"})


def test_kepm_2_5_1_policy_create_and_update_use_direct_plugin_api(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider, _ = _make_provider(monkeypatch, session_token="live-tok")  # pragma: allowlist secret

    pol_existing_uid = "POL_EXIST_AAAAAAAAAAAA"
    existing_entity = types.SimpleNamespace(
        policy_uid=pol_existing_uid,
        admin_data={
            "keeper_manifest_marker": {
                "manager": "keeper-manifest",
                "manifest": "kepm-251-suite",
                "uid_ref": "pol.access",
            }
        },
        data={
            "PolicyName": "Agentic Access Gate",
            "PolicyType": "AgenticAccess",
            "PolicyId": pol_existing_uid,
            "Status": "monitor",
            "Actions": {"OnSuccess": {"Controls": ["AUDIT"]}, "OnFailure": {"Command": ""}},
        },
    )

    class FakePlugin:
        def __init__(self) -> None:
            self.added: list[Any] = []
            self.updated: list[Any] = []
            self.assigned: list[Any] = []
            self.sync_count = 0
            self.all_agents = b"ALL_AGENTS"
            self.policies = types.SimpleNamespace(
                get_entity=lambda uid: existing_entity if uid == pol_existing_uid else None,
                get_all_entities=lambda: [existing_entity],
            )
            self.collections = types.SimpleNamespace(get_all_entities=lambda: [])

        def sync_down(self) -> None:
            self.sync_count += 1

        def modify_policies(
            self,
            *,
            add_policies: list[Any] | None = None,
            update_policies: list[Any] | None = None,
            **_kwargs: Any,
        ) -> Any:
            if add_policies:
                self.added.extend(add_policies)
                return types.SimpleNamespace(
                    add=[
                        types.SimpleNamespace(
                            entity_uid=add_policies[0].policy_uid, success=True, message=""
                        )
                    ],
                    update=[],
                    remove=[],
                )
            if update_policies:
                self.updated.extend(update_policies)
                return types.SimpleNamespace(
                    add=[],
                    update=[
                        types.SimpleNamespace(
                            entity_uid=update_policies[0].policy_uid, success=True, message=""
                        )
                    ],
                    remove=[],
                )
            return types.SimpleNamespace(add=[], update=[], remove=[])

    plugin = FakePlugin()
    _install_mock_commander_pedm(monkeypatch, plugin)

    plan = Plan(
        "kepm-251-suite",
        [
            Change(
                kind=ChangeKind.CREATE,
                uid_ref="pol.updater",
                resource_type="epm_policy_rule",
                title="Keeper EPM Update",
                after={
                    "name": "Keeper EPM Update",
                    "policy_type": "keeper_update",
                    "control": ["allow"],
                    "status": "enforce",
                    "enable": "on",
                },
            ),
            Change(
                kind=ChangeKind.UPDATE,
                uid_ref="pol.access",
                resource_type="epm_policy_rule",
                title="Agentic Access Gate",
                keeper_uid=pol_existing_uid,
                after={
                    "name": "Agentic Access Gate",
                    "policy_type": "agentic_access",
                    "control": ["operator_approval"],
                    "status": "monitor",
                    "enable": "on",
                },
            ),
        ],
        ["pol.updater", "pol.access"],
    )
    outcomes = provider.apply_epm_policy_plan(plan)

    assert [o.action for o in outcomes] == ["create", "update"]
    assert outcomes[0].keeper_uid == "GENERATED_UID_251"
    assert plugin.added[0].data["PolicyType"] == "KeeperUpdate"
    assert plugin.added[0].data["Actions"]["OnSuccess"]["Controls"] == ["ALLOW"]
    assert plugin.added[0].admin_data["uid_ref"] == "pol.updater"
    assert plugin.updated[0].data["PolicyType"] == "AgenticAccess"
    assert plugin.updated[0].data["Actions"]["OnSuccess"]["Controls"] == ["OPERATORAPPROVAL"]
    assert plugin.sync_count >= 2


def test_watchlist_update_updates_full_payload_and_guards_1000_to_1999_plaintext(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider, _ = _make_provider(monkeypatch, session_token="live-tok")  # pragma: allowlist secret

    wl_102_uid = "WL_102_UID_AAAAAAAAAAA"
    cfg_1001_uid = "CFG_1001_UID_AAAAAAAAA"
    coll_102 = types.SimpleNamespace(
        collection_uid=wl_102_uid,
        collection_type=102,
        collection_data={
            "Name": "dev-tools",
            "Description": "old desc",
            "PolicyType": "allowlist",
            "Entries": json.dumps(["/usr/bin/old"]),
            "keeper_manifest_marker": {
                "manager": "keeper-manifest",
                "manifest": "kepm-251-suite",
                "uid_ref": "wl.dev",
            },
        },
    )
    coll_1001 = types.SimpleNamespace(
        collection_uid=cfg_1001_uid,
        collection_type=1001,
        collection_data={
            "Name": "legacy-preset",
            "Description": "preset",
            "keeper_manifest_marker": {
                "manager": "keeper-manifest",
                "manifest": "kepm-251-suite",
                "uid_ref": "cfg.preset",
            },
        },
    )
    api_calls: list[tuple[str, Any]] = []

    class FakePlugin:
        def __init__(self) -> None:
            self.updated_collections: list[Any] = []
            self.all_agents = b"ALL_AGENTS"
            self.policies = types.SimpleNamespace(get_all_entities=lambda: [])
            self.collections = types.SimpleNamespace(get_all_entities=lambda: [coll_102, coll_1001])

        def sync_down(self) -> None:
            return None

        def modify_collections(
            self, *, update_collections: list[Any] | None = None, **_kwargs: Any
        ) -> Any:
            if update_collections:
                self.updated_collections.extend(update_collections)
            return types.SimpleNamespace(add=[], update=[], remove=[])

    plugin = FakePlugin()
    _install_mock_commander_pedm(monkeypatch, plugin, api_calls=api_calls)

    plan = Plan(
        "kepm-251-suite",
        [
            Change(
                kind=ChangeKind.UPDATE,
                uid_ref="wl.dev",
                resource_type="epm_watchlist",
                title="dev-tools",
                keeper_uid=wl_102_uid,
                after={
                    "name": "dev-tools",
                    "description": "new desc",
                    "policy_type": "allowlist",
                    "entries": ["/usr/bin/git", "/usr/bin/curl"],
                },
            ),
            Change(
                kind=ChangeKind.UPDATE,
                uid_ref="cfg.preset",
                resource_type="epm_watchlist",
                title="legacy-preset",
                keeper_uid=cfg_1001_uid,
                after={
                    "name": "legacy-preset",
                    "collection_type": 1001,
                    "description": "updated plaintext",
                    "entries": ["a"],
                },
            ),
        ],
        ["wl.dev", "cfg.preset"],
    )
    outcomes = provider.apply_epm_policy_plan(plan)

    assert [o.action for o in outcomes] == ["update", "update"]
    assert len(plugin.updated_collections) == 1
    assert plugin.updated_collections[0].collection_uid == wl_102_uid
    updated_102 = json.loads(plugin.updated_collections[0].collection_data)
    assert updated_102["Description"] == "new desc"
    assert json.loads(updated_102["Entries"]) == ["/usr/bin/git", "/usr/bin/curl"]
    assert updated_102["keeper_manifest_marker"]["uid_ref"] == "wl.dev"

    # Collection type 1001 MUST NOT go through AES-encrypting plugin.modify_collections;
    # it must write plaintext UTF-8 JSON to pedm/modify_collection.
    assert len(api_calls) == 1
    assert api_calls[0][0] == "pedm/modify_collection"
    cv = api_calls[0][1].updateCollection[0]
    assert cv.collectionType == 1001
    decoded = json.loads(cv.encryptedData.decode("utf-8"))
    assert decoded["Description"] == "updated plaintext"


def test_epm_apply_direct_plugin_surfaces_unsuccessful_status(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider, _ = _make_provider(monkeypatch, session_token="live-tok")  # pragma: allowlist secret

    class FailingPlugin:
        all_agents = b"ALL"
        policies = types.SimpleNamespace(get_all_entities=lambda: [])
        collections = types.SimpleNamespace(get_all_entities=lambda: [])

        def sync_down(self) -> None:
            return None

        def modify_policies(self, **_kwargs: Any) -> Any:
            return types.SimpleNamespace(
                add=[
                    types.SimpleNamespace(
                        entity_uid="GENERATED_UID_251", success=False, message="bad type"
                    )
                ],
                update=[],
                remove=[],
            )

    _install_mock_commander_pedm(monkeypatch, FailingPlugin())
    plan = Plan(
        "kepm-251-suite",
        [
            Change(
                kind=ChangeKind.CREATE,
                uid_ref="pol.updater",
                resource_type="epm_policy_rule",
                title="Keeper EPM Update",
                after={
                    "name": "Keeper EPM Update",
                    "policy_type": "keeper_update",
                    "control": ["allow"],
                    "status": "enforce",
                },
            )
        ],
        ["pol.updater"],
    )
    with pytest.raises(CapabilityError, match="bad type"):
        provider.apply_epm_policy_plan(plan)


def test_epm_discover_watchlists_accepts_lowercase_rust_payload_and_pops_stale_on_update(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from keeper_manifest.providers._commander_mixins.workflow_epm_epm import (
        _epm_discover_watchlists,
        _epm_update_collection_direct,
    )

    wl_rs_uid = "WL_RS_1_AAAAAAAAAAAAAA"

    class LowercasePlugin:
        def __init__(self) -> None:
            self.updated: list[Any] = []
            self._coll = types.SimpleNamespace(
                collection_uid=wl_rs_uid,
                collection_type=102,
                collection_data={
                    "km_kind": "epm_watchlist",
                    "uid_ref": "wl.rs",
                    "name": "rs-wl",
                    "description": "from-rust",
                    "policy_type": "allowlist",
                    "entries": ["/usr/bin/id"],
                    "marker": {
                        "manager": "keeper-manifest",
                        "manifest": "epm-matrix",
                        "uid_ref": "wl.rs",
                    },
                },
            )
            self.collections = types.SimpleNamespace(get_all_entities=lambda: [self._coll])

        def sync_down(self) -> None:
            return None

        def modify_collections(self, *, update_collections: list[Any]) -> Any:
            self.updated.extend(update_collections)
            return types.SimpleNamespace(
                add=[],
                update=[types.SimpleNamespace(entity_uid=wl_rs_uid, success=True, message="ok")],
                remove=[],
            )

    plugin = LowercasePlugin()
    _install_mock_commander_pedm(monkeypatch, plugin)
    params = types.SimpleNamespace(session_token="tok")  # pragma: allowlist secret

    discovered = _epm_discover_watchlists(params, {"schema": "keeper-epm.v1", "watchlists": []})
    assert len(discovered) == 1
    assert discovered[0]["uid_ref"] == "wl.rs"
    assert discovered[0]["name"] == "rs-wl"
    assert discovered[0]["description"] == "from-rust"
    assert discovered[0]["entries"] == ["/usr/bin/id"]
    assert discovered[0]["marker"]["manifest"] == "epm-matrix"

    chg = Change(
        kind=ChangeKind.UPDATE,
        uid_ref="wl.rs",
        resource_type="epm_watchlist",
        title="rs-wl",
        keeper_uid=wl_rs_uid,
        after={
            "name": "rs-wl",
            "description": "updated-by-py",
            "policy_type": "allowlist",
            "entries": ["/usr/bin/id", "/usr/bin/uname"],
        },
    )
    _epm_update_collection_direct(
        params,
        chg,
        {"collection": wl_rs_uid, "name": "rs-wl", "type": 102},
        marker={"manager": "keeper-manifest", "manifest": "epm-matrix", "uid_ref": "wl.rs"},
        expected_manifest="epm-matrix",
    )
    assert len(plugin.updated) == 1
    written = json.loads(plugin.updated[0].collection_data)
    assert written["Description"] == "updated-by-py"
    assert json.loads(written["Entries"]) == ["/usr/bin/id", "/usr/bin/uname"]
    assert "description" not in written and "entries" not in written
    assert written["keeper_manifest_marker"]["manifest"] == "epm-matrix"


def test_epm_update_collection_direct_fails_closed_on_empty_router_response(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from keeper_manifest.core.errors import CapabilityError
    from keeper_manifest.providers._commander_mixins.workflow_epm_epm import (
        _epm_update_collection_direct,
    )

    cfg_empty_uid = "CFG_EMPTY_AAAAAAAAAAAA"
    coll_1001 = types.SimpleNamespace(
        collection_uid=cfg_empty_uid,
        collection_type=1001,
        collection_data={
            "Name": "legacy-preset",
            "keeper_manifest_marker": {
                "manager": "keeper-manifest",
                "manifest": "epm-matrix",
                "uid_ref": "cfg.empty",
            },
        },
    )
    plugin = types.SimpleNamespace(
        collections=types.SimpleNamespace(get_all_entities=lambda: [coll_1001]),
        sync_down=lambda: None,
    )
    _install_mock_commander_pedm(monkeypatch, plugin)
    kc_api = sys.modules["keepercommander.api"]
    kc_api.execute_router = lambda *_a, **_kw: None  # type: ignore[attr-defined]

    params = types.SimpleNamespace(session_token="tok")  # pragma: allowlist secret
    chg = Change(
        kind=ChangeKind.UPDATE,
        uid_ref="cfg.empty",
        resource_type="epm_watchlist",
        title="legacy-preset",
        keeper_uid=cfg_empty_uid,
        after={"name": "legacy-preset", "collection_type": 1001, "entries": ["a"]},
    )
    with pytest.raises(CapabilityError, match="empty router response"):
        _epm_update_collection_direct(
            params,
            chg,
            {"collection": cfg_empty_uid, "name": "legacy-preset", "type": 1001},
            expected_manifest="epm-matrix",
        )
