"""Tests for sharing apply methods."""

from __future__ import annotations

import sys

import pytest

from keeper_manifest.core import CapabilityError, Change, ChangeKind, Plan
from keeper_manifest.providers._commander_mixins import sharing as sharing_mixin
from keeper_manifest.providers.commander_cli import CommanderCliProvider


@pytest.fixture(autouse=True)
def _offline_commander_transport(monkeypatch: pytest.MonkeyPatch) -> None:
    """Fixture KeeperParams already contain the synthetic sync-down state."""
    from keepercommander.commands.folder import FolderMakeCommand, FolderRemoveCommand
    from keepercommander.commands.register import ShareFolderCommand

    from tests.sharing_native_fixtures import install_owner_reader

    install_owner_reader(monkeypatch)
    native_make = FolderMakeCommand.execute
    native_delete = FolderRemoveCommand.execute
    native_execute = ShareFolderCommand.execute

    def create_with_fixture(self, params, **kwargs):
        fixture_create = getattr(params, "_sharing_test_native_create", None)
        if callable(fixture_create):
            return fixture_create(self, kwargs)
        return native_make(self, params, **kwargs)

    def execute_with_fixture(self, params, **kwargs):
        fixture_execute = getattr(params, "_sharing_test_native_update", None)
        if callable(fixture_execute):
            return fixture_execute(self, kwargs)
        return native_execute(self, params, **kwargs)

    def delete_with_fixture(self, params, **kwargs):
        fixture_delete = getattr(params, "_sharing_test_native_delete", None)
        if callable(fixture_delete):
            return fixture_delete(self, kwargs)
        return native_delete(self, params, **kwargs)

    monkeypatch.setattr(FolderMakeCommand, "execute", create_with_fixture)
    monkeypatch.setattr(
        FolderMakeCommand, "_sharing_test_original_execute", native_make, raising=False
    )
    monkeypatch.setattr(ShareFolderCommand, "execute", execute_with_fixture)
    monkeypatch.setattr(FolderRemoveCommand, "execute", delete_with_fixture)
    monkeypatch.setattr(
        FolderRemoveCommand, "_sharing_test_original_execute", native_delete, raising=False
    )
    monkeypatch.setattr(
        ShareFolderCommand, "_sharing_test_original_execute", native_execute, raising=False
    )


def _plan(*changes: Change) -> Plan:
    return Plan("sharing-apply", list(changes), [c.uid_ref or "" for c in changes])


def _change(
    kind: ChangeKind = ChangeKind.CREATE,
    *,
    uid_ref: str = "folder.1",
    resource_type: str = "sharing_folder",
    after: dict[str, object] | None = None,
    reason: str | None = None,
) -> Change:
    return Change(
        kind=kind,
        uid_ref=uid_ref,
        resource_type=resource_type,
        title=uid_ref,
        after=after if after is not None else {"path": "Projects"},
        reason=reason,
    )


def _provider(monkeypatch: pytest.MonkeyPatch) -> CommanderCliProvider:
    monkeypatch.setattr(sharing_mixin, "_ensure_keepercommander_version_for_apply", lambda: None)
    provider = CommanderCliProvider.__new__(CommanderCliProvider)
    setattr(provider, "_folder_uid", "folder-uid")
    return provider


def test_apply_sharing_dry_run_returns_dry_run_outcomes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    outcomes = _provider(monkeypatch)._apply_sharing_plan(_plan(_change()), dry_run=True)

    assert outcomes
    assert all(outcome.details.get("dry_run") is True for outcome in outcomes)


def test_apply_sharing_empty_plan_returns_empty_list(monkeypatch: pytest.MonkeyPatch) -> None:
    assert _provider(monkeypatch)._apply_sharing_plan(_plan()) == []


def test_apply_sharing_import_error_raises_capability_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from tests.sharing_native_fixtures import add_owned_folder, native_params

    provider = _provider(monkeypatch)
    params = native_params()
    provider._keeper_params = params
    provider._get_keeper_params = lambda: params
    provider._with_keeper_session_refresh = lambda fn: fn()

    def create(_command, parsed):
        add_owned_folder(params, "SF_UID", parsed["folder"], shared=True)
        return "SF_UID"

    params._sharing_test_native_create = create
    monkeypatch.setitem(sys.modules, "keepercommander.commands.recordv3", None)
    monkeypatch.setattr(provider, "_discover_marker_records", lambda: [])
    change = _change(
        resource_type="sharing_shared_folder",
        after={"path": "Shared Projects"},
    )

    with pytest.raises(CapabilityError):
        provider._apply_sharing_plan(_plan(change))


def test_apply_sharing_conflict_is_detected(monkeypatch: pytest.MonkeyPatch) -> None:
    outcomes = _provider(monkeypatch)._apply_sharing_plan(
        _plan(_change(ChangeKind.CONFLICT, reason="blocked"))
    )

    assert outcomes[0].action == "conflict"
    assert outcomes[0].details == {"reason": "blocked"}


def test_apply_sharing_noop_when_live_matches_desired(monkeypatch: pytest.MonkeyPatch) -> None:
    outcomes = _provider(monkeypatch)._apply_sharing_plan(_plan(_change(ChangeKind.NOOP)))

    assert outcomes[0].action == "noop"


def _p3a_sharing(tmp_path, monkeypatch):
    from contextlib import nullcontext

    from tests.sharing_native_fixtures import native_params
    from tests.test_checkpoint import _p3a_bind_session_if_available

    provider = _provider(monkeypatch)
    params = native_params()
    provider._keeper_params = params
    provider._get_keeper_params = lambda: params
    provider._with_keeper_session_refresh = lambda fn: fn()
    provider._manifest_source = {"schema": "keeper-vault-sharing.v1"}
    source = tmp_path / "sharing.yaml"
    source.write_text("schema: keeper-vault-sharing.v1\nfolders: []\n")
    monkeypatch.setattr(provider, "batch_commands_scope", nullcontext)
    monkeypatch.setattr(provider, "_sharing_sidecar_for", lambda *a: None)
    _p3a_bind_session_if_available(provider, source, "keeper-vault-sharing:folders")
    return provider, source


def test_p3a_sharing_acl_sidecar_partial_is_not_verified(tmp_path, monkeypatch):
    from tests.test_checkpoint import _p3a_assert_intent

    provider, source = _p3a_sharing(tmp_path, monkeypatch)
    effects = []
    from tests.sharing_native_fixtures import add_owned_folder

    def create(_command, parsed):
        effects.append("folder")
        add_owned_folder(provider._keeper_params, "F1", parsed["folder"])
        return "F1"

    provider._keeper_params._sharing_test_native_create = create

    def sidecar(**kwargs):
        effects.append("partial-sidecar")
        raise KeyboardInterrupt("synthetic sidecar write interrupted")

    monkeypatch.setattr(provider, "_sharing_upsert_sidecar", sidecar)
    with pytest.raises(KeyboardInterrupt):
        provider._apply_sharing_plan(_plan(_change()))
    data = _p3a_assert_intent(source, "folder.1")
    assert effects == ["folder", "partial-sidecar"]
    assert not any(e["phase"] == "verified" for e in data["events"])


def test_p3a_sharing_intent_precedes_folder_bootstrap(tmp_path, monkeypatch):
    from tests.test_checkpoint import _p3a_assert_intent

    provider, source = _p3a_sharing(tmp_path, monkeypatch)
    provider._folder_uid = None

    def bootstrap(**_kw):
        _p3a_assert_intent(source)
        raise KeyboardInterrupt("synthetic project folder bootstrap stop")

    monkeypatch.setattr(provider, "_ensure_operator_project_folder", bootstrap)
    with pytest.raises(KeyboardInterrupt):
        provider._apply_sharing_plan(_plan(_change()))


def test_p3a_sharing_reconcile_owned_complete_state_only(tmp_path, monkeypatch):
    from tests.test_checkpoint import _p3a_assert_intent, _p3a_bind_session_if_available

    provider, source = _p3a_sharing(tmp_path, monkeypatch)
    effects = []
    from tests.sharing_native_fixtures import add_owned_folder

    def create(_command, parsed):
        effects.append("folder")
        add_owned_folder(provider._keeper_params, "F1", parsed["folder"])
        return "F1"

    provider._keeper_params._sharing_test_native_create = create

    def sidecar(**kwargs):
        raise KeyboardInterrupt("synthetic sidecar response lost")

    monkeypatch.setattr(provider, "_sharing_upsert_sidecar", sidecar)
    with pytest.raises(KeyboardInterrupt):
        provider._apply_sharing_plan(_plan(_change()))
    _p3a_assert_intent(source, "folder.1")
    monkeypatch.setattr(provider, "_discover_sharing_sidecars", lambda: [])
    _p3a_bind_session_if_available(provider, source, "keeper-vault-sharing:folders")
    try:
        provider._apply_sharing_plan(_plan(_change()))
    except (CapabilityError, KeyboardInterrupt):
        pass
    assert effects == ["folder"], "KM16 partial sharing state replayed from missing sidecar"


def _p3a_r3_sharing(rows, effects, **overrides):
    from contextlib import nullcontext
    from types import SimpleNamespace

    from keepercommander.subfolder import UserFolderNode

    from keeper_manifest.core.interfaces import LiveRecord
    from keeper_manifest.providers._commander_handlers.sharing import SharingHandler
    from tests.sharing_native_fixtures import add_owned_folder, native_params
    from tests.test_checkpoint import _p3a_r3_unavailable as unavailable

    params = native_params()
    pin_folder = overrides.get("get_folder_uid", lambda: "FOLDER")()
    if pin_folder:
        pin_node = UserFolderNode()
        pin_node.uid, pin_node.name, pin_node.parent_uid, pin_node.subfolders = (
            pin_folder,
            pin_folder,
            "",
            [],
        )
        params.folder_cache[pin_folder] = pin_node
        params.root_folder.subfolders.append(pin_folder)
        params.subfolder_record_cache.setdefault(pin_folder, set())
    for row in rows:
        if row.resource_type in {"sharing_folder", "sharing_shared_folder"}:
            add_owned_folder(
                params,
                row.keeper_uid,
                row.payload.get("path", row.title),
                shared=row.resource_type == "sharing_shared_folder",
            )
            if pin_folder and row.keeper_uid in params.folder_cache:
                params.folder_cache[row.keeper_uid].parent_uid = pin_folder
                if row.keeper_uid in params.root_folder.subfolders:
                    params.root_folder.subfolders.remove(row.keeper_uid)
                if row.keeper_uid not in params.folder_cache[pin_folder].subfolders:
                    params.folder_cache[pin_folder].subfolders.append(row.keeper_uid)
            params.subfolder_record_cache.setdefault(row.keeper_uid, set())

    # Real sidecar discovery enriches these identity fields from the marker.
    for row in rows:
        row.payload.setdefault("uid_ref", row.marker["uid_ref"])
        row.payload.setdefault("keeper_uid", row.keeper_uid)

    def upsert(*, payload, marker, title):
        effects.append("sidecar")
        rows[:] = [row for row in rows if (row.marker or {}).get("uid_ref") != marker["uid_ref"]]
        rows.append(
            LiveRecord(
                str(payload["keeper_uid"]),
                title,
                str(marker["resource_type"]),
                "FOLDER",
                {"uid_ref": marker["uid_ref"], **payload},
                dict(marker),
            )
        )
        return "SIDE"

    kwargs = dict(
        run_cmd=unavailable,
        get_folder_uid=lambda: "FOLDER",
        ensure_operator_project_folder=unavailable,
        create_user_folder=unavailable,
        create_shared_folder=unavailable,
        delete_folder=unavailable,
        discover_marker_records=lambda: rows,
        vault_add_login_record=unavailable,
        write_marker=unavailable,
        batch_commands_scope=nullcontext,
        ensure_keepercommander_version_for_apply=lambda: None,
        discover_sharing_sidecars_route=lambda: list(rows),
        sharing_sidecar_for_route=lambda uid, typ: next(
            (
                row
                for row in rows
                if (row.marker or {}).get("uid_ref") == uid and row.resource_type == typ
            ),
            None,
        ),
        sharing_upsert_sidecar_route=upsert,
        state_owner=SimpleNamespace(_get_keeper_params=lambda: params),
    )
    kwargs.update(overrides)

    def native_delete(_command, parsed):
        uid = parsed["pattern"][0]
        kwargs["delete_folder"](path_or_uid=uid)
        params.folder_cache.pop(uid, None)
        params.shared_folder_cache.pop(uid, None)
        params.subfolder_record_cache.pop(uid, None)
        if uid in params.root_folder.subfolders:
            params.root_folder.subfolders.remove(uid)
        if pin_folder and pin_folder in params.folder_cache:
            subs = params.folder_cache[pin_folder].subfolders
            if uid in subs:
                subs.remove(uid)

    params._sharing_test_native_delete = native_delete
    handler = SharingHandler(**kwargs)
    handler._journal_manifest_name = "probe"  # Same invocation owner as the fixture plans.
    return handler


def _p3a_r3_native_defaults_case(tmp_path, flag, requested, readback="complete", native_value=True):
    import json
    from types import SimpleNamespace
    from unittest.mock import patch

    from keeper_manifest.core.interfaces import LiveRecord
    from tests.test_checkpoint import _p3a_r3_attempt, _p3a_r3_bind
    from tests.test_checkpoint import _p3a_r3_marker as marker
    from tests.test_vault_apply import _p3a_r3_vault as vault

    sharing = _p3a_r3_sharing
    from keepercommander.commands import folder as native
    from keepercommander.commands.register import ShareFolderCommand
    from keepercommander.params import KeeperParams
    from keepercommander.proto import folder_pb2
    from keepercommander.subfolder import RootFolderNode, SharedFolderNode, UserFolderNode

    from tests.sharing_native_fixtures import own_shared_folder

    root = RootFolderNode()
    pin_node = UserFolderNode()
    pin_node.uid, pin_node.name, pin_node.parent_uid, pin_node.subfolders = (
        "FOLDER",
        "FOLDER",
        "",
        ["MTIzNDU2Nzg5MGFiY2RlZg"],
    )
    existing = SharedFolderNode()
    existing.uid, existing.name = "MTIzNDU2Nzg5MGFiY2RlZg", "Engineering"
    params = KeeperParams()
    params.root_folder, params.current_folder = root, ""
    root.subfolders = ["FOLDER"]
    existing.parent_uid = "FOLDER"
    params.user, params.enforcements, params.available_team_cache = (
        "offline@example.invalid",
        {},
        [],
    )
    params.folder_cache = {"FOLDER": pin_node, "MTIzNDU2Nzg5MGFiY2RlZg": existing}
    params.subfolder_record_cache = {"FOLDER": set(), "MTIzNDU2Nzg5MGFiY2RlZg": set()}
    params.shared_folder_cache = {
        "MTIzNDU2Nzg5MGFiY2RlZg": {
            "shared_folder_uid": "MTIzNDU2Nzg5MGFiY2RlZg",
            "users": [],
            "teams": [],
            "records": [],
        }
    }
    own_shared_folder(params, "MTIzNDU2Nzg5MGFiY2RlZg")
    params._sharing_test_native_update = lambda command, parsed: (
        parsed["folder"] == ["MTIzNDU2Nzg5MGFiY2RlZg"]
        or pytest.fail("update did not bind exact native folder UID")
    )
    defaults = {
        "default_" + key: True
        for key in ("can_share", "can_edit", "manage_users", "manage_records")
    }
    defaults[flag] = native_value
    params.shared_folder_cache["MTIzNDU2Nzg5MGFiY2RlZg"].update(defaults)
    effects, commands, posts = [], [], []
    remote = {
        "folder_uid": "MTIzNDU2Nzg5MGFiY2RlZg",
        "name": "Engineering",
        "path": "Engineering",
        **defaults,
        flag.removeprefix("default_"): native_value,
        flag: native_value,
    }

    def run(argv):
        commands.append(argv)
        if argv[0] == "get":
            if readback == "pre-unavailable":
                raise CapabilityError(reason="synthetic native ACL unavailable before effects")
            return json.dumps(
                remote
                if readback == "complete" or (readback == "absent-defaults" and not effects)
                else {"folder_uid": "MTIzNDU2Nzg5MGFiY2RlZg", "path": "Engineering"}
            )
        if argv[0] == "share-folder":
            command = ShareFolderCommand()
            kwargs = vars(command.get_parser().parse_args(argv[1:]))
            assert kwargs["folder"] == ["MTIzNDU2Nzg5MGFiY2RlZg"]

            def native_readback_unchanged(active, request, endpoint, **kw):
                assert active is params and endpoint == "vault/shared_folder_update_v3"
                # This fixture independently fixes the remote readback value.
                # Success without remote convergence must remain uncertain.
                return folder_pb2.SharedFolderUpdateV3ResponseV2()

            with patch.object(
                native.api, "communicate_rest", side_effect=native_readback_unchanged
            ):
                command.execute(params, **kwargs)
            return ""
        assert argv[:2] == ["mkdir", "-sf"]
        command = native.FolderMakeCommand()
        kwargs = vars(command.get_parser().parse_args(argv[1:]))
        with (
            patch.object(native, "try_resolve_path", return_value=(existing, "")),
            patch.object(native.api, "communicate", side_effect=lambda *a, **k: posts.append(True)),
        ):
            command.execute(params, **kwargs)
        return ""

    helper = vault(
        run_cmd=run,
        folder_parent_path=lambda value: None,
        resolve_folder_uid_by_path=lambda path: "MTIzNDU2Nzg5MGFiY2RlZg",
    )
    old = {
        "path": "Engineering",
        **{key: True for key in defaults},
        "keeper_uid": "MTIzNDU2Nzg5MGFiY2RlZg",
    }
    rows = [
        LiveRecord(
            "MTIzNDU2Nzg5MGFiY2RlZg",
            "Engineering",
            "sharing_shared_folder",
            "FOLDER",
            dict(old),
            marker("sf", "sharing_shared_folder"),
        )
    ]
    handler = sharing(
        rows,
        effects,
        create_shared_folder=helper.create_shared_folder,
        run_cmd=run,
        state_owner=SimpleNamespace(_get_keeper_params=lambda: params),
    )
    session = _p3a_r3_bind(handler, tmp_path, "keeper-vault-sharing:shared_folders")
    after = {"path": "Engineering", flag: requested}
    change = Change(
        ChangeKind.UPDATE,
        "sf",
        "sharing_shared_folder",
        "Engineering",
        keeper_uid="MTIzNDU2Nzg5MGFiY2RlZg",
        before=old,
        after=after,
    )
    result = _p3a_r3_attempt(lambda: handler.apply_sharing_plan(Plan("probe", [change], ["sf"])))
    return result, session, posts, effects


@pytest.mark.parametrize(
    "flag",
    ["default_can_share", "default_can_edit", "default_manage_records", "default_manage_users"],
)
@pytest.mark.parametrize("readback", ["complete", "absent-defaults"])
def test_p3a_r3_existing_shared_folder_native_defaults_must_match(tmp_path, flag, readback):
    from tests.test_checkpoint import _p3a_r3_phases

    result, session, posts, effects = _p3a_r3_native_defaults_case(tmp_path, flag, False, readback)
    assert not posts and effects == [], result
    assert "verified" not in _p3a_r3_phases(session), (
        "sidecar false masked true or unavailable authoritative native default"
    )
    assert not result["returned"]


@pytest.mark.parametrize(
    "flag",
    ["default_can_share", "default_can_edit", "default_manage_records", "default_manage_users"],
)
@pytest.mark.parametrize("requested", [False, True])
def test_p3a_r3_native_defaults_matching_control(tmp_path, flag, requested):
    from tests.test_checkpoint import _p3a_r3_phases

    result, session, posts, effects = _p3a_r3_native_defaults_case(
        tmp_path, flag, requested, native_value=requested
    )
    assert result["returned"] and result["value"][0].verification_state == "verified", result
    assert not posts and effects == ["sidecar"]
    assert _p3a_r3_phases(session) == ["intent", "returned", "verified"]


def _p3a_r3_sharing_delete_case(tmp_path, journalled):
    from keeper_manifest.core.interfaces import LiveRecord
    from tests.test_checkpoint import _p3a_r3_attempt, _p3a_r3_bind, _p3a_r3_marker

    effects = []
    before = {"path": "Record", "keeper_uid": "REC1"}
    rows = [
        LiveRecord(
            "REC1",
            "Record",
            "sharing_folder",
            "FOLDER",
            before,
            _p3a_r3_marker("row", "sharing_folder"),
        )
    ]

    def native_folder_read(argv):
        import json

        if effects:
            raise CapabilityError(reason="authoritative remote absence unavailable after delete")
        return json.dumps({"folder_uid": "REC1", "path": "Record"})

    handler = _p3a_r3_sharing(
        rows,
        effects,
        run_cmd=native_folder_read,
        delete_folder=lambda **kw: effects.append("folder-delete"),
        sharing_delete_sidecar_route=lambda *args: effects.append("sidecar-delete"),
    )
    session = (
        _p3a_r3_bind(handler, tmp_path, "keeper-vault-sharing:folders") if journalled else None
    )
    change = Change(
        ChangeKind.DELETE, "row", "sharing_folder", "Record", keeper_uid="REC1", before=before
    )
    result = _p3a_r3_attempt(lambda: handler.apply_sharing_plan(Plan("probe", [change], ["row"])))
    return result, effects, session


def test_p3a_r3_delete_skips_create_update_pass(tmp_path):
    from tests.test_checkpoint import _p3a_r3_phases

    result, effects, session = _p3a_r3_sharing_delete_case(tmp_path, True)
    assert effects == ["folder-delete", "sidecar-delete"], result
    assert not result["returned"] and "absence" in result["message"], result
    assert _p3a_r3_phases(session) == ["intent", "returned", "uncertain"]
    assert len({e["operation_id"] for e in session.journal._data["events"]}) == 1


def test_p3a_r3_legacy_sharing_delete_once_control(tmp_path):
    result, effects, _ = _p3a_r3_sharing_delete_case(tmp_path, False)
    assert result["returned"] and effects == ["folder-delete", "sidecar-delete"], result


def _p3a_r3_acl_case(tmp_path, action, damage=None):
    import copy

    from keeper_manifest.core.interfaces import LiveRecord
    from tests.test_checkpoint import _p3a_r3_attempt, _p3a_r3_bind, _p3a_r3_marker

    email = "alice@example.test"
    uid_ref = "sf:" + email
    target_uid = "SF1:" + email
    effects = []
    rows = [
        LiveRecord(
            "SF1",
            "Engineering",
            "sharing_shared_folder",
            "FOLDER",
            {"path": "Engineering"},
            _p3a_r3_marker("sf", "sharing_shared_folder"),
        )
    ]
    user = {
        "username": email,
        "manage_records": True,
        "manage_users": False,
        "expiration": "2027-01-01T00:00:00Z",
    }
    acl = {"users": [user]}
    if damage == "grantee":
        user["username"] = "bob@example.test"
    if damage == "permissions":
        user["manage_records"] = False
    if damage == "expiration":
        user["expiration"] = "2028-01-01T00:00:00Z"
    if damage == "incomplete":
        user.pop("manage_users")
    if damage == "missing":
        acl = {}

    def read_acl(**kwargs):
        if damage == "pre-unavailable" or (damage == "post-unavailable" and effects):
            raise CapabilityError(reason="synthetic native ACL read unavailable")
        if damage == "pre-partial":
            return {}
        # A new grantee need not exist yet. Read-loss/damage cases begin with
        # complete authority and become incomplete only after the real effect.
        return copy.deepcopy(acl) if effects else {"users": []}

    handler = _p3a_r3_sharing(
        rows,
        effects,
        resolve_ref_route=lambda *a, **kw: "SF1",
        share_folder_to_grantee_route=lambda **kw: effects.append("native-grant"),
        discover_shared_folder_acl_route=read_acl,
    )
    if damage in {"native-pre-partial", "native-pre-wrong-uid", "native-healthy"}:
        import json

        def native_get(argv):
            assert argv == ["get", "SF1", "--format", "json"]
            if not effects and damage == "native-pre-partial":
                return "{}"
            return json.dumps(
                {
                    "folder_uid": "OTHER"
                    if not effects and damage == "native-pre-wrong-uid"
                    else "SF1",
                    "manage_records": True,
                    "manage_users": True,
                    "can_edit": False,
                    "can_share": False,
                    # Native JSON omits empty users/teams. Complete native defaults
                    # and exact folder UID distinguish that from partial authority.
                    **({"users": [user]} if effects else {}),
                }
            )

        handler._run_cmd = native_get
        handler._tree_acl_index = {}
        handler._route_discover_shared_folder_acl = handler._discover_shared_folder_acl
    after = {
        "kind": "grantee",
        "uid_ref": uid_ref,
        "shared_folder_uid_ref": "keeper-vault-sharing:shared_folders:sf",
        "grantee": {"kind": "user", "user_email": email},
        "manage_records": True,
        "manage_users": False,
        "expires_at": "2027-01-01T00:00:00Z",
        "keeper_uid": target_uid,
    }
    if action == ChangeKind.UPDATE:
        rows.append(
            LiveRecord(
                target_uid,
                "Grant",
                "sharing_share_folder",
                "FOLDER",
                dict(after),
                _p3a_r3_marker(uid_ref, "sharing_share_folder"),
            )
        )
    session = _p3a_r3_bind(handler, tmp_path, "keeper-vault-sharing:share_folders")
    change = Change(
        action,
        uid_ref,
        "sharing_share_folder",
        "Grant",
        keeper_uid=target_uid if action == ChangeKind.UPDATE else None,
        before=dict(after) if action == ChangeKind.UPDATE else {},
        after=after,
    )
    result = _p3a_r3_attempt(lambda: handler.apply_sharing_plan(Plan("probe", [change], [uid_ref])))
    return result, effects, session, handler, rows


@pytest.mark.parametrize("action", [ChangeKind.CREATE, ChangeKind.UPDATE])
def test_p3a_r3_managed_acl_sidecar_joins_native_readback(tmp_path, action):
    from tests.test_checkpoint import _p3a_r3_phases

    result, effects, session, handler, rows = _p3a_r3_acl_case(tmp_path, action)
    assert effects == ["native-grant", "sidecar"], result
    assert result["returned"], result
    assert result["value"][0].verification_state == "verified"
    assert _p3a_r3_phases(session) == ["intent", "returned", "verified"]
    assert handler._discover_share_folder_acl_rows(rows) == [], (
        "managed ACL must stay excluded from unmanaged synthesis"
    )


@pytest.mark.parametrize(
    "damage", ["grantee", "permissions", "expiration", "incomplete", "missing"]
)
def test_p3a_r3_managed_acl_missing_or_mismatched_stays_uncertain(tmp_path, damage):
    from tests.test_checkpoint import _p3a_r3_phases

    result, effects, session, _, _ = _p3a_r3_acl_case(tmp_path, ChangeKind.CREATE, damage)
    assert effects == ["native-grant", "sidecar"]
    assert not result["returned"] and "verified" not in _p3a_r3_phases(session), result
    assert _p3a_r3_phases(session)[-1] == "uncertain"


@pytest.mark.parametrize("readback", ["pre-unavailable", "pre-partial"])
def test_p3a_post_defaults_known_unavailable_has_zero_effects(tmp_path, readback):
    from tests.test_checkpoint import _p3a_r3_phases

    result, session, posts, effects = _p3a_r3_native_defaults_case(
        tmp_path, "default_manage_users", True, readback
    )
    assert not result["returned"], result
    assert not posts and effects == [], (
        "known unavailable authority allowed a sidecar/native effect"
    )
    assert _p3a_r3_phases(session) == [], "read-only preflight created pending intent"


@pytest.mark.parametrize("action", [ChangeKind.CREATE, ChangeKind.UPDATE])
@pytest.mark.parametrize("damage", ["pre-unavailable", "pre-partial"])
def test_p3a_post_grant_known_unavailable_has_zero_effects(tmp_path, action, damage):
    from tests.test_checkpoint import _p3a_r3_phases

    result, effects, session, _, _ = _p3a_r3_acl_case(tmp_path, action, damage)
    assert not result["returned"], result
    assert effects == [], "known unavailable authority allowed native grant/sidecar effects"
    assert _p3a_r3_phases(session) == [], "read-only preflight created pending intent"


def test_p3a_post_grant_read_loss_after_effect_stays_uncertain(tmp_path):
    from tests.test_checkpoint import _p3a_r3_phases

    result, effects, session, _, _ = _p3a_r3_acl_case(
        tmp_path, ChangeKind.CREATE, "post-unavailable"
    )
    assert not result["returned"] and effects == ["native-grant", "sidecar"], result
    assert _p3a_r3_phases(session) == ["intent", "returned", "uncertain"]


@pytest.mark.parametrize("damage", ["native-pre-partial", "native-pre-wrong-uid", "native-healthy"])
def test_p3a_post_native_grant_reader_preserves_authority(tmp_path, damage):
    from tests.test_checkpoint import _p3a_r3_phases

    result, effects, session, _, _ = _p3a_r3_acl_case(tmp_path, ChangeKind.CREATE, damage)
    if damage == "native-healthy":
        assert result["returned"] and effects == ["native-grant", "sidecar"], result
        assert _p3a_r3_phases(session) == ["intent", "returned", "verified"]
    else:
        assert not result["returned"], (
            "native reader normalized missing/foreign authority into admission"
        )
        assert effects == []
        assert _p3a_r3_phases(session) == []


def test_p3a_r3_unmanaged_acl_synthesis_and_duplicate_control(tmp_path):
    from keeper_manifest.core.interfaces import ApplyOutcome, LiveRecord
    from tests.test_checkpoint import _p3a_r3_bind, _p3a_r3_marker

    folder = LiveRecord(
        "SF1",
        "Engineering",
        "sharing_shared_folder",
        "FOLDER",
        {"path": "Engineering"},
        _p3a_r3_marker("sf", "sharing_shared_folder"),
    )
    handler = _p3a_r3_sharing(
        [folder],
        [],
        discover_shared_folder_acl_route=lambda **kw: {
            "users": [
                {"username": "alice@example.test", "manage_records": True, "manage_users": False}
            ]
        },
    )
    unmanaged = handler._discover_share_folder_acl_rows([folder])
    assert len(unmanaged) == 1 and unmanaged[0].payload["manage_records"] is True
    assert handler._discover_share_folder_acl_rows([folder, *unmanaged]) == []
    _p3a_r3_bind(handler, tmp_path, "keeper-vault-sharing:share_folders")
    change = Change(
        ChangeKind.CREATE,
        unmanaged[0].marker["uid_ref"],
        "sharing_share_folder",
        "Grant",
        after=dict(unmanaged[0].payload),
    )
    observed = handler._observe_journal_row(
        change, ApplyOutcome(change.uid_ref, unmanaged[0].keeper_uid, "create")
    )
    assert observed.ownership_matches and observed.desired_state_matches
    # Native ACL discovery must not invent declarative ownership when the
    # parent sidecar lacks its manifest or belongs to an unsupported manager.
    original_marker = dict(folder.marker)
    for key, invalid in (("manifest", None), ("manager", "foreign"), ("version", "999")):
        from dataclasses import replace

        damaged = replace(folder, marker={**original_marker, key: invalid})
        assert handler._discover_share_folder_acl_rows([damaged]) == [], (
            "P3A-SEC-04: ACL synthesis invented ownership from an invalid parent marker",
            key,
        )


@pytest.mark.parametrize("action", [ChangeKind.CREATE, ChangeKind.UPDATE])
@pytest.mark.parametrize("matching", [True, False])
def test_p3a_ag03_effect_requires_postcondition(tmp_path, monkeypatch, action, matching):
    import json

    from keepercommander.params import RecordOwner

    from keeper_manifest.core.interfaces import LiveRecord
    from tests.sharing_native_fixtures import install_owner_reader
    from tests.test_checkpoint import _p3a_r3_attempt, _p3a_r3_bind, _p3a_r3_marker, _p3a_r3_phases

    install_owner_reader(monkeypatch)
    rec_uid = "REC1_AAAAAAAAAAAAAAAAA"
    after = {
        "record_uid_ref": "keeper-vault:records:login",
        "user_email": "alice@example.test",
        "can_edit": True,
        "can_share": False,
    }
    rows, effects = [], []
    if action == ChangeKind.UPDATE:
        rows.append(
            LiveRecord(
                f"{rec_uid}:alice@example.test",
                "Share",
                "sharing_record_share",
                "FOLDER",
                {**after, "keeper_uid": f"{rec_uid}:alice@example.test"},
                _p3a_r3_marker("share", "sharing_record_share"),
            )
        )
    # Exact pinned RecordGetUidCommand JSON exposes permissions at top level.
    remote = {
        "record_uid": rec_uid,
        "user_permissions": [
            {"username": "alice@example.test", "editable": matching, "shareable": False}
        ],
    }
    h = _p3a_r3_sharing(
        rows,
        effects,
        resolve_record_ref_route=lambda *a: rec_uid,
        run_cmd=lambda args: json.dumps(remote),
        share_record_to_user_route=lambda **kw: effects.append("native-share"),
    )
    h_params = h._state_owner._get_keeper_params()
    h_params.record_cache[rec_uid] = {"record_uid": rec_uid}
    h_params.record_owner_cache[rec_uid] = RecordOwner(True, b"self")
    session = _p3a_r3_bind(h, tmp_path, "keeper-vault-sharing:record_shares")
    change = Change(
        action,
        "share",
        "sharing_record_share",
        "Share",
        keeper_uid=f"{rec_uid}:alice@example.test" if action == ChangeKind.UPDATE else None,
        before=after if action == ChangeKind.UPDATE else {},
        after=after,
    )
    result = _p3a_r3_attempt(lambda: h.apply_sharing_plan(Plan("probe", [change], ["share"])))
    assert effects == ["native-share", "sidecar"]
    if matching:
        assert result["returned"], result
        assert _p3a_r3_phases(session) == ["intent", "returned", "verified"]
    else:
        assert not result["returned"] and _p3a_r3_phases(session)[-1] == "uncertain"


def test_p3a_ag03_missing_acl_reader_refuses_before_effect(tmp_path):
    from tests.test_checkpoint import _p3a_r3_attempt, _p3a_r3_bind, _p3a_r3_phases

    rows, effects = [], []

    def unavailable(argv):
        raise CapabilityError(reason="authoritative ACL readback unavailable")

    h = _p3a_r3_sharing(
        rows,
        effects,
        run_cmd=unavailable,
        resolve_record_ref_route=lambda *a: "REC1",
        share_record_to_user_route=lambda **kw: effects.append("native-share"),
    )
    session = _p3a_r3_bind(h, tmp_path, "keeper-vault-sharing:record_shares")
    after = {
        "record_uid_ref": "keeper-vault:records:login",
        "user_email": "alice@example.test",
        "can_edit": True,
        "can_share": False,
    }
    change = Change(ChangeKind.CREATE, "share", "sharing_record_share", "Share", after=after)
    result = _p3a_r3_attempt(lambda: h.apply_sharing_plan(Plan("probe", [change], ["share"])))
    assert not result["returned"] and effects == []
    assert _p3a_r3_phases(session) == []


@pytest.mark.parametrize("readback", ["absent", "present", "unsupported", "wrong-missing-uid"])
def test_p3a_ag03_folder_delete_authoritative_readback(tmp_path, readback):
    import json

    from keeper_manifest.core.interfaces import LiveRecord
    from tests.test_checkpoint import _p3a_r3_attempt, _p3a_r3_bind, _p3a_r3_marker, _p3a_r3_phases

    rows = [
        LiveRecord(
            "F1",
            "Folder",
            "sharing_folder",
            "FOLDER",
            {"path": "Folder"},
            _p3a_r3_marker("folder", "sharing_folder"),
        )
    ]
    effects = []

    def read(argv):
        if readback == "unsupported":
            raise CapabilityError(reason="folder readback unsupported")
        if effects and readback == "absent":
            raise CapabilityError(reason="Cannot find any object with UID: F1")
        if effects and readback == "wrong-missing-uid":
            raise CapabilityError(reason="Cannot find any object with UID: F12")
        return json.dumps({"folder_uid": "F1", "path": "Folder"})

    def remove(**kwargs):
        effects.append("delete")

    h = _p3a_r3_sharing(
        rows,
        effects,
        run_cmd=read,
        delete_folder=remove,
        sharing_delete_sidecar_route=lambda *args: rows.clear(),
    )
    session = _p3a_r3_bind(h, tmp_path, "keeper-vault-sharing:folders")
    change = Change(
        ChangeKind.DELETE,
        "folder",
        "sharing_folder",
        "Folder",
        keeper_uid="F1",
        before={"path": "Folder"},
    )
    result = _p3a_r3_attempt(lambda: h.apply_sharing_plan(Plan("probe", [change], ["folder"])))
    if readback == "absent":
        assert result["returned"] and effects == ["delete"], result
        assert _p3a_r3_phases(session) == ["intent", "returned", "verified"]
    elif readback == "unsupported":
        assert not result["returned"] and not effects
        assert _p3a_r3_phases(session) == []
    else:
        assert not result["returned"] and effects == ["delete"]
        assert _p3a_r3_phases(session)[-1] == "uncertain"


def test_p3a_ag06_sharing_bootstrap_response_loss_retains_uncertainty(tmp_path, monkeypatch):
    from tests.test_checkpoint import _p3a_assert_intent, _p3a_r3_attempt

    provider, source = _p3a_sharing(tmp_path, monkeypatch)
    provider._folder_uid = None
    effects = []

    def bootstrap(**_kw):
        _p3a_assert_intent(source)
        effects.append("possible-bootstrap")
        raise KeyboardInterrupt("synthetic sharing bootstrap response loss")

    monkeypatch.setattr(provider, "_ensure_operator_project_folder", bootstrap)
    result = _p3a_r3_attempt(lambda: provider._apply_sharing_plan(_plan(_change())))
    assert not result["returned"] and effects == ["possible-bootstrap"]
    data = _p3a_assert_intent(source)
    assert [e["phase"] for e in data["events"]] == ["intent", "uncertain"]


@pytest.mark.parametrize(
    ("change_manifest", "journal_manifest", "expected_manifest"),
    [
        (None, None, None),
        (None, "journal-owner", "journal-owner"),
        ("change-owner", "journal-owner", "change-owner"),
    ],
)
def test_sharing_marker_manifest_fallback_preserves_ownership(
    change_manifest, journal_manifest, expected_manifest
):
    from dataclasses import replace

    handler = _p3a_r3_sharing([], [])
    handler._journal_manifest_name = journal_manifest
    change = replace(_change(resource_type="sharing_share_folder"), manifest_name=change_manifest)

    if expected_manifest is None:
        with pytest.raises(CapabilityError, match="active manifest identity"):
            handler._sharing_marker_for_change(change, {"shared_folder_uid_ref": "shared-folder.1"})
        return
    marker = handler._sharing_marker_for_change(
        change, {"shared_folder_uid_ref": "shared-folder.1"}
    )

    assert marker["manifest"] == expected_manifest
    assert marker["uid_ref"] == change.uid_ref
    assert marker["resource_type"] == change.resource_type
    assert marker["parent_uid_ref"] == "shared-folder.1"


def _p3a_sec_r4_sharing(tmp_path, shared=False):
    import contextlib
    import copy
    import hashlib
    import io
    import json
    import pathlib
    import sys
    import traceback
    from unittest.mock import patch

    from keepercommander import utils
    from keepercommander.commands import folder as native
    from keepercommander.commands import register as native_sharing
    from keepercommander.loginv3 import LoginV3Flow
    from keepercommander.params import KeeperParams
    from keepercommander.proto import folder_pb2
    from keepercommander.subfolder import RootFolderNode, SharedFolderNode, UserFolderNode

    from keeper_manifest.core.checkpoint import ApplyRunSession, RunJournal
    from keeper_manifest.core.diff import ChangeKind
    from keeper_manifest.core.errors import CapabilityError
    from keeper_manifest.core.metadata import MARKER_FIELD_LABEL, encode_marker
    from keeper_manifest.core.planner import Plan
    from keeper_manifest.core.sharing_diff import compute_sharing_diff
    from keeper_manifest.core.sharing_models import load_sharing_manifest
    from keeper_manifest.providers._commander.provider_helpers import _durable_context_for_provider
    from keeper_manifest.providers._commander_handlers.sharing import SharingHandler
    from keeper_manifest.providers._commander_mixins import sharing as mixsharing
    from keeper_manifest.providers.commander_cli import (
        _SHARING_PAYLOAD_FIELD_LABEL,
        CommanderCliProvider,
    )

    class SharingCase:
        def __init__(self, name, shared=False):
            self.name = name
            self.shared = shared
            self.calls = []
            self.effects = []
            self.native = []
            self.routes = []
            self.store = {}
            self.serial = 0
            p = self.params = KeeperParams()
            p.data_key = b"\x01" * 32
            p.user = "offline@example.invalid"
            p.account_uid = "SYNTHETIC_ACCOUNT"
            p._sharing_test_native_create = self.execute_owned_native_create
            p._sharing_test_native_update = self.execute_owned_native_share
            p._sharing_test_native_delete = self.execute_owned_native_delete
            from tests.sharing_native_fixtures import own_shared_folder

            if shared:
                own_shared_folder(p, "MTIzNDU2Nzg5MGFiY2RlZg")
            p.available_team_cache = []
            p.enforcements = {}
            p.root_folder = RootFolderNode()
            p.root_folder.subfolders = ["META"]
            p.current_folder = ""
            f = SharedFolderNode() if shared else UserFolderNode()
            f.uid = "MTIzNDU2Nzg5MGFiY2RlZg"
            f.name = "Engineering"
            f.parent_uid = "META"
            f.subfolders = []
            m = UserFolderNode()
            m.uid = "META"
            m.name = "Metadata"
            m.parent_uid = ""
            m.subfolders = ["MTIzNDU2Nzg5MGFiY2RlZg"]
            p.folder_cache = {"MTIzNDU2Nzg5MGFiY2RlZg": f, "META": m}
            p.subfolder_record_cache = {"MTIzNDU2Nzg5MGFiY2RlZg": set(), "META": set()}
            if shared:
                p.shared_folder_cache = {
                    "MTIzNDU2Nzg5MGFiY2RlZg": {
                        "shared_folder_uid": "MTIzNDU2Nzg5MGFiY2RlZg",
                        "name_unencrypted": "Engineering",
                        "default_manage_records": True,
                        "default_manage_users": True,
                        "default_can_edit": True,
                        "default_can_share": True,
                        "users": [],
                        "teams": [],
                        "records": [],
                    }
                }
            self.defaults = {
                k: True for k in ["manage_records", "manage_users", "can_edit", "can_share"]
            }
            self.marker = encode_marker(
                uid_ref="sf" if shared else "folder",
                manifest="owner",
                resource_type="sharing_shared_folder" if shared else "sharing_folder",
            )
            self.payload = {
                "uid_ref": self.marker["uid_ref"],
                "path": "Engineering",
                "keeper_uid": "MTIzNDU2Nzg5MGFiY2RlZg",
            }
            if shared:
                self.payload.update({"default_" + k: v for k, v in self.defaults.items()})
            self.add_side("SIDE0", self.payload, self.marker)
            self.provider = CommanderCliProvider.__new__(CommanderCliProvider)
            v = self.provider
            v._folder_uid = "META"
            v._manifest_name = "owner"
            v._manifest_source = {"schema": "keeper-vault-sharing.v1"}
            v._keeper_params = p
            v._sharing_sidecars_cache = None
            v._session_generation = 0
            v._get_keeper_params = lambda: p
            v._with_keeper_session_refresh = lambda fn, *a, **k: fn(*a, **k)
            v.batch_commands_scope = contextlib.nullcontext
            v._run_cmd = self.run
            v._vault_add_login_record = self.add
            v._write_marker = self.write_marker
            # Read-only folder resolution boundary retains the actual shared-folder writer and native command.
            v._resolve_folder_uid_by_path = lambda path: "MTIzNDU2Nzg5MGFiY2RlZg"
            self.path = tmp_path / (name + ".yaml")
            self.path.write_text("schema: keeper-vault-sharing.v1\nfolders: []\n")
            v._apply_manifest_path = str(self.path)
            digest = hashlib.sha256(self.path.read_bytes()).hexdigest()
            ctx = _durable_context_for_provider(v)
            rt = v._context_identity_for_params(p)
            self.session = ApplyRunSession(
                RunJournal.open(self.path, digest),
                None,
                self.path,
                digest,
                ctx,
                "keeper-vault-sharing:shared_folders" if shared else "keeper-vault-sharing:folders",
                runtime_context=rt,
                _identity_resolver=lambda: _durable_context_for_provider(v),
                _runtime_resolver=lambda: v._context_identity_for_params(p),
            )
            v._apply_run_session = self.session

        def set_native_defaults(self, values):
            self.defaults = dict(values)
            self.params.shared_folder_cache["MTIzNDU2Nzg5MGFiY2RlZg"].update(
                {"default_" + key: value for key, value in values.items()}
            )

        def add_side(self, uid, payload, marker, *, owned=True):
            from keepercommander.params import RecordOwner

            entry = {
                "record_uid": uid,
                "type": "login",
                "title": "Synthetic sharing sidecar",
                "fields": [],
                "custom": [
                    {
                        "type": "text",
                        "label": _SHARING_PAYLOAD_FIELD_LABEL,
                        "value": [json.dumps(payload)],
                    },
                    {"type": "text", "label": MARKER_FIELD_LABEL, "value": [json.dumps(marker)]},
                ],
            }
            self.store[uid] = entry
            self.params.record_cache[uid] = entry
            self.params.record_owner_cache[uid] = RecordOwner(bool(owned), b"self")
            self.params.subfolder_record_cache.setdefault("META", set()).add(uid)

        def add(self, after):
            from keepercommander.params import RecordOwner

            self.serial += 1
            uid = "NEW" + str(self.serial)
            entry = {"record_uid": uid, **copy.deepcopy(after)}
            self.store[uid] = entry
            self.params.record_cache[uid] = entry
            self.params.record_owner_cache[uid] = RecordOwner(True, b"self")
            self.params.subfolder_record_cache.setdefault("META", set()).add(uid)
            self.effects.append("sidecar_add")
            return uid

        def write_marker(self, uid, marker):
            self.store[uid]["custom"].append(
                {"type": "text", "label": MARKER_FIELD_LABEL, "value": [json.dumps(marker)]}
            )
            self.effects.append("marker_write")

        def communicate(self, p, request, *a, **kw):
            self.native.append({"native_transport": request["command"]})
            if request["command"] == "folder_add":
                uid = request["folder_uid"]
                assert uid == "MTIzNDU2Nzg5MGFiY2RlZg"
                name = self._pending_create_path
                folder_type = request["folder_type"]
                assert folder_type in {"user_folder", "shared_folder"}
                node = SharedFolderNode() if folder_type == "shared_folder" else UserFolderNode()
                node.uid, node.name, node.parent_uid = uid, name, ""
                node.subfolders = []
                p.folder_cache[uid] = node
                if uid not in p.root_folder.subfolders:
                    p.root_folder.subfolders.append(uid)
                p.subfolder_record_cache[uid] = set()
                if folder_type == "shared_folder":
                    from tests.sharing_native_fixtures import own_shared_folder

                    p.shared_folder_cache[uid] = {
                        "shared_folder_uid": uid,
                        "users": [],
                        "teams": [],
                        "records": [],
                    }
                    own_shared_folder(p, uid)
                    self.set_native_defaults(
                        {k: bool(request.get(k, False)) for k in self.defaults}
                    )
                self.effects.append("native_folder_add")
                return {"result": "success", "revision": 1}
            if request["command"] == "pre_delete":
                return {
                    "result": "success",
                    "pre_delete_response": {
                        "would_delete": {"deletion_summary": []},
                        "pre_delete_token": "SYNTHETIC_ONLY",
                    },
                }
            if request["command"] == "delete":
                p.folder_cache.pop("MTIzNDU2Nzg5MGFiY2RlZg", None)
                if "MTIzNDU2Nzg5MGFiY2RlZg" in p.root_folder.subfolders:
                    p.root_folder.subfolders.remove("MTIzNDU2Nzg5MGFiY2RlZg")
                meta = p.folder_cache.get("META")
                if meta is not None and "MTIzNDU2Nzg5MGFiY2RlZg" in meta.subfolders:
                    meta.subfolders.remove("MTIzNDU2Nzg5MGFiY2RlZg")
                self.effects.append("native_folder_delete")
                return {"result": "success"}
            raise AssertionError("unmodeled native transport " + str(request["command"]))

        def rest(self, p, request, endpoint, **kwargs):
            assert p is self.params and endpoint == "vault/shared_folder_update_v3"
            fields = {
                "manage_records": "defaultManageRecords",
                "manage_users": "defaultManageUsers",
                "can_edit": "defaultCanEdit",
                "can_share": "defaultCanShare",
            }
            for row in request.sharedFoldersUpdateV3:
                assert utils.base64_url_encode(row.sharedFolderUid) == "MTIzNDU2Nzg5MGFiY2RlZg"
                flags = {key: getattr(row, field) for key, field in fields.items()}
                self.native.append(
                    {
                        "native_transport": endpoint,
                        "uid": utils.base64_url_encode(row.sharedFolderUid),
                        "flags": flags,
                        "user_updates": [
                            {
                                "username": user.username,
                                "manage_records": user.manageRecords,
                                "manage_users": user.manageUsers,
                            }
                            for user in row.sharedFolderUpdateUser
                        ],
                    }
                )
                for key, value in flags.items():
                    if value != folder_pb2.BOOLEAN_NO_CHANGE:
                        self.defaults[key] = value == folder_pb2.BOOLEAN_TRUE
                self.set_native_defaults(self.defaults)
                for update in row.sharedFolderUpdateUser:
                    users = self.params.shared_folder_cache["MTIzNDU2Nzg5MGFiY2RlZg"]["users"]
                    user = next(user for user in users if user["username"] == update.username)
                    for key, field in (
                        ("manage_records", "manageRecords"),
                        ("manage_users", "manageUsers"),
                    ):
                        value = getattr(update, field)
                        if value != folder_pb2.BOOLEAN_NO_CHANGE:
                            user[key] = value == folder_pb2.BOOLEAN_TRUE
                    self.effects.append("native_acl_update")
            return folder_pb2.SharedFolderUpdateV3ResponseV2()

        def execute_owned_native_share(self, command, parsed):
            from tests.sharing_native_fixtures import share_folder_args_from_parsed

            args = share_folder_args_from_parsed(parsed)
            self.calls.append(args)
            self.native.append(
                {
                    "class": "ShareFolderCommand",
                    "origin": str(pathlib.Path(native_sharing.__file__).resolve()),
                    "parsed": copy.deepcopy(parsed),
                    "args": args,
                }
            )
            with (
                patch.object(native, "try_resolve_path", side_effect=self.resolve),
                patch.object(native.api, "communicate", side_effect=self.communicate),
                patch.object(native.api, "communicate_rest", side_effect=self.rest),
                patch.object(LoginV3Flow, "populateAccountSummary", return_value=None),
            ):
                return native_sharing.ShareFolderCommand._sharing_test_original_execute(
                    command, self.params, **parsed
                )

        def execute_owned_native_create(self, command, parsed):
            self._pending_create_path = parsed["folder"].strip("/")
            args = ["mkdir", "-sf" if parsed.get("shared_folder") else "-uf", parsed["folder"]]
            self.calls.append(args)
            self.native.append(
                {
                    "class": "FolderMakeCommand",
                    "origin": str(pathlib.Path(native.__file__).resolve()),
                    "parsed": copy.deepcopy(parsed),
                    "args": args,
                }
            )
            with (
                patch.object(
                    native.api, "generate_record_uid", return_value="MTIzNDU2Nzg5MGFiY2RlZg"
                ),
                patch.object(native.api, "communicate", side_effect=self.communicate),
            ):
                return native.FolderMakeCommand._sharing_test_original_execute(
                    command, self.params, **parsed
                )

        def execute_owned_native_delete(self, command, parsed):
            assert parsed["pattern"] == ["MTIzNDU2Nzg5MGFiY2RlZg"]
            self.calls.append(["rmdir", "-f", "-q", *parsed["pattern"]])
            self.native.append(
                {
                    "class": "FolderRemoveCommand",
                    "origin": str(pathlib.Path(native.__file__).resolve()),
                    "parsed": copy.deepcopy(parsed),
                }
            )
            with (
                patch.object(native, "try_resolve_path", side_effect=self.resolve),
                patch.object(native.api, "communicate", side_effect=self.communicate),
            ):
                return native.FolderRemoveCommand._sharing_test_original_execute(
                    command, self.params, **parsed
                )

        def resolve(self, p, path, *a, **k):
            if (
                path in ("MTIzNDU2Nzg5MGFiY2RlZg", "Engineering")
                and "MTIzNDU2Nzg5MGFiY2RlZg" in p.folder_cache
            ):
                return (p.folder_cache["MTIzNDU2Nzg5MGFiY2RlZg"], "")
            return None

        def run(self, args):
            self.calls.append(list(args))
            if args[0] == "ls":
                return json.dumps([{"type": "record", "uid": u} for u in self.store])
            if args[0] == "get":
                uid = args[1]
                if uid in self.store:
                    return json.dumps(self.store[uid])
                if uid not in self.params.folder_cache:
                    raise CapabilityError(reason="Cannot find any object with UID: " + uid)
                return json.dumps(
                    {
                        "folder_uid": uid,
                        "name": "Engineering",
                        "path": "Engineering",
                        **self.defaults,
                        "users": copy.deepcopy(
                            self.params.shared_folder_cache.get(uid, {}).get("users", [])
                        ),
                        "teams": [],
                        "records": [],
                    }
                )
            if args[0] == "rm":
                uid = args[-1]
                self.store.pop(uid)
                self.params.record_cache.pop(uid, None)
                self.params.record_owner_cache.pop(uid, None)
                self.effects.append("sidecar_remove")
                return ""
            if args[0] in ("mkdir", "rmdir", "share-folder"):
                cls = {
                    "mkdir": native.FolderMakeCommand,
                    "rmdir": native.FolderRemoveCommand,
                    "share-folder": native_sharing.ShareFolderCommand,
                }[args[0]]
                cmd = cls()
                kwargs = vars(cmd.get_parser().parse_args(args[1:]))
                self.native.append(
                    {
                        "class": cls.__name__,
                        "origin": str(pathlib.Path(sys.modules[cls.__module__].__file__).resolve()),
                        "args": args,
                        "parsed": copy.deepcopy(kwargs),
                    }
                )
                with (
                    patch.object(native, "try_resolve_path", side_effect=self.resolve),
                    patch.object(native.api, "communicate", side_effect=self.communicate),
                    patch.object(native.api, "communicate_rest", side_effect=self.rest),
                    # Forced native ACL sync refreshes account metadata; authenticated
                    # account/session metadata is already supplied by this offline fixture.
                    patch.object(LoginV3Flow, "populateAccountSummary", return_value=None),
                    contextlib.redirect_stdout(io.StringIO()),
                ):
                    cmd.execute(self.params, **kwargs)
                return ""
            raise AssertionError("unmodeled transport " + repr(args))

        def rows(self):
            return self.provider._discover_sharing_sidecars()

        def plan(self, delete=False, create=False):
            desired = {"schema": "keeper-vault-sharing.v1"}
            if self.shared:
                desired["shared_folders"] = [
                    {
                        "uid_ref": "sf",
                        "path": "Engineering",
                        "defaults": {k: False for k in self.defaults},
                    }
                ]
            else:
                desired["folders"] = (
                    [] if delete else [{"uid_ref": "folder", "path": "Engineering"}]
                )
            self.provider._manifest_source = desired
            if create:
                self.store.clear()
            rows = [vars(r) for r in self.rows()]
            changes = compute_sharing_diff(
                load_sharing_manifest(desired),
                rows if not self.shared else None,
                manifest_name="owner",
                allow_delete=delete,
                live_shared_folders=rows if self.shared else None,
            )
            self.generated = [
                {
                    "kind": c.kind.value,
                    "ref": c.uid_ref,
                    "type": c.resource_type,
                    "keeper_uid": c.keeper_uid,
                    "manifest": c.manifest_name,
                }
                for c in changes
            ]
            assert len(changes) == 1 and changes[0].kind == (
                ChangeKind.CREATE if create else ChangeKind.DELETE if delete else ChangeKind.UPDATE
            ), self.generated
            return Plan("owner", changes, [c.uid_ref for c in changes])

        def apply(self, plan):
            orig = SharingHandler._apply_sharing_plan_paced
            if any(
                change.kind is ChangeKind.CREATE
                and change.resource_type in {"sharing_folder", "sharing_shared_folder"}
                for change in plan.changes
            ):
                # CREATE fixtures start from an absent native target. The seed
                # folder above is only used for UPDATE and DELETE scenarios.
                uid = "MTIzNDU2Nzg5MGFiY2RlZg"
                self.params.folder_cache.pop(uid, None)
                self.params.shared_folder_cache.pop(uid, None)
                self.params.subfolder_record_cache.pop(uid, None)
                if uid in self.params.root_folder.subfolders:
                    self.params.root_folder.subfolders.remove(uid)
                meta = self.params.folder_cache.get("META")
                if meta is not None and uid in meta.subfolders:
                    meta.subfolders.remove(uid)
                self.params._test_server_owner_uids.pop(uid, None)

            def traced(h, *a, **kw):
                self.routes.append(
                    {
                        "route": "_apply_sharing_plan_paced",
                        "has_active_manifest": hasattr(h, "_journal_manifest_name"),
                        "session_attached": h._apply_run_session is self.session,
                    }
                )
                return orig(h, *a, **kw)

            try:
                with (
                    patch.object(
                        mixsharing, "_ensure_keepercommander_version_for_apply", return_value=None
                    ),
                    patch.object(native.api, "sync_down", return_value=None),
                    patch.object(SharingHandler, "_apply_sharing_plan_paced", new=traced),
                ):
                    result = self.provider.apply_plan(plan)
                outcome = {"returned": True, "outcomes": [vars(x) for x in result]}
            except CapabilityError as e:
                outcome = {
                    "returned": False,
                    "exception": type(e).__name__,
                    "error": str(e),
                    "traceback": traceback.format_exc()[-6000:],
                }
            return {
                "generated_plan": self.generated,
                "apply": outcome,
                "phases": [r["phase"] for r in self.session.journal._data["events"]],
                "effects": self.effects,
                "native": self.native,
                "routes": self.routes,
                "native_defaults": self.defaults,
                "calls": self.calls,
                "remaining_sidecars": list(self.store),
                "folder_exists": "MTIzNDU2Nzg5MGFiY2RlZg" in self.params.folder_cache,
            }

    return SharingCase("sharing", shared)


@pytest.mark.parametrize("converged", [False, True])
def test_p3a_sec_r4_01_existing_native_defaults_partial_update(tmp_path, converged):
    case = _p3a_sec_r4_sharing(tmp_path, shared=True)
    plan = case.plan()
    assert "path" not in plan.changes[0].after
    if converged:
        case.set_native_defaults({key: False for key in case.defaults})
    result = case.apply(plan)
    if not converged:
        assert result["native"], "real pinned native command was not reached"
    assert all(value is False for value in case.defaults.values()), (
        "P3A-SEC-01: existing-folder mkdir left native true defaults unchanged"
    )
    assert result["apply"]["returned"] and result["phases"][-1] == "verified", (
        "P3A-SEC-01: healthy partial UPDATE lacks effective path readback",
        result,
    )


def test_p3a_sec_r4_01_false_defaults_create_control(tmp_path):
    case = _p3a_sec_r4_sharing(tmp_path, shared=True)
    plan = case.plan(create=True)
    case.set_native_defaults({key: False for key in case.defaults})
    result = case.apply(plan)
    assert result["apply"]["returned"], result
    assert result["phases"] == ["intent", "returned", "verified"]
    assert all(value is False for value in case.defaults.values())


@pytest.mark.parametrize(
    "ownership",
    [
        "owned",
        "manifest",
        "resource-type",
        "folder-scope",
        "manager",
        "version",
        "uid-ref",
        "context",
    ],
)
def test_p3a_sec_r4_04_paced_stale_owned_plan_refuses_before_effects(tmp_path, ownership):
    case = _p3a_sec_r4_sharing(tmp_path)
    plan = case.plan(delete=True)
    if ownership != "owned":
        marker, payload = dict(case.marker), dict(case.payload)
        if ownership == "manifest":
            marker["manifest"] = "foreign"
        elif ownership == "resource-type":
            marker["resource_type"] = "sharing_shared_folder"
        elif ownership == "folder-scope":
            payload["keeper_uid"] = "FOREIGN_FOLDER"
        elif ownership == "manager":
            marker["manager"] = "foreign-manager"
        elif ownership == "version":
            marker["version"] = 999
        elif ownership == "uid-ref":
            marker["uid_ref"] = "foreign.ref"
        else:
            case.params.account_uid = "foreign-account"
        case.add_side("SIDE0", payload, marker)
    result = case.apply(plan)
    if ownership == "owned":
        assert result["apply"]["returned"] and result["phases"][-1] == "verified", result
        assert not result["folder_exists"]
        assert "native_folder_delete" in result["effects"]
    else:
        assert result["effects"] == [] and result["phases"] == [], (
            "P3A-SEC-04: stale foreign ownership reached intent/effects",
            ownership,
            result,
        )
        assert result["folder_exists"] and not result["apply"]["returned"]


def test_p3a_sec_r4_01_native_exact_uid_false_setter_control(tmp_path):
    from keepercommander.proto import folder_pb2

    case = _p3a_sec_r4_sharing(tmp_path, shared=True)
    case.run(
        [
            "share-folder",
            "-a",
            "grant",
            "-f",
            "-e",
            "*",
            "-p",
            "off",
            "-o",
            "off",
            "-r",
            "*",
            "-d",
            "off",
            "-s",
            "off",
            "MTIzNDU2Nzg5MGFiY2RlZg",
        ]
    )
    requests = [
        call
        for call in case.native
        if call.get("native_transport") == "vault/shared_folder_update_v3"
    ]
    assert requests and all(
        value == folder_pb2.BOOLEAN_FALSE for value in requests[-1]["flags"].values()
    )
    assert all(value is False for value in case.defaults.values())


def _p3a_sec_r4_acl_update(tmp_path, foreign):
    import copy
    import json

    from keeper_manifest.core.metadata import MARKER_FIELD_LABEL, encode_marker
    from keeper_manifest.core.sharing_diff import compute_sharing_diff
    from keeper_manifest.core.sharing_models import load_sharing_manifest

    case = _p3a_sec_r4_sharing(tmp_path, shared=True)
    uid = case.payload["keeper_uid"]
    user = {"username": "member@example.invalid", "manage_records": False, "manage_users": False}
    case.params.shared_folder_cache[uid]["users"] = [user]
    folder_ref = "keeper-vault-sharing:shared_folders:sf"
    payload = {
        "kind": "grantee",
        "uid_ref": "acl",
        "shared_folder_uid_ref": folder_ref,
        "shared_folder_uid": uid,
        "grantee": {"kind": "user", "user_email": user["username"]},
        "permissions": {"manage_records": False, "manage_users": False},
        "manage_records": False,
        "manage_users": False,
        "keeper_uid": uid + ":acl",
    }
    marker = encode_marker(
        uid_ref="acl",
        manifest=case.provider._manifest_name,
        resource_type="sharing_share_folder",
        parent_uid_ref=folder_ref,
    )
    case.add_side("ACL0", payload, marker)
    desired = {
        "schema": "keeper-vault-sharing.v1",
        "share_folders": [
            {
                "kind": "grantee",
                "uid_ref": "acl",
                "shared_folder_uid_ref": folder_ref,
                "grantee": {"kind": "user", "user_email": user["username"]},
                "permissions": {"manage_records": False, "manage_users": True},
            }
        ],
    }
    case.provider._manifest_source = desired
    rows = [vars(row) for row in case.rows() if row.resource_type == "sharing_share_folder"]
    changes = compute_sharing_diff(
        load_sharing_manifest(desired),
        manifest_name=case.provider._manifest_name,
        live_share_folders=rows,
    )
    assert len(changes) == 1 and changes[0].kind is ChangeKind.UPDATE
    owner = changes[0].manifest_name
    assert owner == case.provider._manifest_name and changes[0].keeper_uid == uid + ":acl"
    plan = Plan(owner, changes, ["acl"])
    case.generated = [{"kind": changes[0].kind.value, "manifest": owner}]
    case.session.family = "keeper-vault-sharing:share_folders"
    original_after = copy.deepcopy(changes[0].after)
    original_store = copy.deepcopy(case.store)
    if foreign:
        case.add_side("ACL0", payload, {**marker, "manifest": "foreign"})
        restored = copy.deepcopy(case.store)
        marker_field = next(
            field for field in restored["ACL0"]["custom"] if field["label"] == MARKER_FIELD_LABEL
        )
        observed_marker = json.loads(marker_field["value"][0])
        assert observed_marker["manifest"] == "foreign"
        observed_marker["manifest"] = owner
        marker_field["value"] = [json.dumps(observed_marker)]
        assert restored == original_store
        # The only stale ownership fact is the valid marker's manifest.
        current_marker = {**marker, "manifest": "foreign"}
        assert {k: v for k, v in current_marker.items() if k != "manifest"} == {
            k: v for k, v in marker.items() if k != "manifest"
        }
    return case, plan, user, original_after


@pytest.mark.parametrize("foreign", [False, True], ids=["owned", "foreign-after-plan"])
def test_p3a_sec_r4_04_paced_acl_update_requires_computed_manifest_owner(
    tmp_path, foreign, record_property
):
    import json

    from keeper_manifest.core.metadata import MARKER_FIELD_LABEL

    case, plan, user, original_after = _p3a_sec_r4_acl_update(tmp_path, foreign)
    result = case.apply(plan)
    record_property(
        "paced_acl_update",
        json.dumps(
            {
                "computed_manifest": plan.manifest_name,
                "foreign_after_plan": foreign,
                "phases": result["phases"],
                "effects": case.effects,
                "native": case.native,
                "native_acl_after": user,
            },
            sort_keys=True,
        ),
    )
    assert plan.changes[0].after == original_after
    if foreign:
        assert result["phases"] == [] and result["effects"] == [], (
            "P3A-SEC-04: foreign ACL UPDATE reached row intent/native grant/sidecar writes",
            result,
        )
        assert not any(argv[0] == "share-folder" for argv in case.calls)
        assert not result["apply"]["returned"] and user["manage_users"] is False
    else:
        assert result["apply"]["returned"] and result["phases"][-1] == "verified", result
        assert user["manage_records"] is False and user["manage_users"] is True
        assert "native_acl_update" in result["effects"]
        markers = [
            json.loads(field["value"][0])
            for row in case.store.values()
            for field in row.get("custom", [])
            if field.get("label") == MARKER_FIELD_LABEL
        ]
        assert any(
            marker["uid_ref"] == "acl" and marker["manifest"] == plan.manifest_name
            for marker in markers
        )


@pytest.mark.parametrize("converged", [False, True])
def test_p3a_sec_r4_01_effective_partial_update_payload_bound_before_intent(
    tmp_path, monkeypatch, converged, record_property
):
    import copy
    import json

    from keeper_manifest.providers.commander_cli import _SHARING_PAYLOAD_FIELD_LABEL

    case = _p3a_sec_r4_sharing(tmp_path, shared=True)
    plan = case.plan()
    caller_after = copy.deepcopy(plan.changes[0].after)
    assert "path" not in caller_after
    expected = {**copy.deepcopy(case.payload), **caller_after}
    if converged:
        case.set_native_defaults({key: False for key in case.defaults})
    captured = []
    begin = case.session.begin

    def observe_begin(change, *args, **kwargs):
        captured.append(
            {
                "after": copy.deepcopy(change.after),
                "target": change.keeper_uid,
                "manifest": change.manifest_name,
                "phases_before": [event["phase"] for event in case.session.journal._data["events"]],
                "effects_before": list(case.effects),
                "native_before": copy.deepcopy(case.native),
            }
        )
        assert captured[-1]["native_before"] == [], "native mutation preceded durable row intent"
        return begin(change, *args, **kwargs)

    monkeypatch.setattr(case.session, "begin", observe_begin)
    result = case.apply(plan)
    sidecars = [
        json.loads(field["value"][0])
        for row in case.store.values()
        for field in row.get("custom", [])
        if field.get("label") == _SHARING_PAYLOAD_FIELD_LABEL
    ]
    record_property(
        "effective_payload",
        json.dumps(
            {
                "before_real_begin": captured,
                "caller_after_original": caller_after,
                "caller_after_final": plan.changes[0].after,
                "expected_fresh_owned_payload": expected,
                "native_mutations": case.native,
                "actual_sidecar_payloads": sidecars,
                "native_defaults_after": case.defaults,
                "phases": result["phases"],
            },
            sort_keys=True,
        ),
    )
    assert plan.changes[0].after == caller_after, "caller-owned partial Plan was mutated"
    assert (
        len(captured) == 1
        and captured[0]["phases_before"] == []
        and captured[0]["effects_before"] == []
    )
    intent = captured[0]
    assert all(
        key in intent["after"] and intent["after"][key] == value for key, value in expected.items()
    ), (
        "P3A-SEC-01: session.begin received partial caller payload instead of complete effective execution Change",
        intent,
        expected,
    )
    assert intent["target"] == expected["keeper_uid"] and intent["manifest"] == plan.manifest_name
    sidecars = [
        json.loads(field["value"][0])
        for row in case.store.values()
        for field in row.get("custom", [])
        if field.get("label") == _SHARING_PAYLOAD_FIELD_LABEL
    ]
    observed = next(payload for payload in sidecars if payload.get("uid_ref") == "sf")
    assert all(observed[key] == intent["after"][key] for key in expected)
    setters = [
        entry
        for entry in case.native
        if entry.get("native_transport") == "vault/shared_folder_update_v3"
    ]
    for command in case.native:
        if command.get("class") == "FolderMakeCommand":
            assert command["parsed"]["folder"] == intent["after"]["path"]
        elif command.get("class") == "ShareFolderCommand":
            assert command["parsed"]["folder"] == [intent["target"]]
    for setter in setters:
        from keepercommander.proto import folder_pb2

        assert setter["uid"] == intent["target"]
        for key, value in setter["flags"].items():
            if value != folder_pb2.BOOLEAN_NO_CHANGE:
                assert (value == folder_pb2.BOOLEAN_TRUE) is intent["after"]["default_" + key]
    assert case.params.folder_cache[intent["target"]].name == intent["after"]["path"]
    if not converged:
        assert setters and all(value is False for value in case.defaults.values()), (
            "P3A-SEC-01: drifting native true defaults were not updated to false"
        )
    assert all(intent["after"]["default_" + key] is value for key, value in case.defaults.items())
    assert result["apply"]["returned"] and result["phases"][-1] == "verified", result


_P3A_SEC_08_KEYS = ("manage_records", "manage_users", "can_edit", "can_share")


def _p3a_sec_08_plan(case, defaults: dict[str, bool], *, create: bool = False) -> Plan:
    from keeper_manifest.core.sharing_diff import compute_sharing_diff
    from keeper_manifest.core.sharing_models import load_sharing_manifest

    desired = {
        "schema": "keeper-vault-sharing.v1",
        "shared_folders": [{"uid_ref": "sf", "path": "Engineering", "defaults": defaults}],
    }
    case.provider._manifest_source = desired
    if create:
        case.store.clear()
    changes = compute_sharing_diff(
        load_sharing_manifest(desired),
        None,
        manifest_name="owner",
        live_shared_folders=[vars(r) for r in case.rows()],
    )
    assert len(changes) == 1 and changes[0].kind is (
        ChangeKind.CREATE if create else ChangeKind.UPDATE
    )
    case.generated = [{"kind": c.kind.value, "ref": c.uid_ref} for c in changes]
    return Plan("owner", changes, [c.uid_ref or "" for c in changes])


def _p3a_sec_08_spy_apply(case, monkeypatch, plan: Plan) -> tuple[dict, dict, dict]:
    import copy
    import json

    from keeper_manifest.providers.commander_cli import _SHARING_PAYLOAD_FIELD_LABEL

    captured = []
    orig = case.session.begin
    monkeypatch.setattr(
        case.session,
        "begin",
        lambda ch, *a, **kw: (
            captured.append(copy.deepcopy(dict(ch.after or {}))),
            orig(ch, *a, **kw),
        )[1],
    )
    res = case.apply(plan)
    sidecar = json.loads(
        next(
            f["value"][0]
            for r in case.store.values()
            for f in r["custom"]
            if f.get("label") == _SHARING_PAYLOAD_FIELD_LABEL
        )
    )
    return res, captured[0], sidecar


def test_p3a_sec_08_sparse_create_persists_and_binds_all_four_default_booleans(
    tmp_path, monkeypatch
):
    import copy

    case = _p3a_sec_r4_sharing(tmp_path, shared=True)
    plan = _p3a_sec_08_plan(case, {"can_share": True}, create=True)
    caller_after = copy.deepcopy(plan.changes[0].after)
    res, bound, sidecar = _p3a_sec_08_spy_apply(case, monkeypatch, plan)
    assert plan.changes[0].after == caller_after
    assert res["apply"]["returned"] and res["phases"] == ["intent", "returned", "verified"]
    assert all(
        bound.get(f"default_{k}") is True and sidecar.get(f"default_{k}") is True
        for k in _P3A_SEC_08_KEYS
    )

    # Also verify sparse CREATE with explicit False preserves False while materializing omitted True,
    # and rejects non-bool default_* values before session.begin.
    (sub_false := tmp_path / "false_create").mkdir()
    case_false = _p3a_sec_r4_sharing(sub_false, shared=True)
    case_false.set_native_defaults(
        {"manage_records": True, "manage_users": True, "can_edit": True, "can_share": False}
    )
    plan_false = _p3a_sec_08_plan(case_false, {"can_share": False}, create=True)
    res_f, bound_f, sidecar_f = _p3a_sec_08_spy_apply(case_false, monkeypatch, plan_false)
    assert res_f["apply"]["returned"] and res_f["phases"] == ["intent", "returned", "verified"]
    assert bound_f["default_can_share"] is False and sidecar_f["default_can_share"] is False
    for omitted in ("manage_records", "manage_users", "can_edit"):
        assert bound_f[f"default_{omitted}"] is True and sidecar_f[f"default_{omitted}"] is True

    (sub_bad := tmp_path / "bad_create").mkdir()
    case_bad = _p3a_sec_r4_sharing(sub_bad, shared=True)
    bad_plan = _p3a_sec_08_plan(case_bad, {"can_share": True}, create=True)
    bad_plan.changes[0].after["default_manage_records"] = 1
    res_bad = case_bad.apply(bad_plan)
    assert not res_bad["apply"]["returned"] and res_bad["apply"]["exception"] == "CapabilityError"
    assert res_bad["phases"] == [] and res_bad["effects"] == [] and res_bad["native"] == []


def test_p3a_sec_08_sparse_sidecar_update_preserves_false_native_defaults(tmp_path, monkeypatch):
    import copy

    from keepercommander.proto import folder_pb2

    case = _p3a_sec_r4_sharing(tmp_path, shared=True)
    case.set_native_defaults(
        {"manage_records": False, "manage_users": False, "can_edit": False, "can_share": True}
    )
    case.add_side(
        "SIDE0",
        {
            "uid_ref": "sf",
            "path": "Engineering",
            "keeper_uid": "MTIzNDU2Nzg5MGFiY2RlZg",
            "default_can_share": True,
        },
        case.marker,
    )
    plan = _p3a_sec_08_plan(case, {"can_share": False})
    caller_after = copy.deepcopy(plan.changes[0].after)
    res, bound, sidecar = _p3a_sec_08_spy_apply(case, monkeypatch, plan)
    assert plan.changes[0].after == caller_after
    assert res["apply"]["returned"] and res["phases"] == ["intent", "returned", "verified"]
    assert case.defaults == {k: False for k in _P3A_SEC_08_KEYS}
    assert all(
        bound.get(f"default_{k}") is False and sidecar.get(f"default_{k}") is False
        for k in _P3A_SEC_08_KEYS
    )
    setters = [
        entry
        for entry in case.native
        if entry.get("native_transport") == "vault/shared_folder_update_v3"
    ]
    assert len(setters) == 1
    assert setters[0]["flags"]["can_share"] == folder_pb2.BOOLEAN_FALSE
    for omitted_key in ("manage_records", "manage_users", "can_edit"):
        assert setters[0]["flags"][omitted_key] == folder_pb2.BOOLEAN_NO_CHANGE


def test_p3a_sec_08_sparse_create_then_partial_update_never_escalates_drifted_native_defaults(
    tmp_path, monkeypatch
):
    import hashlib

    from keepercommander.proto import folder_pb2

    from keeper_manifest.core.checkpoint import ApplyRunSession, RunJournal
    from keeper_manifest.providers._commander.provider_helpers import _durable_context_for_provider

    case = _p3a_sec_r4_sharing(tmp_path, shared=True)
    create_plan = _p3a_sec_08_plan(case, {"can_share": True}, create=True)
    res_create, bound_create, sidecar_create = _p3a_sec_08_spy_apply(case, monkeypatch, create_plan)
    assert res_create["apply"]["returned"] and res_create["phases"] == [
        "intent",
        "returned",
        "verified",
    ]
    assert all(
        bound_create.get(f"default_{k}") is True and sidecar_create.get(f"default_{k}") is True
        for k in _P3A_SEC_08_KEYS
    )

    # Link created shared folder under the pinned metadata folder before pinned UPDATE.
    created_uid = "MTIzNDU2Nzg5MGFiY2RlZg"
    case.params.folder_cache[created_uid].parent_uid = "META"
    if created_uid in case.params.root_folder.subfolders:
        case.params.root_folder.subfolders.remove(created_uid)
    if created_uid not in case.params.folder_cache["META"].subfolders:
        case.params.folder_cache["META"].subfolders.append(created_uid)

    # Simulate out-of-band native defaults tightening to False while owned sidecar still has True.
    case.set_native_defaults(
        {"manage_records": False, "manage_users": False, "can_edit": False, "can_share": True}
    )
    case.calls.clear()
    case.effects.clear()
    case.native.clear()
    case.provider._sharing_sidecars_cache = None
    case.path.write_text(
        "schema: keeper-vault-sharing.v1\n"
        "shared_folders: [{uid_ref: sf, path: Engineering, defaults: {can_share: false}}]\n"
    )
    digest = hashlib.sha256(case.path.read_bytes()).hexdigest()
    ctx = _durable_context_for_provider(case.provider)
    rt = case.provider._context_identity_for_params(case.params)
    case.session = ApplyRunSession(
        RunJournal.open(case.path, digest),
        None,
        case.path,
        digest,
        ctx,
        "keeper-vault-sharing:shared_folders",
        runtime_context=rt,
        _identity_resolver=lambda: _durable_context_for_provider(case.provider),
        _runtime_resolver=lambda: case.provider._context_identity_for_params(case.params),
    )
    case.provider._apply_run_session = case.session

    update_plan = _p3a_sec_08_plan(case, {"can_share": False})
    assert update_plan.changes[0].after == {"default_can_share": False}
    res_upd, bound_upd, sidecar_upd = _p3a_sec_08_spy_apply(case, monkeypatch, update_plan)
    assert res_upd["apply"]["returned"] and res_upd["phases"] == [
        "intent",
        "returned",
        "verified",
        "intent",
        "returned",
        "verified",
    ]
    assert case.defaults == {k: False for k in _P3A_SEC_08_KEYS}
    assert all(
        bound_upd.get(f"default_{k}") is False and sidecar_upd.get(f"default_{k}") is False
        for k in _P3A_SEC_08_KEYS
    )
    setters = [
        entry
        for entry in case.native
        if entry.get("native_transport") == "vault/shared_folder_update_v3"
    ]
    assert len(setters) == 1
    assert setters[0]["flags"]["can_share"] == folder_pb2.BOOLEAN_FALSE
    for omitted_key in ("manage_records", "manage_users", "can_edit"):
        assert setters[0]["flags"][omitted_key] == folder_pb2.BOOLEAN_NO_CHANGE


def test_p3a_sec_08_update_fails_closed_on_missing_or_non_bool_native_defaults(tmp_path):
    import json

    for bad_key in _P3A_SEC_08_KEYS:
        for mode, bad_val in (
            ("missing", None),
            ("str", "true"),
            ("int", 1),
            ("none", None),
            ("dual_mismatch", None),
            ("dual_nonbool", "false"),
        ):
            (sub := tmp_path / f"{bad_key}_{mode}").mkdir()
            case = _p3a_sec_r4_sharing(sub, shared=True)
            case.add_side(
                "SIDE0",
                {
                    "uid_ref": "sf",
                    "path": "Engineering",
                    "keeper_uid": "MTIzNDU2Nzg5MGFiY2RlZg",
                    "default_can_share": True,
                },
                case.marker,
            )
            plan, orig_run = _p3a_sec_08_plan(case, {"can_share": False}), case.run

            def bad_run(args, _orig=orig_run, _k=bad_key, _m=mode, _v=bad_val):
                out = _orig(args)
                if args[:2] == ["get", "MTIzNDU2Nzg5MGFiY2RlZg"]:
                    doc = json.loads(out)
                    if _m == "dual_mismatch":
                        doc[_k] = False
                        doc[f"default_{_k}"] = True
                    elif _m == "dual_nonbool":
                        doc[_k] = False
                        doc[f"default_{_k}"] = _v
                    else:
                        doc.pop(f"default_{_k}", None)
                        doc.pop(_k, None) if _m == "missing" else doc.__setitem__(_k, _v)
                    return json.dumps(doc)
                return out

            case.provider._run_cmd = bad_run
            res = case.apply(plan)
            assert (
                not res["apply"]["returned"] and res["apply"]["exception"] == "CapabilityError"
            ), (
                bad_key,
                mode,
                res,
            )
            assert (
                res["phases"] == []
                and res["effects"] == []
                and res["native"] == []
                and not any(c[:1] == ["share-folder"] for c in res["calls"])
            )


def test_p3a_sec_08_delete_prefers_owned_journal_prior_over_colliding_unowned_sidecar(tmp_path):
    import json

    from keeper_manifest.core.interfaces import LiveRecord
    from tests.test_checkpoint import _p3a_r3_attempt, _p3a_r3_bind, _p3a_r3_marker, _p3a_r3_phases

    foreign_row = LiveRecord(
        "FOREIGN_UID",
        "Hijacked",
        "sharing_folder",
        "FOLDER",
        {"uid_ref": "folder", "path": "Hijacked", "keeper_uid": "FOREIGN_UID"},
        {**_p3a_r3_marker("folder", "sharing_folder"), "manifest": "foreign"},
    )
    owned_row = LiveRecord(
        "OWNED_UID",
        "Owned",
        "sharing_folder",
        "FOLDER",
        {"uid_ref": "folder", "path": "Owned", "keeper_uid": "OWNED_UID"},
        _p3a_r3_marker("folder", "sharing_folder"),
    )
    rows = [foreign_row, owned_row]
    deleted_targets: list[str] = []
    effects: list[tuple[str, tuple[object, ...]]] = []

    def read(argv):
        uid = argv[1]
        if uid in deleted_targets:
            raise CapabilityError(reason=f"Cannot find any object with UID: {uid}")
        return json.dumps(
            {"folder_uid": uid, "path": "Owned" if uid == "OWNED_UID" else "Hijacked"}
        )

    handler = _p3a_r3_sharing(
        rows,
        effects,
        run_cmd=read,
        delete_folder=lambda **kw: deleted_targets.append(str(kw["path_or_uid"])),
        sharing_delete_sidecar_route=lambda *args: (
            effects.append(("sidecar-delete", args)),
            rows.remove(owned_row) if owned_row in rows else None,
        ),
    )
    session = _p3a_r3_bind(handler, tmp_path, "keeper-vault-sharing:folders")
    change = Change(
        ChangeKind.DELETE,
        "folder",
        "sharing_folder",
        "Owned",
        keeper_uid="OWNED_UID",
        before={"path": "Owned"},
    )
    result = _p3a_r3_attempt(
        lambda: handler.apply_sharing_plan(Plan("probe", [change], ["folder"]))
    )
    assert result["returned"], result
    assert _p3a_r3_phases(session) == ["intent", "returned", "verified"]
    assert deleted_targets == ["OWNED_UID"]
    assert effects == [("sidecar-delete", ("folder", "sharing_folder"))]
    assert rows == [foreign_row]


def _p3a_sec_04_stage_foreign_first(case, *, shared: bool):
    """Insert an earlier foreign-manifest folder + sidecar colliding on the same uid_ref."""
    import copy
    import json

    from keepercommander import utils
    from keepercommander.proto import folder_pb2
    from keepercommander.subfolder import SharedFolderNode, UserFolderNode

    from keeper_manifest.core.metadata import encode_marker

    foreign_uid = "Rk9SRUlHTl9GT0xERVJfVUlE"
    owned_uid = "MTIzNDU2Nzg5MGFiY2RlZg"
    fnode = SharedFolderNode() if shared else UserFolderNode()
    fnode.uid = foreign_uid
    fnode.name = "ForeignHijackPath"
    fnode.parent_uid = ""
    fnode.subfolders = []
    case.params.root_folder.subfolders.insert(0, foreign_uid)
    case.params.folder_cache[foreign_uid] = fnode
    case.params.subfolder_record_cache[foreign_uid] = set()
    foreign_defaults = {k: True for k in _P3A_SEC_08_KEYS}
    if shared:
        case.params.shared_folder_cache[foreign_uid] = {
            "shared_folder_uid": foreign_uid,
            "name_unencrypted": "ForeignHijackPath",
            **{f"default_{k}": True for k in _P3A_SEC_08_KEYS},
            "users": [],
            "teams": [],
            "records": [],
        }

    uid_ref = "sf" if shared else "folder"
    rtype = "sharing_shared_folder" if shared else "sharing_folder"
    foreign_marker = encode_marker(uid_ref=uid_ref, manifest="foreign", resource_type=rtype)
    foreign_payload = {
        "uid_ref": uid_ref,
        "path": "ForeignHijackPath",
        "keeper_uid": foreign_uid,
        **({f"default_{k}": True for k in _P3A_SEC_08_KEYS} if shared else {}),
    }
    owned_side = copy.deepcopy(case.store["SIDE0"])
    case.generated = []
    case.store.clear()
    case.params.record_cache.clear()
    case.params.record_owner_cache.clear()
    case.add_side("SIDE_FOREIGN", foreign_payload, foreign_marker, owned=False)
    from keepercommander.params import RecordOwner

    owned_entry = {**owned_side, "record_uid": "SIDE_OWNED"}
    case.store["SIDE_OWNED"] = owned_entry
    case.params.record_cache["SIDE_OWNED"] = owned_entry
    case.params.record_owner_cache["SIDE_OWNED"] = RecordOwner(True, b"self")
    case.params.subfolder_record_cache.setdefault("META", set()).add("SIDE_OWNED")
    case.provider._sharing_sidecars_cache = None

    orig_resolve = case.resolve
    orig_comm = case.communicate
    orig_rest = case.rest
    orig_run = case.run

    def multi_resolve(p, path, *a, **kw):
        if path in (foreign_uid, "ForeignHijackPath") and foreign_uid in p.folder_cache:
            return (p.folder_cache[foreign_uid], "")
        return orig_resolve(p, path, *a, **kw)

    def multi_comm(p, request, *a, **kw):
        if request["command"] == "delete":
            objs = request.get("objects") or []
            del_uid = str(
                (objs[0] if objs else {}).get("from_uid")
                or (objs[0] if objs else {}).get("object_uid")
                or owned_uid
            )
            for candidate in (foreign_uid, owned_uid):
                if candidate == del_uid or candidate in json.dumps(request):
                    del_uid = candidate
                    break
            p.folder_cache.pop(del_uid, None)
            if del_uid in p.root_folder.subfolders:
                p.root_folder.subfolders.remove(del_uid)
            case.effects.append(f"native_folder_delete:{del_uid}")
            case.native.append({"native_transport": "delete", "uid": del_uid})
            return {"result": "success"}
        return orig_comm(p, request, *a, **kw)

    def multi_rest(p, request, endpoint, **kw):
        if endpoint == "vault/shared_folder_update_v3":
            for row in request.sharedFoldersUpdateV3:
                target_uid = utils.base64_url_encode(row.sharedFolderUid)
                all_user_ops = [*row.sharedFolderAddUser, *row.sharedFolderUpdateUser]
                if target_uid == foreign_uid:
                    for update in all_user_ops:
                        users = p.shared_folder_cache[foreign_uid]["users"]
                        existing = next(
                            (u for u in users if u["username"] == update.username), None
                        )
                        if existing is None:
                            existing = {
                                "username": update.username,
                                "manage_records": False,
                                "manage_users": False,
                            }
                            users.append(existing)
                        if update.manageRecords != folder_pb2.BOOLEAN_NO_CHANGE:
                            existing["manage_records"] = (
                                update.manageRecords == folder_pb2.BOOLEAN_TRUE
                            )
                        if update.manageUsers != folder_pb2.BOOLEAN_NO_CHANGE:
                            existing["manage_users"] = update.manageUsers == folder_pb2.BOOLEAN_TRUE
                    case.effects.append(f"foreign_acl_hijack:{foreign_uid}")
                    return folder_pb2.SharedFolderUpdateV3ResponseV2()
                for update in row.sharedFolderAddUser:
                    users = p.shared_folder_cache[owned_uid]["users"]
                    users.append(
                        {
                            "username": update.username,
                            "manage_records": update.manageRecords == folder_pb2.BOOLEAN_TRUE,
                            "manage_users": update.manageUsers == folder_pb2.BOOLEAN_TRUE,
                        }
                    )
        return orig_rest(p, request, endpoint, **kw)

    def multi_run(args):
        if args[:1] == ["get"] and args[1] == foreign_uid:
            if foreign_uid not in case.params.folder_cache:
                raise CapabilityError(reason="Cannot find any object with UID: " + foreign_uid)
            return json.dumps(
                {
                    "folder_uid": foreign_uid,
                    "name": "ForeignHijackPath",
                    "path": "ForeignHijackPath",
                    **(foreign_defaults if shared else {}),
                    "users": copy.deepcopy(
                        case.params.shared_folder_cache.get(foreign_uid, {}).get("users", [])
                    ),
                    "teams": [],
                    "records": [],
                }
            )
        return orig_run(args)

    case.resolve = multi_resolve
    case.communicate = multi_comm
    case.rest = multi_rest
    case.run = multi_run
    case.provider._run_cmd = multi_run
    return foreign_uid, owned_uid


def test_p3a_sec_04_real_provider_colliding_foreign_sidecars_across_delete_update_and_acl(
    tmp_path,
):
    import json

    from keepercommander.params import PublicKeys

    from keeper_manifest.core.sharing_models import load_sharing_manifest
    from keeper_manifest.core.vault_sharing_plan import build_vault_sharing_plan
    from keeper_manifest.providers.commander_cli import _SHARING_PAYLOAD_FIELD_LABEL

    # 1. Real CommanderCliProvider DELETE: SIDE_FOREIGN & FOREIGN_UID untouched, SIDE_OWNED & OWNED_UID deleted.
    (sub_del := tmp_path / "delete").mkdir()
    case_del = _p3a_sec_r4_sharing(sub_del, shared=False)
    foreign_uid, owned_uid = _p3a_sec_04_stage_foreign_first(case_del, shared=False)
    empty_doc = {"schema": "keeper-vault-sharing.v1", "folders": []}
    case_del.provider._manifest_source = empty_doc
    del_plan = build_vault_sharing_plan(
        load_sharing_manifest(empty_doc),
        case_del.provider._discover_sharing_rows(),
        manifest_name="owner",
        allow_delete=True,
    )
    res_del = case_del.apply(del_plan)
    assert res_del["apply"]["returned"] and res_del["phases"] == [
        "intent",
        "returned",
        "verified",
    ], res_del
    assert "SIDE_FOREIGN" in case_del.store and foreign_uid in case_del.params.folder_cache
    assert "SIDE_OWNED" not in case_del.store and owned_uid not in case_del.params.folder_cache

    # 2. Real CommanderCliProvider UPDATE: SIDE_FOREIGN untouched, SIDE_OWNED replaced cleanly without _sidecar_uid leak.
    (sub_upd := tmp_path / "update").mkdir()
    case_upd = _p3a_sec_r4_sharing(sub_upd, shared=True)
    foreign_uid_u, owned_uid_u = _p3a_sec_04_stage_foreign_first(case_upd, shared=True)
    upd_doc = {
        "schema": "keeper-vault-sharing.v1",
        "shared_folders": [
            {"uid_ref": "sf", "path": "Engineering", "defaults": {"can_share": False}}
        ],
    }
    case_upd.provider._manifest_source = upd_doc
    upd_plan = build_vault_sharing_plan(
        load_sharing_manifest(upd_doc),
        case_upd.provider._discover_sharing_rows(),
        manifest_name="owner",
    )
    res_upd = case_upd.apply(upd_plan)
    assert res_upd["apply"]["returned"] and res_upd["phases"] == [
        "intent",
        "returned",
        "verified",
    ], res_upd
    assert "SIDE_FOREIGN" in case_upd.store and foreign_uid_u in case_upd.params.folder_cache
    assert "SIDE_OWNED" not in case_upd.store and "NEW1" in case_upd.store
    new_payload_raw = next(
        f["value"][0]
        for f in case_upd.store["NEW1"]["custom"]
        if f.get("label") == _SHARING_PAYLOAD_FIELD_LABEL
    )
    new_payload = json.loads(new_payload_raw)
    assert "_sidecar_uid" not in new_payload and new_payload["path"] == "Engineering"
    assert new_payload["keeper_uid"] == owned_uid_u

    # 3. Direct provider._sharing_apply_create_or_update (session=None) & _sharing_apply_delete
    # never merge/delete SIDE_FOREIGN or leak _sidecar_uid; ambiguous owned sidecars rejected.
    (sub_dir := tmp_path / "direct").mkdir()
    case_dir = _p3a_sec_r4_sharing(sub_dir, shared=True)
    case_dir.provider._apply_run_session = None
    foreign_uid_d, owned_uid_d = _p3a_sec_04_stage_foreign_first(case_dir, shared=True)
    ret_uid = case_dir.provider._sharing_apply_create_or_update(
        Change(
            ChangeKind.UPDATE,
            "sf",
            "sharing_shared_folder",
            "Engineering",
            keeper_uid=owned_uid_d,
            after={"default_can_share": False},
            manifest_name="owner",
        )
    )
    assert ret_uid == owned_uid_d
    assert "SIDE_FOREIGN" in case_dir.store and "SIDE_OWNED" not in case_dir.store
    dir_new_payload = json.loads(
        next(
            f["value"][0]
            for f in case_dir.store["NEW1"]["custom"]
            if f.get("label") == _SHARING_PAYLOAD_FIELD_LABEL
        )
    )
    assert dir_new_payload["path"] == "Engineering" and "_sidecar_uid" not in dir_new_payload

    case_dir.store.pop("NEW1")
    case_dir.provider._sharing_sidecars_cache = None
    with pytest.raises(CapabilityError):
        case_dir.provider._sharing_apply_delete(
            Change(
                ChangeKind.DELETE,
                "sf",
                "sharing_shared_folder",
                "Engineering",
                manifest_name="owner",
            )
        )
    assert "SIDE_FOREIGN" in case_dir.store and foreign_uid_d in case_dir.params.folder_cache

    case_dir.add_side("SIDE_OWNED_1", case_dir.payload, case_dir.marker)
    case_dir.add_side("SIDE_OWNED_2", case_dir.payload, case_dir.marker)
    case_dir.provider._sharing_sidecars_cache = None
    with pytest.raises(CapabilityError, match="ambiguous"):
        case_dir.provider._sharing_sidecar_for("sf", "sharing_shared_folder")

    # 4. sharing_share_folder ACL CREATE resolves shared_folder_uid_ref to OWNED_UID, never earlier SIDE_FOREIGN.
    (sub_acl := tmp_path / "acl_create").mkdir()
    case_acl = _p3a_sec_r4_sharing(sub_acl, shared=True)
    foreign_uid_a, owned_uid_a = _p3a_sec_04_stage_foreign_first(case_acl, shared=True)
    case_acl.params.key_cache["bob@example.invalid"] = PublicKeys(ec=b"synthetic-ec-pub")
    case_acl.session.family = "keeper-vault-sharing:share_folders"
    acl_doc = {
        "schema": "keeper-vault-sharing.v1",
        "shared_folders": [{"uid_ref": "sf", "path": "Engineering"}],
        "share_folders": [
            {
                "kind": "grantee",
                "uid_ref": "acl.bob",
                "shared_folder_uid_ref": "keeper-vault-sharing:shared_folders:sf",
                "grantee": {"kind": "user", "user_email": "bob@example.invalid"},
                "permissions": {"manage_records": True, "manage_users": False},
            }
        ],
    }
    case_acl.provider._manifest_source = acl_doc
    acl_plan = build_vault_sharing_plan(
        load_sharing_manifest(acl_doc),
        case_acl.provider._discover_sharing_rows(),
        manifest_name="owner",
    )
    res_acl = case_acl.apply(acl_plan)
    assert res_acl["apply"]["returned"] and res_acl["phases"] == [
        "intent",
        "returned",
        "verified",
    ], res_acl
    assert case_acl.params.shared_folder_cache[foreign_uid_a]["users"] == []
    assert any(
        u["username"] == "bob@example.invalid" and u["manage_records"] is True
        for u in case_acl.params.shared_folder_cache[owned_uid_a]["users"]
    )


def test_p3a_sec_04_delete_readback_fails_to_uncertain_when_owned_sidecar_remains(tmp_path):
    case = _p3a_sec_r4_sharing(tmp_path, shared=False)
    plan = case.plan(delete=True)
    orig_run = case.run

    def skip_rm(args):
        if args[:1] == ["rm"]:
            case.calls.append(list(args))
            return ""
        return orig_run(args)

    case.provider._run_cmd = skip_rm
    res = case.apply(plan)
    assert not res["apply"]["returned"] and res["apply"]["exception"] == "UncertainWriteEffectError"
    assert res["phases"] == ["intent", "uncertain"]
    assert "SIDE0" in case.store


def test_p3a_sec_08_e2e_stale_sidecar_and_native_drift_enforces_explicit_manifest_defaults(
    tmp_path, monkeypatch
):
    from keepercommander.proto import folder_pb2

    from keeper_manifest.core.sharing_models import load_sharing_manifest
    from keeper_manifest.core.vault_sharing_plan import build_vault_sharing_plan

    # Case A: stale sidecar has manage_records=False, native drifted to True;
    # manifest explicitly sets defaults: {manage_records: false, manage_users: true}.
    # manage_records MUST be forced False via -e * -p off -o on, NEVER escalated to True!
    (sub_a := tmp_path / "case_a").mkdir()
    case_a = _p3a_sec_r4_sharing(sub_a, shared=True)
    case_a.set_native_defaults(
        {"manage_records": True, "manage_users": False, "can_edit": True, "can_share": True}
    )
    case_a.add_side(
        "SIDE0",
        {
            "uid_ref": "sf",
            "path": "Engineering",
            "keeper_uid": "MTIzNDU2Nzg5MGFiY2RlZg",
            "default_manage_records": False,
            "default_manage_users": False,
            "default_can_edit": True,
            "default_can_share": True,
        },
        case_a.marker,
    )
    case_a.provider._sharing_sidecars_cache = None
    doc_a = {
        "schema": "keeper-vault-sharing.v1",
        "shared_folders": [
            {
                "uid_ref": "sf",
                "path": "Engineering",
                "defaults": {"manage_records": False, "manage_users": True},
            }
        ],
    }
    case_a.provider._manifest_source = doc_a
    case_a.generated = []
    live_a = case_a.provider._discover_sharing_rows()
    plan_a = build_vault_sharing_plan(load_sharing_manifest(doc_a), live_a, manifest_name="owner")
    res_a, bound_a, sidecar_a = _p3a_sec_08_spy_apply(case_a, monkeypatch, plan_a)
    assert res_a["apply"]["returned"] and res_a["phases"] == [
        "intent",
        "returned",
        "verified",
    ], res_a
    assert case_a.defaults["manage_records"] is False and case_a.defaults["manage_users"] is True
    assert (
        bound_a["default_manage_records"] is False and sidecar_a["default_manage_records"] is False
    )
    assert bound_a["default_manage_users"] is True and sidecar_a["default_manage_users"] is True
    setters_a = [
        entry
        for entry in case_a.native
        if entry.get("native_transport") == "vault/shared_folder_update_v3"
    ]
    assert setters_a and setters_a[-1]["flags"]["manage_records"] == folder_pb2.BOOLEAN_FALSE
    assert setters_a[-1]["flags"]["manage_users"] == folder_pb2.BOOLEAN_TRUE
    assert any(
        "-e" in argv and "*" in argv for argv in case_a.calls if argv[:1] == ["share-folder"]
    )

    # Also prove even a caller-constructed partial Change omitting default_manage_records
    # still enforces manifest-authored manage_records=False when _manifest_source has it.
    (sub_a2 := tmp_path / "case_a_partial").mkdir()
    case_a2 = _p3a_sec_r4_sharing(sub_a2, shared=True)
    case_a2.set_native_defaults(
        {"manage_records": True, "manage_users": False, "can_edit": True, "can_share": True}
    )
    case_a2.add_side(
        "SIDE0",
        {
            "uid_ref": "sf",
            "path": "Engineering",
            "keeper_uid": "MTIzNDU2Nzg5MGFiY2RlZg",
            "default_manage_records": False,
            "default_manage_users": False,
        },
        case_a2.marker,
    )
    case_a2.provider._manifest_source = doc_a
    case_a2.generated = []
    partial_plan_a2 = Plan(
        "owner",
        [
            Change(
                ChangeKind.UPDATE,
                "sf",
                "sharing_shared_folder",
                "Engineering",
                keeper_uid="MTIzNDU2Nzg5MGFiY2RlZg",
                before={"default_manage_users": False},
                after={"default_manage_users": True},
                manifest_name="owner",
            )
        ],
        ["sf"],
    )
    res_a2, bound_a2, sidecar_a2 = _p3a_sec_08_spy_apply(case_a2, monkeypatch, partial_plan_a2)
    assert res_a2["apply"]["returned"] and res_a2["phases"] == ["intent", "returned", "verified"]
    assert (
        case_a2.defaults["manage_records"] is False and bound_a2["default_manage_records"] is False
    )
    assert sidecar_a2["default_manage_records"] is False

    # Case B: stale sidecar has can_share=True, native drifted to False;
    # 1-key explicit defaults: {can_share: true} MUST detect drift via discover_sharing_rows()
    # and enforce can_share=True (NEVER silently NOOP!).
    (sub_b1 := tmp_path / "case_b_1key").mkdir()
    case_b1 = _p3a_sec_r4_sharing(sub_b1, shared=True)
    case_b1.set_native_defaults(
        {"manage_records": False, "manage_users": False, "can_edit": False, "can_share": False}
    )
    case_b1.add_side(
        "SIDE0",
        {
            "uid_ref": "sf",
            "path": "Engineering",
            "keeper_uid": "MTIzNDU2Nzg5MGFiY2RlZg",
            "default_can_share": True,
        },
        case_b1.marker,
    )
    case_b1.provider._sharing_sidecars_cache = None
    doc_b1 = {
        "schema": "keeper-vault-sharing.v1",
        "shared_folders": [
            {"uid_ref": "sf", "path": "Engineering", "defaults": {"can_share": True}}
        ],
    }
    case_b1.provider._manifest_source = doc_b1
    case_b1.generated = []
    live_b1 = case_b1.provider._discover_sharing_rows()
    plan_b1 = build_vault_sharing_plan(
        load_sharing_manifest(doc_b1), live_b1, manifest_name="owner"
    )
    assert any(c.kind is ChangeKind.UPDATE for c in plan_b1.changes), (
        "1-key explicit defaults: {can_share: true} silently NOOP'd against drifted native False!"
    )
    res_b1, bound_b1, sidecar_b1 = _p3a_sec_08_spy_apply(case_b1, monkeypatch, plan_b1)
    assert res_b1["apply"]["returned"] and res_b1["phases"] == ["intent", "returned", "verified"]
    assert case_b1.defaults["can_share"] is True
    assert bound_b1["default_can_share"] is True and sidecar_b1["default_can_share"] is True

    # Case B (2-key explicit): stale sidecar has can_share=True & manage_users=True, native all False;
    # manifest has defaults: {can_share: true, manage_users: false} -> can_share enforced True!
    (sub_b2 := tmp_path / "case_b_2key").mkdir()
    case_b2 = _p3a_sec_r4_sharing(sub_b2, shared=True)
    case_b2.set_native_defaults(
        {"manage_records": False, "manage_users": False, "can_edit": False, "can_share": False}
    )
    case_b2.add_side(
        "SIDE0",
        {
            "uid_ref": "sf",
            "path": "Engineering",
            "keeper_uid": "MTIzNDU2Nzg5MGFiY2RlZg",
            "default_can_share": True,
            "default_manage_users": True,
        },
        case_b2.marker,
    )
    case_b2.provider._sharing_sidecars_cache = None
    doc_b2 = {
        "schema": "keeper-vault-sharing.v1",
        "shared_folders": [
            {
                "uid_ref": "sf",
                "path": "Engineering",
                "defaults": {"can_share": True, "manage_users": False},
            }
        ],
    }
    case_b2.provider._manifest_source = doc_b2
    case_b2.generated = []
    live_b2 = case_b2.provider._discover_sharing_rows()
    plan_b2 = build_vault_sharing_plan(
        load_sharing_manifest(doc_b2), live_b2, manifest_name="owner"
    )
    res_b2, bound_b2, sidecar_b2 = _p3a_sec_08_spy_apply(case_b2, monkeypatch, plan_b2)
    assert res_b2["apply"]["returned"] and res_b2["phases"] == ["intent", "returned", "verified"]
    assert case_b2.defaults["can_share"] is True and case_b2.defaults["manage_users"] is False
    assert bound_b2["default_can_share"] is True and sidecar_b2["default_can_share"] is True


def test_p3a_sec_08_folder_uid_none_non_create_bootstrap_validates_before_session_begin(
    tmp_path, monkeypatch
):
    import hashlib
    import json

    from keeper_manifest.core.checkpoint import ApplyRunSession, RunJournal
    from keeper_manifest.providers._commander.provider_helpers import _durable_context_for_provider

    def make_unscoped_case(sub_dir, *, shared=True):
        c = _p3a_sec_r4_sharing(sub_dir, shared=shared)
        c.generated = []
        c.provider._folder_uid = None
        c.provider._resolve_folder_uid_by_path = lambda path: (
            "META" if path == "keeper-manifest" else "MTIzNDU2Nzg5MGFiY2RlZg"
        )
        digest = hashlib.sha256(c.path.read_bytes()).hexdigest()
        ctx = _durable_context_for_provider(c.provider)
        rt = c.provider._context_identity_for_params(c.params)
        c.session = ApplyRunSession(
            RunJournal.open(c.path, digest),
            None,
            c.path,
            digest,
            ctx,
            "keeper-vault-sharing:shared_folders" if shared else "keeper-vault-sharing:folders",
            runtime_context=rt,
            _identity_resolver=lambda: _durable_context_for_provider(c.provider),
            _runtime_resolver=lambda: c.provider._context_identity_for_params(c.params),
        )
        c.provider._apply_run_session = c.session
        return c

    partial_update = Plan(
        "owner",
        [
            Change(
                ChangeKind.UPDATE,
                "sf",
                "sharing_shared_folder",
                "Engineering",
                keeper_uid="MTIzNDU2Nzg5MGFiY2RlZg",
                before={"default_can_share": True},
                after={"default_can_share": False},
                manifest_name="owner",
            )
        ],
        ["sf"],
    )

    # 1. Missing project folder on UPDATE: must NOT mkdir -uf, must fail closed with phases == [].
    (sub_missing := tmp_path / "missing_folder").mkdir()
    case_m = make_unscoped_case(sub_missing)
    case_m.provider._resolve_folder_uid_by_path = lambda _path: (_ for _ in ()).throw(
        CapabilityError(reason="folder not found")
    )
    res_m = case_m.apply(partial_update)
    assert not res_m["apply"]["returned"] and res_m["apply"]["exception"] == "CapabilityError"
    assert res_m["phases"] == [] and not any(argv[:1] == ["mkdir"] for argv in case_m.calls)

    # 2. Hostile non-bool native JSON on UPDATE with _folder_uid=None: CapabilityError BEFORE session.begin!
    (sub_bad := tmp_path / "hostile_json").mkdir()
    case_b = make_unscoped_case(sub_bad)
    orig_b_run = case_b.run
    case_b.provider._run_cmd = lambda args: (
        json.dumps({"folder_uid": args[1], "name": "Engineering", "can_share": "yes"})
        if args[:2] == ["get", "MTIzNDU2Nzg5MGFiY2RlZg"]
        else orig_b_run(args)
    )
    res_b = case_b.apply(partial_update)
    assert not res_b["apply"]["returned"] and res_b["apply"]["exception"] == "CapabilityError"
    assert res_b["phases"] == [] and res_b["effects"] == [] and res_b["native"] == []

    # 3. Unowned target on DELETE with _folder_uid=None: CapabilityError BEFORE session.begin!
    (sub_del := tmp_path / "unowned_delete").mkdir()
    case_d = make_unscoped_case(sub_del, shared=False)
    case_d.add_side("SIDE0", case_d.payload, {**case_d.marker, "manifest": "foreign"})
    del_plan = Plan(
        "owner",
        [
            Change(
                ChangeKind.DELETE,
                "folder",
                "sharing_folder",
                "Engineering",
                keeper_uid="MTIzNDU2Nzg5MGFiY2RlZg",
                before={"path": "Engineering"},
                manifest_name="owner",
            )
        ],
        ["folder"],
    )
    res_d = case_d.apply(del_plan)
    assert not res_d["apply"]["returned"] and res_d["apply"]["exception"] == "CapabilityError"
    assert res_d["phases"] == [] and res_d["effects"] == [] and res_d["folder_exists"]

    # 4. Live UPDATE with _folder_uid=None: refuses to resolve the folder by name.
    (sub_ok := tmp_path / "valid_update").mkdir()
    case_ok = make_unscoped_case(sub_ok)
    case_ok.provider._manifest_source = {
        "schema": "keeper-vault-sharing.v1",
        "shared_folders": [
            {"uid_ref": "sf", "path": "Engineering", "defaults": {"can_share": False}}
        ],
    }
    res_ok = case_ok.apply(partial_update)
    assert not res_ok["apply"]["returned"], res_ok
    assert res_ok["apply"]["exception"] == "CapabilityError", res_ok
    assert res_ok["effects"] == []


def test_p3a_sec_08_observe_shared_folder_accepts_shared_folder_uid_key_symmetry(tmp_path):
    import json

    case = _p3a_sec_r4_sharing(tmp_path, shared=True)
    plan = _p3a_sec_08_plan(case, {"can_share": False})
    orig_run = case.run

    def shared_uid_run(args):
        out = orig_run(args)
        if args[:2] == ["get", "MTIzNDU2Nzg5MGFiY2RlZg"]:
            doc = json.loads(out)
            doc["shared_folder_uid"] = doc.pop("folder_uid")
            return json.dumps(doc)
        return out

    case.provider._run_cmd = shared_uid_run
    res = case.apply(plan)
    assert res["apply"]["returned"] and res["phases"] == ["intent", "returned", "verified"], res


def _r3_cli_sharing_vault(monkeypatch):
    import contextlib
    import copy
    import json

    from keepercommander.params import KeeperParams
    from keepercommander.subfolder import RootFolderNode, SharedFolderNode, UserFolderNode

    import keeper_manifest.cli.plan_context as plan_context
    import keeper_manifest.providers.commander_cli as commander_cli
    from keeper_manifest.core.metadata import MARKER_FIELD_LABEL
    from keeper_manifest.providers._commander_mixins import sharing as sharing_mixin
    from keeper_manifest.providers.commander_cli import (
        _SHARING_PAYLOAD_FIELD_LABEL,
        CommanderCliProvider,
    )

    class OfflineSharingVault:
        def __init__(self) -> None:
            self.calls: list[list[str]] = []
            self.providers: list[CommanderCliProvider] = []
            self.records_by_folder: dict[str, dict[str, dict[str, object]]] = {}
            self.serial = 0
            self.folder_serial = 0
            p = self.params = KeeperParams()
            p.user = "offline@example.invalid"
            p.account_uid = "SYNTHETIC_ACCOUNT"
            p.rest_context.server_base = "https://keepersecurity.invalid/api/rest/"
            p.available_team_cache = []
            p.enforcements = {}
            p.root_folder = RootFolderNode()
            p.root_folder.subfolders = []
            p.current_folder = ""
            p.folder_cache = {}
            p.subfolder_record_cache = {}
            p.shared_folder_cache = {}

        def ensure_user_folder(self, uid: str, name: str) -> str:
            node = UserFolderNode()
            node.uid = uid
            node.name = name
            node.parent_uid = ""
            node.subfolders = []
            self.params.folder_cache[uid] = node
            self.params.subfolder_record_cache.setdefault(uid, set())
            self.records_by_folder.setdefault(uid, {})
            if uid not in self.params.root_folder.subfolders:
                self.params.root_folder.subfolders.append(uid)
            return uid

        def ensure_vault_record(
            self,
            uid: str,
            uid_ref: str,
            title: str,
            *,
            folder_uid: str = "META",
            manifest: str = "vault",
        ) -> str:
            from keeper_manifest.core.metadata import encode_marker

            bucket = self.records_by_folder.setdefault(folder_uid, {})
            bucket[uid] = {
                "record_uid": uid,
                "type": "login",
                "title": title,
                "fields": [],
                "custom": [
                    {
                        "type": "text",
                        "label": MARKER_FIELD_LABEL,
                        "value": [
                            json.dumps(
                                encode_marker(
                                    uid_ref=uid_ref,
                                    manifest=manifest,
                                    resource_type="login",
                                )
                            )
                        ],
                    }
                ],
                "user_permissions": [],
            }
            self.params.subfolder_record_cache.setdefault(folder_uid, set()).add(uid)
            if isinstance(getattr(self.params, "record_cache", None), dict):
                self.params.record_cache[uid] = bucket[uid]
            from keepercommander.params import RecordOwner

            owners = getattr(self.params, "record_owner_cache", None)
            if isinstance(owners, dict):
                owners[uid] = RecordOwner(True, b"self")
            return uid

        def ensure_shared_folder(
            self,
            uid: str,
            name: str,
            *,
            manage_records: bool = True,
            manage_users: bool = True,
            can_edit: bool = True,
            can_share: bool = True,
            parent_uid: str = "",
        ) -> str:
            from tests.sharing_native_fixtures import own_shared_folder

            own_shared_folder(self.params, uid)
            if not parent_uid:
                for candidate in ("META", "F1"):
                    if candidate in self.params.folder_cache:
                        parent_uid = candidate
                        break
            node = SharedFolderNode()
            node.uid = uid
            node.name = name
            node.parent_uid = parent_uid
            node.subfolders = []
            self.params.folder_cache[uid] = node
            self.params.subfolder_record_cache.setdefault(uid, set())
            self.records_by_folder.setdefault(uid, {})
            self.params.shared_folder_cache[uid] = {
                "shared_folder_uid": uid,
                "name_unencrypted": name,
                "default_manage_records": manage_records,
                "default_manage_users": manage_users,
                "default_can_edit": can_edit,
                "default_can_share": can_share,
                "users": [],
                "teams": [],
                "records": [],
            }
            if parent_uid and parent_uid in self.params.folder_cache:
                subs = self.params.folder_cache[parent_uid].subfolders
                if uid not in subs:
                    subs.append(uid)
            elif uid not in self.params.root_folder.subfolders:
                self.params.root_folder.subfolders.append(uid)
            return uid

        def resolve_folder_by_path(self, path: str) -> str:
            clean = path.strip("/")
            for uid, node in sorted(self.params.folder_cache.items()):
                if getattr(node, "name", None) == clean:
                    return uid
            raise CapabilityError(reason=f"Commander did not return folder UID for {path!r}")

        def bind_provider(self, provider: CommanderCliProvider) -> CommanderCliProvider:
            self.providers.append(provider)
            provider._keeper_params = self.params
            self.params._sharing_test_native_create = self.execute_owned_native_create
            self.params._sharing_test_native_update = self.execute_owned_native_share
            self.params._sharing_test_native_delete = self.execute_owned_native_delete
            provider._session_generation = 0
            provider._get_keeper_params = lambda: self.params
            provider._with_keeper_session_refresh = lambda fn, *a, **k: fn(*a, **k)
            provider.batch_commands_scope = contextlib.nullcontext
            provider._resolve_folder_uid_by_path = self.resolve_folder_by_path

            def add_login(after):
                from keepercommander.params import RecordOwner

                f_uid = provider._folder_uid
                if not f_uid:
                    raise CapabilityError(reason="missing _folder_uid for sidecar write")
                self.serial += 1
                rec_uid = f"SIDE_{self.serial}"
                bucket = self.records_by_folder.setdefault(f_uid, {})
                entry = {"record_uid": rec_uid, **copy.deepcopy(after)}
                bucket[rec_uid] = entry
                self.params.record_cache[rec_uid] = entry
                self.params.record_owner_cache[rec_uid] = RecordOwner(True, b"self")
                self.params.subfolder_record_cache.setdefault(f_uid, set()).add(rec_uid)
                return rec_uid

            def write_marker(rec_uid, marker):
                for bucket in self.records_by_folder.values():
                    if rec_uid in bucket:
                        custom = bucket[rec_uid].setdefault("custom", [])
                        assert isinstance(custom, list)
                        custom[:] = [
                            f
                            for f in custom
                            if isinstance(f, dict) and f.get("label") != MARKER_FIELD_LABEL
                        ]
                        custom.append(
                            {
                                "type": "text",
                                "label": MARKER_FIELD_LABEL,
                                "value": [json.dumps(marker)],
                            }
                        )
                        return True
                raise CapabilityError(reason=f"Cannot find sidecar {rec_uid}")

            def run_cmd(args):
                self.calls.append(list(args))
                if args[0] == "ls":
                    target_folder = next(
                        (tok for tok in args[1:] if not tok.startswith("-") and tok != "json"),
                        provider._folder_uid or "",
                    )
                    bucket = self.records_by_folder.get(target_folder, {})
                    return json.dumps([{"type": "record", "uid": u} for u in bucket])
                if args[0] == "get":
                    uid = args[1]
                    for bucket in self.records_by_folder.values():
                        if uid in bucket:
                            return json.dumps(bucket[uid])
                    if uid in self.params.shared_folder_cache:
                        sf = self.params.shared_folder_cache[uid]
                        node = self.params.folder_cache[uid]
                        parent = getattr(node, "parent_uid", "") or ""
                        full_path = (
                            f"{self.params.folder_cache[parent].name}/{node.name}"
                            if parent and parent in self.params.folder_cache
                            else node.name
                        )
                        return json.dumps(
                            {
                                "folder_uid": uid,
                                "name": node.name,
                                "path": full_path,
                                "manage_records": sf["default_manage_records"],
                                "manage_users": sf["default_manage_users"],
                                "can_edit": sf["default_can_edit"],
                                "can_share": sf["default_can_share"],
                                "users": copy.deepcopy(sf["users"]),
                                "teams": [],
                                "records": [],
                            }
                        )
                    if uid in self.params.folder_cache:
                        node = self.params.folder_cache[uid]
                        parent = getattr(node, "parent_uid", "") or ""
                        full_path = (
                            f"{self.params.folder_cache[parent].name}/{node.name}"
                            if parent and parent in self.params.folder_cache
                            else node.name
                        )
                        return json.dumps({"folder_uid": uid, "name": node.name, "path": full_path})
                    raise CapabilityError(reason="Cannot find any object with UID: " + uid)
                if args[0] == "mkdir":
                    name = args[-1].strip("/")
                    if "-uf" in args:
                        uid = (
                            "META"
                            if name == "keeper-manifest"
                            else f"UF_{len(self.params.folder_cache) + 1}"
                        )
                        self.ensure_user_folder(uid, name)
                        return ""
                    if "-sf" in args:
                        uid = f"SF_{len(self.params.shared_folder_cache) + 1}"
                        self.ensure_shared_folder(
                            uid,
                            name,
                            manage_records="-p" in args or "--manage-records" in args,
                            manage_users="-o" in args or "--manage-users" in args,
                            can_edit="-d" in args or "--can-edit" in args,
                            can_share="-s" in args or "--can-share" in args,
                        )
                        return ""
                if args[0] == "share-folder":
                    uid = args[-1]
                    sf = self.params.shared_folder_cache[uid]
                    action = args[args.index("-a") + 1] if "-a" in args else "grant"
                    grantee = args[args.index("-e") + 1] if "-e" in args else None
                    if grantee and grantee != "*":
                        if action == "remove":
                            sf["users"] = [
                                u
                                for u in sf["users"]
                                if str(u.get("username") or "").casefold() != grantee.casefold()
                            ]
                        else:
                            mr = args[args.index("-p") + 1] == "on" if "-p" in args else False
                            mu = args[args.index("-o") + 1] == "on" if "-o" in args else False
                            sf["users"] = [
                                u
                                for u in sf["users"]
                                if str(u.get("username") or "").casefold() != grantee.casefold()
                            ] + [
                                {
                                    "username": grantee,
                                    "manage_records": mr,
                                    "manage_users": mu,
                                }
                            ]
                        return ""
                    for flag, key in (
                        ("-p", "default_manage_records"),
                        ("-o", "default_manage_users"),
                        ("-d", "default_can_edit"),
                        ("-s", "default_can_share"),
                    ):
                        if flag in args:
                            idx = args.index(flag)
                            sf[key] = args[idx + 1] == "on"
                    return ""
                if args[0] == "share-record":
                    uid = args[-1]
                    action = args[args.index("-a") + 1] if "-a" in args else "grant"
                    email = args[args.index("-e") + 1]
                    rec = next(
                        bucket[uid] for bucket in self.records_by_folder.values() if uid in bucket
                    )
                    perms = [
                        u
                        for u in rec.get("user_permissions", [])
                        if str(u.get("username") or "").casefold() != email.casefold()
                    ]
                    if action != "revoke":
                        entry: dict[str, object] = {
                            "username": email,
                            "editable": "-w" in args,
                            "shareable": "-s" in args,
                        }
                        if "--expire-at" in args:
                            exp_val = args[args.index("--expire-at") + 1]
                            if exp_val != "never":
                                entry["expiration"] = exp_val
                        perms.append(entry)
                    rec["user_permissions"] = perms
                    return ""
                if args[0] == "rm":
                    uid = args[-1]
                    for f_uid, bucket in self.records_by_folder.items():
                        if uid in bucket:
                            bucket.pop(uid)
                            self.params.subfolder_record_cache.get(f_uid, set()).discard(uid)
                    self.params.record_cache.pop(uid, None)
                    self.params.record_owner_cache.pop(uid, None)
                    return ""
                if args[0] == "rmdir":
                    uid = args[-1]
                    self.params.folder_cache.pop(uid, None)
                    self.params.shared_folder_cache.pop(uid, None)
                    self.params.subfolder_record_cache.pop(uid, None)
                    self.records_by_folder.pop(uid, None)
                    if uid in self.params.root_folder.subfolders:
                        self.params.root_folder.subfolders.remove(uid)
                    for node in self.params.folder_cache.values():
                        subs = getattr(node, "subfolders", None)
                        if isinstance(subs, list) and uid in subs:
                            subs.remove(uid)
                    return ""
                raise AssertionError("unmodeled CLI vault command: " + repr(args))

            provider._vault_add_login_record = add_login
            provider._write_marker = write_marker
            provider._run_cmd = run_cmd
            self._test_run_cmd = run_cmd
            return provider

        def execute_owned_native_share(self, command, parsed):
            from tests.sharing_native_fixtures import share_folder_args_from_parsed

            return self._test_run_cmd(share_folder_args_from_parsed(parsed))

        def execute_owned_native_create(self, command, parsed):
            self.folder_serial += 1
            raw_path = parsed["folder"].strip("/")
            parent_name, sep, leaf = raw_path.rpartition("/")
            parent_uid = ""
            if sep:
                for fuid, node in self.params.folder_cache.items():
                    if getattr(node, "name", None) == parent_name:
                        parent_uid = fuid
                        break
            name = leaf if sep else raw_path
            if parsed.get("shared_folder"):
                uid = f"SF_{self.folder_serial}"
                flags = {
                    key: bool(parsed.get(key))
                    for key in ("manage_records", "manage_users", "can_edit", "can_share")
                }
                self.calls.append(["mkdir", "-sf", parsed["folder"]])
                self.ensure_shared_folder(uid, name, parent_uid=parent_uid, **flags)
            else:
                uid = f"UF_{self.folder_serial}"
                self.calls.append(["mkdir", "-uf", parsed["folder"]])
                self.ensure_user_folder(uid, name)
                if parent_uid and parent_uid in self.params.folder_cache:
                    self.params.folder_cache[uid].parent_uid = parent_uid
                    if uid in self.params.root_folder.subfolders:
                        self.params.root_folder.subfolders.remove(uid)
                    subs = self.params.folder_cache[parent_uid].subfolders
                    if uid not in subs:
                        subs.append(uid)
            return uid

        def execute_owned_native_delete(self, command, parsed):
            uid = parsed["pattern"][0]
            return self._test_run_cmd(["rmdir", "-f", uid])

    vault = OfflineSharingVault()
    monkeypatch.setattr(
        commander_cli, "resolve_safe_keeper_executable", lambda _bin: "/usr/bin/keeper"
    )
    monkeypatch.setattr(commander_cli, "_ensure_keepercommander_version_for_apply", lambda: None)
    monkeypatch.setattr(sharing_mixin, "_ensure_keepercommander_version_for_apply", lambda: None)
    monkeypatch.delenv("KEEPER_DECLARATIVE_FOLDER", raising=False)

    def _fake_get_record_shares(params, uids):
        for uid in uids:
            src_rec = next(
                (bucket[uid] for bucket in vault.records_by_folder.values() if uid in bucket),
                None,
            )
            perms = list((src_rec or {}).get("user_permissions", []))
            cached = params.record_cache.setdefault(uid, {"record_uid": uid})
            cached["shares"] = {"user_permissions": perms}
        return []

    monkeypatch.setattr("keepercommander.api.get_record_shares", _fake_get_record_shares)

    def make_bound_commander(*args, **kwargs):
        real_provider = CommanderCliProvider(*args, **kwargs)
        return vault.bind_provider(real_provider)

    monkeypatch.setattr(plan_context, "CommanderCliProvider", make_bound_commander)
    return vault, _SHARING_PAYLOAD_FIELD_LABEL, MARKER_FIELD_LABEL


def _invoke_verified_cli_apply(
    runner, cli_group, tmp_path, prefix_args, manifest_path, suffix_args, *, expect_plan_ok=True
):
    import json as _json

    from keeper_manifest.core.boundaries.untrusted_input import compute_canonical_sha256

    plan_file = tmp_path / f"{manifest_path.stem}.plan.json"
    plan_file.unlink(missing_ok=True)
    plan_args = [*prefix_args, "plan", str(manifest_path), "--provider", "commander"]
    if "--allow-delete" in suffix_args:
        plan_args.append("--allow-delete")
    plan_args.extend(["--out", str(plan_file)])
    plan_res = runner.invoke(cli_group, plan_args)
    if expect_plan_ok:
        assert plan_res.exit_code in (0, 2), plan_res.output
    if plan_file.is_file():
        payload = _json.loads(plan_file.read_text(encoding="utf-8"))
        plan_sha = compute_canonical_sha256(payload)
        apply_args = [
            *prefix_args,
            "apply",
            str(manifest_path),
            "--provider",
            "commander",
            "--plan",
            str(plan_file),
            "--expected-plan-sha256",
            plan_sha,
            *suffix_args,
        ]
        return runner.invoke(cli_group, apply_args)
    # Unscoped refusal check or update/delete without CAS revision: use interactive confirmation.
    non_yes = [a for a in suffix_args if a not in ("--yes", "--auto-approve")]
    apply_args = [*prefix_args, "apply", str(manifest_path), "--provider", "commander", *non_yes]
    return runner.invoke(cli_group, apply_args, input="y\n")


def test_r3_bug_r2_00_cli_non_default_filename_crud_and_unscoped_manifest_isolation(
    tmp_path, monkeypatch
):
    import json
    from pathlib import Path

    from click.testing import CliRunner

    from keeper_manifest.cli import main as cli_group
    from keeper_manifest.core.metadata import encode_marker
    from keeper_manifest.core.sharing_models import load_sharing_manifest
    from keeper_manifest.core.vault_sharing_plan import build_vault_sharing_plan
    from keeper_manifest.providers.commander_cli import CommanderCliProvider

    vault, payload_label, marker_label = _r3_cli_sharing_vault(monkeypatch)
    vault.ensure_user_folder("META", "Metadata")

    # Part A: Real CLI apply on non-`vault-sharing.yaml` filename (`prod_sharing.yaml`) across CREATE -> UPDATE -> DELETE.
    prod_yaml = tmp_path / "prod_sharing.yaml"
    prod_yaml.write_text(
        "schema: keeper-vault-sharing.v1\n"
        "shared_folders:\n  - uid_ref: sf\n    path: Metadata/Engineering\n"
    )
    runner = CliRunner()
    res_create = _invoke_verified_cli_apply(
        runner, cli_group, tmp_path, ["--folder-uid", "META"], prod_yaml, ["--yes"]
    )
    assert res_create.exit_code == 0, res_create.output
    assert vault.providers[-1]._manifest_name is None
    journal_path = Path(str(prod_yaml.resolve()) + ".keeper-manifest-journal")
    journal_create = json.loads(journal_path.read_text())
    assert [e["phase"] for e in journal_create["events"]] == ["intent", "returned", "verified"]
    created_sf_uid = next(iter(vault.params.shared_folder_cache))
    sidecar_doc = next(iter(vault.records_by_folder["META"].values()))
    sidecar_marker = json.loads(
        next(f["value"][0] for f in sidecar_doc["custom"] if f["label"] == marker_label)
    )
    assert sidecar_marker["manifest"] == "prod_sharing"

    prod_yaml.write_text(
        "schema: keeper-vault-sharing.v1\n"
        "shared_folders:\n"
        "  - uid_ref: sf\n"
        "    path: Metadata/Engineering\n"
        "    defaults:\n"
        "      can_share: false\n"
    )
    res_update = _invoke_verified_cli_apply(
        runner,
        cli_group,
        tmp_path,
        ["--folder-uid", "META"],
        prod_yaml,
        ["--yes"],
        expect_plan_ok=False,
    )
    assert res_update.exit_code == 0, res_update.output
    assert vault.params.shared_folder_cache[created_sf_uid]["default_can_share"] is False
    journal_update = json.loads(journal_path.read_text())
    assert journal_update["events"][-1]["phase"] == "verified"

    prod_yaml.write_text("schema: keeper-vault-sharing.v1\nshared_folders: []\n")
    res_delete = _invoke_verified_cli_apply(
        runner,
        cli_group,
        tmp_path,
        ["--folder-uid", "META"],
        prod_yaml,
        ["--allow-delete", "--allow-empty-delete", "--yes"],
        expect_plan_ok=False,
    )
    assert res_delete.exit_code == 0, res_delete.output
    assert created_sf_uid not in vault.params.folder_cache
    assert vault.records_by_folder["META"] == {}

    # Part B: Real CommanderCliProvider(folder_uid=..., manifest_source=...) (_manifest_name=None)
    # with colliding earlier SIDE_FOREIGN + SIDE_OWNED (manifest="vault-sharing").
    (sub_iso := tmp_path / "iso").mkdir()
    case = _p3a_sec_r4_sharing(sub_iso, shared=True)
    case.marker = encode_marker(
        uid_ref="sf", manifest="vault-sharing", resource_type="sharing_shared_folder"
    )
    case.add_side("SIDE0", case.payload, case.marker)
    foreign_uid, owned_uid = _p3a_sec_04_stage_foreign_first(case, shared=True)
    doc = {
        "schema": "keeper-vault-sharing.v1",
        "shared_folders": [{"uid_ref": "sf", "path": "Engineering"}],
    }
    real_provider = CommanderCliProvider(folder_uid="META", manifest_source=doc)
    assert real_provider._manifest_name is None
    real_provider._keeper_params = case.params
    real_provider._get_keeper_params = lambda: case.params
    real_provider._with_keeper_session_refresh = lambda fn, *a, **k: fn(*a, **k)
    real_provider._run_cmd = case.run
    real_provider._vault_add_login_record = case.add
    real_provider._write_marker = case.write_marker
    real_provider._resolve_folder_uid_by_path = case.provider._resolve_folder_uid_by_path

    live = real_provider._discover_sharing_rows()
    sf_rows = [r for r in live if r.resource_type == "sharing_shared_folder"]
    assert [r.keeper_uid for r in sf_rows] == [owned_uid]
    raw_sf_uids = {
        r.keeper_uid
        for r in real_provider._discover_sharing_sidecars()
        if r.resource_type == "sharing_shared_folder"
    }
    assert {owned_uid, foreign_uid}.issubset(raw_sf_uids)
    assert "SIDE_FOREIGN" in case.store
    plan_allow_del = build_vault_sharing_plan(
        load_sharing_manifest(doc),
        live,
        manifest_name="vault-sharing",
        allow_delete=True,
    )
    assert not any(c.kind is ChangeKind.DELETE for c in plan_allow_del.changes), (
        "Colliding SIDE_FOREIGN ahead of SIDE_OWNED caused self-DELETE when _manifest_name is None!"
    )
    assert (
        real_provider._sharing_resolve_ref(
            "keeper-vault-sharing:shared_folders:sf",
            expected_resource_type="sharing_shared_folder",
        )
        == owned_uid
    )

    # Remove SIDE_OWNED so only SIDE_FOREIGN remains; unscoped helpers must refuse SIDE_FOREIGN.
    case.store.pop("SIDE_OWNED")
    real_provider._sharing_sidecars_cache = None
    with pytest.raises(CapabilityError):
        real_provider._sharing_resolve_ref(
            "keeper-vault-sharing:shared_folders:sf",
            expected_resource_type="sharing_shared_folder",
        )
    sparse_payload = real_provider._sharing_handler()._sharing_full_payload(
        Change(
            ChangeKind.UPDATE,
            "sf",
            "sharing_shared_folder",
            "Engineering",
            keeper_uid=owned_uid,
            after={"default_can_share": False},
        )
    )
    assert "path" not in sparse_payload
    with pytest.raises(CapabilityError):
        real_provider._sharing_apply_delete(
            Change(
                ChangeKind.DELETE,
                "sf",
                "sharing_shared_folder",
                "Engineering",
            )
        )
    assert "SIDE_FOREIGN" in case.store and foreign_uid in case.params.folder_cache

    # Explicit _manifest_name still enforces strict ownership, and _manifest_name=None still rejects
    # change.manifest_name != marker['manifest'].
    with pytest.raises(CapabilityError):
        real_provider.apply_plan(
            Plan(
                "prod_sharing",
                [
                    Change(
                        ChangeKind.CREATE,
                        "sf.bad",
                        "sharing_shared_folder",
                        "Bad",
                        after={
                            "path": "Bad",
                            "marker": encode_marker(
                                uid_ref="sf.bad",
                                manifest="foreign",
                                resource_type="sharing_shared_folder",
                            ),
                        },
                        manifest_name="vault-sharing",
                    )
                ],
                ["sf.bad"],
            )
        )
    real_provider._manifest_name = "explicit-owner"
    with pytest.raises(CapabilityError):
        real_provider.apply_plan(
            Plan(
                "prod_sharing",
                [
                    Change(
                        ChangeKind.CREATE,
                        "sf.mismatch",
                        "sharing_shared_folder",
                        "Mismatch",
                        after={"path": "Mismatch"},
                        manifest_name="vault-sharing",
                    )
                ],
                ["sf.mismatch"],
            )
        )


def test_r3_c1_f2_discover_share_folder_acl_rows_scopes_to_owned_sidecars(tmp_path):
    from keepercommander import utils
    from keepercommander.params import PublicKeys
    from keepercommander.proto import folder_pb2

    from keeper_manifest.core.metadata import encode_marker
    from keeper_manifest.core.sharing_models import load_sharing_manifest
    from keeper_manifest.core.vault_sharing_plan import build_vault_sharing_plan
    from keeper_manifest.providers.commander_cli import CommanderCliProvider

    case = _p3a_sec_r4_sharing(tmp_path, shared=True)
    case.marker = encode_marker(
        uid_ref="sf", manifest="vault-sharing", resource_type="sharing_shared_folder"
    )
    case.add_side("SIDE0", case.payload, case.marker)
    foreign_uid, owned_uid = _p3a_sec_04_stage_foreign_first(case, shared=True)

    # Foreign shared folder has alice@example.invalid; owned shared folder has OOB bob@example.invalid.
    case.params.shared_folder_cache[foreign_uid]["users"] = [
        {"username": "alice@example.invalid", "manage_records": True, "manage_users": False}
    ]
    case.params.shared_folder_cache[owned_uid]["users"] = [
        {"username": "bob@example.invalid", "manage_records": False, "manage_users": False}
    ]
    # Foreign ACL sidecar for bob@example.invalid on colliding ref "sf" must NOT suppress OOB synthesis on OWNED_UID!
    folder_ref = "keeper-vault-sharing:shared_folders:sf"
    case.add_side(
        "ACL_FOREIGN_BOB",
        {
            "kind": "grantee",
            "uid_ref": "sf:bob@example.invalid",
            "shared_folder_uid_ref": folder_ref,
            "shared_folder_uid": foreign_uid,
            "grantee": {"kind": "user", "user_email": "bob@example.invalid"},
            "manage_records": False,
            "manage_users": False,
            "keeper_uid": f"{foreign_uid}:bob@example.invalid",
        },
        encode_marker(
            uid_ref="sf:bob@example.invalid",
            manifest="foreign",
            resource_type="sharing_share_folder",
            parent_uid_ref=folder_ref,
        ),
    )
    case.params.key_cache["alice@example.invalid"] = PublicKeys(ec=b"synthetic-ec-pub-alice")

    orig_rest = case.rest

    def acl_rest(p, request, endpoint, **kw):
        if endpoint == "vault/shared_folder_update_v3":
            for row in request.sharedFoldersUpdateV3:
                target_uid = utils.base64_url_encode(row.sharedFolderUid)
                if target_uid == owned_uid and row.sharedFolderRemoveUser:
                    removed = set(row.sharedFolderRemoveUser)
                    p.shared_folder_cache[owned_uid]["users"] = [
                        u
                        for u in p.shared_folder_cache[owned_uid]["users"]
                        if u["username"] not in removed
                    ]
                    case.effects.append("native_acl_remove")
                    return folder_pb2.SharedFolderUpdateV3ResponseV2()
        return orig_rest(p, request, endpoint, **kw)

    case.rest = acl_rest

    desired = {
        "schema": "keeper-vault-sharing.v1",
        "shared_folders": [{"uid_ref": "sf", "path": "Engineering"}],
        "share_folders": [
            {
                "kind": "grantee",
                "uid_ref": "acl.alice",
                "shared_folder_uid_ref": folder_ref,
                "grantee": {"kind": "user", "user_email": "alice@example.invalid"},
                "permissions": {"manage_records": True, "manage_users": False},
            }
        ],
    }
    real_provider = CommanderCliProvider(folder_uid="META", manifest_source=desired)
    real_provider._keeper_params = case.params
    real_provider._get_keeper_params = lambda: case.params
    real_provider._with_keeper_session_refresh = lambda fn, *a, **k: fn(*a, **k)
    real_provider._run_cmd = case.run
    real_provider._vault_add_login_record = case.add
    real_provider._write_marker = case.write_marker
    real_provider._resolve_folder_uid_by_path = case.provider._resolve_folder_uid_by_path

    live = real_provider._discover_sharing_rows()
    synthesized = [
        r
        for r in live
        if r.resource_type == "sharing_share_folder" and "_sidecar_uid" not in r.payload
    ]
    assert all((r.marker or {}).get("manifest") == "vault-sharing" for r in synthesized)
    assert [r.payload["grantee"]["user_email"] for r in synthesized] == ["bob@example.invalid"]

    plan = build_vault_sharing_plan(
        load_sharing_manifest(desired),
        live,
        manifest_name="vault-sharing",
        allow_delete=True,
    )
    by_kind = {(c.uid_ref, c.kind) for c in plan.changes}
    assert ("acl.alice", ChangeKind.CREATE) in by_kind, by_kind
    assert ("sf:bob@example.invalid", ChangeKind.DELETE) in by_kind, by_kind

    outcomes = real_provider.apply_plan(plan)
    assert {(o.uid_ref, o.action) for o in outcomes if o.action in {"create", "delete"}} == {
        ("acl.alice", "create"),
        ("sf:bob@example.invalid", "delete"),
    }
    assert [u["username"] for u in case.params.shared_folder_cache[owned_uid]["users"]] == [
        "alice@example.invalid"
    ]
    assert [u["username"] for u in case.params.shared_folder_cache[foreign_uid]["users"]] == [
        "alice@example.invalid"
    ]
    assert "SIDE_FOREIGN" in case.store and "ACL_FOREIGN_BOB" in case.store

    # Ambiguous duplicate owned parent sidecars for the same uid_ref must be skipped safely.
    dup_uid = "OWNED_DUP_UID"
    case.add_side(
        "SIDE_OWNED_DUP",
        {**case.payload, "keeper_uid": dup_uid},
        encode_marker(
            uid_ref="sf", manifest="vault-sharing", resource_type="sharing_shared_folder"
        ),
    )
    real_provider._sharing_sidecars_cache = None
    assert (
        real_provider._discover_share_folder_acl_rows(real_provider._discover_sharing_sidecars())
        == []
    )


def test_r3_c1_f3_e2e_partial_update_omitted_defaults_emit_wire_boolean_no_change(tmp_path):
    from dataclasses import replace

    from keepercommander.proto import folder_pb2

    from keeper_manifest.core.sharing_models import load_sharing_manifest
    from keeper_manifest.core.vault_sharing_plan import build_vault_sharing_plan

    # 1. E2E discover_sharing_rows -> build_vault_sharing_plan -> apply_plan partial UPDATE (`defaults: {can_share: false}`)
    (sub_e2e := tmp_path / "e2e").mkdir()
    case = _p3a_sec_r4_sharing(sub_e2e, shared=True)
    case.set_native_defaults(
        {"manage_records": False, "manage_users": False, "can_edit": False, "can_share": True}
    )
    doc = {
        "schema": "keeper-vault-sharing.v1",
        "shared_folders": [
            {"uid_ref": "sf", "path": "Engineering", "defaults": {"can_share": False}}
        ],
    }
    case.provider._manifest_source = doc
    case.generated = []
    live = case.provider._discover_sharing_rows()
    plan = build_vault_sharing_plan(load_sharing_manifest(doc), live, manifest_name="owner")
    assert any(c.kind is ChangeKind.UPDATE for c in plan.changes)
    res = case.apply(plan)
    assert res["apply"]["returned"] and res["phases"] == ["intent", "returned", "verified"], res
    wire_calls = [
        call
        for call in case.native
        if call.get("native_transport") == "vault/shared_folder_update_v3"
    ]
    assert wire_calls
    assert wire_calls[-1]["flags"] == {
        "manage_records": folder_pb2.BOOLEAN_NO_CHANGE,
        "manage_users": folder_pb2.BOOLEAN_NO_CHANGE,
        "can_edit": folder_pb2.BOOLEAN_NO_CHANGE,
        "can_share": folder_pb2.BOOLEAN_FALSE,
    }

    # 2. Even when Change.after carries all 4 `default_*` booleans while `_manifest_source` only authors `can_share: false`,
    # `found_in_manifest=True` must take precedence over `raw_after` so omitted keys emit BOOLEAN_NO_CHANGE (0)
    # and never clobber/escalate native False flags to True!
    (sub_raw := tmp_path / "raw_after").mkdir()
    case_raw = _p3a_sec_r4_sharing(sub_raw, shared=True)
    case_raw.set_native_defaults(
        {"manage_records": False, "manage_users": False, "can_edit": False, "can_share": True}
    )
    case_raw.provider._manifest_source = doc
    case_raw.generated = []
    live_raw = case_raw.provider._discover_sharing_rows()
    plan_raw = build_vault_sharing_plan(load_sharing_manifest(doc), live_raw, manifest_name="owner")
    populated_changes = [
        replace(
            c,
            after={
                **(c.after or {}),
                "default_manage_records": True,
                "default_manage_users": True,
                "default_can_edit": True,
                "default_can_share": False,
            },
        )
        if c.kind is ChangeKind.UPDATE
        else c
        for c in plan_raw.changes
    ]
    res_raw = case_raw.apply(replace(plan_raw, changes=populated_changes))
    assert res_raw["apply"]["returned"] and res_raw["phases"] == [
        "intent",
        "returned",
        "verified",
    ], res_raw
    wire_raw = [
        call
        for call in case_raw.native
        if call.get("native_transport") == "vault/shared_folder_update_v3"
    ]
    assert wire_raw
    assert wire_raw[-1]["flags"] == {
        "manage_records": folder_pb2.BOOLEAN_NO_CHANGE,
        "manage_users": folder_pb2.BOOLEAN_NO_CHANGE,
        "can_edit": folder_pb2.BOOLEAN_NO_CHANGE,
        "can_share": folder_pb2.BOOLEAN_FALSE,
    }
    assert case_raw.defaults == {
        "manage_records": False,
        "manage_users": False,
        "can_edit": False,
        "can_share": False,
    }


def test_r3_bug_r2_01_unscoped_folder_uid_none_create_and_readonly_discover_idempotency(
    tmp_path, monkeypatch
):
    import hashlib

    from click.testing import CliRunner

    from keeper_manifest.cli import main as cli_group
    from keeper_manifest.core.checkpoint import ApplyRunSession, RunJournal
    from keeper_manifest.providers._commander.provider_helpers import _durable_context_for_provider
    from keeper_manifest.providers.commander_cli import CommanderCliProvider

    vault, _payload_label, _marker_label = _r3_cli_sharing_vault(monkeypatch)

    # Part A: Invalid CREATE payload on unscoped (_folder_uid=None) session fails closed BEFORE mkdir / session.begin.
    bad_yaml = tmp_path / "bad_unscoped.yaml"
    bad_yaml.write_text("schema: keeper-vault-sharing.v1\nshared_folders: []\n")
    bad_provider = vault.bind_provider(
        CommanderCliProvider(
            folder_uid=None,
            manifest_source={"schema": "keeper-vault-sharing.v1"},
        )
    )
    digest = hashlib.sha256(bad_yaml.read_bytes()).hexdigest()
    ctx = _durable_context_for_provider(bad_provider)
    rt = bad_provider._context_identity_for_params(vault.params)
    bad_session = ApplyRunSession(
        RunJournal.open(bad_yaml, digest),
        None,
        bad_yaml,
        digest,
        ctx,
        "keeper-vault-sharing:shared_folders",
        runtime_context=rt,
        _identity_resolver=lambda: _durable_context_for_provider(bad_provider),
        _runtime_resolver=lambda: bad_provider._context_identity_for_params(vault.params),
    )
    bad_provider._apply_run_session = bad_session
    with pytest.raises(CapabilityError):
        bad_provider.apply_plan(
            Plan(
                "vault-sharing",
                [
                    Change(
                        ChangeKind.CREATE,
                        "sf",
                        "sharing_shared_folder",
                        "Engineering",
                        after={"path": "Engineering", "default_can_share": "invalid"},
                        manifest_name="vault-sharing",
                    )
                ],
                ["sf"],
            )
        )
    assert bad_session.journal._data["events"] == []
    assert not any(argv[:1] == ["mkdir"] for argv in vault.calls)
    assert "META" not in vault.params.folder_cache

    # Part B: a live CLI create with no pinned folder is refused. Nothing is created by
    # name, so no META folder appears and no mkdir is issued.
    manifest_yaml = tmp_path / "vault-sharing.yaml"
    manifest_yaml.write_text(
        "schema: keeper-vault-sharing.v1\nshared_folders:\n  - uid_ref: sf\n    path: Engineering\n"
    )
    runner = CliRunner()
    res_create = _invoke_verified_cli_apply(
        runner, cli_group, tmp_path, [], manifest_yaml, ["--yes"], expect_plan_ok=False
    )
    assert res_create.exit_code != 0, res_create.output
    assert "KEEPER_DECLARATIVE_FOLDER" in res_create.output
    assert "META" not in vault.params.folder_cache
    assert not any(argv[:1] == ["mkdir"] for argv in vault.calls)


def test_r3_bug_r2_02_03_paced_upsert_state_cleanup_and_single_pass_acl_cache(
    tmp_path, monkeypatch
):
    from keeper_manifest.core.metadata import encode_marker
    from keeper_manifest.providers.commander_cli import CommanderCliProvider

    # Part A: _apply_sharing_plan_paced, _sharing_upsert_sidecar, and _journal_preobserve state hygiene.
    vault, _payload_label, _marker_label = _r3_cli_sharing_vault(monkeypatch)
    vault.ensure_user_folder("META", "Metadata")
    provider = vault.bind_provider(
        CommanderCliProvider(
            folder_uid="META",
            manifest_source={"schema": "keeper-vault-sharing.v1"},
        )
    )
    provider._apply_sharing_plan_paced(
        Plan(
            "paced-manifest",
            [
                Change(
                    ChangeKind.CREATE,
                    "f1",
                    "sharing_folder",
                    "Projects",
                    after={"path": "Projects"},
                    manifest_name="paced-manifest",
                )
            ],
            ["f1"],
        )
    )
    for attr in (
        "_sharing_journal_manifest_name",
        "_sharing_journal_prior",
        "_sharing_journal_native_defaults",
        "_sharing_journal_record_uid",
    ):
        assert not hasattr(provider, attr), f"Leaked {attr} on CommanderCliProvider!"

    # Cleanup also holds when _apply_sharing_plan_paced raises mid-execution.
    with pytest.raises(CapabilityError):
        provider._apply_sharing_plan_paced(
            Plan(
                "paced-fail",
                [
                    Change(
                        ChangeKind.CREATE,
                        "f.bad",
                        "sharing_unsupported",
                        "Bad",
                        after={},
                        manifest_name="paced-fail",
                    )
                ],
                ["f.bad"],
            )
        )
    for attr in (
        "_sharing_journal_manifest_name",
        "_sharing_journal_prior",
        "_sharing_journal_native_defaults",
        "_sharing_journal_record_uid",
    ):
        assert not hasattr(provider, attr), f"Leaked {attr} after exception!"

    # _sharing_upsert_sidecar must scope delete to marker['manifest'] even if _sharing_journal_manifest_name is preset,
    # and restore the previous value unconditionally in finally.
    (sub_up := tmp_path / "upsert").mkdir()
    case_up = _p3a_sec_r4_sharing(sub_up, shared=False)
    case_up.store.clear()
    case_up.add_side(
        "SIDE_STALE",
        {"uid_ref": "folder", "path": "StalePath", "keeper_uid": "UID_STALE"},
        encode_marker(uid_ref="folder", manifest="stale-manifest", resource_type="sharing_folder"),
    )
    case_up.add_side(
        "SIDE_TARGET_OLD",
        {"uid_ref": "folder", "path": "OldTarget", "keeper_uid": "UID_TARGET"},
        encode_marker(uid_ref="folder", manifest="target-manifest", resource_type="sharing_folder"),
    )
    case_up.provider._sharing_sidecars_cache = None
    case_up.provider._sharing_journal_manifest_name = "stale-manifest"
    case_up.provider._sharing_upsert_sidecar(
        payload={"uid_ref": "folder", "path": "NewTarget", "keeper_uid": "UID_TARGET"},
        marker=encode_marker(
            uid_ref="folder", manifest="target-manifest", resource_type="sharing_folder"
        ),
        title="NewTarget",
    )
    assert "SIDE_STALE" in case_up.store, (
        "Preset _sharing_journal_manifest_name deleted wrong sidecar!"
    )
    assert "SIDE_TARGET_OLD" not in case_up.store
    assert case_up.provider._sharing_journal_manifest_name == "stale-manifest"

    # _journal_preobserve must reset _journal_record_uid = "".
    (sub_pre := tmp_path / "preobserve").mkdir()
    case_pre = _p3a_sec_r4_sharing(sub_pre, shared=False)
    handler_pre = case_pre.provider._sharing_handler()
    handler_pre._journal_manifest_name = "owner"
    handler_pre._journal_record_uid = "STALE_RECORD_UID"
    handler_pre._journal_preobserve(
        Change(
            ChangeKind.UPDATE,
            "folder",
            "sharing_folder",
            "Engineering",
            keeper_uid="MTIzNDU2Nzg5MGFiY2RlZg",
            after={"path": "Engineering"},
            manifest_name="owner",
        )
    )
    assert handler_pre._journal_record_uid == ""

    # Part B: Single-pass _discover_acl_cache on state_owner issues N (3) instead of 2N (6) `get <uid> --format json` calls.
    vault_acl, _pl, _ml = _r3_cli_sharing_vault(monkeypatch)
    vault_acl.ensure_user_folder("META", "Metadata")
    acl_provider = vault_acl.bind_provider(
        CommanderCliProvider(
            folder_uid="META",
            manifest_source={"schema": "keeper-vault-sharing.v1"},
        )
    )
    for idx in (1, 2, 3):
        sf_uid = vault_acl.ensure_shared_folder(f"SF_CACHE_{idx}", f"Team{idx}")
        vault_acl.params.shared_folder_cache[sf_uid]["users"] = [
            {
                "username": f"user{idx}@example.invalid",
                "manage_records": True,
                "manage_users": False,
            }
        ]
        acl_provider._sharing_upsert_sidecar(
            payload={"uid_ref": f"sf.{idx}", "path": f"Team{idx}", "keeper_uid": sf_uid},
            marker=encode_marker(
                uid_ref=f"sf.{idx}",
                manifest="vault-sharing",
                resource_type="sharing_shared_folder",
            ),
            title=f"Team{idx}",
        )
    acl_provider._sharing_sidecars_cache = None
    vault_acl.calls.clear()
    rows = acl_provider._discover_sharing_rows()
    sf_get_calls = [
        argv for argv in vault_acl.calls if argv[:1] == ["get"] and argv[1].startswith("SF_CACHE_")
    ]
    assert len(sf_get_calls) == 3, (
        f"Expected 3 single-pass get calls, got {len(sf_get_calls)}: {sf_get_calls}"
    )
    assert len([r for r in rows if r.resource_type == "sharing_share_folder"]) == 3
    assert not hasattr(acl_provider, "_sharing_discover_acl_cache")


def test_r4_c1_f2_cli_and_session_oob_acl_delete_and_adopt_update(tmp_path, monkeypatch):
    import json
    from pathlib import Path

    from click.testing import CliRunner

    from keeper_manifest.cli import main as cli_group
    from keeper_manifest.core.metadata import encode_marker
    from keeper_manifest.core.sharing_models import load_sharing_manifest
    from keeper_manifest.core.vault_sharing_plan import build_vault_sharing_plan
    from keeper_manifest.providers.commander_cli import (
        _SHARING_PAYLOAD_FIELD_LABEL,
        CommanderCliProvider,
    )

    # Part A: Real CLI (`CliRunner` `apply --allow-delete --yes`) revokes OOB ACL grant
    # under both scoped `--folder-uid META` and unscoped (`--folder-uid` omitted).
    vault, _pl, _ml = _r3_cli_sharing_vault(monkeypatch)
    vault.ensure_user_folder("META", "keeper-manifest")
    owned_uid = vault.ensure_shared_folder("OWNED_UID", "Engineering")
    foreign_uid = vault.ensure_shared_folder("FOREIGN_UID", "ForeignEng")
    vault.params.shared_folder_cache[owned_uid]["users"] = [
        {"username": "bob@example.invalid", "manage_records": False, "manage_users": False}
    ]
    vault.params.shared_folder_cache[foreign_uid]["users"] = [
        {"username": "bob@example.invalid", "manage_records": True, "manage_users": True}
    ]
    seed_provider = vault.bind_provider(
        CommanderCliProvider(
            folder_uid="META", manifest_source={"schema": "keeper-vault-sharing.v1"}
        )
    )
    seed_provider._sharing_upsert_sidecar(
        payload={"uid_ref": "sf", "path": "ForeignEng", "keeper_uid": foreign_uid},
        marker=encode_marker(
            uid_ref="sf", manifest="foreign", resource_type="sharing_shared_folder"
        ),
        title="ForeignEng",
    )
    seed_provider._sharing_upsert_sidecar(
        payload={"uid_ref": "sf", "path": "Engineering", "keeper_uid": owned_uid},
        marker=encode_marker(
            uid_ref="sf", manifest="vault-sharing", resource_type="sharing_shared_folder"
        ),
        title="Engineering",
    )

    yaml_path = tmp_path / "vault-sharing.yaml"
    yaml_path.write_text(
        "schema: keeper-vault-sharing.v1\nshared_folders:\n  - uid_ref: sf\n    path: Engineering\n"
    )
    runner = CliRunner()
    res_scoped = _invoke_verified_cli_apply(
        runner,
        cli_group,
        tmp_path,
        ["--folder-uid", "META"],
        yaml_path,
        ["--allow-delete", "--allow-empty-delete", "--yes"],
        expect_plan_ok=False,
    )
    assert res_scoped.exit_code == 0, res_scoped.output
    assert vault.params.shared_folder_cache[owned_uid]["users"] == []
    assert len(vault.params.shared_folder_cache[foreign_uid]["users"]) == 1
    journal_path = Path(str(yaml_path.resolve()) + ".keeper-manifest-journal")
    journal_scoped = json.loads(journal_path.read_text())
    assert [e["phase"] for e in journal_scoped["events"]] == ["intent", "returned", "verified"]

    # Re-seed OOB grant and test unscoped CLI (`--folder-uid` omitted -> resolves `keeper-manifest`).
    vault.params.shared_folder_cache[owned_uid]["users"] = [
        {"username": "carol@example.invalid", "manage_records": True, "manage_users": False}
    ]
    res_unscoped = _invoke_verified_cli_apply(
        runner,
        cli_group,
        tmp_path,
        [],
        yaml_path,
        ["--allow-delete", "--allow-empty-delete", "--yes"],
        expect_plan_ok=False,
    )
    # A live apply with no pinned folder refuses to pick one by name, so the grant stays.
    assert res_unscoped.exit_code != 0, res_unscoped.output
    assert "KEEPER_DECLARATIVE_FOLDER" in res_unscoped.output
    assert len(vault.params.shared_folder_cache[owned_uid]["users"]) == 1

    # Part B: Session-bound (`ApplyRunSession`) OOB ACL adoption (`UPDATE`) under BOTH
    # matching `uid_ref` ("sf:bob@example.invalid") AND custom manifest `uid_ref` ("acl_bob").
    for mode, target_uid_ref in (("same", "sf:bob@example.invalid"), ("custom", "acl_bob")):
        (sub_dir := tmp_path / f"adopt_{mode}").mkdir()
        case = _p3a_sec_r4_sharing(sub_dir, shared=True)
        case.provider._folder_uid = "META"
        sf_uid = case.payload["keeper_uid"]
        case.params.shared_folder_cache[sf_uid]["users"] = [
            {"username": "bob@example.invalid", "manage_records": False, "manage_users": False}
        ]
        folder_ref = "keeper-vault-sharing:shared_folders:sf"
        case.generated = []
        case.session.family = "keeper-vault-sharing:share_folders"
        if mode == "custom":
            doc = {
                "schema": "keeper-vault-sharing.v1",
                "shared_folders": [
                    {
                        "uid_ref": "sf",
                        "path": "Engineering",
                        "defaults": {k: v for k, v in case.defaults.items()},
                    }
                ],
                "share_folders": [
                    {
                        "kind": "grantee",
                        "uid_ref": target_uid_ref,
                        "shared_folder_uid_ref": folder_ref,
                        "grantee": {"kind": "user", "user_email": "bob@example.invalid"},
                        "permissions": {"manage_records": True, "manage_users": True},
                    }
                ],
            }
            case.provider._manifest_source = doc
            live = case.provider._discover_sharing_rows()
            plan = build_vault_sharing_plan(load_sharing_manifest(doc), live, manifest_name="owner")
            upd = [c for c in plan.changes if c.kind is ChangeKind.UPDATE]
            assert len(upd) == 1 and upd[0].uid_ref == target_uid_ref
            assert upd[0].keeper_uid == f"{sf_uid}:bob@example.invalid"
        else:
            case.provider._manifest_source = {"schema": "keeper-vault-sharing.v1"}
            plan = Plan(
                "owner",
                [
                    Change(
                        ChangeKind.UPDATE,
                        target_uid_ref,
                        "sharing_share_folder",
                        f"{folder_ref}:grantee:bob@example.invalid",
                        keeper_uid=f"{sf_uid}:bob@example.invalid",
                        before={"manage_records": False, "manage_users": False},
                        after={"manage_records": True, "manage_users": True},
                        manifest_name="owner",
                    )
                ],
                [target_uid_ref],
            )

        res = case.apply(plan)
        assert res["apply"]["returned"], res
        assert res["phases"] == ["intent", "returned", "verified"], res
        returned_ev = next(
            e for e in case.session.journal._data["events"] if e["phase"] == "returned"
        )
        assert returned_ev["keeper_uid"] == f"{sf_uid}:bob@example.invalid"
        acl_sidecars = [
            json.loads(field["value"][0])
            for row in case.store.values()
            for field in row.get("custom", [])
            if field.get("label") == _SHARING_PAYLOAD_FIELD_LABEL
        ]
        adopted = [p for p in acl_sidecars if p.get("kind") == "grantee"]
        assert len(adopted) == 1
        assert adopted[0]["uid_ref"] == target_uid_ref
        assert adopted[0]["keeper_uid"] == f"{sf_uid}:bob@example.invalid"

        if mode == "custom":
            replan = build_vault_sharing_plan(
                load_sharing_manifest(doc),
                case.provider._discover_sharing_rows(),
                manifest_name="owner",
                allow_delete=True,
            )
            assert [
                c
                for c in replan.changes
                if c.kind in {ChangeKind.CREATE, ChangeKind.UPDATE, ChangeKind.DELETE}
            ] == []


def test_r4_c1_f2_session_sidecar_acl_delete_verified_uncertain_and_record_refused(tmp_path):
    from keepercommander import utils
    from keepercommander.proto import folder_pb2

    from keeper_manifest.core.metadata import encode_marker
    from keeper_manifest.core.sharing_models import load_sharing_manifest
    from keeper_manifest.core.vault_sharing_plan import build_vault_sharing_plan

    def _stage_acl_delete_case(
        sub_name: str,
        *,
        remove_grantee: bool = True,
        fail_post_acl: bool = False,
        fail_pre_acl: bool = False,
    ):
        (sub := tmp_path / sub_name).mkdir()
        case = _p3a_sec_r4_sharing(sub, shared=True)
        sf_uid = case.payload["keeper_uid"]
        case.params.shared_folder_cache[sf_uid]["users"] = [
            {"username": "member@example.invalid", "manage_records": True, "manage_users": False}
        ]
        folder_ref = "keeper-vault-sharing:shared_folders:sf"
        acl_payload = {
            "kind": "grantee",
            "uid_ref": "acl_member",
            "shared_folder_uid_ref": folder_ref,
            "shared_folder_uid": sf_uid,
            "grantee": {"kind": "user", "user_email": "member@example.invalid"},
            "manage_records": True,
            "manage_users": False,
            "keeper_uid": f"{sf_uid}:acl_member",
        }
        case.add_side(
            "ACL_OWNED",
            acl_payload,
            encode_marker(
                uid_ref="acl_member",
                manifest="owner",
                resource_type="sharing_share_folder",
                parent_uid_ref=folder_ref,
            ),
        )
        # Seed stale _tree_acl_index to prove session-bound readback + revoke invalidation clears wired cache.
        handler = case.provider._sharing_handler()
        handler._tree_acl_index = {
            sf_uid: {
                "users": [
                    {
                        "username": "member@example.invalid",
                        "manage_records": True,
                        "manage_users": False,
                    }
                ],
                "teams": [],
                "records": [],
                "default": dict(case.defaults),
            }
        }
        handler._tree_acl_index_attempted = True
        case.wired_handler = handler

        orig_rest = case.rest
        revoked = {"called": False}

        def del_rest(p, request, endpoint, **kw):
            if endpoint == "vault/shared_folder_update_v3":
                for row in request.sharedFoldersUpdateV3:
                    if (
                        utils.base64_url_encode(row.sharedFolderUid) == sf_uid
                        and row.sharedFolderRemoveUser
                    ):
                        revoked["called"] = True
                        if remove_grantee:
                            removed = {u.casefold() for u in row.sharedFolderRemoveUser}
                            p.shared_folder_cache[sf_uid]["users"] = [
                                u
                                for u in p.shared_folder_cache[sf_uid]["users"]
                                if u["username"].casefold() not in removed
                            ]
                        case.effects.append("native_acl_remove")
                        return folder_pb2.SharedFolderUpdateV3ResponseV2()
            return orig_rest(p, request, endpoint, **kw)

        case.rest = del_rest
        orig_run = case.run

        def wrapped_run(args):
            if args[:2] == ["get", sf_uid]:
                if fail_pre_acl and not revoked["called"]:
                    raise CapabilityError(reason="simulated preobserve ACL failure")
                if fail_post_acl and revoked["called"]:
                    raise CapabilityError(reason="simulated post-revoke ACL read failure")
            return orig_run(args)

        case.provider._run_cmd = wrapped_run
        desired = {
            "schema": "keeper-vault-sharing.v1",
            "shared_folders": [
                {
                    "uid_ref": "sf",
                    "path": "Engineering",
                    "defaults": {k: v for k, v in case.defaults.items()},
                }
            ],
            "share_folders": [],
        }
        case.provider._manifest_source = desired
        case.generated = []
        case.session.family = "keeper-vault-sharing:share_folders"
        plan = build_vault_sharing_plan(
            load_sharing_manifest(desired),
            case.provider._discover_sharing_rows(),
            manifest_name="owner",
            allow_delete=True,
        )
        if fail_pre_acl:
            # Build delete plan before injecting preobserve ACL failure:
            pass
        return case, plan

    # 1. Sidecar-backed grantee DELETE succeeds -> native ACL revoked, sidecar removed, "verified".
    case_ok, plan_ok = _stage_acl_delete_case("ok", remove_grantee=True)
    res_ok = case_ok.apply(plan_ok)
    assert res_ok["apply"]["returned"], res_ok
    assert res_ok["phases"] == ["intent", "returned", "verified"], res_ok
    assert "ACL_OWNED" not in case_ok.store
    assert case_ok.params.shared_folder_cache[case_ok.payload["keeper_uid"]]["users"] == []
    assert case_ok.wired_handler._tree_acl_index is None
    assert case_ok.wired_handler._tree_acl_index_attempted is False

    # 2. Post-revoke grantee still present -> "uncertain".
    case_still, plan_still = _stage_acl_delete_case("still_present", remove_grantee=False)
    res_still = case_still.apply(plan_still)
    assert not res_still["apply"]["returned"]
    assert res_still["phases"][-1] == "uncertain", res_still

    # 3. Post-revoke ACL read failure -> "uncertain".
    case_post_err, plan_post_err = _stage_acl_delete_case("post_err", fail_post_acl=True)
    res_post_err = case_post_err.apply(plan_post_err)
    assert not res_post_err["apply"]["returned"]
    assert res_post_err["phases"][-1] == "uncertain", res_post_err

    # 4. Preobserve ACL read failure -> refuses BEFORE session.begin (0 phases, 0 effects).
    case_pre_err, plan_pre_err = _stage_acl_delete_case("pre_err")
    sf_uid_pre = case_pre_err.payload["keeper_uid"]
    orig_pre_run = case_pre_err.run
    case_pre_err.provider._run_cmd = lambda args: (
        (_ for _ in ()).throw(CapabilityError(reason="preobserve ACL down"))
        if args[:2] == ["get", sf_uid_pre]
        else orig_pre_run(args)
    )
    res_pre_err = case_pre_err.apply(plan_pre_err)
    assert not res_pre_err["apply"]["returned"]
    assert res_pre_err["phases"] == [] and res_pre_err["effects"] == []

    # 5. `kind="record"` DELETE continues to refuse before `session.begin` (both top-level & paced).
    (sub_rec := tmp_path / "rec_del").mkdir()
    case_rec = _p3a_sec_r4_sharing(sub_rec, shared=True)
    case_rec.generated = []
    sf_uid_rec = case_rec.payload["keeper_uid"]
    rec_payload = {
        "kind": "record",
        "uid_ref": "acl_rec",
        "shared_folder_uid_ref": "keeper-vault-sharing:shared_folders:sf",
        "shared_folder_uid": sf_uid_rec,
        "record_uid_ref": "keeper-vault:records:rec1",
        "can_edit": False,
        "can_share": False,
        "keeper_uid": f"{sf_uid_rec}:acl_rec",
    }
    case_rec.add_side(
        "ACL_REC",
        rec_payload,
        encode_marker(
            uid_ref="acl_rec",
            manifest="owner",
            resource_type="sharing_share_folder",
            parent_uid_ref="keeper-vault-sharing:shared_folders:sf",
        ),
    )
    rec_del_plan = Plan(
        "owner",
        [
            Change(
                ChangeKind.DELETE,
                "acl_rec",
                "sharing_share_folder",
                "keeper-vault-sharing:shared_folders:sf:record:keeper-vault:records:rec1",
                keeper_uid=f"{sf_uid_rec}:acl_rec",
                before=rec_payload,
                manifest_name="owner",
            )
        ],
        [],
    )
    res_rec = case_rec.apply(rec_del_plan)
    assert not res_rec["apply"]["returned"]
    assert res_rec["phases"] == [] and res_rec["effects"] == []
    with pytest.raises(CapabilityError):
        case_rec.provider._apply_sharing_plan_paced(rec_del_plan)
    assert case_rec.session.journal._data["events"] == []


def test_r4_bug2_foreign_declarative_sidecars_unblock_owner_create_all_4_types(tmp_path):
    from keeper_manifest.core.errors import OwnershipError
    from keeper_manifest.core.interfaces import LiveRecord
    from keeper_manifest.core.metadata import MANAGER_NAME, MARKER_VERSION, encode_marker
    from keeper_manifest.core.sharing_models import load_sharing_manifest
    from keeper_manifest.core.vault_sharing_plan import build_vault_sharing_plan
    from keeper_manifest.providers.commander_cli import CommanderCliProvider

    case = _p3a_sec_r4_sharing(tmp_path, shared=True)
    case.marker = encode_marker(
        uid_ref="sf", manifest="vault-sharing", resource_type="sharing_shared_folder"
    )
    case.add_side("SIDE0", case.payload, case.marker)
    foreign_uid, owned_uid = _p3a_sec_04_stage_foreign_first(case, shared=True)

    # Seed colliding foreign `keeper-pam-declarative` sidecars across all 4 resource types.
    case.add_side(
        "F_FOREIGN",
        {"uid_ref": "f_new", "path": "Projects", "keeper_uid": "FOREIGN_UF_UID"},
        encode_marker(uid_ref="f_new", manifest="foreign", resource_type="sharing_folder"),
    )
    case.add_side(
        "SFN_FOREIGN",
        {"uid_ref": "sf_new", "path": "Platform", "keeper_uid": foreign_uid},
        encode_marker(uid_ref="sf_new", manifest="foreign", resource_type="sharing_shared_folder"),
    )
    case.add_side(
        "AA_FOREIGN",
        {
            "kind": "grantee",
            "uid_ref": "acl_a",
            "shared_folder_uid_ref": "keeper-vault-sharing:shared_folders:sf",
            "shared_folder_uid": foreign_uid,
            "grantee": {"kind": "user", "user_email": "alice@example.invalid"},
            "manage_records": False,
            "manage_users": False,
            "keeper_uid": "keeper-vault-sharing:shared_folders:sf:acl_a",
        },
        encode_marker(
            uid_ref="acl_a",
            manifest="foreign",
            resource_type="sharing_share_folder",
            parent_uid_ref="keeper-vault-sharing:shared_folders:sf",
        ),
    )
    case.add_side(
        "RS_FOREIGN",
        {
            "uid_ref": "rs1",
            "record_uid_ref": "keeper-vault:records:rec1",
            "user_email": "alice@example.invalid",
            "can_edit": False,
            "can_share": False,
            "keeper_uid": "keeper-vault:records:rec1:alice@example.invalid",
        },
        encode_marker(
            uid_ref="rs1",
            manifest="foreign",
            resource_type="sharing_record_share",
            parent_uid_ref="keeper-vault:records:rec1",
        ),
    )

    doc = {
        "schema": "keeper-vault-sharing.v1",
        "folders": [{"uid_ref": "f_new", "path": "Projects"}],
        "shared_folders": [
            {"uid_ref": "sf", "path": "Engineering"},
            {"uid_ref": "sf_new", "path": "Platform"},
        ],
        "share_folders": [
            {
                "kind": "grantee",
                "uid_ref": "acl_a",
                "shared_folder_uid_ref": "keeper-vault-sharing:shared_folders:sf",
                "grantee": {"kind": "user", "user_email": "alice@example.invalid"},
                "permissions": {"manage_records": True, "manage_users": False},
            }
        ],
        "share_records": [
            {
                "uid_ref": "rs1",
                "record_uid_ref": "keeper-vault:records:rec1",
                "user_email": "alice@example.invalid",
                "permissions": {"can_edit": True, "can_share": False},
            }
        ],
    }
    provider = CommanderCliProvider(folder_uid="META", manifest_source=doc)
    provider._keeper_params = case.params
    provider._get_keeper_params = lambda: case.params
    provider._with_keeper_session_refresh = lambda fn, *a, **k: fn(*a, **k)
    provider._run_cmd = case.run
    provider._vault_add_login_record = case.add
    provider._write_marker = case.write_marker
    provider._resolve_folder_uid_by_path = case.provider._resolve_folder_uid_by_path

    live = provider._discover_sharing_rows()
    plan = build_vault_sharing_plan(
        load_sharing_manifest(doc),
        live,
        manifest_name="vault-sharing",
        allow_delete=True,
    )
    by_ref = {c.uid_ref: (c.kind, c.reason) for c in plan.changes}
    for ref in ("f_new", "sf_new", "acl_a", "rs1"):
        assert by_ref.get(ref) == (ChangeKind.CREATE, None), (ref, by_ref)
    assert not any(
        c.kind in {ChangeKind.SKIP, ChangeKind.CONFLICT, ChangeKind.DELETE} for c in plan.changes
    ), by_ref

    # Raw `_discover_sharing_sidecars()` stays 100% unfiltered.
    raw_manifests = {
        (r.marker or {}).get("manifest") for r in provider._discover_sharing_sidecars()
    }
    assert "foreign" in raw_manifests

    # Non-declarative (`manager != MANAGER_NAME`) is NOT filtered -> emits SKIP("unmanaged folder").
    case.add_side(
        "F_UNMANAGED",
        {"uid_ref": "f_new", "path": "Projects", "keeper_uid": "UNMANAGED_UF"},
        {
            "manager": "other-tool",
            "version": MARKER_VERSION,
            "uid_ref": "f_new",
            "manifest": "foreign",
            "resource_type": "sharing_folder",
        },
    )
    provider._sharing_sidecars_cache = None
    plan_unmanaged = build_vault_sharing_plan(
        load_sharing_manifest(doc),
        provider._discover_sharing_rows(),
        manifest_name="vault-sharing",
    )
    assert any(
        c.uid_ref == "f_new" and c.kind is ChangeKind.SKIP and c.reason == "unmanaged folder"
        for c in plan_unmanaged.changes
    )
    case.store.pop("F_UNMANAGED")

    # Blank/malformed `manifest` is NOT filtered -> retained in `discover_sharing_rows()` (never CREATE)
    # and rejected fail-closed by `_owns_sharing_row`.
    for bad_manifest in ("", "   ", None, 123):
        case.add_side(
            "F_BAD_MANIFEST",
            {"uid_ref": "f_new", "path": "Projects", "keeper_uid": "BAD_M_UF"},
            {
                "manager": MANAGER_NAME,
                "version": MARKER_VERSION,
                "uid_ref": "f_new",
                "manifest": bad_manifest,
                "resource_type": "sharing_folder",
            },
        )
        provider._sharing_sidecars_cache = None
        bad_rows = provider._discover_sharing_rows()
        bad_f_rows = [r for r in bad_rows if r.keeper_uid == "BAD_M_UF"]
        assert len(bad_f_rows) == 1
        plan_bad_m = build_vault_sharing_plan(
            load_sharing_manifest(doc),
            bad_rows,
            manifest_name="vault-sharing",
        )
        assert not any(
            c.uid_ref == "f_new" and c.kind is ChangeKind.CREATE for c in plan_bad_m.changes
        )
        if bad_manifest in ("   ", 123):
            assert any(
                c.uid_ref == "f_new"
                and c.kind is ChangeKind.SKIP
                and c.reason == "unmanaged folder"
                for c in plan_bad_m.changes
            )
        assert not provider._sharing_handler()._owns_sharing_row(
            bad_f_rows[0],
            Change(
                ChangeKind.UPDATE,
                "f_new",
                "sharing_folder",
                "Projects",
                keeper_uid="BAD_M_UF",
                after={"path": "Projects"},
                manifest_name="vault-sharing",
            ),
        )
        case.store.pop("F_BAD_MANIFEST")

    # Unsupported `version != MARKER_VERSION` is NOT filtered -> raises `OwnershipError` fail-closed.
    case.add_side(
        "F_BAD_VER",
        {"uid_ref": "f_new", "path": "Projects", "keeper_uid": "BAD_V_UF"},
        {
            "manager": MANAGER_NAME,
            "version": "999",
            "uid_ref": "f_new",
            "manifest": "foreign",
            "resource_type": "sharing_folder",
        },
    )
    provider._sharing_sidecars_cache = None
    with pytest.raises(OwnershipError):
        build_vault_sharing_plan(
            load_sharing_manifest(doc),
            provider._discover_sharing_rows(),
            manifest_name="vault-sharing",
        )
    case.store.pop("F_BAD_VER")

    # Wrong-`folder_uid` same-manifest sidecar is NOT dropped -> `_owns_sharing_row` fails closed.
    wrong_folder_row = LiveRecord(
        keeper_uid=owned_uid,
        title="Engineering",
        resource_type="sharing_shared_folder",
        folder_uid="OTHER_FOLDER",
        payload={
            "uid_ref": "sf",
            "path": "Engineering",
            "keeper_uid": owned_uid,
            "_sidecar_uid": "W1",
        },
        marker=encode_marker(
            uid_ref="sf", manifest="vault-sharing", resource_type="sharing_shared_folder"
        ),
    )
    assert not provider._sharing_handler()._owns_sharing_row(
        wrong_folder_row,
        Change(
            ChangeKind.UPDATE,
            "sf",
            "sharing_shared_folder",
            "Engineering",
            keeper_uid=owned_uid,
            after={"default_can_share": False},
            manifest_name="vault-sharing",
        ),
    )


def test_r4_standalone_fresh_handler_observe_owner_manifest_and_unscoped_record_share_guard(
    tmp_path, monkeypatch
):
    import hashlib

    from keeper_manifest.core.checkpoint import ApplyRunSession, RunJournal
    from keeper_manifest.core.interfaces import ApplyOutcome
    from keeper_manifest.core.metadata import encode_marker
    from keeper_manifest.providers._commander.provider_helpers import _durable_context_for_provider
    from keeper_manifest.providers.commander_cli import CommanderCliProvider

    # Part A: Fresh CommanderCliProvider (`_manifest_name=None`, `_journal_manifest_name=""`)
    # standalone `_journal_preobserve` and `_observe_journal_row` honor `change.manifest_name="owner"`.
    vault, _pl, _ml = _r3_cli_sharing_vault(monkeypatch)
    vault.ensure_user_folder("META", "Metadata")
    sf_uid = vault.ensure_shared_folder("SF_OWNER", "OwnerEng")
    vault.params.shared_folder_cache[sf_uid]["users"] = [
        {"username": "alice@example.invalid", "manage_records": True, "manage_users": False}
    ]
    seeder = vault.bind_provider(CommanderCliProvider(folder_uid="META"))
    seeder._sharing_upsert_sidecar(
        payload={"uid_ref": "sf", "path": "OwnerEng", "keeper_uid": sf_uid},
        marker=encode_marker(uid_ref="sf", manifest="owner", resource_type="sharing_shared_folder"),
        title="OwnerEng",
    )

    yaml_path = tmp_path / "owner-reconcile.yaml"
    yaml_path.write_text("schema: keeper-vault-sharing.v1\n")
    digest = hashlib.sha256(yaml_path.read_bytes()).hexdigest()

    fresh_upd = vault.bind_provider(CommanderCliProvider(folder_uid="META"))
    assert fresh_upd._manifest_name is None
    fresh_upd._apply_run_session = ApplyRunSession(
        RunJournal.open(yaml_path, digest),
        None,
        yaml_path,
        digest,
        _durable_context_for_provider(fresh_upd),
        "keeper-vault-sharing:share_folders",
        runtime_context=fresh_upd._context_identity_for_params(vault.params),
    )
    upd_change = Change(
        ChangeKind.UPDATE,
        "sf:alice@example.invalid",
        "sharing_share_folder",
        "keeper-vault-sharing:shared_folders:sf:grantee:alice@example.invalid",
        keeper_uid=f"{sf_uid}:alice@example.invalid",
        after={
            "kind": "grantee",
            "shared_folder_uid_ref": "keeper-vault-sharing:shared_folders:sf",
            "grantee": {"kind": "user", "user_email": "alice@example.invalid"},
            "manage_records": True,
            "manage_users": False,
        },
        manifest_name="owner",
    )
    fresh_handler_upd = fresh_upd._sharing_handler()
    fresh_handler_upd._journal_preobserve(upd_change)
    assert fresh_handler_upd._journal_prior is not None
    obs_upd = fresh_handler_upd._observe_journal_row(
        upd_change,
        ApplyOutcome("sf:alice@example.invalid", f"{sf_uid}:alice@example.invalid", "update"),
    )
    assert obs_upd.ownership_matches and obs_upd.desired_state_matches
    assert not hasattr(fresh_upd, "_sharing_journal_manifest_name")

    # Fresh reconcile on DELETE (`prior is None` on fresh handler) after grantee revocation.
    vault.params.shared_folder_cache[sf_uid]["users"] = []
    fresh_del = vault.bind_provider(CommanderCliProvider(folder_uid="META"))
    fresh_del._apply_run_session = ApplyRunSession(
        RunJournal.open(yaml_path, digest),
        None,
        yaml_path,
        digest,
        _durable_context_for_provider(fresh_del),
        "keeper-vault-sharing:share_folders",
        runtime_context=fresh_del._context_identity_for_params(vault.params),
    )
    del_change = Change(
        ChangeKind.DELETE,
        "sf:alice@example.invalid",
        "sharing_share_folder",
        "keeper-vault-sharing:shared_folders:sf:grantee:alice@example.invalid",
        keeper_uid=f"{sf_uid}:alice@example.invalid",
        before={
            "kind": "grantee",
            "uid_ref": "sf:alice@example.invalid",
            "shared_folder_uid_ref": "keeper-vault-sharing:shared_folders:sf",
            "shared_folder_uid": sf_uid,
            "grantee": {"kind": "user", "user_email": "alice@example.invalid"},
            "manage_records": True,
            "manage_users": False,
        },
        manifest_name="owner",
    )
    obs_del = fresh_del._sharing_handler()._observe_journal_row(
        del_change,
        ApplyOutcome("sf:alice@example.invalid", f"{sf_uid}:alice@example.invalid", "delete"),
    )
    assert obs_del.ownership_matches and obs_del.desired_state_matches
    assert not hasattr(fresh_del, "_sharing_journal_manifest_name")

    # Part B: Unscoped (`_folder_uid=None`) session-bound `record_share_only` fails closed before effects.
    unscoped_rs = vault.bind_provider(
        CommanderCliProvider(
            folder_uid=None,
            manifest_source={"schema": "keeper-vault-sharing.v1"},
        )
    )
    unscoped_rs._ensure_operator_project_folder = lambda **_kw: None
    unscoped_rs._resolve_folder_uid_by_path = lambda _p: ""
    rs_yaml = tmp_path / "rs-unscoped.yaml"
    rs_yaml.write_text("schema: keeper-vault-sharing.v1\n")
    rs_digest = hashlib.sha256(rs_yaml.read_bytes()).hexdigest()
    rs_session = ApplyRunSession(
        RunJournal.open(rs_yaml, rs_digest),
        None,
        rs_yaml,
        rs_digest,
        _durable_context_for_provider(unscoped_rs),
        "keeper-vault-sharing:record_shares",
        runtime_context=unscoped_rs._context_identity_for_params(vault.params),
    )
    unscoped_rs._apply_run_session = rs_session
    with pytest.raises(CapabilityError):
        unscoped_rs.apply_plan(
            Plan(
                "vault-sharing",
                [
                    Change(
                        ChangeKind.CREATE,
                        "rs1",
                        "sharing_record_share",
                        "keeper-vault:records:rec1:alice@example.invalid",
                        after={
                            "uid_ref": "rs1",
                            "record_uid_ref": "keeper-vault:records:rec1",
                            "user_email": "alice@example.invalid",
                            "can_edit": True,
                            "can_share": False,
                        },
                        manifest_name="vault-sharing",
                    )
                ],
                ["rs1"],
            )
        )
    assert rs_session.journal._data["events"] == []


def test_r4_discover_dual_key_conflict_noop_bypass_and_cli_stem_collision_retention(
    tmp_path, monkeypatch
):
    import json
    from pathlib import Path

    from click.testing import CliRunner

    from keeper_manifest.cli import main as cli_group
    from keeper_manifest.core.metadata import encode_marker
    from keeper_manifest.providers.commander_cli import CommanderCliProvider

    vault, _pl, _ml = _r3_cli_sharing_vault(monkeypatch)
    vault.ensure_user_folder("META", "Metadata")
    owned_sf_uid = vault.ensure_shared_folder("OWNED_DUAL_SF_01", "Engineering")
    foreign_sf_uid = vault.ensure_shared_folder("FOREIGN_SIB_SF_01", "ForeignDept")

    seed_prov = vault.bind_provider(
        CommanderCliProvider(
            folder_uid="META",
            manifest_source={"schema": "keeper-vault-sharing.v1"},
        )
    )
    seed_prov._sharing_upsert_sidecar(
        payload={"uid_ref": "sf_eng", "path": "Engineering", "keeper_uid": owned_sf_uid},
        marker=encode_marker(
            uid_ref="sf_eng",
            manifest="team_alpha",
            resource_type="sharing_shared_folder",
        ),
        title="Engineering",
    )
    seed_prov._sharing_upsert_sidecar(
        payload={"uid_ref": "sf_new", "path": "NewDept", "keeper_uid": foreign_sf_uid},
        marker=encode_marker(
            uid_ref="sf_new",
            manifest="foreign",
            resource_type="sharing_shared_folder",
        ),
        title="NewDept",
    )
    seed_prov._sharing_sidecars_cache = None

    # 1. Direct discover_sharing_rows() + CLI apply raise CapabilityError on conflicting dual keys (closing NOOP bypass).
    orig_bind = vault.bind_provider

    def _bind_with_conflicting_get(provider):
        bound = orig_bind(provider)
        base_run = bound._run_cmd

        def _conflicting_get(argv):
            if argv[:2] == ["get", owned_sf_uid]:
                vault.calls.append(list(argv))
                return json.dumps(
                    {
                        "folder_uid": owned_sf_uid,
                        "name": "Engineering",
                        "path": "Engineering",
                        "manage_records": False,
                        "default_manage_records": True,
                        "manage_users": False,
                        "can_edit": False,
                        "can_share": True,
                    }
                )
            return base_run(argv)

        bound._run_cmd = _conflicting_get
        return bound

    monkeypatch.setattr(vault, "bind_provider", _bind_with_conflicting_get)
    direct_prov = _bind_with_conflicting_get(
        CommanderCliProvider(
            folder_uid="META",
            manifest_source={"schema": "keeper-vault-sharing.v1"},
        )
    )
    direct_prov._manifest_name = "team_alpha"
    with pytest.raises(CapabilityError, match="defaults conflict"):
        direct_prov._discover_sharing_rows()

    team_yaml = tmp_path / "team_alpha.yaml"
    team_yaml.write_text(
        "schema: keeper-vault-sharing.v1\n"
        "shared_folders:\n"
        "  - uid_ref: sf_eng\n"
        "    path: Engineering\n"
        "    defaults:\n"
        "      manage_records: false\n"
        "  - uid_ref: sf_new\n"
        "    path: NewDept\n"
    )
    vault.calls.clear()
    runner = CliRunner()
    res_conflict = runner.invoke(
        cli_group,
        ["--folder-uid", "META", "apply", str(team_yaml), "--provider", "commander", "--yes"],
    )
    assert res_conflict.exit_code == 5, res_conflict.output
    assert any(c[:2] == ["get", owned_sf_uid] for c in vault.calls)
    assert not any(c[:2] == ["get", foreign_sf_uid] for c in vault.calls)
    journal_path = Path(str(team_yaml.resolve()) + ".keeper-manifest-journal")
    if journal_path.exists():
        assert json.loads(journal_path.read_text())["events"] == []

    # 2. Running `plan foreign.yaml` retains same-stem `manifest="foreign"` sidecar as SKIP collision
    # instead of creating a duplicate resource, while unrelated sibling `team_alpha` is filtered out.
    monkeypatch.setattr(vault, "bind_provider", orig_bind)
    foreign_yaml = tmp_path / "foreign.yaml"
    foreign_yaml.write_text(
        "schema: keeper-vault-sharing.v1\nshared_folders:\n  - uid_ref: sf_new\n    path: NewDept\n"
    )
    vault.calls.clear()
    res_plan_foreign = runner.invoke(
        cli_group,
        ["--folder-uid", "META", "plan", str(foreign_yaml), "--provider", "commander", "--json"],
    )
    plan_doc = json.loads(res_plan_foreign.output)
    assert plan_doc["summary"]["create"] == 0
    assert not any(c[:2] == ["get", owned_sf_uid] for c in vault.calls)


def test_r4_bug_r4_01_symbolic_keeper_uid_collision_cli_apply_and_delete_reconcile(
    tmp_path, monkeypatch
):
    import hashlib
    import json
    from pathlib import Path

    from click.testing import CliRunner

    from keeper_manifest.cli import main as cli_group
    from keeper_manifest.core.checkpoint import ApplyRunSession, RunJournal
    from keeper_manifest.core.interfaces import ApplyOutcome
    from keeper_manifest.core.metadata import MANAGER_NAME, MARKER_VERSION, encode_marker
    from keeper_manifest.core.sharing_models import load_sharing_manifest
    from keeper_manifest.core.vault_sharing_plan import build_vault_sharing_plan
    from keeper_manifest.providers._commander.provider_helpers import _durable_context_for_provider
    from keeper_manifest.providers.commander_cli import CommanderCliProvider

    vault, _payload_label, _marker_label = _r3_cli_sharing_vault(monkeypatch)
    vault.ensure_user_folder("F1", "MetadataF1")
    rec_uid = vault.ensure_vault_record(
        "REC_SHARED_01_AAAAAAAA", "rec1", "SharedCredential", folder_uid="F1"
    )

    # 1. `manifest="foreign"` runs real CREATE in `F1`, writing symbolic `keeper_uid`s:
    #    `"keeper-vault-sharing:shared_folders:sf:acl_a"` and `"keeper-vault:records:rec1:alice@example.invalid"`.
    foreign_doc = {
        "schema": "keeper-vault-sharing.v1",
        "folders": [{"uid_ref": "f_new", "path": "MetadataF1/ForeignProjects"}],
        "shared_folders": [{"uid_ref": "sf", "path": "MetadataF1/ForeignEng"}],
        "share_folders": [
            {
                "kind": "grantee",
                "uid_ref": "acl_a",
                "shared_folder_uid_ref": "keeper-vault-sharing:shared_folders:sf",
                "grantee": {"kind": "user", "user_email": "alice@example.invalid"},
                "permissions": {"manage_records": False, "manage_users": False},
            }
        ],
        "share_records": [
            {
                "uid_ref": "rs1",
                "record_uid_ref": "keeper-vault:records:rec1",
                "user_email": "alice@example.invalid",
                "permissions": {"can_edit": False, "can_share": False},
            }
        ],
    }
    foreign_provider = vault.bind_provider(
        CommanderCliProvider(folder_uid="F1", manifest_source=foreign_doc)
    )
    foreign_provider._manifest_name = "foreign"
    foreign_plan = build_vault_sharing_plan(
        load_sharing_manifest(foreign_doc),
        foreign_provider._discover_sharing_rows(),
        manifest_name="foreign",
    )
    foreign_outcomes = foreign_provider.apply_plan(foreign_plan)
    assert len(foreign_outcomes) == 4
    raw_after_foreign = foreign_provider._discover_sharing_sidecars()
    foreign_by_ref = {
        (r.marker or {}).get("uid_ref"): r
        for r in raw_after_foreign
        if (r.marker or {}).get("manifest") == "foreign"
    }
    assert foreign_by_ref["acl_a"].keeper_uid == "keeper-vault-sharing:shared_folders:sf:acl_a"
    assert foreign_by_ref["rs1"].keeper_uid == "keeper-vault:records:rec1:alice@example.invalid"
    foreign_sf_uid = foreign_by_ref["sf"].keeper_uid

    # 2. Active owner (`prod_sharing.yaml` -> `"prod_sharing"`) runs full CLI `apply` CREATE -> UPDATE -> DELETE.
    prod_yaml = tmp_path / "prod_sharing.yaml"
    prod_yaml.write_text(
        "schema: keeper-vault-sharing.v1\n"
        "folders:\n"
        "  - uid_ref: f_new\n"
        "    path: MetadataF1/OwnerProjects\n"
        "shared_folders:\n"
        "  - uid_ref: sf\n"
        "    path: MetadataF1/OwnerEng\n"
        "share_folders:\n"
        "  - kind: grantee\n"
        "    uid_ref: acl_a\n"
        "    shared_folder_uid_ref: keeper-vault-sharing:shared_folders:sf\n"
        "    grantee:\n"
        "      kind: user\n"
        "      user_email: alice@example.invalid\n"
        "    permissions:\n"
        "      manage_records: true\n"
        "      manage_users: false\n"
        "share_records:\n"
        "  - uid_ref: rs_owner\n"
        "    record_uid_ref: keeper-vault:records:rec1\n"
        "    user_email: alice@example.invalid\n"
        "    permissions:\n"
        "      can_edit: true\n"
        "      can_share: false\n"
    )
    runner = CliRunner()
    res_create = _invoke_verified_cli_apply(
        runner, cli_group, tmp_path, ["--folder-uid", "F1"], prod_yaml, ["--yes"]
    )
    assert res_create.exit_code == 0, res_create.output
    journal_path = Path(str(prod_yaml.resolve()) + ".keeper-manifest-journal")
    journal_create = json.loads(journal_path.read_text())
    latest_create = {e["operation_id"]: e["phase"] for e in journal_create["events"]}
    assert set(latest_create.values()) == {"verified"}, journal_create["events"]

    # Foreign sidecars and foreign shared-folder ACL remain untouched.
    sidecars_after_create = foreign_provider._discover_sharing_sidecars()
    owner_by_ref = {
        (r.marker or {}).get("uid_ref"): r
        for r in sidecars_after_create
        if (r.marker or {}).get("manifest") == "prod_sharing"
    }
    owned_sf_uid = owner_by_ref["sf"].keeper_uid
    assert owned_sf_uid != foreign_sf_uid
    assert vault.params.shared_folder_cache[foreign_sf_uid]["users"] == [
        {"username": "alice@example.invalid", "manage_records": False, "manage_users": False}
    ]
    assert vault.params.shared_folder_cache[owned_sf_uid]["users"] == [
        {"username": "alice@example.invalid", "manage_records": True, "manage_users": False}
    ]

    # CLI UPDATE on colliding symbolic `acl_a` and `rs_owner`.
    prod_yaml.write_text(
        "schema: keeper-vault-sharing.v1\n"
        "folders:\n"
        "  - uid_ref: f_new\n"
        "    path: MetadataF1/OwnerProjects\n"
        "shared_folders:\n"
        "  - uid_ref: sf\n"
        "    path: MetadataF1/OwnerEng\n"
        "share_folders:\n"
        "  - kind: grantee\n"
        "    uid_ref: acl_a\n"
        "    shared_folder_uid_ref: keeper-vault-sharing:shared_folders:sf\n"
        "    grantee:\n"
        "      kind: user\n"
        "      user_email: alice@example.invalid\n"
        "    permissions:\n"
        "      manage_records: true\n"
        "      manage_users: true\n"
        "share_records:\n"
        "  - uid_ref: rs_owner\n"
        "    record_uid_ref: keeper-vault:records:rec1\n"
        "    user_email: alice@example.invalid\n"
        "    permissions:\n"
        "      can_edit: true\n"
        "      can_share: true\n"
    )
    res_update = _invoke_verified_cli_apply(
        runner,
        cli_group,
        tmp_path,
        ["--folder-uid", "F1"],
        prod_yaml,
        ["--yes"],
        expect_plan_ok=False,
    )
    assert res_update.exit_code == 0, res_update.output
    assert vault.params.shared_folder_cache[owned_sf_uid]["users"] == [
        {"username": "alice@example.invalid", "manage_records": True, "manage_users": True}
    ]
    assert vault.records_by_folder["F1"][rec_uid]["user_permissions"] == [
        {"username": "alice@example.invalid", "editable": True, "shareable": True}
    ]
    assert vault.params.shared_folder_cache[foreign_sf_uid]["users"] == [
        {"username": "alice@example.invalid", "manage_records": False, "manage_users": False}
    ]

    # CLI DELETE (`--allow-delete`) of owner's `acl_a` while foreign `acl_a` remains in `F1`.
    prod_yaml.write_text(
        "schema: keeper-vault-sharing.v1\n"
        "folders:\n"
        "  - uid_ref: f_new\n"
        "    path: MetadataF1/OwnerProjects\n"
        "shared_folders:\n"
        "  - uid_ref: sf\n"
        "    path: MetadataF1/OwnerEng\n"
        "share_folders: []\n"
        "share_records:\n"
        "  - uid_ref: rs_owner\n"
        "    record_uid_ref: keeper-vault:records:rec1\n"
        "    user_email: alice@example.invalid\n"
        "    permissions:\n"
        "      can_edit: true\n"
        "      can_share: true\n"
    )
    res_delete = _invoke_verified_cli_apply(
        runner,
        cli_group,
        tmp_path,
        ["--folder-uid", "F1"],
        prod_yaml,
        ["--allow-delete", "--allow-empty-delete", "--yes"],
        expect_plan_ok=False,
    )
    assert res_delete.exit_code == 0, res_delete.output
    assert vault.params.shared_folder_cache[owned_sf_uid]["users"] == []
    assert vault.params.shared_folder_cache[foreign_sf_uid]["users"] == [
        {"username": "alice@example.invalid", "manage_records": False, "manage_users": False}
    ]
    remaining_foreign_acl = [
        r
        for r in foreign_provider._discover_sharing_sidecars()
        if r.resource_type == "sharing_share_folder"
        and (r.marker or {}).get("manifest") == "foreign"
    ]
    assert len(remaining_foreign_acl) == 1

    # 3. Fresh-provider (`_journal_prior is None`) `RunJournal.reconcile` on interrupted DELETE
    #    with colliding foreign `keeper-vault-sharing:shared_folders:sf:acl_a` sidecar in `F1`.
    rec_yaml = tmp_path / "vault-sharing.yaml"
    rec_yaml.write_text("schema: keeper-vault-sharing.v1\n")
    rec_digest = hashlib.sha256(rec_yaml.read_bytes()).hexdigest()
    del_change = Change(
        ChangeKind.DELETE,
        "acl_a",
        "sharing_share_folder",
        "keeper-vault-sharing:shared_folders:sf:grantee:alice@example.invalid",
        keeper_uid="keeper-vault-sharing:shared_folders:sf:acl_a",
        before={
            "kind": "grantee",
            "uid_ref": "acl_a",
            "shared_folder_uid_ref": "keeper-vault-sharing:shared_folders:sf",
            "shared_folder_uid": owned_sf_uid,
            "grantee": {"kind": "user", "user_email": "alice@example.invalid"},
            "manage_records": True,
            "manage_users": True,
        },
        manifest_name="vault-sharing",
    )
    crash_prov = vault.bind_provider(CommanderCliProvider(folder_uid="F1"))
    crash_ctx = _durable_context_for_provider(crash_prov)
    crash_rt = crash_prov._context_identity_for_params(vault.params)
    crash_journal = RunJournal.open(rec_yaml, rec_digest)
    crash_session = ApplyRunSession(
        crash_journal,
        None,
        rec_yaml,
        rec_digest,
        crash_ctx,
        "keeper-vault-sharing:share_folders",
        runtime_context=crash_rt,
    )
    op_id = crash_session.begin(del_change)
    crash_journal.record_returned(op_id, keeper_uid="keeper-vault-sharing:shared_folders:sf:acl_a")
    crash_journal.record_uncertain(op_id, reason="post-delete crash")

    fresh_prov = vault.bind_provider(CommanderCliProvider(folder_uid="F1"))
    fresh_rt = fresh_prov._context_identity_for_params(vault.params)
    reopened = RunJournal.open(rec_yaml, rec_digest)
    fresh_prov._apply_run_session = ApplyRunSession(
        reopened,
        None,
        rec_yaml,
        rec_digest,
        _durable_context_for_provider(fresh_prov),
        "keeper-vault-sharing:share_folders",
        runtime_context=fresh_rt,
    )
    reconciled = reopened.reconcile(
        op_id,
        lambda _ev: fresh_prov._sharing_handler()._observe_journal_row(
            del_change,
            ApplyOutcome(
                "acl_a",
                "keeper-vault-sharing:shared_folders:sf:acl_a",
                "delete",
            ),
        ),
        current_context=fresh_rt,
    )
    assert reconciled.verification_state == "verified"
    assert reopened.unresolved == []

    # 4. P3A-SEC-04 fail-closed invariants:
    # 4a. Mid-run tampering of admitted `prior_sidecar_uid` marker to `"foreign"` MUST fail closed.
    tamper_prov = vault.bind_provider(CommanderCliProvider(folder_uid="F1"))
    tamper_prov._apply_run_session = fresh_prov._apply_run_session
    rs_upd_change = Change(
        ChangeKind.UPDATE,
        "rs_owner",
        "sharing_record_share",
        "keeper-vault:records:rec1:alice@example.invalid",
        keeper_uid="keeper-vault:records:rec1:alice@example.invalid",
        after={
            "uid_ref": "rs_owner",
            "record_uid_ref": "keeper-vault:records:rec1",
            "user_email": "alice@example.invalid",
            "can_edit": True,
            "can_share": True,
        },
        manifest_name="prod_sharing",
    )
    tamper_handler = tamper_prov._sharing_handler()
    tamper_handler._journal_preobserve(rs_upd_change)
    assert tamper_handler._journal_prior is not None
    rs_sidecar_uid = str(tamper_handler._journal_prior.payload["_sidecar_uid"])
    tamper_prov._write_marker(
        rs_sidecar_uid,
        encode_marker(
            uid_ref="rs_owner",
            manifest="foreign",
            resource_type="sharing_record_share",
            parent_uid_ref="keeper-vault:records:rec1",
        ),
    )
    obs_tampered = tamper_handler._observe_journal_row(
        rs_upd_change,
        ApplyOutcome(
            "rs_owner",
            "keeper-vault:records:rec1:alice@example.invalid",
            "update",
        ),
    )
    assert not obs_tampered.ownership_matches
    tamper_prov._write_marker(
        rs_sidecar_uid,
        encode_marker(
            uid_ref="rs_owner",
            manifest="vault-sharing",
            resource_type="sharing_record_share",
            parent_uid_ref="keeper-vault:records:rec1",
        ),
    )

    # 4b. Foreign sidecar targeting the SAME physical `owned_sf_uid`, duplicate owned sidecar,
    #     non-declarative manager, bad version, and blank manifest MUST all fail closed on DELETE reconcile.
    for label, bad_payload, bad_marker in (
        (
            "same-physical-sf",
            {
                "kind": "grantee",
                "uid_ref": "acl_a",
                "shared_folder_uid_ref": "keeper-vault-sharing:shared_folders:sf",
                "shared_folder_uid": owned_sf_uid,
                "grantee": {"kind": "user", "user_email": "alice@example.invalid"},
                "keeper_uid": "keeper-vault-sharing:shared_folders:sf:acl_a",
            },
            encode_marker(
                uid_ref="acl_a",
                manifest="foreign_same_sf",
                resource_type="sharing_share_folder",
                parent_uid_ref="keeper-vault-sharing:shared_folders:sf",
            ),
        ),
        (
            "dup-owned",
            {
                "kind": "grantee",
                "uid_ref": "other_ref",
                "shared_folder_uid_ref": "keeper-vault-sharing:shared_folders:sf",
                "shared_folder_uid": foreign_sf_uid,
                "grantee": {"kind": "user", "user_email": "alice@example.invalid"},
                "keeper_uid": "keeper-vault-sharing:shared_folders:sf:acl_a",
            },
            encode_marker(
                uid_ref="other_ref",
                manifest="vault-sharing",
                resource_type="sharing_share_folder",
                parent_uid_ref="keeper-vault-sharing:shared_folders:sf",
            ),
        ),
        (
            "bad-manager",
            {
                "kind": "grantee",
                "uid_ref": "acl_a",
                "shared_folder_uid_ref": "keeper-vault-sharing:shared_folders:sf",
                "shared_folder_uid": foreign_sf_uid,
                "grantee": {"kind": "user", "user_email": "alice@example.invalid"},
                "keeper_uid": "keeper-vault-sharing:shared_folders:sf:acl_a",
            },
            {
                "manager": "manual-tool",
                "version": MARKER_VERSION,
                "uid_ref": "acl_a",
                "manifest": "foreign",
                "resource_type": "sharing_share_folder",
            },
        ),
        (
            "bad-version",
            {
                "kind": "grantee",
                "uid_ref": "acl_a",
                "shared_folder_uid_ref": "keeper-vault-sharing:shared_folders:sf",
                "shared_folder_uid": foreign_sf_uid,
                "grantee": {"kind": "user", "user_email": "alice@example.invalid"},
                "keeper_uid": "keeper-vault-sharing:shared_folders:sf:acl_a",
            },
            {
                "manager": MANAGER_NAME,
                "version": "999",
                "uid_ref": "acl_a",
                "manifest": "foreign",
                "resource_type": "sharing_share_folder",
            },
        ),
        (
            "blank-manifest",
            {
                "kind": "grantee",
                "uid_ref": "acl_a",
                "shared_folder_uid_ref": "keeper-vault-sharing:shared_folders:sf",
                "shared_folder_uid": foreign_sf_uid,
                "grantee": {"kind": "user", "user_email": "alice@example.invalid"},
                "keeper_uid": "keeper-vault-sharing:shared_folders:sf:acl_a",
            },
            {
                "manager": MANAGER_NAME,
                "version": MARKER_VERSION,
                "uid_ref": "acl_a",
                "manifest": "   ",
                "resource_type": "sharing_share_folder",
            },
        ),
        (
            "parent-sf-mismatch",
            {
                "kind": "grantee",
                "uid_ref": "acl_a",
                "shared_folder_uid_ref": "keeper-vault-sharing:shared_folders:sf",
                "shared_folder_uid": "SPOOFED_SF_UID",
                "grantee": {"kind": "user", "user_email": "alice@example.invalid"},
                "keeper_uid": "keeper-vault-sharing:shared_folders:sf:acl_a",
            },
            encode_marker(
                uid_ref="acl_a",
                manifest="foreign",
                resource_type="sharing_share_folder",
                parent_uid_ref="keeper-vault-sharing:shared_folders:sf",
            ),
        ),
    ):
        bad_uid = fresh_prov._sharing_upsert_sidecar(
            payload=bad_payload,
            marker=bad_marker,
            title=f"bad-{label}",
        )
        fresh_prov._sharing_sidecars_cache = None
        obs_bad = fresh_prov._sharing_handler()._observe_journal_row(
            del_change,
            ApplyOutcome(
                "acl_a",
                "keeper-vault-sharing:shared_folders:sf:acl_a",
                "delete",
            ),
        )
        assert not obs_bad.ownership_matches, label
        fresh_prov._run_cmd(["rm", "--force", bad_uid])
        fresh_prov._sharing_sidecars_cache = None

    # 4c. Physical-UID (`sharing_shared_folder`) duplicate `keeper_uid` across manifests stays fail-closed.
    phys_dup_uid = fresh_prov._sharing_upsert_sidecar(
        payload={
            "uid_ref": "sf_dup",
            "path": "OwnerEng",
            "keeper_uid": owned_sf_uid,
            "default_manage_records": True,
            "default_manage_users": True,
            "default_can_edit": True,
            "default_can_share": True,
        },
        marker=encode_marker(
            uid_ref="sf_dup",
            manifest="foreign_phys",
            resource_type="sharing_shared_folder",
        ),
        title="PhysDup",
    )
    fresh_prov._sharing_sidecars_cache = None
    obs_phys_dup = fresh_prov._sharing_handler()._observe_journal_row(
        Change(
            ChangeKind.UPDATE,
            "sf",
            "sharing_shared_folder",
            "OwnerEng",
            keeper_uid=owned_sf_uid,
            after={"path": "OwnerEng"},
            manifest_name="vault-sharing",
        ),
        ApplyOutcome("sf", owned_sf_uid, "update"),
    )
    assert not obs_phys_dup.ownership_matches
    fresh_prov._run_cmd(["rm", "--force", phys_dup_uid])


def test_r4_bug_r4_02_wired_handler_tree_acl_index_invalidated_on_grant_and_revoke(
    monkeypatch,
):
    import json

    import keeper_manifest.providers._commander_handlers.sharing as sh_mod
    from keeper_manifest.core.metadata import encode_marker
    from keeper_manifest.providers.commander_cli import CommanderCliProvider

    monkeypatch.setattr(sh_mod, "supports_tree_format_json_shares", lambda: True)
    vault, _pl, _ml = _r3_cli_sharing_vault(monkeypatch)
    vault.ensure_user_folder("F1", "Metadata")
    sf_uid = vault.ensure_shared_folder("SF_TREE_01", "Engineering")
    doc = {"schema": "keeper-vault-sharing.v1"}
    provider = vault.bind_provider(CommanderCliProvider(folder_uid="F1", manifest_source=doc))
    base_run = provider._run_cmd

    def _run_with_tree(argv):
        if argv and argv[0] == "tree":
            vault.calls.append(list(argv))
            live_sf = vault.params.shared_folder_cache[sf_uid]
            tree_users = [
                {
                    "username": u["username"],
                    "permissions": (["MR"] if u.get("manage_records") else [])
                    + (["MU"] if u.get("manage_users") else []),
                }
                for u in live_sf.get("users", [])
            ]
            return json.dumps(
                {
                    "tree": {
                        "kind": "root",
                        "children": [
                            {
                                "kind": "shared_folder",
                                "uid": sf_uid,
                                "share_permissions": {"users": tree_users, "teams": []},
                            }
                        ],
                    }
                }
            )
        return base_run(argv)

    provider._run_cmd = _run_with_tree
    provider._sharing_upsert_sidecar(
        payload={"uid_ref": "sf", "path": "Engineering", "keeper_uid": sf_uid},
        marker=encode_marker(
            uid_ref="sf", manifest="vault-sharing", resource_type="sharing_shared_folder"
        ),
        title="Engineering",
    )
    provider._sharing_sidecars_cache = None

    wired = provider._sharing_handler()
    initial_acl = wired._discover_shared_folder_acl(shared_folder_uid=sf_uid)
    assert initial_acl["users"] == []
    assert wired._tree_acl_index is not None and sf_uid in wired._tree_acl_index
    assert wired._tree_acl_index_attempted is True

    # Grant via wired SharingHandler.apply_sharing_plan (routes through provider._share_folder_to_grantee)
    wired.apply_sharing_plan(
        Plan(
            "vault-sharing",
            [
                Change(
                    ChangeKind.CREATE,
                    "acl_1",
                    "sharing_share_folder",
                    "Grant",
                    after={
                        "kind": "grantee",
                        "uid_ref": "acl_1",
                        "shared_folder_uid_ref": "keeper-vault-sharing:shared_folders:sf",
                        "grantee": {"kind": "user", "user_email": "alice@example.invalid"},
                        "manage_records": True,
                        "manage_users": False,
                    },
                    manifest_name="vault-sharing",
                )
            ],
            ["acl_1"],
        )
    )
    assert wired._tree_acl_index is None
    assert wired._tree_acl_index_attempted is False
    assert not hasattr(provider, "_sharing_tree_acl_index")
    assert not hasattr(provider, "_sharing_tree_acl_index_attempted")

    # Subsequent ACL discovery on wired AND provider re-probes fresh tree JSON (not stale `users=[]`)
    after_grant_acl = wired._discover_shared_folder_acl(shared_folder_uid=sf_uid)
    assert len(after_grant_acl["users"]) == 1
    assert after_grant_acl["users"][0]["username"] == "alice@example.invalid"
    assert after_grant_acl["users"][0]["manage_records"] is True
    assert wired._tree_acl_index is not None
    assert wired._tree_acl_index_attempted is True

    # Revoke via wired SharingHandler.apply_sharing_plan (routes through provider._revoke_folder_grantee)
    provider._sharing_sidecars_cache = None
    wired.apply_sharing_plan(
        Plan(
            "vault-sharing",
            [
                Change(
                    ChangeKind.DELETE,
                    "acl_1",
                    "sharing_share_folder",
                    "Grant",
                    keeper_uid="keeper-vault-sharing:shared_folders:sf:acl_1",
                    before={
                        "kind": "grantee",
                        "uid_ref": "acl_1",
                        "shared_folder_uid_ref": "keeper-vault-sharing:shared_folders:sf",
                        "shared_folder_uid": sf_uid,
                        "grantee": {"kind": "user", "user_email": "alice@example.invalid"},
                        "manage_records": True,
                        "manage_users": False,
                    },
                    manifest_name="vault-sharing",
                )
            ],
            [],
        )
    )
    assert wired._tree_acl_index is None
    assert wired._tree_acl_index_attempted is False
    assert not hasattr(provider, "_sharing_tree_acl_index")
    assert not hasattr(provider, "_sharing_tree_acl_index_attempted")
    after_revoke_acl = provider._discover_shared_folder_acl(shared_folder_uid=sf_uid)
    assert after_revoke_acl["users"] == []


def test_r5_bug_r5_01_fresh_reconcile_record_share_uid_ref_fallback_and_missing_uid(
    tmp_path, monkeypatch
):
    import hashlib

    from keeper_manifest.core.checkpoint import ApplyRunSession, RunJournal
    from keeper_manifest.core.interfaces import ApplyOutcome
    from keeper_manifest.core.metadata import encode_marker
    from keeper_manifest.providers._commander.provider_helpers import _durable_context_for_provider
    from keeper_manifest.providers.commander_cli import CommanderCliProvider

    vault, _pl, _ml = _r3_cli_sharing_vault(monkeypatch)
    vault.ensure_user_folder("F1", "MetadataF1")
    rec_uid = vault.ensure_vault_record(
        "UkVDX1NIQVJFMDFfQUJDRA", "rec1", "SharedCredential", folder_uid="F1"
    )
    vault.records_by_folder["F1"][rec_uid]["user_permissions"] = [
        {"username": "alice@example.invalid", "editable": True, "shareable": False}
    ]

    seed_prov = vault.bind_provider(CommanderCliProvider(folder_uid="F1"))

    # Case A: Owned `sharing_record_share` sidecar has valid `record_uid_ref` and NO cached `record_uid`.
    # Fresh provider (`_journal_record_uid is None`) must resolve `record_uid_ref` -> `rec_uid`,
    # verify native ACL (`desired_state_matches is True` / `"verified"`), with 0 `get None` calls.
    sidecar_a_uid = seed_prov._sharing_upsert_sidecar(
        payload={
            "uid_ref": "rs1",
            "record_uid_ref": "keeper-vault:records:rec1",
            "user_email": "alice@example.invalid",
            "can_edit": True,
            "can_share": False,
            "keeper_uid": "keeper-vault:records:rec1:alice@example.invalid",
        },
        marker=encode_marker(
            uid_ref="rs1",
            manifest="vault-sharing",
            resource_type="sharing_record_share",
            parent_uid_ref="keeper-vault:records:rec1",
        ),
        title="rs1",
    )
    upd_change_a = Change(
        ChangeKind.UPDATE,
        "rs1",
        "sharing_record_share",
        "keeper-vault:records:rec1:alice@example.invalid",
        keeper_uid="keeper-vault:records:rec1:alice@example.invalid",
        after={
            "uid_ref": "rs1",
            "record_uid_ref": "keeper-vault:records:rec1",
            "user_email": "alice@example.invalid",
            "can_edit": True,
            "can_share": False,
        },
        manifest_name="vault-sharing",
    )

    yaml_a = tmp_path / "case_a_sharing.yaml"
    yaml_a.write_text("schema: keeper-vault-sharing.v1\n")
    digest_a = hashlib.sha256(yaml_a.read_bytes()).hexdigest()
    crash_prov_a = vault.bind_provider(CommanderCliProvider(folder_uid="F1"))
    crash_rt_a = crash_prov_a._context_identity_for_params(vault.params)
    crash_journal_a = RunJournal.open(yaml_a, digest_a)
    crash_session_a = ApplyRunSession(
        crash_journal_a,
        None,
        yaml_a,
        digest_a,
        _durable_context_for_provider(crash_prov_a),
        "keeper-vault-sharing:share_records",
        runtime_context=crash_rt_a,
    )
    op_a = crash_session_a.begin(upd_change_a)
    crash_journal_a.record_returned(
        op_a, keeper_uid="keeper-vault:records:rec1:alice@example.invalid"
    )
    crash_journal_a.record_uncertain(op_a, reason="post-share crash")

    vault.calls.clear()
    fresh_obs_prov = vault.bind_provider(CommanderCliProvider(folder_uid="F1"))
    assert fresh_obs_prov._sharing_handler()._journal_record_uid is None
    assert not hasattr(fresh_obs_prov, "_sharing_journal_record_uid")
    reopened_a = RunJournal.open(yaml_a, digest_a)
    fresh_rt_a = fresh_obs_prov._context_identity_for_params(vault.params)
    fresh_obs_prov._apply_run_session = ApplyRunSession(
        reopened_a,
        None,
        yaml_a,
        digest_a,
        _durable_context_for_provider(fresh_obs_prov),
        "keeper-vault-sharing:share_records",
        runtime_context=fresh_rt_a,
    )
    obs_a = fresh_obs_prov._sharing_handler()._observe_journal_row(
        upd_change_a,
        ApplyOutcome("rs1", "keeper-vault:records:rec1:alice@example.invalid", "update"),
    )
    assert obs_a.ownership_matches is True
    assert obs_a.desired_state_matches is True

    fresh_reconcile_prov = vault.bind_provider(CommanderCliProvider(folder_uid="F1"))
    assert fresh_reconcile_prov._sharing_handler()._journal_record_uid is None
    fresh_reconcile_prov._apply_run_session = fresh_obs_prov._apply_run_session
    reconciled_a = reopened_a.reconcile(
        op_a,
        lambda _ev: fresh_reconcile_prov._sharing_handler()._observe_journal_row(
            upd_change_a,
            ApplyOutcome("rs1", "keeper-vault:records:rec1:alice@example.invalid", "update"),
        ),
        current_context=fresh_rt_a,
    )
    assert reconciled_a.verification_state == "verified"
    assert reopened_a.unresolved == []
    assert not any(c[:2] == ["get", "None"] for c in vault.calls)
    assert ["get", "None", "--format", "json"] not in vault.calls
    assert ["get", rec_uid, "--format", "json"] in vault.calls
    seed_prov._run_cmd(["rm", "--force", sidecar_a_uid])
    seed_prov._sharing_sidecars_cache = None

    # Case B: Owned `sharing_record_share` sidecar lacks `record_uid` AND lacks `record_uid_ref`
    # (or has blank `""` `record_uid_ref`). Fresh provider must return `desired_state_matches is False`
    # -> `"uncertain"` fail-closed with 0 `["get", "None", "--format", "json"]` calls.
    for idx, (label, extra_payload) in enumerate(
        (("missing-ref", {}), ("blank-ref", {"record_uid_ref": ""}))
    ):
        sidecar_b_uid = seed_prov._sharing_upsert_sidecar(
            payload={
                "uid_ref": "rs_b",
                "user_email": "alice@example.invalid",
                "can_edit": True,
                "can_share": False,
                "keeper_uid": "keeper-vault:records:rec1:alice@example.invalid",
                **extra_payload,
            },
            marker=encode_marker(
                uid_ref="rs_b",
                manifest="vault-sharing",
                resource_type="sharing_record_share",
                parent_uid_ref="keeper-vault:records:rec1",
            ),
            title=f"rs_b_{label}",
        )
        upd_change_b = Change(
            ChangeKind.UPDATE,
            "rs_b",
            "sharing_record_share",
            "keeper-vault:records:rec1:alice@example.invalid",
            keeper_uid="keeper-vault:records:rec1:alice@example.invalid",
            after={
                "uid_ref": "rs_b",
                "user_email": "alice@example.invalid",
                "can_edit": True,
                "can_share": False,
                **extra_payload,
            },
            manifest_name="vault-sharing",
        )
        yaml_b = tmp_path / f"case_b_{idx}.yaml"
        yaml_b.write_text("schema: keeper-vault-sharing.v1\n")
        digest_b = hashlib.sha256(yaml_b.read_bytes()).hexdigest()
        crash_prov_b = vault.bind_provider(CommanderCliProvider(folder_uid="F1"))
        crash_rt_b = crash_prov_b._context_identity_for_params(vault.params)
        crash_journal_b = RunJournal.open(yaml_b, digest_b)
        crash_session_b = ApplyRunSession(
            crash_journal_b,
            None,
            yaml_b,
            digest_b,
            _durable_context_for_provider(crash_prov_b),
            "keeper-vault-sharing:share_records",
            runtime_context=crash_rt_b,
        )
        op_b = crash_session_b.begin(upd_change_b)
        crash_journal_b.record_returned(
            op_b, keeper_uid="keeper-vault:records:rec1:alice@example.invalid"
        )
        crash_journal_b.record_uncertain(op_b, reason="post-share crash")

        vault.calls.clear()
        fresh_prov_b = vault.bind_provider(CommanderCliProvider(folder_uid="F1"))
        assert fresh_prov_b._sharing_handler()._journal_record_uid is None
        reopened_b = RunJournal.open(yaml_b, digest_b)
        fresh_rt_b = fresh_prov_b._context_identity_for_params(vault.params)
        fresh_prov_b._apply_run_session = ApplyRunSession(
            reopened_b,
            None,
            yaml_b,
            digest_b,
            _durable_context_for_provider(fresh_prov_b),
            "keeper-vault-sharing:share_records",
            runtime_context=fresh_rt_b,
        )
        obs_b = fresh_prov_b._sharing_handler()._observe_journal_row(
            upd_change_b,
            ApplyOutcome("rs_b", "keeper-vault:records:rec1:alice@example.invalid", "update"),
        )
        assert obs_b.ownership_matches is True, label
        assert obs_b.desired_state_matches is False, label

        fresh_reconcile_b = vault.bind_provider(CommanderCliProvider(folder_uid="F1"))
        assert fresh_reconcile_b._sharing_handler()._journal_record_uid is None
        fresh_reconcile_b._apply_run_session = fresh_prov_b._apply_run_session
        with pytest.raises(CapabilityError, match="manual reconciliation"):
            reopened_b.reconcile(
                op_b,
                lambda _ev, _c=upd_change_b, _p=fresh_reconcile_b: (
                    _p._sharing_handler()._observe_journal_row(
                        _c,
                        ApplyOutcome(
                            "rs_b", "keeper-vault:records:rec1:alice@example.invalid", "update"
                        ),
                    )
                ),
                current_context=fresh_rt_b,
            )
        assert len(reopened_b.unresolved) == 1 and reopened_b.unresolved[0]["phase"] == "uncertain"
        assert not any(c[:2] == ["get", "None"] for c in vault.calls), label
        assert ["get", "None", "--format", "json"] not in vault.calls, label
        assert not any(c[:2] == ["get", ""] for c in vault.calls), label
        seed_prov._run_cmd(["rm", "--force", sidecar_b_uid])
        seed_prov._sharing_sidecars_cache = None
