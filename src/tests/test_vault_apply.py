"""Tests for vault apply methods."""

from __future__ import annotations

import sys

import pytest

from keeper_manifest.core import CapabilityError, Change, ChangeKind, Plan
from keeper_manifest.providers._commander_mixins import vault as vault_mixin
from keeper_manifest.providers.commander_cli import CommanderCliProvider


def _plan(*changes: Change) -> Plan:
    return Plan("vault-apply", list(changes), [c.uid_ref or "" for c in changes])


def _change(
    kind: ChangeKind = ChangeKind.CREATE,
    *,
    uid_ref: str = "login.1",
    resource_type: str = "login",
    after: dict[str, object] | None = None,
    reason: str | None = None,
) -> Change:
    return Change(
        kind=kind,
        uid_ref=uid_ref,
        resource_type=resource_type,
        title=uid_ref,
        after=after if after is not None else {"type": "login", "title": "Login One"},
        reason=reason,
    )


def _provider(monkeypatch: pytest.MonkeyPatch) -> CommanderCliProvider:
    monkeypatch.setattr(vault_mixin, "_ensure_keepercommander_version_for_apply", lambda: None)
    monkeypatch.setattr(vault_mixin, "_detect_unsupported_capabilities", lambda *_a, **_k: [])
    provider = CommanderCliProvider.__new__(CommanderCliProvider)
    setattr(provider, "_manifest_source", {})
    setattr(provider, "_folder_uid", "folder-uid")
    return provider


def test_apply_vault_dry_run_returns_dry_run_outcomes(monkeypatch: pytest.MonkeyPatch) -> None:
    outcomes = _provider(monkeypatch)._apply_vault_plan(_plan(_change()), dry_run=True)

    assert outcomes
    assert all(outcome.details.get("dry_run") is True for outcome in outcomes)


def test_apply_vault_empty_plan_returns_empty_list(monkeypatch: pytest.MonkeyPatch) -> None:
    assert _provider(monkeypatch)._apply_vault_plan(_plan()) == []


def test_apply_vault_import_error_raises_capability_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider = _provider(monkeypatch)
    monkeypatch.setitem(sys.modules, "keepercommander.commands.recordv3", None)

    with pytest.raises(CapabilityError):
        provider._apply_vault_plan(_plan(_change()))


def test_apply_vault_conflict_is_detected(monkeypatch: pytest.MonkeyPatch) -> None:
    outcomes = _provider(monkeypatch)._apply_vault_plan(
        _plan(_change(ChangeKind.CONFLICT, reason="blocked"))
    )

    assert outcomes[0].action == "conflict"
    assert outcomes[0].details == {"reason": "blocked"}


def test_apply_vault_noop_when_live_matches_desired(monkeypatch: pytest.MonkeyPatch) -> None:
    outcomes = _provider(monkeypatch)._apply_vault_plan(_plan(_change(ChangeKind.NOOP)))

    assert outcomes[0].action == "noop"


def test_p3a_vault_row_and_marker_intent_order(tmp_path, monkeypatch):
    from tests.test_checkpoint import _p3a_assert_intent, _p3a_bind_session_if_available

    provider = _provider(monkeypatch)
    source = tmp_path / "vault.yaml"
    source.write_text("schema: keeper-vault.v1\nrecords: []\n")
    _p3a_bind_session_if_available(provider, source, "keeper-vault:records")
    calls = []

    def create(after):
        _p3a_assert_intent(source, "login.1")
        calls.append("record")
        return "REC1"

    def marker(uid, value):
        _p3a_assert_intent(source, "login.1")
        assert uid == "REC1"
        calls.append("marker")
        raise KeyboardInterrupt("synthetic marker response loss")

    monkeypatch.setattr(provider, "_vault_add_login_record", create)
    monkeypatch.setattr(provider, "_write_marker", marker)
    with pytest.raises(KeyboardInterrupt):
        provider._apply_vault_plan(_plan(_change()))
    assert calls == ["record", "marker"]


def test_p3a_vault_uncertain_create_ambiguous_observation_refuses(tmp_path, monkeypatch):
    from tests.test_checkpoint import _p3a_assert_intent, _p3a_bind_session_if_available

    provider = _provider(monkeypatch)
    source = tmp_path / "vault.yaml"
    source.write_text("schema: keeper-vault.v1\nrecords: []\n")
    _p3a_bind_session_if_available(provider, source, "keeper-vault:records")
    records = []

    def lost(after):
        records.append({"uid": "REC1", "title": after["title"]})
        raise KeyboardInterrupt("synthetic create response lost")

    monkeypatch.setattr(provider, "_vault_add_login_record", lost)
    with pytest.raises(KeyboardInterrupt):
        provider._apply_vault_plan(_plan(_change()))
    _p3a_assert_intent(source, "login.1")
    _p3a_bind_session_if_available(provider, source, "keeper-vault:records")
    # Title-only absence/ambiguity is not authoritative ownership evidence.
    monkeypatch.setattr(provider, "_discover_marker_records", lambda: [])
    try:
        provider._apply_vault_plan(_plan(_change()))
    except (CapabilityError, KeyboardInterrupt):
        pass
    assert len(records) == 1, "KM16 uncertain create was blindly replayed"


def test_p3a_vault_legacy_checkpoint_needs_fresh_observation(tmp_path, monkeypatch):
    from keeper_manifest.core.checkpoint import ApplyCheckpoint
    from tests.test_checkpoint import _p3a_bind_session_if_available

    provider = _provider(monkeypatch)
    source = tmp_path / "vault.yaml"
    source.write_text("schema: keeper-vault.v1\nrecords: []\n")
    legacy = ApplyCheckpoint.load_or_create(str(source), "legacy")
    legacy.mark_applied("login.1", "create")
    session = _p3a_bind_session_if_available(provider, source, "keeper-vault:records")
    reads, writes = [], []
    monkeypatch.setattr(provider, "_discover_marker_records", lambda: reads.append(True) or [])
    monkeypatch.setattr(
        provider, "_vault_add_login_record", lambda after: writes.append(True) or "REC1"
    )
    monkeypatch.setattr(provider, "_write_marker", lambda *a: None)
    try:
        results = provider._apply_vault_plan(
            _plan(_change()), checkpoint=session.checkpoint if session else legacy
        )
    except CapabilityError:
        results = []
    assert reads or writes, "KM16 v1 membership skipped work without a fresh scoped observation"
    assert not any(r.details.get("checkpoint_skipped") for r in results)


def _p3a_r3_vault(**overrides):
    import inspect

    from keeper_manifest.providers._commander_handlers.vault import VaultHandler
    from tests.test_checkpoint import _p3a_r3_unavailable as unavailable

    kwargs = {key: unavailable for key in inspect.signature(VaultHandler).parameters}
    kwargs.update(
        get_folder_uid=lambda: "FOLDER",
        get_manifest_source=lambda: {},
        detect_unsupported_capabilities=lambda *a, **k: [],
        rotation_apply_is_enabled=lambda: False,
        is_service_mode=lambda: False,
        ensure_keepercommander_version_for_apply=lambda: None,
        utc_timestamp=lambda: "2026-11-17T00:00:00Z",
        vault_guard_shared_folder_membership_removals=lambda plan: None,
    )
    kwargs.update(overrides)
    return VaultHandler(**kwargs)


def _p3a_r3_vault_delete_case(tmp_path, journalled, monkeypatch):
    from types import SimpleNamespace

    from keeper_manifest.core.interfaces import LiveRecord
    from keeper_manifest.providers._commander_handlers import _vault_records
    from tests.test_checkpoint import _p3a_r3_attempt, _p3a_r3_bind, _p3a_r3_marker

    effects = []
    rows = [
        LiveRecord(
            "REC1", "Record", "login", "FOLDER", {"title": "Record"}, _p3a_r3_marker("row", "login")
        )
    ]

    def run(argv):
        assert argv[0] == "rm"
        effects.append(argv)
        rows.clear()
        return ""

    from keeper_manifest.providers import _commander_facade

    params = SimpleNamespace(
        record_cache={"REC1": {"revision": 1}},
        record_owner_cache={"REC1": SimpleNamespace(owner=True)},
        subfolder_record_cache={"FOLDER": {"REC1"}},
    )
    monkeypatch.setattr(
        _vault_records, "keeper_api_module", lambda: SimpleNamespace(sync_down=lambda p: None)
    )
    monkeypatch.setattr(
        _commander_facade,
        "keeper_api_module",
        lambda: SimpleNamespace(sync_down=lambda p: None),
    )
    monkeypatch.setattr(
        _vault_records,
        "record_remove_command_class",
        lambda: (
            lambda: SimpleNamespace(
                execute=lambda p, **kw: (
                    run(["rm", "--force", kw["record"]]),
                    p.record_cache.pop(kw["record"], None),
                )
            )
        ),
    )
    handler = _p3a_r3_vault(
        discover=lambda: list(rows),
        run_cmd=run,
        get_keeper_params=lambda: params,
        with_keeper_session_refresh=lambda fn: fn(),
    )
    # Corrected calibration seam: the actual observer reads marker records.
    handler.discover_marker_records = lambda: list(rows)
    change = Change(
        ChangeKind.DELETE,
        "row",
        "login",
        "Record",
        keeper_uid="REC1",
        before={"title": "Record"},
        revision=1,
    )
    session = _p3a_r3_bind(handler, tmp_path, "keeper-vault:records") if journalled else None
    result = _p3a_r3_attempt(lambda: handler.apply_vault_plan(Plan("probe", [change], ["row"])))
    return result, effects, rows, session


def test_p3a_r3_journalled_delete_enters_effect_once(tmp_path, monkeypatch, caplog):
    from tests.test_checkpoint import _p3a_r3_phases

    caplog.set_level("INFO", logger="keeper_manifest.providers.commander_cli")
    result, effects, rows, session = _p3a_r3_vault_delete_case(tmp_path, True, monkeypatch)
    assert len(effects) == 1, result
    assert result["returned"] and not rows, result
    assert result["value"][0].verification_state == "verified"
    assert _p3a_r3_phases(session) == ["intent", "returned", "verified"]
    assert len({e["operation_id"] for e in session.journal._data["events"]}) == 1
    assert [
        message for message in caplog.messages if message.startswith("vault mutation preflight")
    ] == ["vault mutation preflight selected uid=REC1 type=login owner=current-account"]


def test_p3a_r3_legacy_vault_delete_once_control(tmp_path, monkeypatch):
    result, effects, rows, _ = _p3a_r3_vault_delete_case(tmp_path, False, monkeypatch)
    assert result["returned"] and len(effects) == 1 and not rows, result
    assert result["value"][0].action == "delete"


def _p3a_ag05_case(tmp_path, case, monkeypatch):
    import copy
    from types import SimpleNamespace

    from keeper_manifest.core import Change, ChangeKind
    from keeper_manifest.core.interfaces import ApplyOutcome
    from keeper_manifest.providers._commander.provider_helpers import _pilot_row
    from keeper_manifest.providers._commander_handlers import _vault_apply
    from tests.test_checkpoint import (
        _p3a_r3_bind,
    )
    from tests.test_checkpoint import (
        _p3a_r3_marker as marker,
    )
    from tests.test_vault_apply import _p3a_r3_vault as vault

    def capture(fn):
        try:
            return {"returned": True, "outcomes": fn()}
        except Exception as exc:
            return {"returned": False, "error": str(exc)}

    from keeper_manifest.core.diff import _compute_diff_fields_for_resource
    from keeper_manifest.core.metadata import MARKER_FIELD_LABEL, serialize_marker
    from keeper_manifest.providers._commander_cli_helpers import _record_from_get

    after = {"type": "login", "title": "Login"}
    item = {"record_uid": "R1", "type": "login", "title": "Login", "fields": [], "custom": []}
    if case == "custom":
        after["custom"] = [{"type": "text", "label": "team", "value": ["ops"]}]
        item["custom"] = copy.deepcopy(after["custom"])
    elif case == "generated":
        after["fields"] = [{"type": "password", "generate": True}]
        item["fields"] = [{"type": "password", "value": ["SYNTHETIC_GENERATED_SECRET"]}]
    elif case == "type-from-listing":
        item.pop("type")
    elif case == "real-title-mismatch":
        item["title"] = "Different"
    item["custom"].append(
        {
            "type": "text",
            "label": MARKER_FIELD_LABEL,
            "value": [serialize_marker(marker("login", "login"))],
        }
    )
    row = _record_from_get(
        item, listing_entry={"uid": "R1", "folder_uid": "FOLDER", "details": "Type: login"}
    )
    assert (
        row is not None
        and row.marker
        and row.marker["uid_ref"] == "login"
        and row.resource_type == "login"
    )
    diff = _compute_diff_fields_for_resource(
        resource_type="login",
        live=row,
        payload=copy.deepcopy(after),
        vault_login_diff=True,
        uid_ref="login",
    )
    params = SimpleNamespace(
        record_cache={"R1": {}}, record_owner_cache={"R1": SimpleNamespace(owner=True)}
    )
    monkeypatch.setattr(
        _vault_apply, "keeper_api_module", lambda: SimpleNamespace(sync_down=lambda p: None)
    )
    h = vault(get_keeper_params=lambda: params)
    h.discover_marker_records = lambda: [row]
    h._journal_manifest_name = "probe"
    s = _p3a_r3_bind(h, tmp_path, "keeper-vault:records")
    change = Change(ChangeKind.CREATE, "login", "login", "Login", after=after)
    out = []

    def boundary():
        with _pilot_row(h, change, out, dry_run=False, observer=h._observe_journal_row):
            out.append(ApplyOutcome("login", "R1", "create", {"marker_written": True}))
        return out

    result = capture(boundary)
    return result, diff, s


@pytest.mark.parametrize(
    "case", ["healthy", "custom", "generated", "type-from-listing", "real-title-mismatch"]
)
def test_p3a_ag05_native_readback_normalization(tmp_path, case, monkeypatch):
    from tests.test_checkpoint import _p3a_r3_phases

    result, diff, session = _p3a_ag05_case(tmp_path, case, monkeypatch)
    if case == "real-title-mismatch":
        assert (
            "title" in diff
            and not result["returned"]
            and _p3a_r3_phases(session)[-1] == "uncertain"
        )
    else:
        assert diff == []
        assert result["returned"], result
        assert _p3a_r3_phases(session) == ["intent", "returned", "verified"]


def test_p3a_ag05_folder_missing_authority_refuses_before_effect(tmp_path):
    from tests.test_checkpoint import _p3a_r3_attempt, _p3a_r3_bind, _p3a_r3_phases

    effects = []
    h = _p3a_r3_vault(
        vault_add_shared_folder=lambda after: effects.append("folder") or "SF1",
        vault_apply_shared_folder_membership_update=lambda *a, **kw: {},
        run_cmd=lambda args: "[]",
    )
    session = _p3a_r3_bind(h, tmp_path, "keeper-vault:shared_folders")
    change = Change(
        ChangeKind.CREATE,
        "sf",
        "shared_folder",
        "Shared",
        after={"title": "Shared", "permissions": {"manage_users": True, "manage_records": True}},
    )
    result = _p3a_r3_attempt(lambda: h.apply_vault_plan(Plan("probe", [change], ["sf"])))
    assert not result["returned"] and not effects, result
    assert _p3a_r3_phases(session) == []


def _p3a_post_native_shared_folder(tmp_path, monkeypatch, action, *, journalled=True, damage=None):
    """Real pinned create/get seams; only server transport and sync are offline."""
    from types import SimpleNamespace

    from keepercommander import api, utils
    from keepercommander.commands import folder as native

    from tests.test_checkpoint import _p3a_assert_intent, _p3a_r3_attempt, _p3a_r3_bind

    root = SimpleNamespace(type="/", uid="", parent_uid=None, name="", subfolders=[])
    parent = SimpleNamespace(
        type="user_folder", uid="FOLDER", parent_uid="", name="Parent", subfolders=[]
    )
    params = SimpleNamespace(
        user="owner@example.test",
        account_uid_bytes=b"A" * 16,
        data_key=b"K" * 32,
        root_folder=root,
        folder_cache={"FOLDER": parent},
        shared_folder_cache={},
        subfolder_record_cache={},
        environment_variables={},
        current_folder="",
        sync_data=False,
    )
    effects = []
    source = tmp_path / "source.yaml"

    def seed():
        parent.subfolders[:] = ["SF1"]
        root.subfolders[:] = ["FOLDER"]
        params.folder_cache["SF1"] = SimpleNamespace(
            type="shared_folder", uid="SF1", parent_uid="FOLDER", name="Shared", subfolders=[]
        )
        params.shared_folder_cache["SF1"] = {
            "shared_folder_uid": "SF1",
            "revision": 1,
            "name_unencrypted": "Shared",
            "owner_account_uid": utils.base64_url_encode(params.account_uid_bytes),
            "default_manage_records": True,
            "default_manage_users": True,
            "default_can_edit": False,
            "default_can_share": False,
            "users": [
                {"username": "old@example.test", "manage_records": False, "manage_users": False}
            ],
            "teams": [],
            "records": [],
        }

    if action is not ChangeKind.CREATE:
        seed()
    if damage == "delete-scope":
        params.folder_cache["SF1"].parent_uid = ""
        root.subfolders[:] = ["FOLDER", "SF1"]
        parent.subfolders[:] = []
    if damage == "unowned":
        params.shared_folder_cache["SF1"]["owner_account_uid"] = "FOREIGN"
    if damage == "parent":
        params.folder_cache["SF1"].parent_uid = "OTHER"
    if damage == "nonempty":
        params.shared_folder_cache["SF1"]["records"] = [{"record_uid": "REC1"}]

    def synced(p):
        assert p is params
        if damage == "pre-unavailable" or (damage == "post-unavailable" and effects):
            raise CapabilityError(reason="synthetic native read loss")
        if effects and "SF1" in p.shared_folder_cache:
            if damage == "post-default":
                p.shared_folder_cache["SF1"]["default_manage_users"] = False
            if damage == "post-member":
                p.shared_folder_cache["SF1"]["users"] = []
            if damage == "post-parent":
                p.folder_cache["SF1"].parent_uid = "OTHER"

    def effect(name):
        if journalled:
            _p3a_assert_intent(source, "sf")
        effects.append(name)

    def communicate(p, request):
        assert p is params and request["command"] == "folder_add"
        assert request["folder_uid"] == "SF1" and request["folder_type"] == "shared_folder"
        assert request["parent_uid"] == "FOLDER"
        assert request["manage_users"] is True and request["manage_records"] is True
        effect("native-create")
        seed()
        params.shared_folder_cache["SF1"]["users"] = []
        return {"result": "success"}

    def grant(**kwargs):
        assert kwargs["shared_folder_uid"] == "SF1"
        effect("native-grant")
        sf = params.shared_folder_cache["SF1"]
        if kwargs["grantee_kind"] == "default":
            for key in ("manage_records", "manage_users"):
                sf["default_" + key] = kwargs[key]
        else:
            sf["users"] = [
                {
                    "username": kwargs["identifier"],
                    "manage_records": kwargs["manage_records"],
                    "manage_users": kwargs["manage_users"],
                }
            ]

    def revoke(**kwargs):
        effect("native-revoke")
        params.shared_folder_cache["SF1"]["users"] = []

    def run(argv):
        assert argv[-1] == "SF1"
        if argv[0] == "rndir":
            effect("native-rename")
            params.folder_cache["SF1"].name = argv[2]
            params.shared_folder_cache["SF1"]["name_unencrypted"] = argv[2]
        else:
            assert argv == ["rmdir", "-f", "SF1"]
            effect("native-delete")
            params.folder_cache.pop("SF1")
            params.shared_folder_cache.pop("SF1")
        return ""

    monkeypatch.setattr(api, "sync_down", synced)
    monkeypatch.setattr(api, "communicate", communicate)
    monkeypatch.setattr(api, "generate_record_uid", lambda: "SF1")
    monkeypatch.setattr(native, "try_resolve_path", lambda p, name: (parent, name))
    from keeper_manifest.providers import _commander_cli_helpers, _commander_facade

    monkeypatch.setattr(
        _commander_facade,
        "keeper_api_module",
        lambda: SimpleNamespace(sync_down=synced),
    )

    monkeypatch.setattr(
        _commander_cli_helpers,
        "_pam_shared_folder_owner_uids",
        lambda p: {
            uid: str(meta.get("owner_account_uid") or "")
            for uid, meta in p.shared_folder_cache.items()
        },
    )
    mixin = vault_mixin._VaultMixin
    h = _p3a_r3_vault(
        get_keeper_params=lambda: params,
        with_keeper_session_refresh=lambda fn: fn(),
        get_folder_uid=lambda: "SF1" if damage == "delete-scope" else "FOLDER",
        run_cmd=run,
        share_folder_to_grantee=grant,
        revoke_folder_grantee=revoke,
        shared_folder_permissions=mixin._vault_shared_folder_permissions,
        shared_folder_role_permissions=mixin._vault_shared_folder_role_permissions,
        shared_folder_members_by_email=mixin._vault_shared_folder_members_by_email,
        shared_folder_removed_member_count=mixin._vault_shared_folder_removed_member_count,
    )
    h._vault_add_shared_folder = h.vault_add_shared_folder
    h._vault_shared_folder_create_parent = h.vault_shared_folder_create_parent
    h._vault_apply_shared_folder_membership_update = h.vault_apply_shared_folder_membership_update
    h._vault_apply_shared_folder_permissions_update = h.vault_apply_shared_folder_permissions_update
    h._vault_guard_shared_folder_membership_removals = (
        h.vault_guard_shared_folder_membership_removals
    )
    h._delete_folder = h.delete_folder
    session = _p3a_r3_bind(h, tmp_path, "keeper-vault:shared_folders") if journalled else None
    after = {
        "title": "Shared",
        "permissions": {"manage_records": True, "manage_users": True},
        "members": [{"email": "alice@example.test", "permission": "manage"}],
    }
    before = {
        "title": "Shared",
        "members": [{"email": "old@example.test", "permission": "read_only"}],
    }
    change = Change(
        action,
        "sf",
        "shared_folder",
        "Shared",
        keeper_uid=None if action is ChangeKind.CREATE else "SF1",
        before=before if action is not ChangeKind.CREATE else {},
        after=after if action is not ChangeKind.DELETE else {},
    )
    plan = Plan("probe", [change], ["sf"], allow_delete=damage != "no-allow-delete")
    result = _p3a_r3_attempt(lambda: h.apply_vault_plan(plan))
    return result, effects, session, params


@pytest.mark.parametrize("action", [ChangeKind.CREATE, ChangeKind.UPDATE, ChangeKind.DELETE])
@pytest.mark.parametrize("journalled", [False, True])
def test_p3a_post_owned_native_shared_folder_crud(tmp_path, monkeypatch, action, journalled):
    from tests.test_checkpoint import _p3a_r3_phases

    result, effects, session, params = _p3a_post_native_shared_folder(
        tmp_path, monkeypatch, action, journalled=journalled
    )
    assert result["returned"], result
    assert result["value"][0].keeper_uid == "SF1"
    assert effects and ("native-delete" in effects) is (action is ChangeKind.DELETE)
    assert ("SF1" in params.shared_folder_cache) is (action is not ChangeKind.DELETE)
    if journalled:
        assert result["value"][0].verification_state == "verified"
        assert _p3a_r3_phases(session) == ["intent", "returned", "verified"]


@pytest.mark.parametrize(
    "damage", ["unowned", "parent", "nonempty", "no-allow-delete", "pre-unavailable"]
)
def test_p3a_post_native_shared_folder_preflight_guards(tmp_path, monkeypatch, damage):
    from tests.test_checkpoint import _p3a_r3_phases

    result, effects, session, _ = _p3a_post_native_shared_folder(
        tmp_path, monkeypatch, ChangeKind.DELETE, damage=damage
    )
    assert not result["returned"] and effects == [], result
    assert _p3a_r3_phases(session) == []


@pytest.mark.parametrize(
    "damage", ["post-unavailable", "post-default", "post-member", "post-parent"]
)
def test_p3a_post_native_shared_folder_partial_loss_not_verified(tmp_path, monkeypatch, damage):
    from tests.test_checkpoint import _p3a_r3_phases

    result, effects, session, _ = _p3a_post_native_shared_folder(
        tmp_path, monkeypatch, ChangeKind.CREATE, damage=damage
    )
    expected = ["native-create", "native-grant"] if damage == "post-member" else ["native-create"]
    assert effects == expected, result
    assert not result["returned"], result
    assert _p3a_r3_phases(session)[-1] == "uncertain"
    assert "verified" not in _p3a_r3_phases(session)


def test_p3a_post_native_shared_folder_delete_its_own_scope(tmp_path, monkeypatch):
    from tests.test_checkpoint import _p3a_r3_phases

    result, effects, session, params = _p3a_post_native_shared_folder(
        tmp_path, monkeypatch, ChangeKind.DELETE, damage="delete-scope"
    )
    assert result["returned"], result
    assert effects == ["native-delete"]
    assert "SF1" not in params.folder_cache and "SF1" not in params.shared_folder_cache
    assert _p3a_r3_phases(session) == ["intent", "returned", "verified"]


@pytest.mark.parametrize("native_owner", [False, None, "true", 1])
@pytest.mark.parametrize("kind", [ChangeKind.UPDATE, ChangeKind.DELETE])
def test_vault_record_mutation_requires_native_owner(monkeypatch, native_owner, kind):
    """A valid marker/adoption request cannot authorize a shared-to-me record."""
    from types import SimpleNamespace

    from keeper_manifest.providers._commander_handlers import _vault_records

    effects = []
    params = SimpleNamespace(
        record_owner_cache={"REC1": SimpleNamespace(owner=native_owner)},
    )
    monkeypatch.setattr(
        _vault_records, "keeper_api_module", lambda: SimpleNamespace(sync_down=lambda p: None)
    )
    handler = _p3a_r3_vault(
        get_keeper_params=lambda: params,
        with_keeper_session_refresh=lambda fn: fn(),
        run_cmd=lambda args: effects.append(args) or "",
        vault_apply_login_body_update=lambda *a: effects.append("body"),
        write_marker=lambda *a: effects.append("marker"),
    )
    change = Change(
        kind,
        "row",
        "login",
        "Record",
        keeper_uid="REC1",
        after={"notes": "new"},
        reason="adoption: write ownership marker",
    )
    with pytest.raises(CapabilityError, match="ownership"):
        handler.apply_vault_plan(Plan("probe", [change], ["row"]))
    assert effects == []


def test_vault_marker_discovery_uses_native_ownership_not_custom_fields(monkeypatch, caplog):
    import json
    from types import SimpleNamespace

    from keeper_manifest.core.metadata import MARKER_FIELD_LABEL, encode_marker, serialize_marker
    from keeper_manifest.providers._commander_handlers import _vault_records

    marker = encode_marker(uid_ref="row", manifest="probe", resource_type="login")
    item = {
        "record_uid": "REC1",
        "type": "login",
        "title": "Record",
        "custom": [
            {"type": "text", "label": MARKER_FIELD_LABEL, "value": [serialize_marker(marker)]},
            {"type": "text", "label": "_vault_owner_verified", "value": [True]},
        ],
    }
    params = SimpleNamespace(record_owner_cache={})
    monkeypatch.setattr(
        _vault_records, "keeper_api_module", lambda: SimpleNamespace(sync_down=lambda p: None)
    )
    handler = _p3a_r3_vault(
        get_keeper_params=lambda: params,
        with_keeper_session_refresh=lambda fn: fn(),
        run_cmd=lambda args: json.dumps(
            [{"type": "record", "uid": "REC1"}] if args[0] == "ls" else item
        ),
    )
    caplog.set_level("INFO", logger="keeper_manifest.providers.commander_cli")
    rows = handler.discover_marker_records()
    assert len(rows) == 1
    assert rows[0].payload.get("_vault_owner_verified") is False
    assert not any(message.startswith("vault mutation preflight") for message in caplog.messages)


@pytest.mark.parametrize("kind", [ChangeKind.UPDATE, ChangeKind.DELETE])
def test_vault_record_native_owner_allows_mutation(monkeypatch, kind):
    from types import SimpleNamespace

    from keeper_manifest.providers import _commander_facade
    from keeper_manifest.providers._commander_handlers import _vault_records

    effects = []
    params = SimpleNamespace(
        record_cache={"REC1": {"revision": 1}},
        record_owner_cache={"REC1": SimpleNamespace(owner=True)},
        subfolder_record_cache={"FOLDER": {"REC1"}},
    )
    monkeypatch.setattr(
        _vault_records, "keeper_api_module", lambda: SimpleNamespace(sync_down=lambda p: None)
    )
    monkeypatch.setattr(
        _commander_facade,
        "keeper_api_module",
        lambda: SimpleNamespace(sync_down=lambda p: None),
    )
    monkeypatch.setattr(
        _vault_records,
        "record_remove_command_class",
        lambda: (
            lambda: SimpleNamespace(
                execute=lambda p, **kw: (
                    effects.append(["rm", "--force", kw["record"]]),
                    p.record_cache.pop(kw["record"], None),
                )
            )
        ),
    )
    handler = _p3a_r3_vault(
        get_keeper_params=lambda: params,
        with_keeper_session_refresh=lambda fn: fn(),
        run_cmd=lambda args: effects.append(args) or "",
        vault_apply_login_body_update=lambda *a: effects.append("body"),
        write_marker=lambda *a: effects.append("marker"),
    )
    change = Change(
        kind, "row", "login", "Record", keeper_uid="REC1", after={"notes": "new"}, revision=1
    )
    outcomes = handler.apply_vault_plan(Plan("probe", [change], ["row"]))
    assert outcomes[0].action == kind.value
    assert effects == (
        ["body", "marker"] if kind is ChangeKind.UPDATE else [["rm", "--force", "REC1"]]
    )


def test_vault_record_owner_is_refreshed_before_marker_only_adoption(monkeypatch):
    from types import SimpleNamespace

    from keeper_manifest.providers._commander_handlers import _vault_records

    params = SimpleNamespace(record_owner_cache={"REC1": SimpleNamespace(owner=True)})
    effects = []

    def sync(params):
        params.record_owner_cache.clear()

    monkeypatch.setattr(
        _vault_records, "keeper_api_module", lambda: SimpleNamespace(sync_down=sync)
    )
    handler = _p3a_r3_vault(
        get_keeper_params=lambda: params,
        with_keeper_session_refresh=lambda fn: fn(),
        write_marker=lambda *a: effects.append("marker"),
    )
    change = Change(ChangeKind.UPDATE, "row", "login", "Record", keeper_uid="REC1", after={})
    with pytest.raises(CapabilityError, match="ownership"):
        handler.apply_vault_plan(Plan("probe", [change], ["row"]))
    assert effects == []


@pytest.mark.parametrize("native_owner", [False, None])
def test_vault_journal_readback_cannot_verify_marker_only_ownership(
    monkeypatch, tmp_path, native_owner
):
    from types import SimpleNamespace

    from keeper_manifest.core.interfaces import ApplyOutcome, LiveRecord
    from keeper_manifest.providers._commander_handlers import _vault_apply
    from tests.test_checkpoint import _p3a_r3_bind, _p3a_r3_marker

    params = SimpleNamespace(
        record_cache={"REC1": {}}, record_owner_cache={"REC1": SimpleNamespace(owner=native_owner)}
    )
    monkeypatch.setattr(
        _vault_apply, "keeper_api_module", lambda: SimpleNamespace(sync_down=lambda p: None)
    )
    handler = _p3a_r3_vault(get_keeper_params=lambda: params)
    handler._journal_manifest_name = "probe"
    handler.discover_marker_records = lambda: [
        LiveRecord(
            "REC1",
            "Record",
            "login",
            "FOLDER",
            {"title": "Record", "_vault_owner_verified": True},
            _p3a_r3_marker("row", "login"),
        )
    ]
    _p3a_r3_bind(handler, tmp_path, "keeper-vault:records")
    change = Change(ChangeKind.CREATE, "row", "login", "Record", after={"title": "Record"})
    observation = handler._observe_journal_row(change, ApplyOutcome("row", "REC1", "create"))
    assert observation.ownership_matches is False


@pytest.mark.parametrize("native_owner", [True, False, None])
def test_vault_record_owner_evidence_uses_commander_flag_not_account_uid(native_owner):
    from types import SimpleNamespace

    from keepercommander.params import RecordOwner

    from keeper_manifest.providers._commander_handlers.vault import VaultHandler

    params = SimpleNamespace(
        account_uid="same-account",
        # Commander can default account_uid even when owner is False.
        record_owner_cache={"REC1": RecordOwner(native_owner, "same-account")},
        meta_data_cache={"REC1": {"can_edit": True}},
    )
    assert VaultHandler._vault_record_owner_verified(params, "REC1") is (native_owner is True)
    assert VaultHandler._vault_record_owner_verified(params, "MISSING") is False


@pytest.mark.parametrize("kind", [ChangeKind.UPDATE, ChangeKind.DELETE])
@pytest.mark.parametrize("native_owner", [True, False, None])
def test_vault_mutation_preflight_logs_only_verified_identity(
    monkeypatch, caplog, kind, native_owner
):
    import logging
    from types import SimpleNamespace

    from keeper_manifest.providers import _commander_facade
    from keeper_manifest.providers._commander_handlers import _vault_records

    secret = "must-not-log-vault-secret"  # pragma: allowlist secret
    params = SimpleNamespace(
        record_owner_cache={"REC1": SimpleNamespace(owner=native_owner)},
        user=secret,
        record_cache={"REC1": {"revision": 1}},
        subfolder_record_cache={"FOLDER": {"REC1"}},
    )
    monkeypatch.setattr(
        _vault_records, "keeper_api_module", lambda: SimpleNamespace(sync_down=lambda p: None)
    )
    monkeypatch.setattr(
        _commander_facade,
        "keeper_api_module",
        lambda: SimpleNamespace(sync_down=lambda p: None),
    )
    seen_at_mutation = []

    def mutate(*args, **kwargs):
        seen_at_mutation.append(list(caplog.messages))
        if "record" in kwargs:
            params.record_cache.pop(kwargs["record"], None)
        return ""

    monkeypatch.setattr(
        _vault_records,
        "record_remove_command_class",
        lambda: lambda: SimpleNamespace(execute=mutate),
    )
    handler = _p3a_r3_vault(
        get_keeper_params=lambda: params,
        with_keeper_session_refresh=lambda fn: fn(),
        run_cmd=mutate,
        vault_apply_login_body_update=mutate,
        write_marker=mutate,
    )
    change = Change(
        kind, secret, "login", secret, keeper_uid="REC1", after={"password": secret}, revision=1
    )
    expected = "vault mutation preflight selected uid=REC1 type=login owner=current-account"
    with caplog.at_level(logging.INFO, logger="keeper_manifest.providers.commander_cli"):
        if native_owner is True:
            handler.apply_vault_plan(Plan(secret, [change], [secret]))
            assert caplog.messages == [expected]
            assert all(expected in messages for messages in seen_at_mutation)
        else:
            with pytest.raises(CapabilityError, match="ownership"):
                handler.apply_vault_plan(Plan(secret, [change], [secret]))
            assert caplog.messages == []
            assert seen_at_mutation == []
    assert secret not in caplog.text


@pytest.mark.parametrize(
    ("live_pw", "expect_ok"),
    [("GeneratedPwValue20!!", True), ("", False), ("$GEN", False)],  # pragma: allowlist secret
)
def test_observe_journal_row_accepts_generated_password_and_rejects_empty_or_gen_token(
    tmp_path, monkeypatch, live_pw: str, expect_ok: bool
) -> None:
    from types import SimpleNamespace

    from keeper_manifest.core.interfaces import ApplyOutcome, LiveRecord
    from keeper_manifest.providers._commander_handlers import _vault_apply
    from tests.test_checkpoint import _p3a_r3_bind, _p3a_r3_marker

    params = SimpleNamespace(
        record_owner_cache={"REC_GEN": SimpleNamespace(owner=True)},
        record_cache={"REC_GEN": {}},
    )
    monkeypatch.setattr(
        _vault_apply, "keeper_api_module", lambda: SimpleNamespace(sync_down=lambda p: None)
    )
    handler = _p3a_r3_vault(get_keeper_params=lambda: params)
    handler._journal_manifest_name = "probe"
    handler.discover_marker_records = lambda: [
        LiveRecord(
            "REC_GEN",
            "GenRec",
            "login",
            "FOLDER",
            {
                "title": "GenRec",
                "type": "login",
                "fields": [{"type": "password", "label": "Password", "value": [live_pw]}],
                "_vault_owner_verified": True,
            },
            _p3a_r3_marker("gen-row", "login"),
            owned=True,
        )
    ]
    _p3a_r3_bind(handler, tmp_path, "keeper-vault:records")
    change = Change(
        ChangeKind.CREATE,
        "gen-row",
        "login",
        "GenRec",
        after={
            "title": "GenRec",
            "type": "login",
            "fields": [{"type": "password", "label": "Password", "generate": True}],
        },
    )
    observation = handler._observe_journal_row(change, ApplyOutcome("gen-row", "REC_GEN", "create"))
    assert observation.ownership_matches is True
    assert observation.desired_state_matches is expect_ok
    if expect_ok:
        assert observation.outcome.details.get("readback_diff") is None
    else:
        assert "password" in observation.outcome.details["readback_diff"]["diff_fields"]
