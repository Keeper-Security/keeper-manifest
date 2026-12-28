"""Service commands must parse in pinned Commander and prove their effects."""

from __future__ import annotations

import copy
import json
import shlex
from typing import Any

import pytest
from click.testing import CliRunner

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.metadata import MARKER_FIELD_LABEL
from keeper_manifest.core.planner import Plan
from keeper_manifest.providers.commander_service import CommanderServiceProvider


class RecordService:
    """In-memory daemon whose mutation arguments use real Commander parsers."""

    def __init__(self) -> None:
        self.records: dict[str, dict[str, Any]] = {}
        self.commands: list[str] = []
        self.ignore_mutations = False
        self.malformed_listing = False
        self.service_user = "service@example.com"
        self.expose_whoami = True
        self.expose_user_permissions = True

    def _post_async(self, command: str, filedata: Any = None) -> str:
        from keepercommander.cli import _DISALLOWED_COMMAND_CHARS
        from keepercommander.service.util.verified_command import Verifycommand

        assert filedata is None, "basic CRUD must not replay a project import"
        assert Verifycommand.validate_service_mode_double_dash(shlex.split(command)) is None
        # The real daemon drops a command that holds a control character.
        assert not any(ch in command for ch in _DISALLOWED_COMMAND_CHARS)
        self.commands.append(command)
        return str(len(self.commands))

    def _poll_status(self, *_args: Any) -> dict[str, str]:
        return {"status": "completed"}

    @staticmethod
    def _fields(record: dict[str, Any], tokens: list[str]) -> None:
        from keepercommander.commands.record_edit import RecordEditMixin

        for token in tokens:
            field = RecordEditMixin.parse_field(token)
            value = json.loads(field.value[6:]) if field.value.startswith("$JSON:") else field.value
            key = "custom" if field.section == "c" else "fields"
            record.setdefault(key, [])
            record[key] = [
                f
                for f in record[key]
                if (f["type"], f.get("label", "")) != (field.type, field.label)
            ]
            record[key].append(
                {
                    "type": field.type,
                    "label": field.label,
                    "value": value if isinstance(value, list) else [value],
                }
            )

    def _get_result(self, request_id: str) -> dict[str, Any]:
        from keepercommander.commands.folder import ls_parser
        from keepercommander.commands.record import rm_parser
        from keepercommander.commands.record_edit import (
            RecordEditMixin,
            record_add_parser,
            record_update_parser,
        )

        argv = shlex.split(self.commands[int(request_id) - 1])
        if argv[0] == "whoami":
            if not self.expose_whoami:
                return {"status": "error", "stderr": "command not allowed: whoami"}
            return {
                "status": "success",
                "stdout": json.dumps({"logged_in": True, "user": self.service_user}),
            }
        if argv[0] == "ls":
            parsed = ls_parser.parse_args(argv[1:])
            assert parsed.pattern == "FOLDER"
            data: Any = (
                {"unexpected": "not a listing"}
                if self.malformed_listing
                else [
                    {"uid": uid, "title": r["title"], "type": "record"}
                    for uid, r in self.records.items()
                ]
            )
        elif argv[0] == "get":
            uid = argv[-1]
            data = copy.deepcopy(self.records[uid])
            if not self.expose_user_permissions:
                data.pop("user_permissions", None)
        elif argv[0] == "record-add":
            parsed = record_add_parser.parse_args(argv[1:])
            assert parsed.folder == "FOLDER" and parsed.format == "json"
            uid = f"UID{len(self.records) + 1}"
            record = {
                "record_uid": uid,
                "type": parsed.record_type,
                "title": parsed.title,
                "user_permissions": [{"username": self.service_user, "owner": True}],
            }
            self._fields(record, parsed.fields)
            if parsed.notes is not None:
                record["notes"] = RecordEditMixin.validate_notes(parsed.notes)
            self.records[uid] = record
            data = {"record_uid": uid}
        elif argv[0] == "record-update":
            parsed = record_update_parser.parse_args(argv[1:])
            if not self.ignore_mutations:
                record = self.records[parsed.record]
                if parsed.title is not None:
                    record["title"] = parsed.title
                if parsed.notes is not None:
                    record["notes"] = RecordEditMixin.validate_notes(parsed.notes)
                self._fields(record, parsed.fields)
            data = {}
        elif argv[0] == "rm":
            parsed = rm_parser.parse_args(argv[1:])
            assert parsed.force
            if not self.ignore_mutations:
                for uid in parsed.records:
                    del self.records[uid]
            data = {}
        else:
            pytest.fail(f"unregistered service command: {argv[0]}")
        return {"status": "success", "stdout": json.dumps(data)}


def provider(client: RecordService, **kwargs: Any) -> CommanderServiceProvider:
    # Set the scope explicitly even against the old constructor for RED evidence.
    # pragma: allowlist nextline secret - Dummy API key for in-memory service preflight test.
    result = CommanderServiceProvider(api_key="test", client=client, **kwargs)
    result._folder_uid = "FOLDER"
    return result


def create(ref: str, title: str) -> Change:
    return Change(
        ChangeKind.CREATE,
        ref,
        "pamMachine",
        title,
        after={
            "uid_ref": ref,
            "type": "pamMachine",
            "title": title,
            "host": "a.example",
            "port": "22",
        },
    )


def test_discovery_requires_explicit_folder_before_http() -> None:
    client = RecordService()
    with pytest.raises(CapabilityError, match="folder"):
        # pragma: allowlist nextline secret - Dummy API key for in-memory service preflight test.
        CommanderServiceProvider(api_key="test", client=client).discover()
    assert client.commands == []


def test_service_constructor_exposes_folder_scope() -> None:
    import inspect

    assert "folder_uid" in inspect.signature(CommanderServiceProvider).parameters


def test_flat_database_fields_use_native_field_tokens_and_normalized_readback() -> None:
    client = RecordService()
    change = Change(
        ChangeKind.CREATE,
        "db",
        "pamDatabase",
        "DB",
        after={
            "type": "pamDatabase",
            "title": "DB",
            "database_type": "mysql",
            "database_id": "catalog",
            "host": "db.example",
            "port": "3306",
        },
    )
    service = provider(client)
    service.apply_plan(Plan("m", [change], ["db"]))
    record = service.discover()[0]
    assert record.payload["database_type"] == "mysql"
    assert record.payload["database_id"] == "catalog"


def test_native_assignment_preserves_unrelated_standard_and_custom_fields() -> None:
    from keepercommander import vault
    from keepercommander.commands.record_edit import RecordEditMixin, record_add_parser

    from keeper_manifest.providers.commander_service import _record_command

    record = vault.TypedRecord()
    record.type_name = "pamDatabase"
    unrelated = vault.TypedField.new_field("text", "keep", "Unrelated label")
    record.fields = [unrelated]
    record.custom = [vault.TypedField.new_field("text", "preserve", "Custom label")]
    change = Change(
        ChangeKind.CREATE,
        "db",
        "pamDatabase",
        "DB",
        after={"title": "DB", "database_type": "mysql"},
    )
    command = _record_command(change, folder="FOLDER", marker={"uid_ref": "db"}, before={})
    tokens = record_add_parser.parse_args(shlex.split(command)[1:]).fields
    assignment = RecordEditMixin()
    assignment.assign_typed_fields(record, [assignment.parse_field(t) for t in tokens])
    assert assignment.warnings == []
    assert unrelated.value == ["keep"]
    assert record.custom[0].value == ["preserve"]
    metadata = next(f for f in record.fields + record.custom if f.label == "databaseType")
    assert metadata.value == ["mysql"]
    ownership = next(f for f in record.custom if f.label == MARKER_FIELD_LABEL)
    assert json.loads(ownership.value[0])["uid_ref"] == "db"


def test_create_uid_can_be_returned_inside_service_data_envelope() -> None:
    class DataService(RecordService):
        def _get_result(self, request_id: str) -> dict[str, Any]:
            result = super()._get_result(request_id)
            return {"status": "success", "data": json.loads(result["stdout"])}

    client = DataService()
    outcomes = provider(client).apply_plan(Plan("m", [create("a", "A")], ["a"]))
    assert outcomes[0].keeper_uid == "UID1"


def test_two_creates_use_record_add_once_each_and_read_back_markers() -> None:
    client = RecordService()
    changes = [create("a", "A = one"), create("b", "B 'two'")]
    service = provider(
        client, manifest_source={"name": "m", "resources": [c.after for c in changes]}
    )
    outcomes = service.apply_plan(Plan("m", changes, ["a", "b"]))
    assert len([c for c in client.commands if c.startswith("record-add ")]) == 2
    assert [o.keeper_uid for o in outcomes] == ["UID1", "UID2"]
    observed = service.discover()
    assert {(r.title, r.marker["uid_ref"], r.marker["manifest"]) for r in observed} == {
        ("A = one", "a", "m"),
        ("B 'two'", "b", "m"),
    }
    assert all(r.folder_uid == "FOLDER" for r in observed)


def test_title_update_preserves_host_and_undeclared_fields_and_verifies_readback() -> None:
    client = RecordService()
    service = provider(client)
    service.apply_plan(Plan("m", [create("a", "Old")], ["a"]))
    client.records["UID1"]["custom"].append(
        {"type": "text", "label": "unmanaged", "value": ["keep"]}
    )
    update = Change(
        ChangeKind.UPDATE,
        "a",
        "pamMachine",
        "New title",
        keeper_uid="UID1",
        before={"title": "Old"},
        after={"title": "New title"},
    )
    outcomes = service.apply_plan(Plan("m", [update], ["a"]))
    assert outcomes[0].action == "update"
    record = service.discover()[0]
    assert record.title == "New title" and record.payload["host"] == "a.example"
    assert any(f["label"] == "unmanaged" for f in client.records["UID1"]["custom"])
    client.ignore_mutations = True
    update.after["title"] = "Ignored title"
    with pytest.raises(CapabilityError, match="readback"):
        service.apply_plan(Plan("m", [update], ["a"]))


def test_standard_field_marker_collision_is_rejected_before_any_update() -> None:
    client = RecordService()
    service = provider(client)
    service.apply_plan(Plan("m", [create("a", "A")], ["a"]))
    client.records["UID1"]["fields"].append(
        {"type": "text", "label": MARKER_FIELD_LABEL, "value": ["preserve standard field"]}
    )
    client.commands.clear()
    update = Change(
        ChangeKind.UPDATE, "a", "pamMachine", "B", keeper_uid="UID1", after={"title": "B"}
    )
    with pytest.raises(CapabilityError, match="standard field"):
        service.apply_plan(Plan("m", [update], ["a"]))
    assert not any(c.startswith("record-update ") for c in client.commands)


@pytest.mark.parametrize(
    "resource_type,payload",
    [
        ("pam_configuration", {"title": "cfg"}),
        ("gateway", {"name": "gw"}),
        ("pamMachine", {"title": "bad", "pam_configuration_uid_ref": "cfg"}),
        # pragma: allowlist nextline secret - Inert private-key placeholder for rejection test.
        ("pamUser", {"title": "secret", "password": "do-not-write"}),
    ],
)
def test_entire_plan_is_preflighted_before_any_mutation(
    resource_type: str, payload: dict[str, Any]
) -> None:
    client = RecordService()
    unsupported = Change(ChangeKind.CREATE, "z", resource_type, "bad", after=payload)
    with pytest.raises(CapabilityError, match="service"):
        provider(client).apply_plan(Plan("m", [create("a", "Good"), unsupported], ["a", "z"]))
    assert not any(
        c.startswith(("record-add ", "record-update ", "rm ", "pam ")) for c in client.commands
    )


def test_delete_uses_rm_and_checks_scoped_absence() -> None:
    client = RecordService()
    service = provider(client)
    service.apply_plan(Plan("m", [create("a", "A")], ["a"]))
    delete = Change(ChangeKind.DELETE, "a", "pamMachine", "A", keeper_uid="UID1")
    client.ignore_mutations = True
    with pytest.raises(CapabilityError, match="readback"):
        service.apply_plan(Plan("m", [delete], ["a"]))
    client.ignore_mutations = False
    service.apply_plan(Plan("m", [delete], ["a"]))
    assert service.discover() == []
    assert any(c.startswith("rm --force ") for c in client.commands)


def test_malformed_discovery_cannot_report_empty_tenant() -> None:
    client = RecordService()
    client.malformed_listing = True
    with pytest.raises(CapabilityError, match="listing"):
        provider(client).discover()


def test_service_external_roles_refuses_capability_without_missing_import(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from keeper_manifest.cli.main import EXIT_CAPABILITY, main

    monkeypatch.setenv("KEEPER_SERVICE_API_KEY", "test")
    result = CliRunner().invoke(
        main,
        [
            "--provider",
            "service",
            "report",
            "external-roles",
            "--target-mc",
            "Example",
            "--dry-run",
        ],
    )
    assert not isinstance(result.exception, ModuleNotFoundError)
    assert result.exit_code == EXIT_CAPABILITY


def _native_empty_folder_output() -> tuple[str, dict[str, Any]]:
    import contextlib
    import io

    from keepercommander.commands.folder import FolderListCommand
    from keepercommander.commands.record import RecordGetUidCommand
    from keepercommander.params import KeeperParams
    from keepercommander.subfolder import RootFolderNode, UserFolderNode

    params = KeeperParams()
    folder = UserFolderNode()
    folder.uid, folder.name = "FOLDER", "empty"
    params.folder_cache = {"FOLDER": folder}
    params.subfolder_record_cache = {"FOLDER": set()}
    params.record_cache = {}
    params.root_folder = RootFolderNode()
    listed = io.StringIO()
    with contextlib.redirect_stdout(listed):
        result = FolderListCommand().execute(
            params, records_only=True, detail=True, format="json", pattern="FOLDER"
        )
    assert result is None and listed.getvalue() == ""
    detail = io.StringIO()
    with contextlib.redirect_stdout(detail):
        RecordGetUidCommand().execute(params, uid="FOLDER", format="json")
    document = json.loads(detail.getvalue())
    assert document["folder_uid"] == "FOLDER" and document["records"] == []
    return listed.getvalue(), document


class EmptyFolderService(RecordService):
    def __init__(self, *, native_envelope: bool = True) -> None:
        super().__init__()
        self.empty_output, self.folder_document = _native_empty_folder_output()
        self.native_envelope = native_envelope

    def _get_result(self, request_id: str) -> dict[str, Any]:
        from keepercommander.service.util.parse_keeper_response import KeeperResponseParser

        argv = shlex.split(self.commands[int(request_id) - 1])
        if argv[0] == "ls" and not self.records:
            if self.native_envelope:
                return KeeperResponseParser.parse_response(
                    self.commands[int(request_id) - 1], self.empty_output
                )
            return {"status": "success", "stdout": self.empty_output}
        if argv[0] == "get" and argv[-1] == "FOLDER":
            return {"status": "success", "stdout": json.dumps(self.folder_document)}
        return super()._get_result(request_id)


@pytest.mark.parametrize("native_envelope", [True, False])
def test_native_empty_folder_is_verified_for_first_create_and_last_delete(
    native_envelope: bool,
) -> None:
    client = EmptyFolderService(native_envelope=native_envelope)
    service = provider(client)
    assert service.discover() == []
    assert any(c.startswith("get ") and c.endswith(" FOLDER") for c in client.commands)
    outcomes = service.apply_plan(Plan("m", [create("a", "A")], ["a"]))
    assert outcomes[0].keeper_uid == "UID1"
    delete = Change(ChangeKind.DELETE, "a", "pamMachine", "A", keeper_uid="UID1")
    assert service.apply_plan(Plan("m", [delete], ["a"]))[0].action == "delete"
    assert service.discover() == []


@pytest.mark.parametrize(
    "proof",
    [
        {"folder_uid": "WRONG", "type": "classic_folder", "records": []},
        {"folder_uid": "FOLDER", "type": "login", "records": []},
        {"folder_uid": "FOLDER", "type": "classic_folder", "records": [{"record_uid": "existing"}]},
        {"folder_uid": "FOLDER", "type": "classic_folder", "records": None},
        {"folder_uid": "FOLDER", "type": "classic_folder"},
    ],
)
def test_blank_listing_without_proven_empty_scope_fails_before_create(
    proof: dict[str, Any],
) -> None:
    client = EmptyFolderService()
    client.folder_document = proof
    with pytest.raises(CapabilityError, match="folder"):
        provider(client).apply_plan(Plan("m", [create("a", "A")], ["a"]))
    assert not any(c.startswith("record-add ") for c in client.commands)


@pytest.mark.parametrize("notes", [r"C:\new", "literal\\nvalue", "bad\x00value", "+append syntax"])
def test_nonliteral_notes_are_rejected_for_entire_plan_before_writes(notes: str) -> None:
    from keepercommander.commands.record_edit import RecordEditMixin

    if not notes.startswith("+"):
        assert RecordEditMixin.validate_notes(notes) != notes
    client = RecordService()
    service = provider(client)
    service.apply_plan(Plan("m", [create("a", "A")], ["a"]))
    client.commands.clear()
    update = Change(
        ChangeKind.UPDATE, "a", "pamMachine", "A", keeper_uid="UID1", after={"notes": notes}
    )
    with pytest.raises(CapabilityError, match="notes"):
        service.apply_plan(Plan("m", [create("b", "B"), update], ["b", "a"]))
    assert not any(c.startswith(("record-add ", "record-update ")) for c in client.commands)


def test_actual_commander_leading_plus_notes_appends(monkeypatch: pytest.MonkeyPatch) -> None:
    from keepercommander import vault
    from keepercommander.commands import record_edit
    from keepercommander.enforcement import MasterPasswordReentryEnforcer
    from keepercommander.params import KeeperParams

    record = vault.TypedRecord()
    record.type_name, record.record_uid, record.notes = "login", "NATIVE", "existing"
    monkeypatch.setattr(record_edit.RecordMixin, "resolve_single_record", lambda *_a: record)
    monkeypatch.setattr(MasterPasswordReentryEnforcer, "check_and_enforce", lambda *_a: True)
    monkeypatch.setattr(record_edit.record_management, "update_record", lambda *_a: None)
    record_edit.RecordUpdateCommand().execute(
        KeeperParams(), record="NATIVE", notes="+literal desired"
    )
    assert record.notes == "existing\nliteral desired"


def test_ordinary_notes_with_actual_newlines_remain_supported() -> None:
    from keepercommander.commands.record_edit import RecordEditMixin

    notes = "ordinary notes\nsecond line"
    assert RecordEditMixin.validate_notes(notes) == notes
    client = RecordService()
    change = create("a", "A")
    change.after["notes"] = notes
    service = provider(client)
    service.apply_plan(Plan("m", [change], ["a"]))
    assert service.discover()[0].payload["notes"] == notes


def test_a_manifest_loaded_from_yaml_is_accepted_and_other_families_are_refused() -> None:
    # The loaded document always carries its schema line, which once blocked every plan.
    pam = {"schema": "pam-environment.v1", "version": "1", "name": "m", "users": []}
    service = provider(RecordService(), manifest_source=pam)
    assert service.unsupported_capabilities() == []
    vault = {"vault_schema": "keeper-vault.v1", "records": [{"uid_ref": "a"}]}
    assert any("keeper-vault.v1" in gap for gap in service.unsupported_capabilities(vault))


@pytest.mark.parametrize("title", ["two\nlines", "carriage\rreturn"])
def test_titles_with_line_breaks_are_refused_before_any_write(title: str) -> None:
    client = RecordService()
    with pytest.raises(CapabilityError, match="line breaks"):
        provider(client).apply_plan(Plan("m", [create("a", title)], ["a"]))
    assert not any(c.startswith("record-add ") for c in client.commands)


def test_notes_with_carriage_return_are_refused_before_any_write() -> None:
    client = RecordService()
    change = create("a", "A")
    change.after["notes"] = "line1\rline2"
    with pytest.raises(CapabilityError, match="\\\\r"):
        provider(client).apply_plan(Plan("m", [change], ["a"]))
    assert not any(c.startswith("record-add ") for c in client.commands)


@pytest.mark.parametrize("adopt", [True, False])
def test_unmanaged_adoption_and_same_manifest_ref_rename_remain_supported(adopt: bool) -> None:
    client = RecordService()
    service = provider(client)
    service.apply_plan(Plan("m", [create("old", "A")], ["old"]))
    if adopt:
        client.records["UID1"]["custom"] = []
    update = Change(
        ChangeKind.UPDATE, "new", "pamMachine", "B", keeper_uid="UID1", after={"title": "B"}
    )
    service.apply_plan(Plan("m", [update], ["new"]))
    assert service.discover()[0].marker["uid_ref"] == "new"


@pytest.mark.parametrize("marker_key,value", [("manager", "another-tool"), ("version", "999")])
def test_stale_plan_cannot_overwrite_fresh_foreign_or_newer_marker(
    marker_key: str, value: str
) -> None:
    client = RecordService()
    service = provider(client)
    service.apply_plan(Plan("m", [create("a", "A")], ["a"]))
    field = next(f for f in client.records["UID1"]["custom"] if f["label"] == MARKER_FIELD_LABEL)
    marker = json.loads(field["value"][0])
    marker[marker_key] = value
    field["value"] = [json.dumps(marker)]
    client.commands.clear()
    update = Change(
        ChangeKind.UPDATE, "a", "pamMachine", "B", keeper_uid="UID1", after={"title": "B"}
    )
    with pytest.raises(CapabilityError, match=marker_key):
        service.apply_plan(Plan("m", [create("b", "B"), update], ["b", "a"]))
    assert not any(c.startswith(("record-add ", "record-update ")) for c in client.commands)


@pytest.mark.parametrize(
    "case",
    [
        "missing_perms",
        "colleague_owner",
        "missing_whoami",
        "ambiguous_duplicate_user",
        "stripped_marker_adopt",
    ],
)
def test_c138_service_mode_fails_closed_without_native_owner_proof(case: str) -> None:
    from keeper_manifest.core._diff_classify import _classify_desired, _classify_orphans

    client = RecordService()
    service = provider(client)
    service.apply_plan(Plan("m", [create("a", "A")], ["a"]))
    if case == "missing_perms":
        client.expose_user_permissions = False
    elif case == "colleague_owner":
        client.records["UID1"]["user_permissions"] = [
            {"username": "colleague@example.com", "owner": True},
            {"username": client.service_user, "owner": False, "editable": True},
        ]
    elif case == "missing_whoami":
        client.expose_whoami = False
        service = provider(client)
    elif case == "ambiguous_duplicate_user":
        client.records["UID1"]["user_permissions"] = [
            {"username": client.service_user, "owner": True},
            {"username": client.service_user.upper(), "owner": False},
        ]
    elif case == "stripped_marker_adopt":
        client.records["UID1"]["custom"] = []
        client.records["UID1"]["user_permissions"] = [
            {"username": "colleague@example.com", "owner": True},
        ]

    client.commands.clear()
    live = service.discover()[0]
    expected_owned = False if case in ("colleague_owner", "stripped_marker_adopt") else None
    assert live.owned is expected_owned
    assert live.payload["_vault_owner_verified"] is False

    upd_class = _classify_desired(
        uid_ref="a",
        resource_type="pamMachine",
        title="B",
        payload={"title": "B", "host": "a.example", "port": "22"},
        live=live,
        by_title={},
        manifest_name="m",
        adopt=(case == "stripped_marker_adopt"),
    )
    assert upd_class.kind is ChangeKind.CONFLICT

    if case != "stripped_marker_adopt":
        orphans = _classify_orphans([live], matched=set(), manifest_name="m", allow_delete=True)
        assert orphans and orphans[0].kind is ChangeKind.CONFLICT

    client.commands.clear()
    update = Change(
        ChangeKind.UPDATE, "a", "pamMachine", "B", keeper_uid="UID1", after={"title": "B"}
    )
    delete = Change(ChangeKind.DELETE, "a", "pamMachine", "A", keeper_uid="UID1")
    with pytest.raises(CapabilityError, match="ownership"):
        service.apply_plan(Plan("m", [create("b", "B"), update], ["b", "a"]))
    with pytest.raises(CapabilityError, match="ownership"):
        service.apply_plan(Plan("m", [delete], ["a"]))
    assert not any(c.startswith(("record-add ", "record-update ", "rm ")) for c in client.commands)


def test_c138_case_insensitive_native_owner_allows_update_adopt_and_delete() -> None:
    client = RecordService()
    service = provider(client)
    service.apply_plan(Plan("m", [create("a", "Old")], ["a"]))
    client.records["UID1"]["user_permissions"] = [
        {"username": "SERVICE@EXAMPLE.COM", "owner": True},
        {"username": "colleague@example.com", "owner": False},
    ]
    client.records["UID1"]["custom"] = []
    update = Change(
        ChangeKind.UPDATE, "a", "pamMachine", "New", keeper_uid="UID1", after={"title": "New"}
    )
    assert service.apply_plan(Plan("m", [update], ["a"]))[0].action == "update"
    delete = Change(ChangeKind.DELETE, "a", "pamMachine", "New", keeper_uid="UID1")
    assert service.apply_plan(Plan("m", [delete], ["a"]))[0].action == "delete"
    assert service.discover() == []
