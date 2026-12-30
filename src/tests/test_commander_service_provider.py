from __future__ import annotations

import json
import urllib.error
from typing import Any

import pytest
from click.testing import CliRunner

from keeper_manifest.cli.main import main
from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.metadata import MARKER_FIELD_LABEL, encode_marker, serialize_marker
from keeper_manifest.core.planner import Plan
from keeper_manifest.providers.commander_service import CommanderServiceProvider
from keeper_manifest.providers.service_client import CommanderServiceClient


def test_km15_service_prepare_binds_context_without_mutation() -> None:
    from keeper_manifest.core.interfaces import ContextIdentity
    from keeper_manifest.core.planner import PreparedPlan
    from tests.test_commander_service_contract import RecordService, create

    client = RecordService()
    provider = CommanderServiceProvider(api_key="test", client=client, folder_uid="FOLDER")
    origin = Plan("m", [create("res.new", "New")], ["res.new"])

    prepared = provider.prepare_plan(origin, dry_run=False)

    assert isinstance(prepared, PreparedPlan)
    assert isinstance(prepared.context, ContextIdentity)
    assert prepared.context.provider == "service"
    assert prepared.context.folder_uid == "FOLDER"
    assert prepared.manifest_name == origin.manifest_name
    assert [step.uid_ref for step in prepared.steps] == ["res.new"]
    assert prepared.observation_status == "complete"
    prepared.assert_ready_for_apply(expected_context=prepared.context, expected_manifest_name="m")
    assert not any(c.split()[0] in {"record-add", "record-update", "rm"} for c in client.commands)


def test_km15_r3_service_apply_plan_refuses_contextless_prepared_plan_before_mutation() -> None:
    from keeper_manifest.core.planner import PreparedPlan
    from tests.test_commander_service_contract import RecordService, create

    client = RecordService()
    provider = CommanderServiceProvider(api_key="test", client=client, folder_uid="FOLDER")
    plan = Plan("m", [create("res.new", "New")], ["res.new"])
    unbound = PreparedPlan.from_plan(plan)
    assert unbound.context is None

    try:
        with pytest.raises(CapabilityError):
            provider.apply_plan(unbound, dry_run=False)
    finally:
        assert [
            c for c in client.commands if c.split()[0] in {"record-add", "record-update", "rm"}
        ] == []
        assert client.records == {}


@pytest.mark.parametrize("dry_run", [False, True], ids=["bound-live", "unbound-dry-run"])
def test_km15_r3_service_prepared_plan_healthy_controls(dry_run: bool) -> None:
    from keeper_manifest.core.interfaces import VerifiedOutcome
    from keeper_manifest.core.planner import PreparedPlan
    from tests.test_commander_service_contract import RecordService, create

    client = RecordService()
    provider = CommanderServiceProvider(api_key="test", client=client, folder_uid="FOLDER")
    plan = Plan("m", [create("res.new", "New")], ["res.new"])
    prepared = PreparedPlan.from_plan(plan) if dry_run else provider.prepare_plan(plan)

    results = provider.apply_plan(prepared, dry_run=dry_run)

    assert len(results) == 1
    writes = [c for c in client.commands if c.split()[0] in {"record-add", "record-update", "rm"}]
    if dry_run:
        assert results[0].details["dry_run"] is True
        assert writes == [] and client.records == {}
    else:
        assert isinstance(results[0], VerifiedOutcome)
        assert len(writes) == 1 and len(client.records) == 1


@pytest.mark.parametrize("blocker", ["outside_folder", "foreign_marker", "conflict"])
def test_km15_service_prepare_refuses_entire_unsafe_plan_before_writes(blocker: str) -> None:
    from tests.test_commander_service_contract import RecordService, create

    client = RecordService()
    provider = CommanderServiceProvider(api_key="test", client=client, folder_uid="FOLDER")
    provider.apply_plan(Plan("foreign", [create("res.old", "Old")], ["res.old"]))
    client.commands.clear()
    blocked = Change(
        ChangeKind.UPDATE,
        "res.old",
        "pamMachine",
        "Old",
        keeper_uid="OUTSIDE" if blocker == "outside_folder" else "UID1",
        after={"title": "Changed"},
    )
    if blocker == "conflict":
        blocked = Change(ChangeKind.CONFLICT, "res.old", "pamMachine", "Conflict")
    origin = Plan("m", [create("res.safe", "Safe first row"), blocked], ["res.safe", "res.old"])

    with pytest.raises(CapabilityError):
        provider.prepare_plan(origin, dry_run=False)
    assert not any(c.split()[0] in {"record-add", "record-update", "rm"} for c in client.commands)


@pytest.mark.parametrize("action", ["create", "update", "delete"])
def test_km15_service_live_success_emits_verified_outcome(action: str) -> None:
    from keeper_manifest.core.interfaces import ApplyOutcome, VerifiedOutcome
    from tests.test_commander_service_contract import RecordService, create

    client = RecordService()
    provider = CommanderServiceProvider(api_key="test", client=client, folder_uid="FOLDER")
    if action == "create":
        change = create("res.machine", "Machine")
    else:
        provider.apply_plan(Plan("m", [create("res.machine", "Machine")], ["res.machine"]))
        change = Change(
            ChangeKind.UPDATE if action == "update" else ChangeKind.DELETE,
            "res.machine",
            "pamMachine",
            "Machine",
            keeper_uid="UID1",
            after={"host": "changed.example"} if action == "update" else {},
        )
    client.commands.clear()
    results = provider.apply_plan(Plan("m", [change], ["res.machine"]), dry_run=False)

    assert len(results) == 1
    result = results[0]
    assert isinstance(result, (ApplyOutcome, VerifiedOutcome)) and isinstance(
        result, VerifiedOutcome
    )
    assert result.action == action
    assert result.accepted is True and result.observed is True
    assert result.verification_state == "verified"
    verb = {"create": "record-add", "update": "record-update", "delete": "rm"}[action]
    write_index = next(i for i, command in enumerate(client.commands) if command.split()[0] == verb)
    assert any(
        command.split()[0] in {"get", "ls"} for command in client.commands[write_index + 1 :]
    )


@pytest.mark.parametrize("action", ["create", "update", "delete"])
def test_km15_service_http_success_with_unchanged_readback_refuses_verified_success(
    action: str,
) -> None:
    import copy

    from keeper_manifest.core.interfaces import VerifiedOutcome
    from tests.test_commander_service_contract import RecordService, create

    class UnchangedService(RecordService):
        reject_writes = False

        def _get_result(self, request_id):
            command = self.commands[int(request_id) - 1].split()[0]
            if self.reject_writes and command in {"record-add", "record-update", "rm"}:
                return {"status": "success", "exit_code": 0, "stdout": '{"record_uid":"UID1"}'}
            return super()._get_result(request_id)

    client = UnchangedService()
    provider = CommanderServiceProvider(api_key="test", client=client, folder_uid="FOLDER")
    provider.apply_plan(Plan("m", [create("res.machine", "Machine")], ["res.machine"]))
    before = copy.deepcopy(client.records)
    client.commands.clear()
    client.reject_writes = True
    change = (
        create("res.new", "New")
        if action == "create"
        else Change(
            ChangeKind.UPDATE if action == "update" else ChangeKind.DELETE,
            "res.machine",
            "pamMachine",
            "Machine",
            keeper_uid="UID1",
            after={"host": "changed.example"} if action == "update" else {},
        )
    )
    results = []
    with pytest.raises(CapabilityError):
        results = provider.apply_plan(Plan("m", [change], [change.uid_ref]), dry_run=False)
    assert not any(isinstance(result, VerifiedOutcome) for result in results)
    assert client.records == before
    verb = {"create": "record-add", "update": "record-update", "delete": "rm"}[action]
    write_index = next(i for i, command in enumerate(client.commands) if command.split()[0] == verb)
    assert any(
        command.split()[0] in {"get", "ls"} for command in client.commands[write_index + 1 :]
    )


class FakeClient:
    def __init__(
        self,
        *,
        statuses: list[dict[str, Any]] | None = None,
        results: list[dict[str, Any]] | None = None,
    ) -> None:
        self.submits: list[tuple[str, dict[str, Any] | None]] = []
        self.statuses = statuses or [{"status": "completed"}]
        self.results = results or [{"status": "success"}]

    def _post_async(self, command: str, filedata: dict[str, Any] | None = None) -> str:
        self.submits.append((command, filedata))
        return f"req-{len(self.submits)}"

    def _poll_status(self, request_id: str, timeout: int | None = None) -> dict[str, Any]:
        assert request_id.startswith("req-")
        assert timeout == 300
        return self.statuses.pop(0)

    def _get_result(self, request_id: str) -> dict[str, Any]:
        assert request_id.startswith("req-")
        return self.results.pop(0)


def test_execute_submits_async_polls_and_returns_result() -> None:
    client = FakeClient(results=[{"status": "success", "stdout": '{"ok": true}'}])
    provider = CommanderServiceProvider(api_key="token", client=client)

    result = provider._execute("pam project list --format=json")

    assert result["stdout"] == '{"ok": true}'
    assert client.submits == [("pam project list --format=json", None)]


@pytest.mark.parametrize("status", ["failed", "expired"])
def test_execute_raises_capability_error_on_failed_or_expired(status: str) -> None:
    client = FakeClient(statuses=[{"status": status, "message": "boom"}])
    provider = CommanderServiceProvider(api_key="token", client=client)

    with pytest.raises(CapabilityError, match="boom"):
        provider._execute("pam project list --format=json")


def test_execute_raises_capability_error_on_nonzero_result_exit_code() -> None:
    client = FakeClient(results=[{"exit_code": 5, "stderr": "bad command"}])
    provider = CommanderServiceProvider(api_key="token", client=client)

    with pytest.raises(CapabilityError, match="bad command"):
        provider._execute("pam project list --format=json")


def test_discover_reads_scoped_listing_then_native_record() -> None:
    marker = serialize_marker(
        encode_marker(uid_ref="res.db", manifest="m", resource_type="pamDatabase")
    )
    client = FakeClient(
        statuses=[{"status": "completed"}] * 2,
        results=[
            {"stdout": '[{"uid":"UID1"}]'},
            {
                "stdout": json.dumps(
                    {
                        "record_uid": "UID1",
                        "type": "pamDatabase",
                        "title": "prod-db",
                        "custom": [
                            {"type": "text", "label": MARKER_FIELD_LABEL, "value": [marker]}
                        ],
                    }
                )
            },
        ],
    )
    provider = CommanderServiceProvider(api_key="token", client=client, folder_uid="FOLDER")
    records = provider.discover()
    assert [(r.keeper_uid, r.title, r.marker["uid_ref"]) for r in records] == [
        ("UID1", "prod-db", "res.db")
    ]
    assert client.submits[0][0].startswith("ls ")
    assert client.submits[1][0].startswith("get ")


def test_discover_refuses_project_shape_instead_of_silently_empty_tenant() -> None:
    client = FakeClient(results=[{"status": "success", "result": {"projects": []}}])
    provider = CommanderServiceProvider(api_key="token", client=client, folder_uid="FOLDER")
    with pytest.raises(CapabilityError, match="listing"):
        provider.discover()


def test_apply_plan_dry_run_skips_http_calls() -> None:
    client = FakeClient()
    provider = CommanderServiceProvider(api_key="token", client=client, folder_uid="FOLDER")
    plan = Plan(
        "m",
        [
            Change(
                kind=ChangeKind.CREATE,
                uid_ref="res.machine",
                resource_type="pamMachine",
                title="machine",
                after={"title": "machine", "type": "pamMachine"},
            ),
            Change(
                kind=ChangeKind.UPDATE,
                uid_ref="res.db",
                resource_type="pamDatabase",
                title="db",
                keeper_uid="UID3",
                after={"host": "db.example.com"},
            ),
            Change(
                kind=ChangeKind.DELETE,
                uid_ref="res.old",
                resource_type="pamDirectory",
                title="old",
                keeper_uid="UID4",
            ),
        ],
        ["res.machine", "res.db", "res.old"],
    )

    outcomes = provider.apply_plan(plan, dry_run=True)

    assert client.submits == []
    assert [o.action for o in outcomes] == ["create", "update", "delete"]
    assert all(o.details["dry_run"] for o in outcomes)


def test_apply_plan_create_uses_native_record_add() -> None:
    from tests.test_commander_service_contract import RecordService, create

    client = RecordService()
    provider = CommanderServiceProvider(api_key="token", client=client, folder_uid="FOLDER")
    outcomes = provider.apply_plan(
        Plan("acme", [create("res.machine", "Machine")], ["res.machine"])
    )
    assert outcomes[0].keeper_uid == "UID1"
    assert len([c for c in client.commands if c.startswith("record-add ")]) == 1
    assert not any(c.startswith("pam project import") for c in client.commands)


def test_apply_plan_source_is_never_imported_as_a_whole_project() -> None:
    from tests.test_commander_service_contract import RecordService, create

    selected, untouched = create("selected", "Selected"), create("other", "Other")
    client = RecordService()
    provider = CommanderServiceProvider(
        api_key="token",
        client=client,
        folder_uid="FOLDER",
        manifest_source={"name": "m", "resources": [selected.after, untouched.after]},
    )
    provider.apply_plan(Plan("m", [selected], ["selected"]))
    assert [r["title"] for r in client.records.values()] == ["Selected"]


def test_apply_plan_update_uses_record_update_and_readback() -> None:
    from tests.test_commander_service_contract import RecordService, create

    client = RecordService()
    provider = CommanderServiceProvider(api_key="token", client=client, folder_uid="FOLDER")
    provider.apply_plan(Plan("m", [create("res.machine", "Machine")], ["res.machine"]))
    change = Change(
        ChangeKind.UPDATE,
        "res.machine",
        "pamMachine",
        "Machine",
        keeper_uid="UID1",
        after={"host": "new.example"},
    )
    provider.apply_plan(Plan("m", [change], ["res.machine"]))
    assert any(c.startswith("record-update --record=UID1 ") for c in client.commands)
    observed = provider.discover()[0]
    assert observed.payload["host"] == "new.example"
    assert observed.payload["port"] == "22"


def test_apply_plan_delete_uses_rm_force() -> None:
    from tests.test_commander_service_contract import RecordService, create

    client = RecordService()
    provider = CommanderServiceProvider(api_key="token", client=client, folder_uid="FOLDER")
    provider.apply_plan(Plan("m", [create("res.machine", "Machine")], ["res.machine"]))
    change = Change(ChangeKind.DELETE, "res.machine", "pamMachine", "Machine", keeper_uid="UID1")
    provider.apply_plan(Plan("m", [change], ["res.machine"]))
    assert any(c.startswith("rm --force ") for c in client.commands)
    assert not client.records


def test_unsupported_capabilities_match_cli_detector() -> None:
    provider = CommanderServiceProvider(
        api_key="token",
        manifest_source={
            "pam_configurations": [
                {
                    "uid_ref": "cfg",
                    "default_rotation_schedule": {"type": "on-demand"},
                }
            ]
        },
    )

    gaps = provider.unsupported_capabilities()

    assert "default_rotation_schedule" in gaps[0]


def test_service_client_post_async_serializes_filedata(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[tuple[str, str, dict[str, str]]] = []

    class Response:
        def __enter__(self) -> Response:
            return self

        def __exit__(self, *_args: object) -> None:
            return None

        def read(self) -> bytes:
            return b'{"request_id":"REQ1"}'

    def fake_urlopen(request: Any, timeout: int) -> Response:
        seen.append((request.full_url, request.data.decode("utf-8"), dict(request.headers)))
        assert timeout == 300
        return Response()

    monkeypatch.setattr("keeper_manifest.providers.service_client.safe_urlopen", fake_urlopen)

    client = CommanderServiceClient("http://localhost", "token")
    request_id = client._post_async("pam project import --filename=FILEDATA", {"x": 1})

    assert request_id == "REQ1"
    assert seen[0][0] == "http://localhost/api/v2/executecommand-async"
    assert json.loads(seen[0][1]) == {
        "command": "pam project import --filename=FILEDATA",
        "filedata": {"x": 1},
    }
    assert seen[0][2]["Api-key"] == "token"


def test_service_client_429_backs_off_and_retries(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = 0
    sleeps: list[float] = []

    class Response:
        def __enter__(self) -> Response:
            return self

        def __exit__(self, *_args: object) -> None:
            return None

        def read(self) -> bytes:
            return b'{"request_id":"REQ2"}'

    def fake_urlopen(_request: Any, timeout: int) -> Response:
        nonlocal calls
        calls += 1
        if calls == 1:
            raise urllib.error.HTTPError(
                url="http://localhost/api/v2/executecommand-async",
                code=429,
                msg="rate limited",
                hdrs={"Retry-After": "0.25"},
                fp=None,
            )
        return Response()

    monkeypatch.setattr("keeper_manifest.providers.service_client.safe_urlopen", fake_urlopen)
    monkeypatch.setattr("keeper_manifest.providers.service_client.time.sleep", sleeps.append)

    client = CommanderServiceClient("http://localhost", "token")
    assert client._post_async("pam project list --format=json") == "REQ2"
    assert calls == 2
    assert sleeps == [0.25]


def test_service_client_poll_status_until_completed(monkeypatch: pytest.MonkeyPatch) -> None:
    statuses = [{"status": "running"}, {"status": "completed"}]
    sleeps: list[float] = []
    client = CommanderServiceClient("http://localhost", "token", poll_interval=0.1)

    def fake_request(method: str, path: str, body: dict[str, Any] | None = None) -> dict[str, Any]:
        assert method == "GET"
        assert path == "/api/v2/status/REQ3"
        return statuses.pop(0)

    monkeypatch.setattr(client, "_request_json", fake_request)
    monkeypatch.setattr("keeper_manifest.providers.service_client.time.sleep", sleeps.append)

    assert client._poll_status("REQ3") == {"status": "completed"}
    assert sleeps == [0.1]


def test_service_plan_refuses_configuration_relationships(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path,
) -> None:
    path = tmp_path / "env.yaml"
    path.write_text(
        """
version: "1"
name: svc-test
shared_folders:
  resources:
    uid_ref: sf.resources
    manage_users: true
    manage_records: true
    can_edit: true
    can_share: true
gateways:
  - uid_ref: gw.existing
    name: Existing Gateway
    mode: reference_existing
pam_configurations:
  - uid_ref: cfg.existing
    title: Existing Config
    environment: local
    gateway_uid_ref: gw.existing
resources:
  - uid_ref: res.db
    type: pamDatabase
    title: prod-db
    pam_configuration_uid_ref: cfg.existing
    shared_folder: resources
    database_type: mysql
    database_id: prod
    host: db.example.com
    port: "3306"
""".strip(),
        encoding="utf-8",
    )

    monkeypatch.setenv("KEEPER_SERVICE_API_KEY", "token")
    monkeypatch.setattr(
        CommanderServiceProvider,
        "discover",
        lambda self: [],
    )

    result = CliRunner().invoke(
        main,
        ["--provider", "service", "plan", str(path), "--json"],
        catch_exceptions=False,
    )

    assert result.exit_code == 4
    payload = json.loads(result.output)
    assert payload["summary"]["conflict"] > 0


# ── commander_service helper unit tests ───────────────────────────────────


def test_status_helper_falls_back_to_state() -> None:
    """_status returns lowercase value from 'state' key when 'status' absent."""
    from keeper_manifest.providers.commander_service import _status

    assert _status({"state": "Completed"}) == "completed"
    assert _status({"status": "RUNNING"}) == "running"
    assert _status({}) == ""


def test_failure_reason_extracts_first_match() -> None:
    """_failure_reason returns first non-empty value from candidate keys."""
    from keeper_manifest.providers.commander_service import _failure_reason

    payload = {"reason": "access denied", "message": "other"}
    assert _failure_reason(payload, fallback="default") == "access denied"


def test_failure_reason_fallback_when_no_keys() -> None:
    """_failure_reason returns fallback when no recognized key has value."""
    from keeper_manifest.providers.commander_service import _failure_reason

    assert _failure_reason({}, fallback="fallback text") == "fallback text"


def test_extract_json_payload_list_passthrough() -> None:
    """_extract_json_payload returns list input directly."""
    from keeper_manifest.providers.commander_service import _extract_json_payload

    result = _extract_json_payload([1, 2, 3])
    assert result == [1, 2, 3]


def test_extract_json_payload_from_records_key() -> None:
    """_extract_json_payload extracts 'records' key from dict."""
    from keeper_manifest.providers.commander_service import _extract_json_payload

    result = _extract_json_payload({"records": [{"keeper_uid": "U1"}], "other": "ignored"})
    assert result == [{"keeper_uid": "U1"}]


def test_extract_json_payload_from_stdout_key() -> None:
    """_extract_json_payload parses JSON from stdout key."""
    from keeper_manifest.providers.commander_service import _extract_json_payload

    result = _extract_json_payload({"stdout": '[{"keeper_uid": "U2"}]'})
    assert isinstance(result, list)


def test_extract_json_payload_non_dict_returns_as_is() -> None:
    """_extract_json_payload returns primitive types unchanged."""
    from keeper_manifest.providers.commander_service import _extract_json_payload

    assert _extract_json_payload(42) == 42


def test_json_or_value_empty_string_returns_list() -> None:
    """_json_or_value returns [] for empty/whitespace string."""
    from keeper_manifest.providers.commander_service import _json_or_value

    assert _json_or_value("  ") == []


def test_json_or_value_invalid_json_returns_string() -> None:
    """_json_or_value returns the original string when not valid JSON."""
    from keeper_manifest.providers.commander_service import _json_or_value

    assert _json_or_value("not json") == "not json"


def test_looks_like_record_with_record_uid() -> None:
    """_looks_like_record returns True for a record-like row with record_uid."""
    from keeper_manifest.providers.commander_service import _looks_like_record

    assert _looks_like_record({"record_uid": "X", "type": "pamMachine"})
    assert not _looks_like_record({"title": "no uid"})


def test_live_record_from_row_with_pam_resource_uid() -> None:
    """_live_record_from_row creates LiveRecord using pam_resource_uid fallback."""
    from keeper_manifest.providers.commander_service import _live_record_from_row

    row = {"pam_resource_uid": "PAM123", "title": "PAM host", "resource_type": "pamMachine"}
    live = _live_record_from_row(row)
    assert live is not None
    assert live.keeper_uid == "PAM123"


def test_live_record_from_row_returns_none_without_uid() -> None:
    """_live_record_from_row returns None when no UID key is present."""
    from keeper_manifest.providers.commander_service import _live_record_from_row

    result = _live_record_from_row({"title": "no uid", "resource_type": "pamMachine"})
    assert result is None


def test_live_record_from_row_returns_none_without_resource_type() -> None:
    """_live_record_from_row returns None when resource_type is empty."""
    from keeper_manifest.providers.commander_service import _live_record_from_row

    result = _live_record_from_row({"keeper_uid": "X", "resource_type": ""})
    assert result is None


def test_commander_resource_fallback_to_type() -> None:
    """_commander_resource returns resource_type unchanged for unmapped types."""
    from keeper_manifest.providers.commander_service import _commander_resource

    result = _commander_resource("unknown_resource_type")
    assert result == "unknown_resource_type"


def test_command_value_dict_produces_json() -> None:
    """_command_value encodes dicts as compact JSON."""
    import json

    from keeper_manifest.providers.commander_service import _command_value

    val = _command_value({"key": "value"})
    assert json.loads(val) == {"key": "value"}


def test_command_value_bool_true() -> None:
    """_command_value returns 'true'/'false' for bool values."""
    from keeper_manifest.providers.commander_service import _command_value

    assert _command_value(True) == "true"
    assert _command_value(False) == "false"


def test_keeper_uid_from_result_nested_dict() -> None:
    """_keeper_uid_from_result recursively searches nested 'result' dict."""
    from keeper_manifest.providers.commander_service import _keeper_uid_from_result

    result = {"result": {"keeper_uid": "NESTED_UID"}}
    assert _keeper_uid_from_result(result) == "NESTED_UID"


def test_keeper_uid_from_result_returns_none_when_missing() -> None:
    """_keeper_uid_from_result returns None when no UID key found."""
    from keeper_manifest.providers.commander_service import _keeper_uid_from_result

    assert _keeper_uid_from_result({"other": "data"}) is None


def test_keeper_uid_from_result_parses_stdout_json() -> None:
    """_keeper_uid_from_result searches JSON emitted through stdout."""
    from keeper_manifest.providers.commander_service import _keeper_uid_from_result

    assert _keeper_uid_from_result({"stdout": '{"record_uid": "UID_STDOUT"}'}) == "UID_STDOUT"


def test_optional_str_none_returns_none() -> None:
    """_optional_str returns None for None input."""
    from keeper_manifest.providers.commander_service import _optional_str

    assert _optional_str(None) is None
    assert _optional_str("value") == "value"
    assert _optional_str(42) == "42"


def test_b2_03_service_provider_execute_scrubs_known_secrets_from_reason_and_context() -> None:
    low_entropy_pw = "correct-horse-battery-staple-battery-staple"  # pragma: allowlist secret
    api_key_secret = "a" * 32  # pragma: allowlist secret
    safe_uid = "AbCdEfGhIjKlMnOpQrStUv"

    cmd = f'record-update --record {safe_uid} "f.password={low_entropy_pw}"'

    # 1) Failed status echoing unlabelled command secret and api_key in status payload.
    failed_client = FakeClient(
        statuses=[
            {
                "status": "failed",
                "message": f"record {safe_uid} rejected {low_entropy_pw} via {api_key_secret}",
            }
        ]
    )
    provider = CommanderServiceProvider(api_key=api_key_secret, client=failed_client)
    with pytest.raises(CapabilityError) as fail_exc:
        provider._execute(cmd)

    fail_dump = json.dumps(
        {"reason": fail_exc.value.reason, "context": fail_exc.value.context},
        default=str,
    )
    assert low_entropy_pw not in fail_dump
    assert api_key_secret not in fail_dump
    assert safe_uid in fail_dump

    # 2) Nonzero result exit_code echoing filedata secret in result stderr/data.
    filedata_secret = "passwordpasswordpassword"  # pragma: allowlist secret
    result_client = FakeClient(
        results=[
            {
                "exit_code": 2,
                "stderr": f"record {safe_uid} invalid secret {filedata_secret}",
                "raw_echo": filedata_secret,
            }
        ]
    )
    provider_res = CommanderServiceProvider(api_key=api_key_secret, client=result_client)
    with pytest.raises(CapabilityError) as res_exc:
        provider_res._execute(
            f"record-add --folder {safe_uid}",
            filedata={"fields": [{"type": "password", "value": [filedata_secret]}]},
        )

    res_dump = json.dumps(
        {"reason": res_exc.value.reason, "context": res_exc.value.context},
        default=str,
    )
    assert filedata_secret not in res_dump
    assert safe_uid in res_dump


@pytest.mark.parametrize("stage", ["post", "poll", "result"])
def test_c1b_02_service_provider_execute_scrubs_http_400_next_action_across_stages(
    monkeypatch: pytest.MonkeyPatch,
    stage: str,
) -> None:
    import io
    import shlex
    import urllib.error

    from keeper_manifest.providers import service_client as sc

    low_entropy_canary = (
        "synthetic-low-entropy-secret-for-offline-review"  # pragma: allowlist secret
    )
    filedata_secret = "synthetic-filedata-secret-for-offline-review"  # pragma: allowlist secret
    api_key_secret = "synthetic-service-key-for-offline-review"  # pragma: allowlist secret
    safe_uid = "AbCdEfGhIjKlMnOpQrStUv"

    real_client = sc.CommanderServiceClient(
        base_url="http://127.0.0.1:4020",
        api_key=api_key_secret,
    )
    original_request = real_client._request_json

    def _http_400() -> urllib.error.HTTPError:
        body = {
            "message": (
                f"record {safe_uid} rejected {low_entropy_canary} "
                f"filedata={filedata_secret} key={api_key_secret}"
            )
        }
        return urllib.error.HTTPError(
            url="http://127.0.0.1:4020/api/v2/executecommand-async",
            code=400,
            msg="Bad Request",
            hdrs={},  # type: ignore[arg-type]
            fp=io.BytesIO(json.dumps(body).encode("utf-8")),
        )

    def _routed_request(
        method: str, path: str, body: dict[str, object] | None = None
    ) -> dict[str, object]:
        if stage == "post" and method == "POST":
            return original_request(method, path, body)
        if stage == "poll" and "/status/" in path:
            return original_request(method, path, body)
        if stage == "result" and "/result/" in path:
            return original_request(method, path, body)
        if method == "POST":
            return {"request_id": "OFFLINE_SVC_REQ_1"}
        return {"status": "completed"}

    monkeypatch.setattr(real_client, "_request_json", _routed_request)
    monkeypatch.setattr(
        sc,
        "safe_urlopen",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(_http_400()),
    )

    provider = CommanderServiceProvider(
        base_url="http://127.0.0.1:4020",
        api_key=api_key_secret,
        client=real_client,
    )
    command = shlex.join(
        ["record-update", "--record", safe_uid, f"f.password={low_entropy_canary}"]
    )
    with pytest.raises(CapabilityError) as exc_info:
        provider._execute(
            command,
            filedata={"fields": [{"type": "password", "value": [filedata_secret]}]},
        )

    exc = exc_info.value
    assert isinstance(exc.__cause__, urllib.error.HTTPError)
    context_dump = json.dumps(exc.context, default=str)
    for secret in (low_entropy_canary, filedata_secret, api_key_secret):
        assert secret not in exc.reason
        assert secret not in context_dump
        assert secret not in (exc.next_action or "")
        assert secret not in str(exc)
    assert safe_uid in (exc.next_action or "") or safe_uid in context_dump


def _p3a_service(tmp_path, monkeypatch):
    from tests.test_checkpoint import _p3a_bind_session_if_available
    from tests.test_commander_service_contract import RecordService

    source = tmp_path / "service.yaml"
    source.write_text("schema: pam-environment.v1\nname: m\n")
    client = RecordService()
    client.base_url = "https://effective-service.example"
    client.api_key = "synthetic-effective-key"  # pragma: allowlist secret
    provider = CommanderServiceProvider(
        base_url="https://wrapper.example",
        api_key="synthetic-wrapper-key",  # pragma: allowlist secret
        client=client,
        folder_uid="FOLDER",
    )
    _p3a_bind_session_if_available(provider, source, "keeper-pam:resources")
    return provider, client, source


def _p3a_service_apply(provider, plan):
    method = getattr(provider, "_apply_plan_with_run_session", None)
    if method is not None:
        return method(plan, dry_run=False, run_session=provider._apply_run_session)
    return provider.apply_plan(plan, dry_run=False)


def test_p3a_service_each_row_intent_precedes_post(tmp_path, monkeypatch):
    from pathlib import Path

    from tests.test_checkpoint import _p3a_assert_intent
    from tests.test_commander_service_contract import create

    provider, client, source = _p3a_service(tmp_path, monkeypatch)
    post = client._post_async
    writes = []

    def before_post(command, filedata=None):
        if command.split()[0] == "record-add":
            ref = ("res.one", "res.two")[len(writes)]
            data = _p3a_assert_intent(source, ref)
            if writes:
                assert any(
                    e["uid_ref"] == "res.one" and e["phase"] == "verified" for e in data["events"]
                )
            writes.append(ref)
        elif command.split()[0] in {"get", "ls"} and writes:
            data = json.loads(Path(str(source) + ".keeper-manifest-journal").read_bytes())
            assert any(
                e["uid_ref"] == writes[-1] and e["phase"] == "returned" for e in data["events"]
            )
        return post(command, filedata)

    monkeypatch.setattr(client, "_post_async", before_post)
    results = _p3a_service_apply(
        provider,
        Plan("m", [create("res.one", "One"), create("res.two", "Two")], ["res.one", "res.two"]),
    )
    assert len(results) == 2 and writes == ["res.one", "res.two"]
    assert all(r.verification_state == "verified" for r in results)


def test_p3a_service_lost_response_observe_not_duplicate_create(tmp_path, monkeypatch):
    from tests.test_checkpoint import _p3a_assert_intent
    from tests.test_commander_service_contract import create

    provider, client, source = _p3a_service(tmp_path, monkeypatch)
    result = client._get_result
    interrupted = []

    def lost_response(request_id):
        response = result(request_id)
        if client.commands[int(request_id) - 1].startswith("record-add") and not interrupted:
            interrupted.append(True)
            raise KeyboardInterrupt("synthetic remote success without response")
        return response

    monkeypatch.setattr(client, "_get_result", lost_response)
    plan = Plan("m", [create("res.one", "One")], ["res.one"])
    with pytest.raises(KeyboardInterrupt):
        _p3a_service_apply(provider, plan)
    assert len(client.records) == 1
    data = _p3a_assert_intent(source, "res.one")
    assert not any(e["phase"] == "verified" for e in data["events"])
    before = len([c for c in client.commands if c.startswith("record-add")])
    # Same credentials may now address another Service profile. Unbound recovery
    # must refuse (or freshly prove ownership), never submit another create.
    second = CommanderServiceProvider(api_key="test", client=client, folder_uid="FOLDER")
    from tests.test_checkpoint import _p3a_bind_session_if_available

    _p3a_bind_session_if_available(second, source, "keeper-pam:resources")
    try:
        _p3a_service_apply(second, plan)
    except CapabilityError:
        pass
    assert len([c for c in client.commands if c.startswith("record-add")]) == before
    assert len(client.records) == 1


def test_p3a_service_account_scope_is_not_folder_only(tmp_path, monkeypatch):
    provider, client, source = _p3a_service(tmp_path, monkeypatch)
    identity = getattr(provider, "_durable_context_identity", None)
    assert callable(identity), "KM17 Service needs effective-client logical identity admission"
    context = identity()
    assert context.provider == "service" and context.folder_uid == "FOLDER"
    assert context.account_binding_verified is False
    assert context.provider_scope and "synthetic" not in context.provider_scope
    assert "https://" not in context.provider_scope
    # Wrapper fields cannot override the settings used by the injected client.
    other_wrapper = CommanderServiceProvider(
        base_url="https://different-wrapper.example",
        api_key="different-wrapper-key",  # pragma: allowlist secret
        client=client,
        folder_uid="FOLDER",
    )
    assert other_wrapper._durable_context_identity().key() == context.key()
    from tests.test_commander_service_contract import RecordService

    rebound = RecordService()
    rebound.base_url, rebound.api_key = client.base_url, client.api_key
    other_account = CommanderServiceProvider(api_key="test", client=rebound, folder_uid="FOLDER")
    assert not other_account._durable_context_identity().account_binding_verified
    from keeper_manifest.core.apply_state import ApplyStateRegistry
    from keeper_manifest.core.interfaces import VerifiedOutcome

    registry = ApplyStateRegistry()
    registry.for_scope(context, "keeper-pam:resources").record_outcome(
        VerifiedOutcome("res.one", "OLD-ACCOUNT", "create")
    )
    path = tmp_path / "state.json"
    registry.save(path)
    loaded = ApplyStateRegistry.load(path).for_scope(
        other_account._durable_context_identity(), "keeper-pam:resources"
    )
    assert loaded.resolve_ref("res.one") == "res.one"
    assert "OLD-ACCOUNT" not in path.read_text()


def test_p3a_service_partial_uncertainty_preserves_prior_verified(tmp_path, monkeypatch):
    from tests.test_checkpoint import _p3a_assert_intent
    from tests.test_commander_service_contract import create

    provider, client, source = _p3a_service(tmp_path, monkeypatch)
    original = client._get_result

    def second_response_lost(request_id):
        response = original(request_id)
        if (
            client.commands[int(request_id) - 1].startswith("record-add")
            and len(client.records) == 2
        ):
            raise KeyboardInterrupt("synthetic second row response lost")
        return response

    monkeypatch.setattr(client, "_get_result", second_response_lost)
    with pytest.raises(KeyboardInterrupt):
        _p3a_service_apply(
            provider,
            Plan("m", [create("res.one", "One"), create("res.two", "Two")], ["res.one", "res.two"]),
        )
    data = _p3a_assert_intent(source)
    assert any(e["uid_ref"] == "res.one" and e["phase"] == "verified" for e in data["events"])
    assert any(
        e["uid_ref"] == "res.two" and e["phase"] in {"intent", "uncertain"} for e in data["events"]
    )
    assert not any(e["uid_ref"] == "res.two" and e["phase"] == "verified" for e in data["events"])


# ── KM-23: Provider shared deadline & M1 RunJournal UNCERTAIN preservation ──


def test_km23_provider_execute_enforces_single_shared_operation_budget(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """CommanderServiceProvider._execute threads one monotonic deadline across submit/poll/result."""
    from keeper_manifest.providers import service_client as sc
    from keeper_manifest.providers.service_client import ServiceOperationTimeoutError

    now = [50.0]
    sleeps: list[float] = []
    timeouts_seen: list[tuple[str, float]] = []

    def clock() -> float:
        return now[0]

    def sleep_fn(dt: float) -> None:
        sleeps.append(dt)
        now[0] += max(0.0, dt)

    class _Resp:
        def __init__(self, raw: bytes) -> None:
            self._raw = raw

        def __enter__(self) -> _Resp:
            return self

        def __exit__(self, *_a: object) -> None:
            return None

        def read(self, _size: int = -1) -> bytes:
            return self._raw

    def fake_urlopen(request: Any, *, timeout: float, **_kw: object) -> _Resp:
        timeouts_seen.append((request.full_url, float(timeout)))
        if request.full_url.endswith("/executecommand-async"):
            now[0] += 3.0
            return _Resp(b'{"request_id":"REQ-PROV-1"}')
        if "/status/" in request.full_url:
            now[0] += 4.0
            return _Resp(b'{"status":"completed"}')
        now[0] += 1.0
        return _Resp(b'{"status":"success","stdout":"{\\"ok\\":true}"}')

    monkeypatch.setattr(sc, "safe_urlopen", fake_urlopen)
    client = CommanderServiceClient(
        "http://127.0.0.1:4020",
        "svc-secret-token",
        timeout=10,
        poll_interval=0.5,
        clock=clock,
        sleep_fn=sleep_fn,
    )
    provider = CommanderServiceProvider(
        base_url="http://127.0.0.1:4020",
        api_key="svc-secret-token",  # pragma: allowlist secret
        timeout=10,
        client=client,
    )

    out = provider._execute("ls --format=json")
    assert out["status"] == "success"
    assert timeouts_seen[0][1] == pytest.approx(10.0)
    assert timeouts_seen[1][1] == pytest.approx(7.0)
    assert timeouts_seen[2][1] <= 3.0 + 1e-6

    # Expiry right after poll makes 0 /result/ requests and scrubs secrets.
    timeouts_seen.clear()
    secret_canary = "provider-deadline-secret-canary"  # pragma: allowlist secret

    def expiring_urlopen(request: Any, *, timeout: float, **_kw: object) -> _Resp:
        timeouts_seen.append((request.full_url, float(timeout)))
        if request.full_url.endswith("/executecommand-async"):
            now[0] += 4.0
            return _Resp(b'{"request_id":"REQ-PROV-EXP"}')
        if "/status/" in request.full_url:
            now[0] += 6.5
            return _Resp(b'{"status":"completed"}')
        raise AssertionError("result must not run after operation deadline expired")

    monkeypatch.setattr(sc, "safe_urlopen", expiring_urlopen)
    with pytest.raises(ServiceOperationTimeoutError) as exc_info:
        provider._execute(f'record-update --record UID1 "f.password={secret_canary}"')

    dump = json.dumps(
        {
            "reason": exc_info.value.reason,
            "next_action": exc_info.value.next_action,
            "context": exc_info.value.context,
        },
        default=str,
    )
    assert secret_canary not in dump
    assert "svc-secret-token" not in dump
    assert not any("/result/" in u for u, _ in timeouts_seen)


def test_km23_provider_legacy_injected_client_never_replays_on_signature_adaptation() -> None:
    """Injected old-signature 3-method client works without TypeError replay."""

    class LegacyThreeMethodClient:
        def __init__(self) -> None:
            self.posts = 0

        def _post_async(self, command: str, filedata: dict[str, Any] | None = None) -> str:
            del command, filedata
            self.posts += 1
            return "REQ-LEGACY-1"

        def _poll_status(self, request_id: str, timeout: int | None = None) -> dict[str, Any]:
            assert request_id == "REQ-LEGACY-1"
            assert timeout == 12
            return {"status": "completed"}

        def _get_result(self, request_id: str) -> dict[str, Any]:
            assert request_id == "REQ-LEGACY-1"
            return {"status": "success", "stdout": '{"ok":1}'}

    legacy = LegacyThreeMethodClient()
    provider = CommanderServiceProvider(api_key="token", timeout=12, client=legacy)  # type: ignore[arg-type]
    res = provider._execute("ls --format=json")
    assert res["stdout"] == '{"ok":1}'
    assert legacy.posts == 1


def test_km23_apply_plan_post_submit_timeout_keeps_3a_journal_uncertain_with_zero_replay(
    tmp_path: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Accepted record-add POST followed by poll/result timeout makes 1 POST and leaves UNCERTAIN journal."""
    from keeper_manifest.providers import service_client as sc
    from keeper_manifest.providers.service_client import ServiceOperationTimeoutError
    from tests.test_checkpoint import _p3a_assert_intent, _p3a_bind_session_if_available
    from tests.test_commander_service_contract import create

    now = [1000.0]

    def clock() -> float:
        return now[0]

    def sleep_fn(dt: float) -> None:
        now[0] += max(0.0, dt)

    class _Resp:
        def __init__(self, raw: bytes) -> None:
            self._raw = raw

        def __enter__(self) -> _Resp:
            return self

        def __exit__(self, *_a: object) -> None:
            return None

        def read(self, _size: int = -1) -> bytes:
            return self._raw

    submitted_commands: list[str] = []
    req_map: dict[str, str] = {}

    def fake_urlopen(request: Any, *, timeout: float, **_kw: object) -> _Resp:
        assert timeout > 0
        url = request.full_url
        if url.endswith("/executecommand-async"):
            payload = json.loads(request.data.decode("utf-8"))
            cmd = str(payload["command"])
            submitted_commands.append(cmd)
            req_id = f"REQ-{len(submitted_commands)}"
            req_map[req_id] = cmd
            now[0] += 0.5
            return _Resp(json.dumps({"request_id": req_id}).encode("utf-8"))
        req_id = url.rsplit("/", 1)[-1]
        cmd = req_map[req_id]
        if "/status/" in url:
            if cmd.startswith("record-add "):
                now[0] += 3.0
                return _Resp(b'{"status":"running"}')
            return _Resp(b'{"status":"completed"}')
        if cmd.startswith("ls "):
            return _Resp(b'{"status":"success","result":[]}')
        if cmd.startswith("get "):
            return _Resp(
                json.dumps(
                    {
                        "status": "success",
                        "stdout": json.dumps(
                            {"uid": "FOLDER", "type": "shared_folder", "records": []}
                        ),
                    }
                ).encode("utf-8")
            )
        raise AssertionError(f"unexpected result fetch for {cmd}")

    monkeypatch.setattr(sc, "safe_urlopen", fake_urlopen)
    source = tmp_path / "service-timeout.yaml"
    source.write_text("schema: pam-environment.v1\nname: m\n", encoding="utf-8")
    real_client = CommanderServiceClient(
        base_url="http://127.0.0.1:4020",
        api_key="svc-timeout-key",  # pragma: allowlist secret
        timeout=5,
        poll_interval=1.0,
        clock=clock,
        sleep_fn=sleep_fn,
    )
    provider = CommanderServiceProvider(
        base_url="http://127.0.0.1:4020",
        api_key="svc-timeout-key",  # pragma: allowlist secret
        timeout=5,
        client=real_client,
        folder_uid="FOLDER",
    )
    _p3a_bind_session_if_available(provider, source, "keeper-pam:resources")

    plan = Plan("m", [create("res.one", "One")], ["res.one"])
    with pytest.raises(ServiceOperationTimeoutError):
        _p3a_service_apply(provider, plan)

    record_add_posts = [c for c in submitted_commands if c.startswith("record-add ")]
    assert len(record_add_posts) == 1
    journal_data = _p3a_assert_intent(source, "res.one")
    phases = [e["phase"] for e in journal_data["events"] if e.get("uid_ref") == "res.one"]
    assert "uncertain" in phases
    assert "verified" not in phases


def test_km23_provider_supports_deadline_only_partial_kwarg_client_and_raw_timeout() -> None:
    """Partial-kwarg test doubles (`deadline` without `started_at`/`op_timeout`) and raw TimeoutError work cleanly."""
    from keeper_manifest.providers.service_client import ServiceOperationTimeoutError

    class _DeadlineOnlyClient:
        def __init__(self) -> None:
            self.posts = 0
            self.seen_deadlines: list[float | None] = []

        def _post_async(
            self,
            command: str,
            filedata: dict[str, Any] | None = None,
            *,
            deadline: float | None = None,
        ) -> str:
            del command, filedata
            self.posts += 1
            self.seen_deadlines.append(deadline)
            return "REQ-PARTIAL-1"

        def _poll_status(
            self,
            request_id: str,
            timeout: int | None = None,
            *,
            deadline: float | None = None,
        ) -> dict[str, Any]:
            del timeout
            assert request_id == "REQ-PARTIAL-1"
            self.seen_deadlines.append(deadline)
            return {"status": "completed"}

        def _get_result(
            self,
            request_id: str,
            *,
            deadline: float | None = None,
        ) -> dict[str, Any]:
            assert request_id == "REQ-PARTIAL-1"
            self.seen_deadlines.append(deadline)
            return {"status": "success", "stdout": '{"ok":2}'}

    partial = _DeadlineOnlyClient()
    provider = CommanderServiceProvider(api_key="token", timeout=9, client=partial)  # type: ignore[arg-type]
    res = provider._execute("ls --format=json")
    assert res["stdout"] == '{"ok":2}'
    assert partial.posts == 1
    assert len(partial.seen_deadlines) == 3
    assert all(isinstance(d, float) for d in partial.seen_deadlines)

    class _RawTimeoutClient:
        def _post_async(self, command: str, filedata: dict[str, Any] | None = None) -> str:
            del command, filedata
            raise TimeoutError("raw socket read timed out")

        def _poll_status(self, request_id: str, timeout: int | None = None) -> dict[str, Any]:
            del request_id, timeout
            return {"status": "completed"}

        def _get_result(self, request_id: str) -> dict[str, Any]:
            del request_id
            return {}

    pw_canary = "ProviderRawTimeoutSecret123!"  # pragma: allowlist secret
    raw_provider = CommanderServiceProvider(
        api_key="raw-timeout-key",  # pragma: allowlist secret
        timeout=4,
        client=_RawTimeoutClient(),  # type: ignore[arg-type]
    )
    with pytest.raises(ServiceOperationTimeoutError) as exc_info:
        raw_provider._execute(f"record-add --title=t --password {pw_canary}")
    assert pw_canary not in str(exc_info.value)


def test_marker_from_row_inspects_all_multi_element_values_and_refuses_corrupt_or_conflicting() -> (
    None
):
    from keeper_manifest.providers.commander_service import _marker_from_row

    m1 = serialize_marker(
        encode_marker(uid_ref="res.db", manifest="m", resource_type="pamDatabase")
    )
    m2 = serialize_marker(
        encode_marker(uid_ref="res.other", manifest="m", resource_type="pamDatabase")
    )
    foreign = serialize_marker(
        {
            "manager": "foreign-tool",
            "version": "1",
            "uid_ref": "res.db",
            "manifest": "m",
            "resource_type": "pamDatabase",
        }
    )

    # Identical valid multi-element values succeed.
    assert (
        _marker_from_row({"custom": [{"label": MARKER_FIELD_LABEL, "value": [m1, m1]}]})["uid_ref"]
        == "res.db"
    )

    # Corrupt, foreign, or conflicting trailing elements are refused.
    for bad_values in ([m1, "not-json"], [m1, foreign], [m1, m2], [m1, 123]):
        with pytest.raises(CapabilityError, match="multi-element ownership marker"):
            _marker_from_row({"custom": [{"label": MARKER_FIELD_LABEL, "value": bad_values}]})

    # Conflicting duplicate marker field entries in custom list are also refused.
    with pytest.raises(CapabilityError, match="duplicate ownership marker"):
        _marker_from_row(
            {
                "custom": [
                    {"label": MARKER_FIELD_LABEL, "value": [m1]},
                    {"label": MARKER_FIELD_LABEL, "value": [m2]},
                ]
            }
        )


def test_marker_from_row_rejects_leading_corrupt_non_str_and_top_level_shadowing() -> None:
    from keeper_manifest.providers.commander_service import _marker_from_row

    m1 = serialize_marker(
        encode_marker(uid_ref="res.db", manifest="m", resource_type="pamDatabase")
    )
    m2 = serialize_marker(
        encode_marker(uid_ref="res.other", manifest="m", resource_type="pamDatabase")
    )

    # 3b: leading corrupt string before valid marker in custom list
    for bad_row in (
        {
            "custom": [
                {"label": MARKER_FIELD_LABEL, "value": "not-json"},
                {"label": MARKER_FIELD_LABEL, "value": m1},
            ]
        },
        {
            "custom": [
                {"label": MARKER_FIELD_LABEL, "value": ["not-json"]},
                {"label": MARKER_FIELD_LABEL, "value": [m1]},
            ]
        },
        {MARKER_FIELD_LABEL: "not-json", "custom": [{"label": MARKER_FIELD_LABEL, "value": [m1]}]},
    ):
        with pytest.raises(CapabilityError, match="corrupt duplicate ownership marker"):
            _marker_from_row(bad_row)

    # 3c: top-level MARKER_FIELD_LABEL must not shadow conflicting custom marker
    for shadow_row in (
        {
            MARKER_FIELD_LABEL: m1,
            "custom": [{"label": MARKER_FIELD_LABEL, "value": [m2]}],
        },
        {
            MARKER_FIELD_LABEL: m1,
            "custom": {MARKER_FIELD_LABEL: m2},
        },
    ):
        with pytest.raises(CapabilityError, match="conflicting duplicate ownership marker"):
            _marker_from_row(shadow_row)

    # 3d: duplicate primary-marker-label keys in top-level row or custom Mapping
    for dup_key_row in (
        {MARKER_FIELD_LABEL: m1, "KEEPER_DECLARATIVE_MANAGER": m2},
        {"custom": {MARKER_FIELD_LABEL: m1, "KEEPER_DECLARATIVE_MANAGER": m2}},
    ):
        with pytest.raises(CapabilityError, match="conflicting duplicate ownership marker"):
            _marker_from_row(dup_key_row)

    # 3f: non-str/non-list value paired with valid marker (or standalone)
    for non_str_row in (
        {
            "custom": [
                {"label": MARKER_FIELD_LABEL, "value": 12345},
                {"label": MARKER_FIELD_LABEL, "value": m1},
            ]
        },
        {"custom": [{"label": MARKER_FIELD_LABEL, "value": 12345}]},
        {MARKER_FIELD_LABEL: 12345, "custom": [{"label": MARKER_FIELD_LABEL, "value": [m1]}]},
    ):
        with pytest.raises(CapabilityError, match="string or list"):
            _marker_from_row(non_str_row)
