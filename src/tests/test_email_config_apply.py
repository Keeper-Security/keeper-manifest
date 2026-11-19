"""Mock-level tests for the ``keeper-email.v1`` outbound email quick win.

Covers typed-model validation, desired-vs-live diff, the Commander create-kwarg
mapping (``email-config create``), the apply helper against fake command
objects, and the MockProvider offline simulation. No live tenant required.
"""

from __future__ import annotations

from typing import Any

import pytest

from keeper_manifest.core.diff import ChangeKind
from keeper_manifest.core.email_diff import compute_email_diff
from keeper_manifest.core.errors import CapabilityError, SchemaError
from keeper_manifest.core.models_email import (
    EMAIL_FAMILY,
    load_email_manifest,
)
from keeper_manifest.providers._commander.email_config import (
    apply_email_config_changes,
    build_create_kwargs,
)
from keeper_manifest.providers._commander_handlers.email_config import EmailConfigHandler
from keeper_manifest.providers.mock import MockProvider


def _smtp_doc() -> dict[str, Any]:
    return {
        "schema": EMAIL_FAMILY,
        "name": "acme-email",
        "configs": [
            {
                "uid_ref": "email.smtp-primary",
                "name": "Acme SMTP",
                "provider": "smtp",
                "from_address": "noreply@acme.example.com",
                "smtp_host": "smtp.acme.example.com",
                "smtp_port": 587,
                "smtp_username": "mailer",
                "smtp_use_tls": True,
                "secret_ref": "keeper-vault:records:SMTP_PASSWORD_UID",
            }
        ],
    }


def test_model_loads_smtp_config() -> None:
    manifest = load_email_manifest(_smtp_doc())
    assert manifest.email_schema == EMAIL_FAMILY
    assert manifest.configs[0].provider == "smtp"
    assert manifest.configs[0].smtp_port == 587
    assert manifest.iter_uid_refs() == [("email.smtp-primary", "email_config")]


def test_model_rejects_wrong_schema() -> None:
    doc = _smtp_doc()
    doc["schema"] = "keeper-vault.v1"
    with pytest.raises(SchemaError):
        load_email_manifest(doc)


def test_model_requires_smtp_host_for_smtp_provider() -> None:
    doc = _smtp_doc()
    del doc["configs"][0]["smtp_host"]
    with pytest.raises(SchemaError):
        load_email_manifest(doc)


def test_model_rejects_duplicate_names() -> None:
    doc = _smtp_doc()
    dup = dict(doc["configs"][0])
    dup["uid_ref"] = "email.smtp-dup"
    doc["configs"].append(dup)
    with pytest.raises(SchemaError):
        load_email_manifest(doc)


def test_diff_create_on_empty_tenant() -> None:
    manifest = load_email_manifest(_smtp_doc())
    changes = compute_email_diff(manifest, None)
    assert len(changes) == 1
    assert changes[0].kind is ChangeKind.CREATE
    assert changes[0].title == "Acme SMTP"


def test_diff_noop_when_live_matches() -> None:
    manifest = load_email_manifest(_smtp_doc())
    desired = manifest.configs[0].model_dump(mode="python", exclude_none=True, by_alias=True)
    changes = compute_email_diff(manifest, {"Acme SMTP": desired})
    assert [c.kind for c in changes] == [ChangeKind.NOOP]


def test_diff_update_when_field_drifts() -> None:
    manifest = load_email_manifest(_smtp_doc())
    live = manifest.configs[0].model_dump(mode="python", exclude_none=True, by_alias=True)
    live["smtp_port"] = 2525
    changes = compute_email_diff(manifest, {"Acme SMTP": live})
    assert changes[0].kind is ChangeKind.UPDATE
    assert changes[0].after["smtp_port"] == 587


def test_email_missing_reference_evidence_is_conflict() -> None:
    manifest = load_email_manifest(_smtp_doc())
    live = manifest.configs[0].model_dump(mode="python", exclude_none=True)
    live.pop("secret_ref")
    live.pop("uid_ref")
    changes = compute_email_diff(manifest, {"Acme SMTP": live})
    assert changes[0].kind is ChangeKind.CONFLICT
    assert "reference" in (changes[0].reason or "")


def test_email_update_preserves_uid_and_never_deletes() -> None:
    manifest = load_email_manifest(_smtp_doc())
    live = manifest.configs[0].model_dump(mode="python", exclude_none=True)
    live["smtp_port"] = 25
    live["record_uid"] = "stable-uid"
    live.update(
        _current_owner=True,
        _ownership={
            "manager": "keeper-pam-declarative",
            "version": "1",
            "manifest": manifest.name,
            "uid_ref": manifest.configs[0].uid_ref,
        },
    )
    changes = compute_email_diff(manifest, {"Acme SMTP": live})
    create, delete = _FakeCommand(), _FakeCommand()
    updates = []

    def update(params, change, kwargs):
        updates.append((change, kwargs))
        return "stable-uid"

    outcomes = apply_email_config_changes(
        params=object(),
        changes=changes,
        create_command=create,
        delete_command=delete,
        resolve_secret=lambda ref: "resolved",
        update_config=update,
    )
    assert outcomes[0].keeper_uid == "stable-uid"
    # pragma: allowlist nextline secret - Mock SMTP resolved-value placeholder.
    assert updates[0][1]["smtp_password"] == "resolved"
    assert updates[0][1]["smtp_host"] == "smtp.acme.example.com"
    assert create.calls == delete.calls == []


def test_email_changed_reference_updates_and_unchanged_reference_converges() -> None:
    manifest = load_email_manifest(_smtp_doc())
    live = manifest.configs[0].model_dump(mode="python", exclude_none=True)
    live["record_uid"] = "stable-uid"
    live.update(
        _current_owner=True,
        _ownership={
            "manager": "keeper-pam-declarative",
            "version": "1",
            "manifest": manifest.name,
            "uid_ref": manifest.configs[0].uid_ref,
        },
    )
    assert compute_email_diff(manifest, {"Acme SMTP": live})[0].kind is ChangeKind.NOOP
    # pragma: allowlist nextline secret - Synthetic KSM reference; no credential value.
    live["secret_ref"] = "keeper-vault:records:OLD"
    assert compute_email_diff(manifest, {"Acme SMTP": live})[0].kind is ChangeKind.UPDATE


def test_incomplete_email_replacement_is_rejected_before_delete() -> None:
    from keeper_manifest.core.diff import Change

    change = Change(
        ChangeKind.UPDATE, "email.test", "email_config", "Existing", after={"smtp_port": 587}
    )
    create, delete = _FakeCommand(), _FakeCommand()
    with pytest.raises(CapabilityError):
        apply_email_config_changes(
            params=object(), changes=[change], create_command=create, delete_command=delete
        )
    assert delete.calls == []
    assert create.calls == []


def test_diff_skip_unmanaged_live_by_default() -> None:
    manifest = load_email_manifest(_smtp_doc())
    changes = compute_email_diff(manifest, {"Stale Config": {"name": "Stale Config"}})
    kinds = {c.title: c.kind for c in changes}
    assert kinds["Acme SMTP"] is ChangeKind.CREATE
    assert kinds["Stale Config"] is ChangeKind.SKIP


def test_diff_never_deletes_unmanaged_even_when_allowed() -> None:
    manifest = load_email_manifest(_smtp_doc())
    changes = compute_email_diff(
        manifest, {"Stale Config": {"name": "Stale Config"}}, allow_delete=True
    )
    kinds = {c.title: c.kind for c in changes}
    assert kinds["Stale Config"] is ChangeKind.SKIP


def test_build_create_kwargs_dry_run_redacts_secret() -> None:
    manifest = load_email_manifest(_smtp_doc())
    payload = manifest.configs[0].model_dump(mode="python", exclude_none=True, by_alias=True)
    kwargs = build_create_kwargs(payload, resolve_secret=None, dry_run=True)
    assert kwargs["smtp_password"] == "***secret_ref***"
    assert kwargs["smtp_host"] == "smtp.acme.example.com"
    assert kwargs["provider"] == "smtp"


def test_build_create_kwargs_resolves_secret() -> None:
    manifest = load_email_manifest(_smtp_doc())
    payload = manifest.configs[0].model_dump(mode="python", exclude_none=True, by_alias=True)
    kwargs = build_create_kwargs(
        payload,
        resolve_secret=lambda ref: "resolved-" + ref.rsplit(":", 1)[-1],
        dry_run=False,
    )
    assert kwargs["smtp_password"] == "resolved-SMTP_PASSWORD_UID"


def test_build_create_kwargs_requires_resolver_outside_dry_run() -> None:
    manifest = load_email_manifest(_smtp_doc())
    payload = manifest.configs[0].model_dump(mode="python", exclude_none=True, by_alias=True)
    with pytest.raises(CapabilityError):
        build_create_kwargs(payload, resolve_secret=None, dry_run=False)


class _FakeCommand:
    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []

    def execute(self, params: Any, **kwargs: Any) -> str:
        self.calls.append(kwargs)
        return "ok"


def test_apply_create_calls_create_command() -> None:
    manifest = load_email_manifest(_smtp_doc())
    changes = compute_email_diff(manifest, None)
    create, delete = _FakeCommand(), _FakeCommand()
    outcomes = apply_email_config_changes(
        params=object(),
        changes=changes,
        create_command=create,
        delete_command=delete,
        resolve_secret=lambda ref: "secret",
        dry_run=False,
    )
    assert outcomes[0].action == "create"
    assert len(create.calls) == 1
    assert create.calls[0]["name"] == "Acme SMTP"
    assert create.calls[0]["smtp_password"] == "secret"
    assert delete.calls == []


def test_email_update_without_verified_native_writer_refuses_before_writes() -> None:
    manifest = load_email_manifest(_smtp_doc())
    live = manifest.configs[0].model_dump(mode="python", exclude_none=True)
    live["smtp_port"] = 25
    changes = compute_email_diff(manifest, {"Acme SMTP": live})
    create, delete = _FakeCommand(), _FakeCommand()
    with pytest.raises(CapabilityError, match="in-place"):
        apply_email_config_changes(
            params=object(),
            changes=changes,
            create_command=create,
            delete_command=delete,
            resolve_secret=lambda ref: "secret",
        )
    assert create.calls == delete.calls == []


def test_apply_dry_run_does_not_call_commands() -> None:
    manifest = load_email_manifest(_smtp_doc())
    changes = compute_email_diff(manifest, None)
    create, delete = _FakeCommand(), _FakeCommand()
    outcomes = apply_email_config_changes(
        params=object(),
        changes=changes,
        create_command=create,
        delete_command=delete,
        dry_run=True,
    )
    assert outcomes[0].details["dry_run"] is True
    assert outcomes[0].details["commander_create_kwargs"]["smtp_password"] == "***secret_ref***"
    assert create.calls == []
    assert delete.calls == []


def test_mock_provider_apply_email_config_plan() -> None:
    manifest = load_email_manifest(_smtp_doc())
    provider = MockProvider()
    outcomes = provider.apply_email_config_plan(manifest, None, dry_run=False)
    assert [o.action for o in outcomes] == ["create"]
    assert outcomes[0].keeper_uid  # stable uid minted offline


def test_mock_provider_apply_email_config_plan_dry_run() -> None:
    manifest = load_email_manifest(_smtp_doc())
    provider = MockProvider()
    outcomes = provider.apply_email_config_plan(manifest, None, dry_run=True)
    assert outcomes[0].details["dry_run"] is True
    assert outcomes[0].keeper_uid == ""


def test_email_config_handler_discovers_and_normalises_rows() -> None:
    handler = EmailConfigHandler(
        run_cmd=lambda _args: (
            '{"configs":[{"name":"Primary","provider":"smtp","fromAddress":"noreply@example.com"}]}'
        ),
        get_keeper_params=object,
    )

    assert handler.discover_email_configs(object()) == {
        "Primary": {
            "name": "Primary",
            "provider": "smtp",
            "from_address": "noreply@example.com",
            "from_name": None,
            "folder": None,
            "smtp_host": None,
            "smtp_port": None,
            "smtp_username": None,
            "smtp_use_tls": None,
            "smtp_use_ssl": None,
            "aws_region": None,
            "aws_access_key": None,
            "oauth_client_id": None,
            "oauth_tenant_id": None,
        }
    }


def test_email_config_handler_resolves_secret_ref_from_vault_record() -> None:
    calls: list[list[str]] = []

    def run_cmd(args: list[str]) -> str:
        calls.append(args)
        return '{"password":"smtp-secret"}'

    handler = EmailConfigHandler(run_cmd=run_cmd, get_keeper_params=object)

    assert handler.resolve_email_secret_ref("keeper-vault:records:REC_UID") == "smtp-secret"
    assert calls == [["get", "REC_UID", "--format", "json"]]


def test_email_native_update_preserves_unrelated_fields_and_commits_reference_after_readback(
    monkeypatch,
):
    import types

    import keeper_manifest.providers._commander_handlers.email_config as module
    from keeper_manifest.core.diff import Change

    fields = [
        types.SimpleNamespace(type="login", value=["old-login"], label=""),
        types.SimpleNamespace(type="password", value=["old"], label=""),
    ]
    custom = [
        types.SimpleNamespace(type="text", label="__email_config__", value=["true"]),
        types.SimpleNamespace(type="text", label="provider", value=["smtp"]),
        types.SimpleNamespace(type="text", label="unrelated", value=["retain"]),
        types.SimpleNamespace(
            type="text",
            label="keeper_manifest_email",
            value=[
                # pragma: allowlist nextline secret - Synthetic KSM reference; no credential value.
                '{"manager":"keeper-pam-declarative","version":"1","manifest":"acme-email","uid_ref":"email.smtp-primary","secret_ref":"keeper-vault:records:OLD"}'
            ],
        ),
    ]
    record = types.SimpleNamespace(
        record_uid="stable-uid", title="Acme SMTP", fields=fields, custom=custom
    )
    writes = []
    vault = types.SimpleNamespace(
        KeeperRecord=types.SimpleNamespace(load=lambda params, uid: record),
        TypedRecord=types.SimpleNamespace,
        TypedField=types.SimpleNamespace(
            new_field=lambda typ, val, label="": types.SimpleNamespace(
                type=typ, value=[val], label=label
            )
        ),
    )
    management = types.SimpleNamespace(
        update_record=lambda params, rec: writes.append(
            [(f.label, list(f.value)) for f in rec.custom]
        )
    )
    modules = {
        "keepercommander.vault": vault,
        "keepercommander.record_management": management,
        "keepercommander.api": types.SimpleNamespace(sync_down=lambda params: None),
    }
    original = module.importlib.import_module
    monkeypatch.setattr(
        module.importlib, "import_module", lambda name: modules.get(name) or original(name)
    )
    change = Change(
        ChangeKind.UPDATE,
        "email.smtp-primary",
        "email_config",
        "Acme SMTP",
        keeper_uid="stable-uid",
        manifest_name="acme-email",
        before={"record_uid": "stable-uid"},
        # pragma: allowlist nextline secret - Synthetic KSM reference in mocked update.
        after={"secret_ref": "keeper-vault:records:NEW"},
    )
    handler = EmailConfigHandler(run_cmd=lambda args: "", get_keeper_params=object)
    uid = handler._update_email_record(
        types.SimpleNamespace(),
        change,
        {
            "name": "Acme SMTP",
            "provider": "smtp",
            "smtp_host": "new.host",
            # pragma: allowlist nextline secret - Mock SMTP resolved-value placeholder.
            "smtp_password": "resolved",
        },
    )
    assert uid == "stable-uid"
    assert len(writes) == 2
    assert next(v for k, v in writes[0] if k == "keeper_manifest_email") == [
        # pragma: allowlist nextline secret - Synthetic KSM reference; no credential value.
        '{"manager":"keeper-pam-declarative","version":"1","manifest":"acme-email","uid_ref":"email.smtp-primary","secret_ref":"keeper-vault:records:OLD"}'
    ]
    assert "NEW" in next(v for k, v in writes[1] if k == "keeper_manifest_email")[0]
    assert next(f.value for f in record.custom if f.label == "unrelated") == ["retain"]
    assert next(f.value for f in record.fields if f.type == "password") == ["resolved"]


def test_email_native_update_missing_ownership_refuses_before_writes(monkeypatch):
    import types

    import keeper_manifest.providers._commander_handlers.email_config as module
    from keeper_manifest.core.diff import Change

    record = types.SimpleNamespace(record_uid="stable", title="name", fields=[], custom=[])
    writes = []
    modules = {
        "keepercommander.vault": types.SimpleNamespace(
            KeeperRecord=types.SimpleNamespace(load=lambda p, u: record),
            TypedRecord=types.SimpleNamespace,
        ),
        "keepercommander.record_management": types.SimpleNamespace(
            update_record=lambda *a: writes.append(a)
        ),
        "keepercommander.api": types.SimpleNamespace(sync_down=lambda p: None),
    }
    monkeypatch.setattr(module.importlib, "import_module", lambda name: modules[name])
    handler = EmailConfigHandler(run_cmd=lambda a: "", get_keeper_params=object)
    with pytest.raises(CapabilityError, match="ownership"):
        handler._update_email_record(
            types.SimpleNamespace(),
            Change(
                ChangeKind.UPDATE,
                "ref",
                "email_config",
                "name",
                keeper_uid="stable",
                manifest_name="mine",
            ),
            {"provider": "smtp"},
        )
    assert not writes


def test_email_mapping_discovery_preserves_verified_reference(monkeypatch):
    import json
    import types

    import keeper_manifest.providers._commander_handlers.email_config as module

    marker = {
        "manager": "keeper-pam-declarative",
        "version": "1",
        "manifest": "mine",
        "uid_ref": "ref",
        # pragma: allowlist nextline secret - Synthetic KSM reference in ownership-marker fixture.
        "secret_ref": "keeper-vault:records:SECRET",
    }
    record = types.SimpleNamespace(
        custom=[types.SimpleNamespace(label="keeper_manifest_email", value=[json.dumps(marker)])]
    )
    modules = {
        module._EMAIL_COMMANDS_MODULE: types.SimpleNamespace(
            _is_owned_email_config_record=lambda p, u: True,
            load_email_config_from_record=lambda p, u: types.SimpleNamespace(
                name="name", provider="smtp"
            ),
        ),
        "keepercommander.vault": types.SimpleNamespace(
            KeeperRecord=types.SimpleNamespace(load=lambda p, u: record)
        ),
    }
    monkeypatch.setattr(module.importlib, "import_module", lambda name: modules[name])
    handler = EmailConfigHandler(
        run_cmd=lambda a: '[{"name":"name","record_uid":"UID"}]', get_keeper_params=object
    )
    for source in ({"name": "mine"}, types.SimpleNamespace(name="mine")):
        assert handler.discover_email_configs(source)["name"]["secret_ref"] == marker["secret_ref"]


def test_email_create_cannot_claim_preexisting_or_unverified_record(monkeypatch):
    import types

    import keeper_manifest.providers._commander_handlers.email_config as module

    params = types.SimpleNamespace()
    modules = {
        "keepercommander.api": types.SimpleNamespace(sync_down=lambda p: None),
        module._EMAIL_COMMANDS_MODULE: types.SimpleNamespace(
            find_email_config_record=lambda p, n: "OLD_UID"
        ),
    }
    monkeypatch.setattr(module.importlib, "import_module", lambda name: modules[name])
    handler = EmailConfigHandler(run_cmd=lambda a: "", get_keeper_params=lambda: params)
    handler._email_create_before = {"name": {"OLD_UID"}}
    from keeper_manifest.core.diff import Change

    with pytest.raises(CapabilityError, match="preexisting|new record"):
        handler._record_email_created(
            params,
            Change(ChangeKind.CREATE, "ref", "email_config", "name", after={"provider": "smtp"}),
            {"provider": "smtp"},
        )


def test_native_email_create_tracks_sdk_returned_uid_without_name_adoption(monkeypatch):
    import types

    import keeper_manifest.providers._commander_handlers.email_config as module

    class Config:
        def __init__(self, **kwargs):
            self.__dict__.update(kwargs)

    calls = []
    sdk = types.SimpleNamespace(
        EmailConfig=Config,
        create_email_config_record=lambda p, c, f: calls.append((c, f)) or "CREATED_UID",
    )
    monkeypatch.setattr(module.importlib, "import_module", lambda name: sdk)
    handler = EmailConfigHandler(run_cmd=lambda a: "", get_keeper_params=object)
    assert (
        handler._create_email_record(
            object(),
            name="Name",
            provider="smtp",
            from_address="from@example.test",
            smtp_password="secret",
        )
        == "CREATED_UID"
    )
    assert handler._created_email_uids == {"Name": "CREATED_UID"}
    assert calls[0][0].smtp_password == "secret"


def test_email_orphan_delete_requires_scoped_canonical_ownership_and_uid():
    from keeper_manifest.core.metadata import MANAGER_NAME, MARKER_VERSION

    manifest = load_email_manifest({"schema": EMAIL_FAMILY, "name": "ours", "configs": []})
    owned = {
        "name": "Owned",
        "record_uid": "OWNED_UID",
        "_current_owner": True,
        "_ownership": {
            "manager": MANAGER_NAME,
            "version": MARKER_VERSION,
            "manifest": "ours",
            "uid_ref": "owned",
        },
    }
    foreign = {
        **owned,
        "name": "Foreign",
        "record_uid": "FOREIGN_UID",
        "_ownership": {**owned["_ownership"], "manifest": "foreign"},
    }
    rows = compute_email_diff(
        manifest,
        {
            "Owned": owned,
            "Foreign": foreign,
            "Unmanaged": {"name": "Unmanaged", "record_uid": "UNMANAGED"},
        },
        allow_delete=True,
    )
    deletes = [change for change in rows if change.kind is ChangeKind.DELETE]
    assert (
        len(deletes) == 1 and deletes[0].keeper_uid == "OWNED_UID" and deletes[0].uid_ref == "owned"
    )


def test_email_foreign_name_conflicts_and_same_identity_rename_preserves_uid():
    from keeper_manifest.core.metadata import MANAGER_NAME, MARKER_VERSION

    manifest = load_email_manifest(_smtp_doc())
    row = manifest.configs[0].model_dump(exclude_none=True)
    row.update(
        record_uid="UID",
        _current_owner=True,
        _ownership={
            "manager": MANAGER_NAME,
            "version": MARKER_VERSION,
            "manifest": "foreign",
            "uid_ref": manifest.configs[0].uid_ref,
        },
    )
    assert compute_email_diff(manifest, {row["name"]: row})[0].kind is ChangeKind.CONFLICT
    row["_ownership"]["manifest"] = manifest.name
    row["name"] = "Old Name"
    changes = compute_email_diff(manifest, {"Old Name": row}, allow_delete=True)
    assert (
        len(changes) == 1
        and changes[0].kind is ChangeKind.UPDATE
        and changes[0].keeper_uid == "UID"
    )


def test_email_delete_without_uid_verified_native_writer_never_calls_name_delete():
    from keeper_manifest.core.diff import Change

    create, delete = _FakeCommand(), _FakeCommand()
    with pytest.raises(CapabilityError, match="UID|verified"):
        apply_email_config_changes(
            object(),
            [Change(ChangeKind.DELETE, "ref", "email_config", "Foreign")],
            create_command=create,
            delete_command=delete,
        )
    assert not create.calls and not delete.calls


def test_public_email_delete_rechecks_fresh_ownership_and_deletes_by_uid(monkeypatch):
    import json
    import types

    import keeper_manifest.providers._commander_handlers.email_config as module
    from keeper_manifest.core.diff import Change
    from keeper_manifest.core.metadata import MANAGER_NAME, MARKER_VERSION
    from keeper_manifest.core.planner import Plan

    marker = {
        "manager": MANAGER_NAME,
        "version": MARKER_VERSION,
        "manifest": "ours",
        "uid_ref": "ref",
    }
    record = types.SimpleNamespace(
        record_uid="UID",
        custom=[types.SimpleNamespace(label="keeper_manifest_email", value=[json.dumps(marker)])],
    )
    params = types.SimpleNamespace(record_cache={"UID": {}})
    calls = []

    class Remove:
        def execute(self, p, **kwargs):
            calls.append(kwargs)
            p.record_cache.pop(kwargs["record"])

    email = types.SimpleNamespace(
        EmailConfigCreateCommand=object,
        EmailConfigDeleteCommand=lambda: types.SimpleNamespace(
            execute=lambda *a, **k: pytest.fail("unsafe name delete")
        ),
        _is_owned_email_config_record=lambda p, u: True,
    )
    modules = {
        module._EMAIL_COMMANDS_MODULE: email,
        "keepercommander.vault": types.SimpleNamespace(
            KeeperRecord=types.SimpleNamespace(load=lambda p, u: record),
            TypedRecord=types.SimpleNamespace,
        ),
        "keepercommander.commands.record": types.SimpleNamespace(RecordRemoveCommand=Remove),
        "keepercommander.api": types.SimpleNamespace(sync_down=lambda p: None),
    }
    monkeypatch.setattr(module.importlib, "import_module", lambda name: modules[name])
    monkeypatch.setattr(module, "_ensure_keepercommander_version_for_apply", lambda: None)
    handler = EmailConfigHandler(run_cmd=lambda a: "", get_keeper_params=lambda: params)
    change = Change(
        ChangeKind.DELETE,
        "ref",
        "email_config",
        "Name",
        keeper_uid="UID",
        manifest_name="ours",
        before={"record_uid": "UID"},
    )
    outcome = handler.apply_email_config_plan(Plan("ours", [change], allow_delete=True))[0]
    assert (
        outcome.action == "delete"
        and outcome.keeper_uid == "UID"
        and calls == [{"record": "UID", "force": True}]
    )
    params.record_cache["UID"] = {}
    calls.clear()
    marker["manifest"] = "foreign"
    record.custom[0].value = [json.dumps(marker)]
    with pytest.raises(CapabilityError, match="ownership"):
        handler.apply_email_config_plan(Plan("ours", [change], allow_delete=True))
    assert not calls


def test_a2_04_email_cold_session_syncs_once_skips_populated_and_wraps_command_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import json
    import types

    from keepercommander.error import CommandError
    from keepercommander.params import KeeperParams

    import keeper_manifest.providers._commander_handlers.email_config as handler_mod
    from keeper_manifest.core.diff import Change
    from keeper_manifest.core.metadata import MANAGER_NAME, MARKER_VERSION
    from keeper_manifest.core.planner import Plan

    cold_params = KeeperParams()
    cold_params.session_token = "email-cold-session-tok"  # pragma: allowlist secret
    assert cold_params.record_cache == {}

    marker = {
        "manager": MANAGER_NAME,
        "version": MARKER_VERSION,
        "manifest": "ours",
        "uid_ref": "smtp.primary",
    }
    record = types.SimpleNamespace(
        record_uid="EMAIL_UID_1",
        custom=[types.SimpleNamespace(label="keeper_manifest_email", value=[json.dumps(marker)])],
    )
    sync_calls: list[object] = []

    def fake_sync_down(p: KeeperParams) -> None:
        sync_calls.append(p)
        p.record_cache["EMAIL_UID_1"] = {"record_uid": "EMAIL_UID_1"}

    monkeypatch.setattr("keepercommander.api.sync_down", fake_sync_down)

    modules = {
        handler_mod._EMAIL_COMMANDS_MODULE: types.SimpleNamespace(
            _is_owned_email_config_record=lambda p, u: u in p.record_cache,
            load_email_config_from_record=lambda p, u: (
                types.SimpleNamespace(name="Primary SMTP", provider="smtp")
                if u in p.record_cache
                else None
            ),
        ),
        "keepercommander.vault": types.SimpleNamespace(
            KeeperRecord=types.SimpleNamespace(
                load=lambda p, u: record if u in p.record_cache else None
            ),
        ),
        "keepercommander.api": types.SimpleNamespace(sync_down=fake_sync_down),
    }
    monkeypatch.setattr(handler_mod.importlib, "import_module", lambda name: modules[name])

    handler = EmailConfigHandler(
        run_cmd=lambda _a: '[{"name":"Primary SMTP","record_uid":"EMAIL_UID_1"}]',
        get_keeper_params=lambda: cold_params,
    )
    discovered = handler.discover_email_configs({"name": "ours"})
    assert len(sync_calls) == 1
    assert "Primary SMTP" in discovered

    # Populated record_cache on a fresh KeeperParams must NOT trigger sync_down.
    populated_params = KeeperParams()
    populated_params.session_token = "email-warm-session-tok"  # pragma: allowlist secret
    populated_params.record_cache["EMAIL_UID_1"] = {"record_uid": "EMAIL_UID_1"}
    sync_calls.clear()
    warm_handler = EmailConfigHandler(
        run_cmd=lambda _a: '[{"name":"Primary SMTP","record_uid":"EMAIL_UID_1"}]',
        get_keeper_params=lambda: populated_params,
    )
    assert "Primary SMTP" in warm_handler.discover_email_configs({"name": "ours"})
    assert sync_calls == []

    # CommandError during apply_email_config_changes wraps into redacted CapabilityError from exc.
    secret_pw = "a" * 32  # pragma: allowlist secret

    class FailingCreateCmd:
        def execute(self, _params: object, **_kwargs: object) -> None:
            raise CommandError("email-config", f"SMTP auth rejected secret {secret_pw}")

    create_change = Change(
        ChangeKind.CREATE,
        "smtp.primary",
        "email_config",
        "Primary SMTP",
        after={
            "name": "Primary SMTP",
            "provider": "smtp",
            "from_address": "noreply@example.test",
            "smtp_host": "smtp.example.test",
            "smtp_password": secret_pw,
        },
    )
    with pytest.raises(CapabilityError) as exc_info:
        apply_email_config_changes(
            object(),
            [create_change],
            create_command=FailingCreateCmd(),
            delete_command=_FakeCommand(),
        )
    assert isinstance(exc_info.value.__cause__, CommandError)
    assert secret_pw not in str(exc_info.value)

    # CommandError in EmailConfigHandler.discover_email_configs also wraps into CapabilityError.
    broken_modules = {
        **modules,
        handler_mod._EMAIL_COMMANDS_MODULE: types.SimpleNamespace(
            _is_owned_email_config_record=lambda _p, _u: True,
            load_email_config_from_record=lambda _p, _u: (_ for _ in ()).throw(
                CommandError("email-config", "vault record corrupt")
            ),
        ),
    }
    monkeypatch.setattr(handler_mod.importlib, "import_module", lambda name: broken_modules[name])
    with pytest.raises(CapabilityError) as disc_exc:
        warm_handler.discover_email_configs({"name": "ours"})
    assert isinstance(disc_exc.value.__cause__, CommandError)
    _ = Plan


def test_c2_07_cli_plan_keeper_email_example_emits_ordered_changes() -> None:
    """C2-07: keeper-manifest plan on keeper-email.v1 must not crash with TypeError."""
    import json
    from pathlib import Path

    from click.testing import CliRunner

    from keeper_manifest.cli import main

    example_path = (
        Path(__file__).resolve().parents[2] / "examples" / "email" / "acme-outbound-email.yaml"
    )
    result = CliRunner().invoke(
        main,
        ["--provider", "mock", "plan", str(example_path), "--json"],
        catch_exceptions=False,
    )
    assert result.exit_code == 2, result.output
    payload = json.loads(result.output)
    assert payload["summary"]["create"] >= 1
    assert [ch["kind"] for ch in payload["changes"]] == ["create"] * len(payload["changes"])
