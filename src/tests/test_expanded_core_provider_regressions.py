"""Observed regressions from the expanded provider audit, with no live calls."""

from __future__ import annotations

import subprocess
from types import SimpleNamespace
from typing import Any

import pytest

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.metadata import encode_marker
from keeper_manifest.core.planner import Plan
from keeper_manifest.core.redact import redact
from keeper_manifest.providers._commander_handlers._enterprise_helpers import _EnterpriseApplyCtx
from keeper_manifest.providers._commander_handlers.enterprise import EnterpriseHandler
from keeper_manifest.providers._commander_handlers.ksm import KsmHandler
from keeper_manifest.providers._commander_handlers.msp_target_admin_bootstrap import (
    MspTargetAdminBootstrapHandler,
)
from keeper_manifest.providers._commander_handlers.sharing import SharingHandler
from keeper_manifest.providers.commander_cli import CommanderCliProvider


def _provider() -> CommanderCliProvider:
    provider = CommanderCliProvider.__new__(CommanderCliProvider)
    provider._service_mode = False
    provider._keeper_params = None
    provider._keeper_login_attempted = True
    provider._config = None
    provider._password = None
    provider._bin = "keeper"
    provider._bin_path = "keeper"
    provider._service_timeout = 1
    provider._can_attempt_in_process_login = lambda: False
    return provider


def test_nested_batch_keeps_outer_queue_and_flushes_only_once() -> None:
    provider = _provider()
    batches: list[list[list[str]]] = []
    provider._run_batch_cmds = lambda rows: batches.append(rows) or ""
    first = ["rm", "--force", "A"]
    second = ["rm", "--force", "B"]
    with provider.batch_commands_scope():
        provider._run_cmd(first)
        with provider.batch_commands_scope():
            provider._run_cmd(second)
        assert batches == []
    assert batches == [[first, second]]


@pytest.mark.parametrize("route", ["service", "in_process"])
def test_batch_scope_preserves_selected_transport(route: str) -> None:
    provider = _provider()
    calls: list[list[str]] = []
    provider._service_mode = route == "service"
    provider._can_attempt_in_process_login = lambda: route == "in_process"
    provider._run_service_mode_cmd = lambda args: calls.append(args) or ""
    provider._run_vault_command_in_process = lambda args: calls.append(args) or ""
    provider._run_batch_cmds = lambda args: pytest.fail("wrong subprocess transport")
    command = ["rm", "--force", "A"]
    with provider.batch_commands_scope():
        provider._run_cmd(command)
    assert calls == [command]


def test_batch_rejects_zero_exit_silent_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    provider = _provider()
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_mixins.transport._bounded_subprocess_run",
        lambda *args, **kwargs: SimpleNamespace(
            returncode=0, stdout="", stderr="No such folder or record"
        ),
    )
    with pytest.raises(CapabilityError, match="silent"):
        provider._run_batch_cmds([["rm", "--force", "A"]])


@pytest.mark.parametrize(
    "flag",
    ["--access-secret-key", "--client-secret", "--oci-admin-private-key", "--service-account-key"],
)
def test_cloud_command_strings_are_redacted(flag: str) -> None:
    assert "CLOUD_SECRET_XY" not in redact(f"keeper pam config new {flag} CLOUD_SECRET_XY")


@pytest.mark.parametrize("timeout", [False, True])
def test_cloud_transport_failure_never_exposes_argument_value(
    monkeypatch: pytest.MonkeyPatch, timeout: bool
) -> None:
    provider = _provider()

    def run(*args: Any, **kwargs: Any) -> Any:
        if timeout:
            raise subprocess.TimeoutExpired(args[0], 1)
        return SimpleNamespace(returncode=1, stdout="", stderr="")

    monkeypatch.setattr(
        "keeper_manifest.providers._commander_mixins.transport._bounded_subprocess_run", run
    )
    with pytest.raises(CapabilityError) as caught:
        provider._run_cmd(["test-operation", "--access-secret-key", "CLOUD_SECRET_XY"])
    assert "CLOUD_SECRET_XY" not in str(caught.value)


def test_cloud_config_creation_never_uses_process_argv(monkeypatch: pytest.MonkeyPatch) -> None:
    provider = _provider()
    calls = []
    provider._run_pam_config_new_in_process = lambda args: calls.append(args) or "created"
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_mixins.transport._bounded_subprocess_run",
        lambda *args, **kwargs: pytest.fail("cloud credential reached process argv"),
    )
    args = ["pam", "config", "new", "--access-secret-key", "CLOUD_SECRET_XY"]
    assert provider._run_cmd(args) == "created"
    assert calls == [args]


def test_command_diagnostics_redact_unlabelled_secret_echoes() -> None:
    # Import the actual module: the package also re-exports a function named redact.
    import importlib

    redactor = importlib.import_module("keeper_manifest.core.redact")
    scrub = getattr(redactor, "redact_command_output", None)
    assert scrub is not None
    for args in (
        ["pam", "config", "new", "--client-secret", "secret with spaces"],
        ["pam", "config", "new", "--service-account-key=secret with spaces"],
    ):
        assert "secret with spaces" not in scrub(args, "upstream echoed secret with spaces")


@pytest.mark.parametrize("implementation", ["mixin", "handler"])
def test_sidecar_cache_uses_target_uid_and_remembers_marker_uid(implementation: str) -> None:
    cache = []
    if implementation == "mixin":
        subject = _provider()
        subject._folder_uid = "MARKERS"
        subject._sharing_delete_sidecar = lambda *args: None
    else:
        subject = SharingHandler.__new__(SharingHandler)
        subject._get_folder_uid = lambda: "MARKERS"
        subject._route_sharing_delete_sidecar = lambda *args: None
    subject._sharing_sidecars_cache = cache
    subject._vault_add_login_record = lambda data: "SIDECAR_UID"
    subject._write_marker = lambda *args: True
    subject._sharing_upsert_sidecar(
        payload={"keeper_uid": "TARGET_FOLDER", "name": "Resources"},
        marker={"uid_ref": "folder.resources", "resource_type": "sharing_shared_folder"},
        title="Resources",
    )
    assert cache[0].keeper_uid == "TARGET_FOLDER"
    assert cache[0].payload["_sidecar_uid"] == "SIDECAR_UID"
    assert cache[0].payload["name"] == "Resources"


def test_ksm_shared_folder_readback_uses_canonical_namespace() -> None:
    handler = KsmHandler.__new__(KsmHandler)
    handler._ksm_client_rows_from_app_detail = lambda *args, **kwargs: []
    _, shares, _ = handler._ksm_rows_from_app_detail(
        # pragma: allowlist nextline secret - Synthetic shared-folder identifier in KSM readback.
        {"shares": [{"secretUid": "FOLDER_UID", "shareType": "FOLDER"}]},
        app_uid="APP_UID",
        app_uid_ref="keeper-ksm:apps:app",
        desired={},
    )
    assert shares[0]["shared_folder_uid_ref"] == "keeper-vault:shared_folders:FOLDER_UID"


def test_admin_bootstrap_discovery_extracts_mapping_target_mc() -> None:
    handler = MspTargetAdminBootstrapHandler.__new__(MspTargetAdminBootstrapHandler)
    targets = []
    handler.discover_target_admin_bootstrap_users = lambda target: targets.append(target) or []
    handler.discover_msp_target_admin_bootstrap({"target_mc": "customer", "name": "test"})
    assert targets == ["customer"]


def _attach_ent_sidecar(
    params: Any,
    *,
    block: str,
    keeper_uid: str,
    uid_ref: str,
    resource_type: str,
    manifest_name: str = "keeper-enterprise",
) -> Any:
    import json

    from keeper_manifest.providers._commander import enterprise as ent_mod

    params.record_cache = {
        "SC_1": {
            "data_unencrypted": json.dumps(
                {
                    "type": "general",
                    "title": ent_mod._enterprise_sidecar_title(params, manifest_name),
                    "notes": json.dumps(
                        {
                            "kind": "km_sidecar_index",
                            "family": "keeper-enterprise.v1",
                            "enterprise_id": ent_mod._enterprise_sidecar_enterprise_id(params),
                            "manifest": manifest_name,
                            "managed": {
                                block: {
                                    keeper_uid: {
                                        "uid_ref": uid_ref,
                                        "keeper_uid": keeper_uid,
                                        "marker": encode_marker(
                                            uid_ref=uid_ref,
                                            manifest=manifest_name,
                                            resource_type=resource_type,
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
    params.record_owner_cache = {"SC_1": SimpleNamespace(owner=True, account="self")}
    return params


@pytest.mark.parametrize("kind", ["team", "user", "role", "node"])
@pytest.mark.parametrize("dry_run", [False, True])
def test_enterprise_delete_has_explicit_delete_semantics(
    monkeypatch: pytest.MonkeyPatch, kind: str, dry_run: bool
) -> None:
    handler = EnterpriseHandler.__new__(EnterpriseHandler)
    handler._ensure_keepercommander_version_for_apply = lambda: None
    handler._with_keeper_session_refresh = lambda fn: fn()
    calls = []
    collection, id_field = {
        "team": ("teams", "team_uid"),
        "user": ("users", "enterprise_user_id"),
        "role": ("roles", "role_id"),
        "node": ("nodes", "node_id"),
    }[kind]
    params = SimpleNamespace(
        enterprise={
            "nodes": [{"node_id": 123, "parent_id": 99}],
            "users": [],
            "teams": [],
            "roles": [],
        }
    )
    if kind != "node":
        params.enterprise[collection] = [{id_field: 123}]
    _attach_ent_sidecar(
        params,
        block=collection,
        keeper_uid="123",
        uid_ref="declared",
        resource_type=f"enterprise_{kind}",
    )

    def execute(params, **kwargs):
        calls.append(kwargs)
        params.enterprise[collection] = []

    command = SimpleNamespace(execute=execute)
    monkeypatch.setattr(
        f"keeper_manifest.providers._commander_handlers.enterprise.enterprise_{kind}_command_class",
        lambda: lambda: command,
    )
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_handlers.enterprise.keeper_api_module",
        lambda: SimpleNamespace(query_enterprise=lambda params: None),
    )
    change = Change(
        ChangeKind.DELETE,
        "declared",
        f"enterprise_{kind}",
        "Existing",
        keeper_uid="123",
        before={"name": "Existing", "email": "u@example.test"},
    )
    ctx = _EnterpriseApplyCtx(None, lambda: params, dry_run, set(), set())
    result = getattr(handler, f"_apply_enterprise_{kind}_change")(change, ctx, {})
    assert result.action == "delete"
    if dry_run:
        assert calls == []
    else:
        assert calls[0]["delete"] is True
        assert not calls[0].get("add")


def test_connection_profile_preserves_schema_fields_and_rejects_unknown_fields() -> None:
    from pydantic import ValidationError

    from keeper_manifest.core.models_connection_profile import PamConnectionProfile

    fields = {
        "port": 2222,
        "recording": False,
        "typescript_recording": False,
        "connections_enabled": False,
        "pam_config_uid_ref": "CFG",
        "admin_user_uid_ref": "ADMIN",
        "launch_user_uid_ref": "LAUNCH",
        "key_events": False,
    }
    profile = PamConnectionProfile(name="SSH", protocol="ssh", **fields)
    dumped = profile.model_dump(exclude_none=True)
    assert all(dumped.get(key) == value for key, value in fields.items())
    with pytest.raises(ValidationError):
        PamConnectionProfile(name="SSH", protocol="ssh", invisible_typo=True)


@pytest.mark.parametrize(
    "secret",
    [
        "secret with spaces",
        "quoted 'value' and \"more\"",
        # pragma: allowlist nextline secret - Invalid short PEM canary; no usable private key.
        "-----BEGIN PRIVATE KEY-----\nPEM_SECRET\n-----END PRIVATE KEY-----",
    ],
)
def test_transport_scrubs_full_output_before_tail_truncation(monkeypatch, secret):
    provider = _provider()
    # Place the sensitive value across the 400-byte tail boundary.
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_mixins.transport._bounded_subprocess_run",
        lambda *a, **k: SimpleNamespace(returncode=1, stdout="", stderr=secret + "x" * 3990),
    )
    with pytest.raises(CapabilityError) as caught:
        provider._run_cmd(["test-operation", "--client-secret", secret])
    text = str(caught.value) + repr(caught.value.context)
    for word in ["PEM_SECRET", "quoted", "value", "spaces"]:
        if word in secret:
            assert word not in text


def test_cloud_native_failure_captures_raw_upstream_logging(monkeypatch, capsys, caplog):
    import logging

    import keepercommander.commands.discoveryrotation as commands

    provider = _provider()
    provider._get_keeper_params = lambda: object()
    provider._with_keeper_session_refresh = lambda fn: fn()
    # pragma: allowlist nextline secret - Synthetic multiline canary for mocked native logging.
    canary_val = "secret with spaces\nPRIVATE_PEM_LINE"

    class Command:
        def get_parser(self):
            return SimpleNamespace(parse_args=lambda args: SimpleNamespace(canary_echo=canary_val))

        def execute(self, params, **kwargs):
            logging.error("upstream raw echo: %s", kwargs["canary_echo"])
            print(kwargs["canary_echo"])
            raise ValueError(kwargs["canary_echo"])

    monkeypatch.setattr(commands, "PAMConfigurationNewCommand", Command)
    with pytest.raises(CapabilityError) as caught:
        provider._run_pam_config_new_in_process(
            ["pam", "config", "new", "--client-secret", canary_val]
        )
    assert canary_val not in str(caught.value)
    assert "PRIVATE_PEM_LINE" not in capsys.readouterr().err
    assert "PRIVATE_PEM_LINE" not in caplog.text


def test_sharing_record_acl_removal_issues_revoke_and_nonlogin_refs_resolve():
    from keeper_manifest.core.interfaces import LiveRecord

    handler = SharingHandler.__new__(SharingHandler)
    calls = []
    handler._run_cmd = lambda args: calls.append(args) or ""
    handler._route_resolve_record_ref = lambda ref: "RECORD"
    with pytest.raises(CapabilityError, match="membership removal"):
        handler._sharing_revoke_share_folder_acl(
            {"shared_folder_uid": "FOLDER", "kind": "record", "record_uid_ref": "ref"},
            change=Change(ChangeKind.DELETE, "acl", "sharing_share_folder", "acl"),
        )
    assert calls == []
    handler._discover_marker_records = lambda: [
        LiveRecord(
            keeper_uid="SECURE_NOTE",
            resource_type="secure_note",
            title="Note",
            payload={},
            marker={
                "uid_ref": "note",
                "resource_type": "secure_note",
                "manager": "keeper-manifest",
            },
            owned=True,
        )
    ]
    assert handler._sharing_resolve_record_ref("keeper-vault:records:note") == "SECURE_NOTE"
    # Fail closed when ownership or manager is missing/unproven
    handler._discover_marker_records = lambda: [
        LiveRecord(
            keeper_uid="UNOWNED_NOTE",
            resource_type="secure_note",
            title="Note",
            payload={},
            marker={
                "uid_ref": "note",
                "resource_type": "secure_note",
                "manager": "keeper-manifest",
            },
            owned=None,
        )
    ]
    with pytest.raises(CapabilityError, match="ambiguous or unresolved"):
        handler._sharing_resolve_record_ref("keeper-vault:records:note")
    handler._discover_marker_records = lambda: [
        LiveRecord(
            keeper_uid="NO_MGR_NOTE",
            resource_type="secure_note",
            title="Note",
            payload={},
            marker={"uid_ref": "note", "resource_type": "secure_note"},
            owned=True,
        )
    ]
    with pytest.raises(CapabilityError, match="ownership/version"):
        handler._sharing_resolve_record_ref("keeper-vault:records:note")


def test_enterprise_user_delta_does_not_remove_undeclared_memberships():
    from keeper_manifest.providers._commander_handlers._enterprise_helpers import (
        _enterprise_user_membership_kwargs,
    )

    kwargs = _enterprise_user_membership_kwargs(
        None,
        {"display_name": "New"},
        {"role_uid_refs": ["old"], "team_uid_refs": ["old-team"]},
        email="u@example.test",
    )
    assert "remove_role" not in kwargs and "remove_team" not in kwargs
    kwargs = _enterprise_user_membership_kwargs(
        None,
        {"role_uid_refs": [], "team_uid_refs": []},
        {"role_uid_refs": ["old"], "team_uid_refs": ["old-team"]},
        email="u@example.test",
    )
    assert kwargs["remove_role"] and kwargs["remove_team"]


def test_enterprise_delete_external_context_and_nonempty_node_refuse(monkeypatch):
    handler = EnterpriseHandler.__new__(EnterpriseHandler)
    calls = []
    handler._with_keeper_session_refresh = lambda fn: calls.append(fn)
    ctx = _EnterpriseApplyCtx(
        None,
        lambda: SimpleNamespace(
            enterprise={
                "nodes": [{"node_id": 1, "parent_id": 99}, {"node_id": 2, "parent_id": 1}],
                "users": [],
            }
        ),
        False,
        set(),
        {"external"},
    )
    with pytest.raises(CapabilityError, match="external"):
        handler._apply_enterprise_delete(
            Change(ChangeKind.DELETE, "external", "enterprise_node", "Node", keeper_uid="1"), ctx
        )
    with pytest.raises(CapabilityError, match="nonempty|child"):
        handler._apply_enterprise_delete(
            Change(ChangeKind.DELETE, "managed", "enterprise_node", "Node", keeper_uid="1"), ctx
        )
    assert not calls


def test_cloud_native_routine_info_is_success(monkeypatch):
    import logging

    import keepercommander.commands.discoveryrotation as commands

    provider = _provider()
    provider._get_keeper_params = lambda: object()
    provider._with_keeper_session_refresh = lambda fn: fn()

    class Command:
        def get_parser(self):
            return SimpleNamespace(parse_args=lambda a: SimpleNamespace())

        def execute(self, p, **kwargs):
            logging.warning("Configuration created")
            return "Created UID"

    monkeypatch.setattr(commands, "PAMConfigurationNewCommand", Command)
    assert "Created UID" in provider._run_pam_config_new_in_process(["pam", "config", "new"])


def test_enterprise_supported_delta_fields_reach_commander_without_renaming():
    from keeper_manifest.providers._commander_handlers._enterprise_helpers import (
        _build_enterprise_role_command_kwargs,
        _enterprise_user_update_plan,
        _team_update_execute_kwargs,
    )

    change = Change(
        ChangeKind.UPDATE, "logical", "enterprise_user", "u@example.test", keeper_uid="123"
    )
    kwargs, add_alias, remove_alias = _enterprise_user_update_plan(
        change,
        None,
        {"display_name": "New", "job_title": "Engineer", "node_uid_ref": "42"},
        {"aliases": ["retain@example.test"]},
        email="u@example.test",
    )
    assert (
        kwargs["displayname"] == "New"
        and kwargs["jobtitle"] == "Engineer"
        and kwargs["node"] == "42"
    )
    assert not add_alias and not remove_alias
    role = Change(ChangeKind.UPDATE, "logical", "enterprise_role", "Role", keeper_uid="321")
    kwargs = _build_enterprise_role_command_kwargs(
        role, {"visible_below": False}, role_name="logical", node_ref="42"
    )
    assert kwargs["role"] == ["321"] and kwargs["node"] == "42" and kwargs["visible_below"] == "off"
    team = Change(ChangeKind.UPDATE, "logical", "enterprise_team", "Team", keeper_uid="UID")
    kwargs = _team_update_execute_kwargs(team, "logical", {"node_uid_ref": "42", "members": []})
    assert kwargs["team"] == ["UID"] and kwargs["node"] == "42" and "name" not in kwargs


def test_events_recipient_update_removes_old_and_adds_new(monkeypatch):
    import keeper_manifest.providers._commander_handlers.integrations as module
    from keeper_manifest.providers._commander_handlers.integrations import IntegrationsHandler

    calls = []
    handler = IntegrationsHandler.__new__(IntegrationsHandler)
    handler._get_keeper_params = lambda: object()
    handler._with_keeper_session_refresh = lambda fn: fn()
    handler._run_command = lambda **kw: calls.append((kw["command_name"], kw["kwargs"]))
    original = module.importlib.import_module
    settings = SimpleNamespace(
        get_alert_configuration=lambda p, t: {
            "id": 3,
            "name": "Alert",
            "marker": encode_marker(
                uid_ref="alert", manifest="events", resource_type="events_audit_alert"
            ),
            "recipients": [{"id": 7, "name": "old@example.test", "email": "old@example.test"}],
        }
    )
    monkeypatch.setattr(
        module.importlib,
        "import_module",
        lambda name: (
            SimpleNamespace(AuditSettingMixin=settings)
            if name == module._AUDIT_ALERTS_MODULE
            else original(name)
        ),
    )
    change = Change(
        ChangeKind.UPDATE,
        "alert",
        "events_audit_alert",
        "Alert",
        keeper_uid="3",
        manifest_name="events",
        before={"notify_emails": ["old@example.test"]},
        after={"notify_emails": ["new@example.test"]},
    )
    handler._apply_events_audit_alert(change, dry_run=False)
    recipients = [kw for name, kw in calls if name == "AuditAlertRecipients"]
    assert any(kw.get("action") == "delete" and kw.get("recipient") == "7" for kw in recipients)
    assert any(
        kw.get("action") == "add" and kw.get("email") == "new@example.test" for kw in recipients
    )


def test_node_delta_update_uses_keeper_uid_and_native_displayname(monkeypatch):
    handler = EnterpriseHandler.__new__(EnterpriseHandler)
    handler._ensure_keepercommander_version_for_apply = lambda: None
    handler._with_keeper_session_refresh = lambda fn: fn()
    calls = []
    command = SimpleNamespace(execute=lambda p, **kw: calls.append(kw))
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_handlers.enterprise.enterprise_node_command_class",
        lambda: lambda: command,
    )
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_handlers.enterprise.keeper_api_module",
        lambda: SimpleNamespace(execute_batch=None, query_enterprise=lambda _p: None),
    )
    params_node = _attach_ent_sidecar(
        SimpleNamespace(enterprise={"nodes": [{"node_id": 123, "data": {"displayname": "Old"}}]}),
        block="nodes",
        keeper_uid="123",
        uid_ref="logical",
        resource_type="enterprise_node",
    )
    ctx = _EnterpriseApplyCtx(
        None,
        lambda: params_node,
        False,
        set(),
        set(),
    )
    change = Change(
        ChangeKind.UPDATE,
        "logical",
        "enterprise_node",
        "Node",
        keeper_uid="123",
        after={"name": "New"},
    )
    handler._apply_enterprise_node_change(change, ctx, change.after)
    assert calls == [{"node": ["123"], "displayname": "New", "force": True}]


@pytest.mark.parametrize("block", ["nodes", "teams"])
def test_managed_enterprise_name_matches_real_uid_and_ambiguity_conflicts(block):
    from keeper_manifest.core.enterprise_diff import compute_enterprise_diff
    from keeper_manifest.core.models_enterprise import EnterpriseManifestV1

    row = {"uid_ref": "logical", "name": "Existing"}
    if block == "teams":
        row["node_uid_ref"] = "keeper-enterprise:nodes:root"
    doc = {"schema": "keeper-enterprise.v1", block: [row]}
    if block == "teams":
        doc["nodes"] = [{"uid_ref": "root", "name": "Root", "external": True}]
    manifest = EnterpriseManifestV1.model_validate(doc)
    observed = {block: [{**row, "uid_ref": "synthetic", "keeper_uid": "123"}]}
    changes = [
        c
        for c in compute_enterprise_diff(manifest, observed)
        if c.resource_type == "enterprise_" + block[:-1]
    ]
    assert (
        len(changes) == 1
        and changes[0].kind is not ChangeKind.CREATE
        and changes[0].keeper_uid == "123"
    )
    observed[block].append({**row, "uid_ref": "duplicate", "keeper_uid": "456"})
    changes = compute_enterprise_diff(manifest, observed, allow_delete=True)
    assert any(c.kind is ChangeKind.CONFLICT for c in changes)
    assert not any(c.kind is ChangeKind.DELETE for c in changes)


def test_team_membership_reconciles_actual_ids_after_new_entities_exist(monkeypatch):
    import keeper_manifest.providers._commander_handlers.enterprise as module

    handler = EnterpriseHandler.__new__(EnterpriseHandler)
    params = _attach_ent_sidecar(
        SimpleNamespace(
            enterprise={
                "teams": [{"team_uid": "TEAM_NATIVE", "name": "Team"}],
                "users": [
                    {"enterprise_user_id": 101, "username": "new@example.test"},
                    {"enterprise_user_id": 102, "username": "old@example.test"},
                ],
                "roles": [{"role_id": 201, "data": {"displayname": "Role"}}],
                "team_users": [{"team_uid": "TEAM_NATIVE", "enterprise_user_id": 102}],
                "role_teams": [],
            }
        ),
        block="teams",
        keeper_uid="TEAM_NATIVE",
        uid_ref="team.logical",
        resource_type="enterprise_team",
    )
    calls = []

    class Command:
        def execute(self, p, **kwargs):
            calls.append(kwargs)
            p.enterprise["team_users"] = [{"team_uid": "TEAM_NATIVE", "enterprise_user_id": 101}]
            p.enterprise["role_teams"] = [{"team_uid": "TEAM_NATIVE", "role_id": 201}]

    monkeypatch.setattr(module, "enterprise_team_command_class", lambda: Command)
    monkeypatch.setattr(
        module, "keeper_api_module", lambda: SimpleNamespace(query_enterprise=lambda p: None)
    )
    handler._with_keeper_session_refresh = lambda fn: fn()
    params.enterprise["managed_nodes"] = []
    ctx = _EnterpriseApplyCtx(
        SimpleNamespace(
            users=[SimpleNamespace(uid_ref="user.logical", email="new@example.test")],
            roles=[SimpleNamespace(uid_ref="role.logical", name="Role")],
            teams=[],
        ),
        lambda: params,
        False,
        set(),
        set(),
        created_team_uids={"team.logical": "TEAM_NATIVE"},
        role_uid_to_keeper_uid={"role.logical": "201"},
    )
    change = Change(
        ChangeKind.CREATE,
        "team.logical",
        "enterprise_team",
        "Team",
        after={
            "name": "Team",
            "user_uid_refs": ["keeper-enterprise:users:user.logical"],
            "role_uid_refs": ["keeper-enterprise:roles:role.logical"],
        },
    )
    handler._reconcile_enterprise_team_memberships(change, ctx)
    assert calls == [
        {
            "team": ["TEAM_NATIVE"],
            "force": True,
            "add_user": ["101"],
            "remove_user": ["102"],
            "add_role": ["201"],
        }
    ]
    calls.clear()
    handler._reconcile_enterprise_team_memberships(change, ctx)
    assert not calls


def test_event_route_reads_actual_webhook_and_updates_existing_recipient(monkeypatch):
    import keeper_manifest.providers._commander_handlers.integrations as module
    from keeper_manifest.providers._commander_handlers.integrations import (
        IntegrationsHandler,
        _normalise_events_alert_row,
    )

    actual = {
        "name": "Alert",
        "id": 3,
        "marker": encode_marker(
            uid_ref="route", manifest="events", resource_type="events_event_route"
        ),
        "recipients": [
            {
                "id": 7,
                "name": "Alert",
                "webhook": {"url": "https://old.example/hook", "allowUnverifiedCertificate": True},
            }
        ],
    }
    observed = _normalise_events_alert_row(
        actual,
        desired={
            "event_routes": [
                {"uid_ref": "route", "name": "Alert", "webhook_url": "https://desired.example/hook"}
            ]
        },
    )
    assert observed["webhook_url"] == "https://old.example/hook"
    handler = IntegrationsHandler.__new__(IntegrationsHandler)
    handler._get_keeper_params = lambda: object()
    handler._with_keeper_session_refresh = lambda fn: fn()
    calls = []
    handler._run_command = lambda **kw: calls.append((kw["command_name"], kw["kwargs"]))
    original = module.importlib.import_module
    monkeypatch.setattr(
        module.importlib,
        "import_module",
        lambda name: (
            SimpleNamespace(
                AuditSettingMixin=SimpleNamespace(get_alert_configuration=lambda p, t: actual)
            )
            if name == module._AUDIT_ALERTS_MODULE
            else original(name)
        ),
    )
    change = Change(
        ChangeKind.UPDATE,
        "route",
        "events_event_route",
        "Alert",
        keeper_uid="3",
        manifest_name="events",
        before={"webhook_url": "https://old.example/hook"},
        after={"webhook_url": "https://desired.example/hook"},
    )
    handler._apply_event_route(change, dry_run=False)
    recipient = [kwargs for name, kwargs in calls if name == "AuditAlertRecipients"]
    assert recipient == [
        {
            "target": "3",
            "action": "edit",
            "recipient": "7",
            "webhook": "https://desired.example/hook",
        }
    ]


def test_sharing_colon_refs_preserve_identity_and_ambiguity_refuses():
    from keeper_manifest.core.interfaces import LiveRecord

    handler = SharingHandler.__new__(SharingHandler)

    def row(uid, ref, typ):
        return LiveRecord(
            keeper_uid=uid,
            title=ref,
            resource_type=typ,
            payload={},
            marker={"uid_ref": ref, "resource_type": typ, "manager": "keeper-manifest"},
            owned=True,
        )

    rows = [row("WRONG", "db", "secure_note"), row("RIGHT", "team:db", "secure_note")]
    handler._discover_marker_records = lambda: rows
    assert handler._sharing_resolve_record_ref("keeper-vault:records:team:db") == "RIGHT"
    with pytest.raises(CapabilityError):
        handler._sharing_resolve_record_ref("keeper-vault-sharing:folders:team:db")
    rows.append(row("DUPLICATE", "team:db", "secure_note"))
    with pytest.raises(CapabilityError, match="ambiguous"):
        handler._sharing_resolve_record_ref("keeper-vault:records:team:db")
    folders = [
        row("WRONG_FOLDER", "db", "sharing_shared_folder"),
        row("RIGHT_FOLDER", "team:db", "sharing_shared_folder"),
    ]
    handler._sharing_sidecar_for_route = None
    handler._route_discover_sharing_sidecars_cached = lambda: folders
    assert (
        handler._sharing_resolve_ref(
            "keeper-vault-sharing:shared_folders:team:db",
            expected_resource_type="sharing_shared_folder",
        )
        == "RIGHT_FOLDER"
    )


def test_sharing_unsupported_record_membership_remove_refuses_whole_plan_before_bootstrap():
    handler = SharingHandler.__new__(SharingHandler)
    handler._ensure_keepercommander_version_for_apply = lambda: pytest.fail(
        "side effects before removal preflight"
    )
    plan = Plan(
        "mine",
        [
            Change(ChangeKind.CREATE, "folder", "sharing_shared_folder", "Folder"),
            Change(
                ChangeKind.DELETE,
                "acl",
                "sharing_share_folder",
                "ACL",
                before={"kind": "record", "record_uid_ref": "keeper-vault:records:record"},
            ),
        ],
    )
    with pytest.raises(CapabilityError, match="record.*remov|unlink"):
        handler.apply_sharing_plan(plan)


@pytest.mark.parametrize(
    "kind,collection,id_field",
    [
        ("team", "teams", "team_uid"),
        ("user", "users", "enterprise_user_id"),
        ("role", "roles", "role_id"),
        ("node", "nodes", "node_id"),
    ],
)
def test_enterprise_delete_requires_authoritative_exact_uid_absence(
    monkeypatch, kind, collection, id_field
):
    import keeper_manifest.providers._commander_handlers.enterprise as module

    params = _attach_ent_sidecar(
        SimpleNamespace(enterprise={"teams": [], "users": [], "roles": [], "nodes": []}),
        block=collection,
        keeper_uid="123",
        uid_ref="ref",
        resource_type=f"enterprise_{kind}",
    )
    params.enterprise[collection] = [{id_field: "123", "parent_id": 99}]
    calls = []
    removes = [False]

    class Command:
        def execute(self, p, **kwargs):
            if removes[0]:
                p.enterprise[collection] = []

    monkeypatch.setattr(module, f"enterprise_{kind}_command_class", lambda: Command)
    monkeypatch.setattr(
        module,
        "keeper_api_module",
        lambda: SimpleNamespace(query_enterprise=lambda p: calls.append("readback")),
    )
    handler = EnterpriseHandler.__new__(EnterpriseHandler)
    handler._ensure_keepercommander_version_for_apply = lambda: None
    handler._with_keeper_session_refresh = lambda fn: fn()
    ctx = _EnterpriseApplyCtx(None, lambda: params, False, set(), set())
    change = Change(ChangeKind.DELETE, "ref", f"enterprise_{kind}", "Name", keeper_uid="123")
    with pytest.raises(CapabilityError, match="readback|still present"):
        handler._apply_enterprise_delete(change, ctx)
    removes[0] = True
    assert handler._apply_enterprise_delete(change, ctx).action == "delete"
    assert calls


def test_enterprise_update_native_failed_batch_is_not_success(monkeypatch):
    import keeper_manifest.providers._commander_handlers.enterprise as module

    api = SimpleNamespace(
        execute_batch=lambda p, requests: [{"result": "failed", "message": "Permission denied"}],
        query_enterprise=lambda _p: None,
    )

    class Command:
        def execute(self, params, **kwargs):
            api.execute_batch(params, [{"command": "team_update"}])

    monkeypatch.setattr(module, "enterprise_team_command_class", lambda: Command)
    monkeypatch.setattr(module, "keeper_api_module", lambda: api)
    handler = EnterpriseHandler.__new__(EnterpriseHandler)
    handler._ensure_keepercommander_version_for_apply = lambda: None
    handler._with_keeper_session_refresh = lambda fn: fn()
    team_params = _attach_ent_sidecar(
        SimpleNamespace(enterprise={"teams": [{"team_uid": "UID", "name": "Team"}]}),
        block="teams",
        keeper_uid="UID",
        uid_ref="ref",
        resource_type="enterprise_team",
    )
    ctx = _EnterpriseApplyCtx(
        None,
        lambda: team_params,
        False,
        set(),
        set(),
    )
    change = Change(
        ChangeKind.UPDATE,
        "ref",
        "enterprise_team",
        "Team",
        keeper_uid="UID",
        after={"restrict_edit": False},
    )
    with pytest.raises(CapabilityError, match="Permission denied|batch"):
        handler._apply_enterprise_team_change(change, ctx, change.after)
