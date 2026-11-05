"""Unit tests for M3a extracted modules:
- keeper_manifest.providers._commander.transport_helpers
- keeper_manifest.providers._commander_handlers.privileged_access
- keeper_manifest.cli._plan_context_helpers
"""

from __future__ import annotations

import io
import subprocess
import sys
import types
from pathlib import Path
from typing import Any

import click
import pytest

from keeper_manifest.cli import _plan_context_helpers, plan_context
from keeper_manifest.core import (
    CapabilityError,
    Change,
    ChangeKind,
    build_plan,
)
from keeper_manifest.core.interfaces import LiveRecord
from keeper_manifest.core.models_epm import EpmPolicyManifestV1
from keeper_manifest.core.models_privileged_access import PrivilegedAccessManifestV1
from keeper_manifest.core.vault_models import VaultManifestV1
from keeper_manifest.providers import _commander_handlers
from keeper_manifest.providers._commander import transport_helpers
from keeper_manifest.providers._commander_handlers import privileged_access, workflow_epm
from keeper_manifest.providers._commander_mixins import (
    transport as transport_mixin,
)
from keeper_manifest.providers._commander_mixins import (
    workflow_epm_privileged,
)

# ---------------------------------------------------------------------------
# F14: _commander/transport_helpers.py & _commander_mixins/transport.py
# ---------------------------------------------------------------------------


def test_transport_helpers_reexported_on_transport_mixin() -> None:
    expected_symbols = [
        "_MAX_SUBPROCESS_OUTPUT_BYTES",
        "_bounded_subprocess_run",
        "_build_batch_stdin_payload",
        "_build_ls_in_process_argv",
        "_build_record_get_in_process_argv",
        "_in_process_share_command_failed",
        "_is_silent_failure",
        "_make_pam_gateway_command_instance",
        "_make_vault_command_instance",
        "_parse_secrets_manager_share_argv",
        "_prepare_share_or_vault_argv",
        "_share_command_action",
        "_split_flags_and_positionals",
        "_stderr_shows_rotation_set_record_rotation_http_500",
        "_validate_and_escape_batch_arg",
        "_write_command_result",
    ]
    for name in expected_symbols:
        assert hasattr(transport_helpers, name), f"Missing {name} on transport_helpers"
        assert hasattr(transport_mixin, name), f"Missing {name} re-export on transport_mixin"


def test_bounded_subprocess_run_enforces_limit_and_custom_run_fn() -> None:
    calls: list[list[str]] = []

    def fake_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[Any]:
        calls.append(cmd)
        stdout_file = kwargs["stdout"]
        stdout_file.write(b"ok")
        return subprocess.CompletedProcess(args=cmd, returncode=0)

    proc = transport_helpers._bounded_subprocess_run(
        ["keeper", "version"],
        timeout=5.0,
        env={},
        run_fn=fake_run,
    )
    assert proc.stdout == "ok"
    assert calls == [["keeper", "version"]]

    def oversized_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[Any]:
        stdout_file = kwargs["stdout"]
        stdout_file.write(b"x" * 100)
        return subprocess.CompletedProcess(args=cmd, returncode=0)

    with pytest.raises(CapabilityError, match="exceeded 10 bytes"):
        transport_helpers._bounded_subprocess_run(
            ["keeper", "big"],
            timeout=5.0,
            env={},
            max_output_bytes=10,
            run_fn=oversized_run,
        )


def test_write_command_result_handles_none_bytes_str_and_json() -> None:
    buf = io.StringIO()
    transport_helpers._write_command_result(buf, None)
    assert buf.getvalue() == ""

    buf_bytes = io.StringIO()
    transport_helpers._write_command_result(buf_bytes, b"hello\n")
    assert buf_bytes.getvalue() == "hello\n"

    buf_str = io.StringIO()
    transport_helpers._write_command_result(buf_str, "line")
    assert buf_str.getvalue() == "line"

    buf_dict = io.StringIO()
    transport_helpers._write_command_result(buf_dict, {"uid": "abc"})
    assert '"uid": "abc"' in buf_dict.getvalue()


def test_transport_failure_classification_helpers() -> None:
    assert transport_helpers._is_silent_failure(
        ["ls"], stdout="", stderr="No such folder or record"
    )
    assert not transport_helpers._is_silent_failure(
        ["ls"], stdout='{"status": "ok"}', stderr="No such folder or record"
    )
    assert not transport_helpers._is_silent_failure(
        ["unknown-verb"], stdout="", stderr="No such folder or record"
    )

    assert (
        transport_helpers._share_command_action(
            ["share-folder", "--action", "grant", "FOLDER_UID"]
        )
        == "grant"
    )
    assert (
        transport_helpers._share_command_action(
            ["share-record", "--action=revoke", "RECORD_UID"]
        )
        == "revoke"
    )
    assert transport_helpers._share_command_action(["ls"]) is None

    assert transport_helpers._in_process_share_command_failed(
        ["share-record", "--action", "grant", "REC1"],
        stderr="User not found",
    )
    assert not transport_helpers._in_process_share_command_failed(
        ["share-folder", "--action", "remove", "FLD1"],
        stderr="User not found",
    )
    assert not transport_helpers._in_process_share_command_failed(
        ["share-folder", "--action", "grant", "FLD1"],
        stderr="",
    )
    assert transport_helpers._stderr_shows_rotation_set_record_rotation_http_500(
        'Set rotation error: status "500" Internal Server Error'
    )
    assert not transport_helpers._stderr_shows_rotation_set_record_rotation_http_500(
        "HTTP 400 Bad Request"
    )


def test_batch_escaping_and_argv_splitters() -> None:
    assert transport_helpers._validate_and_escape_batch_arg("simple") == '"simple"'
    assert transport_helpers._validate_and_escape_batch_arg('a"b') == '"a\\"b"'
    with pytest.raises(CapabilityError, match="control characters"):
        transport_helpers._validate_and_escape_batch_arg("bad\nline")
    with pytest.raises(CapabilityError, match="non-space whitespace"):
        transport_helpers._validate_and_escape_batch_arg("bad\u00a0space")

    payload = transport_helpers._build_batch_stdin_payload(
        [["mkdir", "My Folder"], ["this-device", "rename", "dev1"]]
    )
    assert payload == '"mkdir" "My Folder"\n"this-device" "rename" "dev1"\n'

    dash_uid = "-AbCdEfGhIjKlMnOpQrStU"
    assert len(dash_uid) == 22
    prepared = transport_helpers._prepare_share_or_vault_argv(["record-add", "--force", dash_uid])
    assert prepared == ["--force", "--", dash_uid]

    sm_parsed = transport_helpers._parse_secrets_manager_share_argv(
        ["secrets-manager", "share", "add", "--app", "APP1", "--secret", "REC1", "--editable"]
    )
    assert sm_parsed == ("add", "APP1", "REC1", True)

    split_argv = transport_helpers._split_flags_and_positionals(
        ["--format", "json", "--", "-dashFolder"],
        known_value_flags={"--format"},
    )
    assert split_argv == ["--format", "json", "--", "-dashFolder"]

    ls_argv = transport_helpers._build_ls_in_process_argv(["ls", "--format", "json", "fld"])
    assert ls_argv == ["--format", "json", "--", "fld"]

    rg_argv = transport_helpers._build_record_get_in_process_argv(
        ["get", "--format=json", "--legacy", "UID1"]
    )
    assert rg_argv == ["--format=json", "--legacy", "--", "UID1"]


# ---------------------------------------------------------------------------
# F15: _commander_handlers/privileged_access.py & workflow_epm_privileged.py
# ---------------------------------------------------------------------------


def test_privileged_access_exports_and_shim_identity() -> None:
    assert hasattr(_commander_handlers, "PrivilegedAccessHandler")
    assert hasattr(workflow_epm, "PrivilegedAccessHandler")
    assert (
        _commander_handlers.PrivilegedAccessHandler
        is privileged_access.PrivilegedAccessHandler
    )
    for symbol in [
        "PrivilegedAccessHandler",
        "discover_privileged_access",
        "apply_privileged_access_plan",
        "apply_privileged_user",
        "apply_privileged_group_membership",
        "_collect_privileged_rows",
        "_merge_privileged_row",
        "_privileged_access_config_uid",
        "_privileged_access_config_uids",
        "_privileged_access_desired_refs",
        "_privileged_access_dry_run_outcome",
        "_privileged_access_empty_state",
        "_privileged_access_first",
        "_privileged_access_full_group_ref",
        "_privileged_access_full_user_ref",
        "_privileged_access_group_name",
        "_privileged_access_group_ref",
        "_privileged_access_idp_user_id",
        "_privileged_access_keeper_uid",
        "_privileged_access_merge_user",
        "_privileged_access_norm",
        "_privileged_access_rows_from_command_output",
        "_privileged_access_rows_from_value",
        "_privileged_access_user_list_unimplemented",
        "_privileged_access_user_name",
        "_privileged_access_user_ref",
    ]:
        assert getattr(workflow_epm_privileged, symbol) is getattr(privileged_access, symbol)


def test_privileged_access_row_normalization_and_collection() -> None:
    manifest = PrivilegedAccessManifestV1.model_validate(
        {
            "family": "keeper-privileged-access.v1",
            "pam_configuration_uid_ref": "keeper-vault:records:CFG1",
            "users": [
                {
                    "uid_ref": "pa_user_1",
                    "principal": "alice@example.com",
                }
            ],
            "groups": [
                {
                    "uid_ref": "pa_grp_1",
                    "name": "admins",
                }
            ],
            "group_memberships": [
                {
                    "uid_ref": "pa_mem_1",
                    "user_uid_ref": "keeper-privileged-access:users:pa_user_1",
                    "group_uid_ref": "keeper-privileged-access:groups:pa_grp_1",
                }
            ],
        }
    )
    assert privileged_access._privileged_access_config_uids(manifest) == ["CFG1"]
    user_refs, group_refs, membership_refs = privileged_access._privileged_access_desired_refs(
        manifest
    )
    assert user_refs == {("CFG1", "alice@example.com"): "pa_user_1"}
    assert group_refs == {"admins": "pa_grp_1"}
    assert membership_refs == {("CFG1", "alice@example.com", "admins"): "pa_mem_1"}

    users_map: dict[tuple[str, str], dict[str, Any]] = {}
    privileged_access._merge_privileged_row(
        users_map,
        config_uid="CFG1",
        source={"username": "alice@example.com", "id": "IDP1", "record_uid": "REC_U1"},
        desired_user_refs=user_refs,
    )
    assert users_map[("CFG1", "alice@example.com")] == {
        "uid_ref": "pa_user_1",
        "principal": "alice@example.com",
        "pam_configuration_uid_ref": "CFG1",
        "keeper_uid": "REC_U1",
        "idp_user_id": "IDP1",
    }

    collected = privileged_access._collect_privileged_rows(
        {"users": [{"username": "alice@example.com"}, {"username": "bob@example.com"}]}
    )
    assert len(collected) == 2


def test_privileged_access_handler_direct_apply_dry_run(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake_module = types.SimpleNamespace(
        PAMAccessUserProvisionCommand=object,
        PAMAccessUserDeprovisionCommand=object,
        PAMAccessGroupAddUserCommand=object,
        PAMAccessGroupRemoveUserCommand=object,
    )
    monkeypatch.setitem(
        sys.modules,
        "keepercommander.commands.pam_cloud.pam_privileged_access",
        fake_module,
    )
    handler = privileged_access.PrivilegedAccessHandler(
        get_keeper_params=lambda: object(),
        with_keeper_session_refresh=lambda fn, *a, **kw: fn(*a, **kw),
        ensure_commander_version=lambda: None,
    )
    plan = build_plan(
        "test-pa",
        [
            Change(
                kind=ChangeKind.CREATE,
                uid_ref="u1",
                resource_type="privileged_user",
                title="alice@example.com",
                before={},
                after={
                    "uid_ref": "u1",
                    "principal": "alice@example.com",
                    "_pam_config_uid": "CFG1",
                },
            ),
            Change(
                kind=ChangeKind.CREATE,
                uid_ref="g1",
                resource_type="privileged_group_membership",
                title="alice->admins",
                before={},
                after={
                    "uid_ref": "g1",
                    "_pam_config_uid": "CFG1",
                    "_resolved_principal": "alice@example.com",
                    "_resolved_group_name": "admins",
                },
            ),
        ],
        ["u1", "g1"],
    )
    outcomes = handler.apply_privileged_access_plan(plan, dry_run=True)
    assert len(outcomes) == 2
    assert all(o.action == "would_apply" and o.details.get("dry_run") is True for o in outcomes)


# ---------------------------------------------------------------------------
# F16: cli/_plan_context_helpers.py & cli/plan_context.py
# ---------------------------------------------------------------------------


def test_plan_context_helpers_reexported_on_plan_context() -> None:
    expected = [
        "_PlanManifestSlots",
        "_PlanLiveState",
        "_MANIFEST_SLOT_LOADERS",
        "_unpack_typed_manifest",
        "_read_plan_lock_intents",
        "_load_plan_typed_manifest",
        "_resolve_plan_manifest_name",
        "_PLAN_MANIFEST_NAME_RESOLVERS",
        "_PLAN_ORDER_BUILDERS",
        "_build_plan_execution_order",
        "_PLAN_LIVE_DISCOVERY_BUILDERS",
        "_discover_plan_live_state",
        "_slots_to_provider_kwargs",
        "_serialise_first_manifest",
        "_vault_live_inputs",
        "_epm_policy_live_rules_from_snapshot",
        "_discover_optional_plan_state",
        "_load_admin_bootstrap_context",
    ]
    for sym in expected:
        assert getattr(plan_context, sym) is getattr(_plan_context_helpers, sym)


def test_plan_context_helpers_unpack_order_and_serialise(tmp_path: Path) -> None:
    vault_manifest = VaultManifestV1.model_validate(
        {
            "family": "keeper-vault.v1",
            "records": [
                {
                    "uid_ref": "rec_1",
                    "type": "login",
                    "title": "Test Login",
                }
            ],
        }
    )
    slots = _plan_context_helpers._unpack_typed_manifest(vault_manifest)
    assert slots.vault is vault_manifest

    manifest_path = tmp_path / "my_vault.yaml"
    assert _plan_context_helpers._resolve_plan_manifest_name(slots, manifest_path) == "my_vault"

    ctx = click.Context(click.Command("plan"), obj={"provider": "mock"})
    order = _plan_context_helpers._build_plan_execution_order(ctx, slots)
    assert order == ["rec_1"]

    kwargs = _plan_context_helpers._slots_to_provider_kwargs(slots)
    assert kwargs["vault"] is vault_manifest
    assert kwargs["pam"] is None

    serialised = _plan_context_helpers._serialise_first_manifest(
        manifest_path=manifest_path,
        candidates=(("pam", None, False), ("vault", vault_manifest, True)),
    )
    assert serialised["family"] == "keeper-vault.v1"


def test_plan_context_helpers_vault_live_inputs_and_epm_snapshot() -> None:
    live_records = [
        LiveRecord(
            keeper_uid="K1",
            resource_type="login",
            title="Rec 1",
            payload={"login": "user"},
        ),
        LiveRecord(
            keeper_uid="RT1",
            resource_type="record_type",
            title="CustomType",
            payload={"fields": []},
        ),
    ]
    records, rt_defs = _plan_context_helpers._vault_live_inputs(live_records)
    assert len(records) == 1
    assert records[0].keeper_uid == "K1"
    assert len(rt_defs) == 1
    assert rt_defs[0]["title"] == "CustomType"

    epm_manifest = EpmPolicyManifestV1.model_validate(
        {
            "family": "epm-policy.v1",
            "name": "epm-test",
            "policies": [{"name": "sudo-elevation", "policy_type": "elevation"}],
        }
    )
    live_rules, conflicts = _plan_context_helpers._epm_policy_live_rules_from_snapshot(
        {
            "policies": [
                {"name": "sudo-elevation", "policy_type": "elevation"},
                {"name": "dup-rule", "policy_type": "elevation"},
                {"name": "dup-rule", "policy_type": "file_access"},
            ]
        },
        epm_manifest,
        manifest_name="epm-test",
    )
    assert "sudo-elevation" in live_rules
    assert len(conflicts) == 1
    assert conflicts[0].kind == ChangeKind.CONFLICT
    assert conflicts[0].uid_ref == "dup-rule"


def test_plan_context_helpers_optional_and_admin_bootstrap_discovery() -> None:
    class FakeProvider:
        def discover_Privileged(self, _manifest: Any) -> dict[str, Any]:
            return {"CFG1": []}

        def discover_msp_target_admin_bootstrap(
            self, _manifest: Any
        ) -> list[dict[str, Any]]:
            return [{"email": "admin@example.com", "status": "active"}]

    provider = FakeProvider()
    assert _plan_context_helpers._discover_optional_plan_state(provider, "missing_method", {}) == {}
    assert _plan_context_helpers._discover_optional_plan_state(
        provider, "discover_Privileged", {}
    ) == {"CFG1": []}

    bootstrap_manifest: Any = types.SimpleNamespace(target_mc="MC-123")
    ctx = click.Context(click.Command("plan"), obj={"provider": "mock"})
    rows = _plan_context_helpers._load_admin_bootstrap_context(ctx, provider, bootstrap_manifest)
    assert rows == [{"email": "admin@example.com", "status": "active"}]
