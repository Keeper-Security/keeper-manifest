"""Tests for Commander 18.2.2 USS skipped_records (KC-1599) and PAM profiles (KC-1593)."""

from __future__ import annotations

import json
import sys
import types
from typing import Any

import pytest

import keeper_manifest.providers._commander_mixins.workflow_epm_uss as uss_mixin
from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.domains.pam.connection_profile_diff import (
    compute_connection_profile_diff,
)
from keeper_manifest.core.domains.pam.models_connection_profile import (
    PamConnectionProfile,
    PamConnectionProfileManifestV1,
)
from keeper_manifest.core.domains.pam.models_rotation import RotationPolicy
from keeper_manifest.core.domains.pam.models_secrets_sync import load_secrets_sync_manifest
from keeper_manifest.core.domains.pam.secrets_sync_diff import (
    compute_secrets_sync_diff,
    extract_skipped_records,
)
from keeper_manifest.core.errors import CapabilityError, OwnershipError
from keeper_manifest.core.interfaces import ApplyOutcome, LiveRecord
from keeper_manifest.core.models import (
    PamDatabase,
    PamDirectory,
    PamMachine,
    PamRemoteBrowser,
    PamUser,
    RotationSettings,
)
from keeper_manifest.core.planner import Plan
from keeper_manifest.core.schema import load_schema_for_family
from keeper_manifest.providers import commander_cli
from keeper_manifest.providers._commander_handlers._pam_core_apply import (
    PAM_PROFILE_RECORD_TYPES,
    _coerce_revision_int,
    apply_pam_profile_link,
    build_pam_profile_link_argv,
)
from keeper_manifest.providers._commander_handlers.pam_core import PamCoreHandler
from keeper_manifest.providers._commander_mixins._workflow_epm_workflow_helpers import (
    _connection_profile_command_kwargs,
    _preflight_pam_profile_unconfigured,
    build_pam_rotation_profile_kwargs,
)
from keeper_manifest.providers.commander_cli import CommanderCliProvider

_REC_UID = "REC_TARGET_00000000001"
_PROF_UID = "PAM_PROFILE_0000000002"
_CFG_UID = "PAM_CONFIG_00000000003"


def _make_cached_record(
    record_uid: str,
    record_type: str,
    *,
    revision: int = 7,
    pam_settings: Any = None,
) -> dict[str, Any]:
    fields: list[dict[str, Any]] = []
    if pam_settings is not None:
        fields.append({"type": "pamSettings", "value": pam_settings})
    return {
        "record_uid": record_uid,
        "revision": revision,
        "data_unencrypted": json.dumps(
            {
                "type": record_type,
                "title": f"title-{record_uid}",
                "fields": fields,
            }
        ),
    }


def _make_provider(monkeypatch: pytest.MonkeyPatch, params: Any) -> CommanderCliProvider:
    provider = CommanderCliProvider.__new__(CommanderCliProvider)
    monkeypatch.setattr(commander_cli, "_ensure_keepercommander_version_for_apply", lambda: None)
    monkeypatch.setattr(uss_mixin, "_ensure_keepercommander_version_for_apply", lambda: None)
    monkeypatch.setattr(provider, "_get_keeper_params", lambda: params)
    monkeypatch.setattr(provider, "_with_keeper_session_refresh", lambda op: op())
    return provider


def _install_uss_module(monkeypatch: pytest.MonkeyPatch, **commands: type[Any]) -> None:
    uss_mod = types.ModuleType("keepercommander.commands.universalsecretsync")
    for name, cls in commands.items():
        setattr(uss_mod, name, cls)
    monkeypatch.setitem(sys.modules, "keepercommander.commands.universalsecretsync", uss_mod)


# ── KC-1599: USS skipped_records ──────────────────────────────────────────────


def test_extract_uss_skipped_records_direct_list() -> None:
    payload = {
        "skipped_records": [
            {
                "record_uid": "PROP_UID_1",
                "record_title": "App Env",
                "reason": "invalid JSON value",
                "reason_code": "gateway_kdnrm_uss_invalid_property_file_json",
            }
        ]
    }
    res = uss_mixin.extract_uss_skipped_records(payload, known_record_uids={"PROP_UID_1"})
    assert res == [
        {
            "record_uid": "PROP_UID_1",
            "reason_code": "gateway_kdnrm_uss_invalid_property_file_json",
        }
    ]
    assert extract_skipped_records(payload, known_record_uids={"PROP_UID_1"}) == res
    # When known_record_uids is supplied and does not include the UID, it collapses to "unverified".
    assert uss_mixin.extract_uss_skipped_records(payload, known_record_uids={"OTHER_UID"}) == [
        {
            "record_uid": "unverified",
            "reason_code": "gateway_kdnrm_uss_invalid_property_file_json",
        }
    ]
    # Without known_record_uids, syntactically valid UIDs are retained (free-form fields stripped).
    assert uss_mixin.extract_uss_skipped_records(payload) == [
        {
            "record_uid": "PROP_UID_1",
            "reason_code": "gateway_kdnrm_uss_invalid_property_file_json",
        }
    ]


def test_extract_uss_skipped_records_json_data_string_and_bytes() -> None:
    inner = json.dumps(
        {
            "skipped_records": [
                {
                    "record_uid": "PROP_UID_2",
                    "record_title": "Service Config",
                    "reason": "token=sk-live-secret12345678901234567890 rejected",
                    "reason_code": "gateway_kdnrm_uss_invalid_property_file_json",
                }
            ]
        }
    )
    from_str = uss_mixin.extract_uss_skipped_records(
        {"data": inner}, known_record_uids={"PROP_UID_2"}
    )
    from_bytes = uss_mixin.extract_uss_skipped_records(
        {"data": inner.encode("utf-8")}, known_record_uids={"PROP_UID_2"}
    )
    assert from_str == from_bytes
    assert len(from_str) == 1
    assert from_str[0]["record_uid"] == "PROP_UID_2"
    assert from_str[0]["reason_code"] == "gateway_kdnrm_uss_invalid_property_file_json"
    # Free-form title/reason fields are intentionally stripped to prevent log injection/leaks.
    assert "reason" not in from_str[0]
    assert "record_title" not in from_str[0]
    assert "sk-live-secret12345678901234567890" not in json.dumps(from_str)


@pytest.mark.parametrize(
    "bad_input",
    [
        None,
        "",
        "not-a-dict",
        ["skipped_records"],
        42,
        {},
        {"skipped_records": []},
        {"skipped_records": "not-a-list"},
        {"skipped_records": ["bad-item", None, 123]},
        {"data": "{malformed-json"},
        {"data": "[]"},
    ],
)
def test_extract_uss_skipped_records_empty_and_non_dict_resilience(bad_input: Any) -> None:
    assert uss_mixin.extract_uss_skipped_records(bad_input) == []
    assert extract_skipped_records(bad_input) == []


def test_discover_secrets_sync_surfaces_folder_skipped_records_without_breaking_diff(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    canary = "z" * 32  # pragma: allowlist secret
    params = types.SimpleNamespace(record_cache={"pam.aws.prod": {"record_uid": "pam.aws.prod"}})
    provider = _make_provider(monkeypatch, params)

    class FakeList:
        def execute(self, _params: Any, **_kwargs: Any) -> list[dict[str, Any]]:
            return [
                {
                    "record_uid": "pam.aws.prod",
                    "enabled": True,
                    "dry_run_enabled": False,
                    "vault_name": "acme-prod",
                    "folders": [
                        {
                            "folder_uid": "F1",
                            "data": json.dumps(
                                {
                                    "skipped_records": [
                                        {
                                            "record_uid": "REC_SKIP_1",
                                            "record_title": "Bad Env",
                                            "reason": f"password={canary} bad json",
                                            "reason_code": "gateway_kdnrm_uss_invalid_property_file_json",
                                        }
                                    ]
                                }
                            ),
                        }
                    ],
                }
            ]

    _install_uss_module(monkeypatch, PAMUniversalSyncConfigListCommand=FakeList)
    manifest = load_secrets_sync_manifest(
        {
            "schema": "keeper-secrets-sync.v1",
            "sync_configs": [
                {
                    "uid_ref": "aws-prod",
                    "network_uid_ref": "pam.aws.prod",
                    "enabled": True,
                    "dry_run": False,
                    "vault_name": "acme-prod",
                }
            ],
        }
    )

    with caplog.at_level("WARNING"):
        live = provider.discover_secrets_sync(manifest)

    row = live["pam.aws.prod"]
    assert row["vault_name"] == "acme-prod"
    assert row["skipped_count"] == 1
    # Unverified UID (not in record_cache) collapses to "unverified"; free-form fields stripped.
    assert row["skipped_records"] == [
        {
            "record_uid": "unverified",
            "reason_code": "gateway_kdnrm_uss_invalid_property_file_json",
        }
    ]
    assert canary not in json.dumps(row["skipped_records"])
    assert canary not in caplog.text
    assert "gateway_kdnrm_uss_invalid_property_file_json" in caplog.text
    assert "REC_SKIP_1" not in caplog.text
    # Skipped diagnostics must never trigger spurious drift.
    changes = compute_secrets_sync_diff(manifest, live)
    assert [c.kind for c in changes] == [ChangeKind.NOOP]


def test_apply_secrets_sync_run_surfaces_skipped_warnings(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    net_uid = "PAM_AWS_PROD_AAAAAAAAA"
    canary = "q" * 32  # pragma: allowlist secret
    params = types.SimpleNamespace(
        record_cache={net_uid: {"record_uid": net_uid}},
        record_owner_cache={net_uid: types.SimpleNamespace(owner=True)},
    )
    provider = _make_provider(monkeypatch, params)

    class FakeAdd:
        def execute(self, _params: Any, **_kwargs: Any) -> None:
            return None

    class FakeRun:
        def execute(self, _params: Any, **_kwargs: Any) -> None:
            print("\x1b[93mSKIPPED: 1\x1b[0m")
            print(
                f"\x1b[93m  App Env (REC_SKIP_2): password={canary} bad prop "
                "[gateway_kdnrm_uss_invalid_property_file_json]\x1b[0m"
            )

    _install_uss_module(
        monkeypatch,
        PAMUniversalSyncConfigAddCommand=FakeAdd,
        PAMUniversalSyncRunCommand=FakeRun,
    )
    change = Change(
        kind=ChangeKind.CREATE,
        uid_ref="aws-prod",
        resource_type="secrets_sync_config",
        title="pam.aws.prod",
        after={"network_uid_ref": net_uid, "enabled": True, "run_after_apply": True},
    )
    plan = Plan(manifest_name="uss-test", changes=[change], order=["aws-prod"])

    with caplog.at_level("WARNING"):
        outcomes = provider.apply_secrets_sync_plan(plan)

    assert [o.action for o in outcomes] == ["create", "run"]
    run_details = outcomes[1].details
    assert len(run_details["skipped_records"]) == 1
    assert run_details["skipped_records"][0]["record_uid"] == "unverified"
    assert (
        run_details["skipped_records"][0]["reason_code"]
        == "gateway_kdnrm_uss_invalid_property_file_json"
    )
    assert "reason" not in run_details["skipped_records"][0]
    assert "record_title" not in run_details["skipped_records"][0]
    assert canary not in json.dumps(run_details)
    assert canary not in caplog.text


# ── KC-1593: Models, schemas & --pam-profile emission/refusal ─────────────────


def test_pam_profile_models_and_schemas_backward_compatible() -> None:
    # Existing pam-connection-profile.v1 without pam_profile stays valid with default False.
    prof = PamConnectionProfile.model_validate({"name": "ssh-default", "protocol": "ssh"})
    assert prof.pam_profile is False
    manifest = PamConnectionProfileManifestV1.model_validate(
        {"name": "test", "profiles": [{"name": "ssh-default", "protocol": "ssh"}]}
    )
    changes = compute_connection_profile_diff(manifest, None)
    assert changes[0].kind is ChangeKind.CREATE

    cp_schema = load_schema_for_family("pam-connection-profile.v1")
    assert (
        cp_schema["$defs"]["PamConnectionProfile"]["properties"]["pam_profile"]["default"] is False
    )

    rot_policy = RotationPolicy.model_validate({"name": "rp1"})
    assert rot_policy.pam_profile is False
    rot_settings = RotationSettings(rotation="general")
    assert rot_settings.pam_profile is False

    # Opt-in pam_profile_uid_ref accepted on all 5 PAM record types.
    assert PamUser(type="pamUser", title="u", pam_profile_uid_ref=_PROF_UID)
    assert PamMachine.model_validate(
        {"uid_ref": "m", "type": "pamMachine", "title": "m", "pam_profile_uid_ref": _PROF_UID}
    )
    assert PamDatabase.model_validate(
        {
            "uid_ref": "d",
            "type": "pamDatabase",
            "title": "d",
            "database_type": "postgresql",
            "pam_profile_uid_ref": _PROF_UID,
        }
    )
    assert PamDirectory.model_validate(
        {
            "uid_ref": "dir",
            "type": "pamDirectory",
            "title": "dir",
            "directory_type": "active_directory",
            "pam_profile_uid_ref": _PROF_UID,
        }
    )
    assert PamRemoteBrowser(
        uid_ref="rbi",
        type="pamRemoteBrowser",
        title="rbi",
        url="https://example.com",
        pam_profile_uid_ref=_PROF_UID,
    )

    pam_schema = load_schema_for_family("pam-environment.v1")
    assert "pam_profile_uid_ref" in pam_schema["$defs"]["pam_user"]["properties"]
    assert "pam_profile_uid_ref" in pam_schema["$defs"]["resource_base"]["properties"]
    assert "pam_profile_uid_ref" in pam_schema["$defs"]["pam_remote_browser"]["properties"]
    assert (
        pam_schema["$defs"]["pam_user"]["properties"]["rotation_settings"]["properties"][
            "pam_profile"
        ]["default"]
        is False
    )


def test_pam_profile_flag_emission_and_already_configured_refusal() -> None:
    first_cfg = Change(
        kind=ChangeKind.CREATE,
        uid_ref="cp.profile",
        keeper_uid=_PROF_UID,
        resource_type="pam_connection_profile",
        title="ssh-profile",
        before={},
        after={
            "pam_configuration_uid_ref": _CFG_UID,
            "protocol": "ssh",
            "pam_profile": True,
        },
    )
    kw = _connection_profile_command_kwargs(first_cfg)
    assert kw["pam_profile"] is True
    assert kw["config"] == _CFG_UID

    already_cfg = Change(
        kind=ChangeKind.UPDATE,
        uid_ref="cp.profile",
        keeper_uid=_PROF_UID,
        resource_type="pam_connection_profile",
        title="ssh-profile",
        before={"pam_configuration_uid_ref": _CFG_UID},
        after={
            "pam_configuration_uid_ref": _CFG_UID,
            "protocol": "ssh",
            "pam_profile": True,
        },
    )
    with pytest.raises(CapabilityError, match="already-configured"):
        _connection_profile_command_kwargs(already_cfg)

    missing_cfg = Change(
        kind=ChangeKind.CREATE,
        uid_ref="cp.profile",
        keeper_uid=_PROF_UID,
        resource_type="pam_connection_profile",
        title="ssh-profile",
        before={},
        after={"protocol": "ssh", "pam_profile": True},
    )
    with pytest.raises(CapabilityError, match="requires"):
        _connection_profile_command_kwargs(missing_cfg)

    # Rotation edit --pam-profile emission & guards.
    rot_kw = build_pam_rotation_profile_kwargs(
        record_uid=_PROF_UID,
        record_type="pamUser",
        pam_profile=True,
        rotation_profile="general",
        resource_uid=_REC_UID,
        config_uid=_CFG_UID,
        is_already_configured=False,
    )
    assert rot_kw["pam_profile"] is True

    with pytest.raises(CapabilityError, match="already configured"):
        build_pam_rotation_profile_kwargs(
            record_uid=_PROF_UID,
            record_type="pamUser",
            pam_profile=True,
            rotation_profile="general",
            resource_uid=_REC_UID,
            is_already_configured=True,
        )

    with pytest.raises(CapabilityError, match="pamUser records only"):
        build_pam_rotation_profile_kwargs(
            record_uid=_PROF_UID,
            record_type="pamMachine",
            pam_profile=True,
            resource_uid=_REC_UID,
        )


# ── KC-1593: UID-only pam profile link/unlink & safety guards ─────────────────


def test_build_pam_profile_link_argv_is_strictly_uid_only() -> None:
    link_argv = build_pam_profile_link_argv(_REC_UID, _PROF_UID)
    assert link_argv == ["pam", "profile", "link", "--profile", _PROF_UID, _REC_UID]
    assert "--folder" not in link_argv
    assert "-fd" not in link_argv

    unlink_argv = build_pam_profile_link_argv(_REC_UID, None)
    assert unlink_argv == ["pam", "profile", "unlink", _REC_UID]
    assert "--folder" not in unlink_argv
    assert "-fd" not in unlink_argv

    # Reject titles, paths, flags, and self-links.
    for bad_uid in ("My Server Title", "Folder/Server", "--folder", "short"):
        with pytest.raises(CapabilityError, match="canonical 22-character"):
            build_pam_profile_link_argv(bad_uid, _PROF_UID)
        with pytest.raises(CapabilityError, match="canonical 22-character"):
            build_pam_profile_link_argv(_REC_UID, bad_uid)
    with pytest.raises(CapabilityError, match="itself"):
        build_pam_profile_link_argv(_REC_UID, _REC_UID)


def test_apply_pam_profile_link_and_unlink_uid_only_and_readback() -> None:
    assert PAM_PROFILE_RECORD_TYPES == frozenset(
        {"pamDatabase", "pamDirectory", "pamMachine", "pamUser", "pamRemoteBrowser"}
    )
    params = types.SimpleNamespace(
        record_cache={
            _REC_UID: _make_cached_record(
                _REC_UID, "pamMachine", revision=5, pam_settings=[{"connection": {}}]
            ),
            _PROF_UID: _make_cached_record(_PROF_UID, "pamMachine", revision=2),
        }
    )
    state: dict[str, str | None] = {"linked": None}
    calls: list[dict[str, Any]] = []

    class FakeTDAG:
        def __init__(self, linked_uid: str | None) -> None:
            self._linked_uid = linked_uid

        def is_pam_profile(self, uid: str) -> bool:
            return uid == _PROF_UID

        def get_profile_uid(self, uid: str) -> str | None:
            return self._linked_uid if uid == _REC_UID else None

    class FakeLinkCmd:
        def execute(self, _params: Any, **kwargs: Any) -> str:
            calls.append(dict(kwargs))
            assert "folder" not in kwargs
            assert kwargs["records"] == [_REC_UID]
            assert kwargs["profile"] == _PROF_UID
            state["linked"] = _PROF_UID
            # Simulate client-side pamSettings cleared.
            params.record_cache[_REC_UID] = _make_cached_record(
                _REC_UID, "pamMachine", revision=6, pam_settings=None
            )
            return json.dumps(
                [
                    {
                        "record_uid": _REC_UID,
                        "title": "t",
                        "status": "PLS_OK",
                        "message": "pamSettings field cleared",
                    }
                ]
            )

    out = apply_pam_profile_link(
        params,
        record_uid=_REC_UID,
        profile_uid=_PROF_UID,
        expected_revision=5,
        tdag=FakeTDAG(None),
        command_cls=FakeLinkCmd,
        post_readback_tdag_fn=lambda: FakeTDAG(state["linked"]),
    )
    assert out.action == "link"
    assert out.details["verified"] is True
    assert out.details["pam_settings_cleared"] is True
    assert out.details["profile_linked"] is True
    assert len(calls) == 1

    class FakeUnlinkCmd:
        def execute(self, _params: Any, **kwargs: Any) -> str:
            calls.append(dict(kwargs))
            assert "folder" not in kwargs
            assert "profile" not in kwargs
            assert kwargs["records"] == [_REC_UID]
            state["linked"] = None
            return json.dumps(
                [{"record_uid": _REC_UID, "title": "t", "status": "PLS_OK", "message": ""}]
            )

    unlink_out = apply_pam_profile_link(
        params,
        record_uid=_REC_UID,
        profile_uid=None,
        expected_revision=6,
        tdag=FakeTDAG(_PROF_UID),
        command_cls=FakeUnlinkCmd,
        post_readback_tdag_fn=lambda: FakeTDAG(state["linked"]),
    )
    assert unlink_out.action == "unlink"
    assert unlink_out.details["verified"] is True
    assert unlink_out.details["profile_linked"] is False


def test_apply_pam_profile_link_refuses_revision_mismatch_and_bad_type() -> None:
    params = types.SimpleNamespace(
        record_cache={
            _REC_UID: _make_cached_record(_REC_UID, "pamMachine", revision=9),
            _PROF_UID: _make_cached_record(_PROF_UID, "pamMachine", revision=1),
        }
    )
    executed: list[bool] = []

    class ShouldNotRun:
        def execute(self, _params: Any, **_kwargs: Any) -> str:
            executed.append(True)
            return "[]"

    class FakeTDAG:
        def is_pam_profile(self, uid: str) -> bool:
            return uid == _PROF_UID

        def get_profile_uid(self, _uid: str) -> str | None:
            return None

    # Revision mismatch -> refused before mutation.
    with pytest.raises(CapabilityError, match="revision mismatch"):
        apply_pam_profile_link(
            params,
            record_uid=_REC_UID,
            profile_uid=_PROF_UID,
            expected_revision=8,
            tdag=FakeTDAG(),
            command_cls=ShouldNotRun,
        )
    assert executed == []

    # Missing expected_revision -> refused before mutation.
    with pytest.raises(CapabilityError, match="revision mismatch"):
        apply_pam_profile_link(
            params,
            record_uid=_REC_UID,
            profile_uid=_PROF_UID,
            expected_revision=None,
            tdag=FakeTDAG(),
            command_cls=ShouldNotRun,
        )
    assert executed == []

    # Unsupported record type -> refused before mutation.
    params.record_cache[_REC_UID] = _make_cached_record(_REC_UID, "login", revision=9)
    with pytest.raises(CapabilityError, match="unsupported record type"):
        apply_pam_profile_link(
            params,
            record_uid=_REC_UID,
            profile_uid=_PROF_UID,
            expected_revision=9,
            tdag=FakeTDAG(),
            command_cls=ShouldNotRun,
        )
    assert executed == []


def test_apply_pam_profile_link_partial_two_step_failure_is_conflict() -> None:
    params = types.SimpleNamespace(
        record_cache={
            _REC_UID: _make_cached_record(
                _REC_UID, "pamMachine", revision=3, pam_settings=[{"connection": {}}]
            ),
            _PROF_UID: _make_cached_record(_PROF_UID, "pamMachine", revision=1),
        }
    )

    class FakeTDAG:
        def is_pam_profile(self, uid: str) -> bool:
            return uid == _PROF_UID

        def get_profile_uid(self, uid: str) -> str | None:
            return _PROF_UID if uid == _REC_UID else None

    class PartialFailCmd:
        def execute(self, _params: Any, **_kwargs: Any) -> str:
            # Router returned PLS_OK, but client-side pamSettings clear failed.
            return json.dumps(
                [
                    {
                        "record_uid": _REC_UID,
                        "title": "t",
                        "status": "PLS_OK",
                        "message": "linked, pamSettings field not cleared: permission denied",
                    }
                ]
            )

    out = apply_pam_profile_link(
        params,
        record_uid=_REC_UID,
        profile_uid=_PROF_UID,
        expected_revision=3,
        tdag=FakeTDAG(),
        command_cls=PartialFailCmd,
        post_readback_tdag_fn=lambda: FakeTDAG(),
    )
    assert out.action == "conflict"
    assert out.details["partial_failure"] is True
    assert out.details["router_status"] == "PLS_OK"
    assert out.details["profile_linked"] is True
    assert out.details["pam_settings_cleared"] is False
    assert "not cleared" in out.details["reason"]


def _make_pam_handler(monkeypatch: pytest.MonkeyPatch, params: Any) -> PamCoreHandler:
    handler = PamCoreHandler.__new__(PamCoreHandler)
    monkeypatch.setattr(handler, "_get_keeper_params", lambda: params, raising=False)
    return handler


def _install_pam_profile_harness(
    monkeypatch: pytest.MonkeyPatch,
    params: Any,
    *,
    dag_instances: list[Any],
    linked_state: dict[str, str | None],
    sync_hook: Any = None,
    link_cmd_cls: type[Any],
) -> None:
    """Install fake Commander api/tunnel/pam_profile modules for _apply_pam_profile_links tests."""
    import keeper_manifest.providers._commander_handlers._pam_core_apply as apply_mod

    api_mod = types.SimpleNamespace(
        sync_down=sync_hook if callable(sync_hook) else (lambda _p: None),
    )
    fake_pam_core = types.SimpleNamespace(
        keeper_api_module=lambda: api_mod,
        tunnel_get_keeper_tokens=lambda: lambda _p: ("tok", "key", "tx"),
    )
    monkeypatch.setattr(apply_mod, "_runtime_pam_core", lambda: fake_pam_core)

    class SnapshotTDAG:
        def __init__(
            self,
            _params: Any,
            _tok: Any,
            _key: Any,
            _cfg_uid: str,
            transmission_key: Any = None,
        ) -> None:
            del transmission_key
            # Snapshot linked state at construction time, mirroring real TunnelGraph.
            self._linked_snapshot = linked_state.get(_REC_UID)
            dag_instances.append(self)

        def is_pam_profile(self, uid: str) -> bool:
            return uid == _PROF_UID

        def get_profile_uid(self, uid: str) -> str | None:
            return self._linked_snapshot if uid == _REC_UID else None

    import keeper_manifest.providers._commander_facade as facade_mod

    monkeypatch.setattr(facade_mod, "tunnel_dag_class", lambda: SnapshotTDAG)
    pam_profile_mod = types.ModuleType("keepercommander.commands.pam.pam_profile")
    pam_profile_mod.PAMProfileLinkCommand = link_cmd_cls  # type: ignore[attr-defined]
    pam_profile_mod.PAMProfileUnlinkCommand = link_cmd_cls  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "keepercommander.commands.pam.pam_profile", pam_profile_mod)


def test_apply_pam_profile_links_create_uses_verified_created_uid_and_fresh_dag(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    params = types.SimpleNamespace(
        record_cache={
            _REC_UID: _make_cached_record(
                _REC_UID, "pamMachine", revision=3, pam_settings=[{"connection": {}}]
            ),
            _PROF_UID: _make_cached_record(_PROF_UID, "pamMachine", revision=1),
        }
    )
    handler = _make_pam_handler(monkeypatch, params)
    linked_state: dict[str, str | None] = {_REC_UID: None}
    dag_instances: list[Any] = []
    calls: list[dict[str, Any]] = []

    class FakeLinkCmd:
        def execute(self, _params: Any, **kwargs: Any) -> str:
            calls.append(dict(kwargs))
            linked_state[_REC_UID] = _PROF_UID
            params.record_cache[_REC_UID] = _make_cached_record(
                _REC_UID, "pamMachine", revision=4, pam_settings=None
            )
            return json.dumps(
                [
                    {
                        "record_uid": _REC_UID,
                        "title": "new-m",
                        "status": "PLS_OK",
                        "message": "pamSettings field cleared",
                    }
                ]
            )

    _install_pam_profile_harness(
        monkeypatch,
        params,
        dag_instances=dag_instances,
        linked_state=linked_state,
        link_cmd_cls=FakeLinkCmd,
    )
    create_change = Change(
        kind=ChangeKind.CREATE,
        uid_ref="new-m",
        keeper_uid=None,
        resource_type="pamMachine",
        title="new-m",
        before={},
        after={
            "pam_configuration_uid_ref": _CFG_UID,
            "pam_profile_uid_ref": _PROF_UID,
        },
    )
    plan = Plan(manifest_name="m-test", changes=[create_change], order=["new-m"])

    # Missing created_uids_by_ref -> fails closed without calling link command.
    with pytest.raises(CapabilityError, match="missing verified created keeper_uid"):
        handler._apply_pam_profile_links(plan, [])
    assert calls == []

    # Duplicate created UID across two uid_refs -> fails closed.
    with pytest.raises(CapabilityError, match="multiple uid_refs"):
        handler._apply_pam_profile_links(
            plan, [], created_uids_by_ref={"new-m": _REC_UID, "other-m": _REC_UID}
        )
    assert calls == []

    # Foreign marker uid_ref on live record matching created UID -> fails closed.
    foreign_live = LiveRecord(
        keeper_uid=_REC_UID,
        title="new-m",
        resource_type="pamMachine",
        revision=3,
        marker={"uid_ref": "someone-else", "manifest": "m-test"},
    )
    with pytest.raises(OwnershipError, match="foreign marker uid_ref"):
        handler._apply_pam_profile_links(
            plan, [foreign_live], created_uids_by_ref={"new-m": _REC_UID}
        )
    assert calls == []

    # Valid created UID + post-write LiveRecord revision -> fresh DAG confirms link.
    live = LiveRecord(
        keeper_uid=_REC_UID,
        title="new-m",
        resource_type="pamMachine",
        revision=3,
        marker={"uid_ref": "new-m", "manifest": "m-test"},
    )
    outcomes = handler._apply_pam_profile_links(
        plan, [live], created_uids_by_ref={"new-m": _REC_UID}
    )
    assert len(outcomes) == 1
    assert outcomes[0].action == "link"
    assert outcomes[0].keeper_uid == _REC_UID
    assert outcomes[0].details["verified"] is True
    assert outcomes[0].details["pam_settings_cleared"] is True
    assert len(dag_instances) == 2
    assert dag_instances[0] is not dag_instances[1]
    assert dag_instances[0].get_profile_uid(_REC_UID) is None
    assert dag_instances[1].get_profile_uid(_REC_UID) == _PROF_UID


def test_apply_pam_profile_links_update_only_revision_on_change_or_live_record(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    params = types.SimpleNamespace(
        record_cache={
            _REC_UID: _make_cached_record(
                _REC_UID, "pamMachine", revision=5, pam_settings=[{"connection": {}}]
            ),
            _PROF_UID: _make_cached_record(_PROF_UID, "pamMachine", revision=1),
        }
    )
    handler = _make_pam_handler(monkeypatch, params)
    linked_state: dict[str, str | None] = {_REC_UID: None}
    dag_instances: list[Any] = []
    sync_calls: list[int] = []

    class FakeLinkCmd:
        def execute(self, _params: Any, **_kwargs: Any) -> str:
            linked_state[_REC_UID] = _PROF_UID
            params.record_cache[_REC_UID] = _make_cached_record(
                _REC_UID, "pamMachine", revision=6, pam_settings=None
            )
            return json.dumps(
                [
                    {
                        "record_uid": _REC_UID,
                        "title": "m1",
                        "status": "PLS_OK",
                        "message": "pamSettings field cleared",
                    }
                ]
            )

    _install_pam_profile_harness(
        monkeypatch,
        params,
        dag_instances=dag_instances,
        linked_state=linked_state,
        sync_hook=lambda _p: sync_calls.append(1),
        link_cmd_cls=FakeLinkCmd,
    )

    # Revision only on Change.revision (not in before/after or live.payload).
    ch_with_rev = Change(
        kind=ChangeKind.UPDATE,
        uid_ref="m1",
        keeper_uid=_REC_UID,
        resource_type="pamMachine",
        title="m1",
        revision=5,
        before={"pam_configuration_uid_ref": _CFG_UID, "pam_profile_uid_ref": None},
        after={"pam_configuration_uid_ref": _CFG_UID, "pam_profile_uid_ref": _PROF_UID},
    )
    plan_a = Plan(manifest_name="m-test", changes=[ch_with_rev], order=["m1"])
    live_no_rev = LiveRecord(
        keeper_uid=_REC_UID,
        title="m1",
        resource_type="pamMachine",
        payload={},
        owned=True,
        revision=None,
        marker={"uid_ref": "m1", "manifest": "m-test"},
    )
    outcomes_a = handler._apply_pam_profile_links(plan_a, [live_no_rev])
    assert outcomes_a[0].action == "link"
    assert outcomes_a[0].details["verified"] is True
    assert len(sync_calls) == 2

    # Revision only on LiveRecord.revision (not in before/after or live.payload).
    params.record_cache[_REC_UID] = _make_cached_record(
        _REC_UID, "pamMachine", revision=6, pam_settings=[{"connection": {}}]
    )
    linked_state[_REC_UID] = None
    ch_no_rev = Change(
        kind=ChangeKind.UPDATE,
        uid_ref="m1",
        keeper_uid=_REC_UID,
        resource_type="pamMachine",
        title="m1",
        revision=None,
        before={"pam_configuration_uid_ref": _CFG_UID, "pam_profile_uid_ref": None},
        after={"pam_configuration_uid_ref": _CFG_UID, "pam_profile_uid_ref": _PROF_UID},
    )
    plan_b = Plan(manifest_name="m-test", changes=[ch_no_rev], order=["m1"])
    live_with_rev = LiveRecord(
        keeper_uid=_REC_UID,
        title="m1",
        resource_type="pamMachine",
        payload={},
        owned=True,
        revision=6,
        marker={"uid_ref": "m1", "manifest": "m-test"},
    )
    outcomes_b = handler._apply_pam_profile_links(plan_b, [live_with_rev])
    assert outcomes_b[0].action == "link"
    assert outcomes_b[0].details["verified"] is True


def test_apply_pam_profile_links_update_plus_record_write_uses_post_write_revision(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    params = types.SimpleNamespace(
        record_cache={
            _REC_UID: _make_cached_record(
                _REC_UID, "pamMachine", revision=6, pam_settings=[{"connection": {}}]
            ),
            _PROF_UID: _make_cached_record(_PROF_UID, "pamMachine", revision=1),
        }
    )
    handler = _make_pam_handler(monkeypatch, params)
    linked_state: dict[str, str | None] = {_REC_UID: None}
    dag_instances: list[Any] = []

    class FakeLinkCmd:
        def execute(self, _params: Any, **_kwargs: Any) -> str:
            linked_state[_REC_UID] = _PROF_UID
            params.record_cache[_REC_UID] = _make_cached_record(
                _REC_UID, "pamMachine", revision=7, pam_settings=None
            )
            return json.dumps(
                [
                    {
                        "record_uid": _REC_UID,
                        "title": "m1",
                        "status": "PLS_OK",
                        "message": "pamSettings field cleared",
                    }
                ]
            )

    _install_pam_profile_harness(
        monkeypatch,
        params,
        dag_instances=dag_instances,
        linked_state=linked_state,
        link_cmd_cls=FakeLinkCmd,
    )

    ch = Change(
        kind=ChangeKind.UPDATE,
        uid_ref="m1",
        keeper_uid=_REC_UID,
        resource_type="pamMachine",
        title="m1",
        revision=5,  # Stale pre-write revision; record write bumped it to 6.
        before={
            "pam_configuration_uid_ref": _CFG_UID,
            "pam_profile_uid_ref": None,
            "title": "old-title",
        },
        after={
            "pam_configuration_uid_ref": _CFG_UID,
            "pam_profile_uid_ref": _PROF_UID,
            "title": "new-title",
        },
    )
    plan = Plan(manifest_name="m-test", changes=[ch], order=["m1"])
    live_post_write = LiveRecord(
        keeper_uid=_REC_UID,
        title="new-title",
        resource_type="pamMachine",
        payload={},
        owned=True,
        revision=6,
        marker={"uid_ref": "m1", "manifest": "m-test"},
    )
    # Via explicit post_write_revisions_by_ref (e.g. after marker write bumped rev).
    outcomes = handler._apply_pam_profile_links(
        plan,
        [
            replace_live_rev := LiveRecord(
                keeper_uid=_REC_UID,
                title="new-title",
                resource_type="pamMachine",
                payload={},
                owned=True,
                revision=5,
                marker={"uid_ref": "m1", "manifest": "m-test"},
            )
        ],
        post_write_revisions_by_ref={"m1": 6},
    )
    assert replace_live_rev.revision == 5
    assert outcomes[0].action == "link"
    assert outcomes[0].details["verified"] is True

    # Via post-write LiveRecord.revision when post_write_revisions_by_ref is omitted.
    params.record_cache[_REC_UID] = _make_cached_record(
        _REC_UID, "pamMachine", revision=6, pam_settings=[{"connection": {}}]
    )
    linked_state[_REC_UID] = None
    outcomes_live = handler._apply_pam_profile_links(plan, [live_post_write])
    assert outcomes_live[0].action == "link"
    assert outcomes_live[0].details["verified"] is True


def test_apply_pam_profile_links_concurrent_revision_change_fails_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    params = types.SimpleNamespace(
        record_cache={
            _REC_UID: _make_cached_record(_REC_UID, "pamMachine", revision=5),
            _PROF_UID: _make_cached_record(_PROF_UID, "pamMachine", revision=1),
        }
    )
    handler = _make_pam_handler(monkeypatch, params)
    executed: list[bool] = []
    dag_instances: list[Any] = []

    class ShouldNotRun:
        def execute(self, _params: Any, **_kwargs: Any) -> str:
            executed.append(True)
            return "[]"

    def simulate_concurrent_edit(p: Any) -> None:
        # Someone else edited the record between plan (rev 5) and link pre-check (rev 6).
        p.record_cache[_REC_UID] = _make_cached_record(_REC_UID, "pamMachine", revision=6)

    _install_pam_profile_harness(
        monkeypatch,
        params,
        dag_instances=dag_instances,
        linked_state={_REC_UID: None},
        sync_hook=simulate_concurrent_edit,
        link_cmd_cls=ShouldNotRun,
    )
    ch = Change(
        kind=ChangeKind.UPDATE,
        uid_ref="m1",
        keeper_uid=_REC_UID,
        resource_type="pamMachine",
        title="m1",
        revision=5,
        before={"pam_configuration_uid_ref": _CFG_UID, "pam_profile_uid_ref": None},
        after={"pam_configuration_uid_ref": _CFG_UID, "pam_profile_uid_ref": _PROF_UID},
    )
    plan = Plan(manifest_name="m-test", changes=[ch], order=["m1"])
    live = LiveRecord(
        keeper_uid=_REC_UID,
        title="m1",
        resource_type="pamMachine",
        owned=True,
        revision=5,
        marker={"uid_ref": "m1", "manifest": "m-test"},
    )
    with pytest.raises(CapabilityError, match="revision mismatch"):
        handler._apply_pam_profile_links(plan, [live])
    assert executed == []


def test_apply_pam_profile_link_stale_pre_link_tdag_vs_fresh_post_link_tdag() -> None:
    params = types.SimpleNamespace(
        record_cache={
            _REC_UID: _make_cached_record(
                _REC_UID, "pamMachine", revision=3, pam_settings=[{"connection": {}}]
            ),
            _PROF_UID: _make_cached_record(_PROF_UID, "pamMachine", revision=1),
        }
    )

    class StaticTDAG:
        def __init__(self, linked_uid: str | None) -> None:
            self._linked_uid = linked_uid

        def is_pam_profile(self, uid: str) -> bool:
            return uid == _PROF_UID

        def get_profile_uid(self, uid: str) -> str | None:
            return self._linked_uid if uid == _REC_UID else None

    class OkCmd:
        def execute(self, _params: Any, **_kwargs: Any) -> str:
            return json.dumps(
                [
                    {
                        "record_uid": _REC_UID,
                        "title": "t",
                        "status": "PLS_OK",
                        "message": "pamSettings field cleared",
                    }
                ]
            )

    stale_pre_tdag = StaticTDAG(None)
    fresh_params = types.SimpleNamespace(
        record_cache={
            _REC_UID: _make_cached_record(_REC_UID, "pamMachine", revision=4, pam_settings=None),
            _PROF_UID: _make_cached_record(_PROF_UID, "pamMachine", revision=1),
        }
    )
    synced: list[str] = []

    def _get_fresh_params() -> Any:
        synced.append("rb")
        return fresh_params

    # Fresh DAG has link AND synced params show pamSettings cleared -> ok.
    out_ok = apply_pam_profile_link(
        params,
        record_uid=_REC_UID,
        profile_uid=_PROF_UID,
        expected_revision=3,
        tdag=stale_pre_tdag,
        command_cls=OkCmd,
        post_readback_params_fn=_get_fresh_params,
        post_readback_tdag_fn=lambda: StaticTDAG(_PROF_UID),
    )
    assert out_ok.action == "link"
    assert out_ok.details["verified"] is True
    assert out_ok.details["pam_settings_cleared"] is True
    assert synced == ["rb"]

    # Fresh DAG has link, but synced params still carry pamSettings -> conflict.
    stale_settings_params = types.SimpleNamespace(
        record_cache={
            _REC_UID: _make_cached_record(
                _REC_UID, "pamMachine", revision=4, pam_settings=[{"connection": {}}]
            ),
            _PROF_UID: _make_cached_record(_PROF_UID, "pamMachine", revision=1),
        }
    )
    out_settings_left = apply_pam_profile_link(
        params,
        record_uid=_REC_UID,
        profile_uid=_PROF_UID,
        expected_revision=3,
        tdag=stale_pre_tdag,
        command_cls=OkCmd,
        post_readback_params_fn=lambda: stale_settings_params,
        post_readback_tdag_fn=lambda: StaticTDAG(_PROF_UID),
    )
    assert out_settings_left.action == "conflict"
    assert out_settings_left.details["partial_failure"] is True
    assert out_settings_left.details["profile_linked"] is True
    assert out_settings_left.details["pam_settings_cleared"] is False

    # Fresh DAG disagrees (missing link after PLS_OK) -> conflict / partial_failure=True.
    out_missing_link = apply_pam_profile_link(
        params,
        record_uid=_REC_UID,
        profile_uid=_PROF_UID,
        expected_revision=3,
        tdag=stale_pre_tdag,
        command_cls=OkCmd,
        post_readback_params_fn=lambda: fresh_params,
        post_readback_tdag_fn=lambda: StaticTDAG(None),
    )
    assert out_missing_link.action == "conflict"
    assert out_missing_link.details["partial_failure"] is True
    assert out_missing_link.details["profile_linked"] is False

    # Missing post_readback_tdag_fn -> refuses to reuse stale pre-link tdag.
    out_no_factory = apply_pam_profile_link(
        params,
        record_uid=_REC_UID,
        profile_uid=_PROF_UID,
        expected_revision=3,
        tdag=StaticTDAG(_PROF_UID),
        command_cls=OkCmd,
        post_readback_params_fn=lambda: fresh_params,
    )
    assert out_no_factory.action == "conflict"
    assert out_no_factory.details["partial_failure"] is True

    # Factory returning the exact same tdag object -> refuses to trust stale graph.
    same_tdag = StaticTDAG(_PROF_UID)
    out_reused = apply_pam_profile_link(
        params,
        record_uid=_REC_UID,
        profile_uid=_PROF_UID,
        expected_revision=3,
        tdag=same_tdag,
        command_cls=OkCmd,
        post_readback_params_fn=lambda: fresh_params,
        post_readback_tdag_fn=lambda: same_tdag,
    )
    assert out_reused.action == "conflict"
    assert out_reused.details["partial_failure"] is True


def test_live_commander_18_2_2_surface_contract() -> None:
    from keepercommander.commands.discoveryrotation import PAMCreateRecordRotationCommand
    from keepercommander.commands.pam import pam_profile
    from keepercommander.commands.tunnel_and_connections import PAMConnectionEditCommand
    from keepercommander.commands.universalsecretsync import get_skipped_records

    assert callable(get_skipped_records)
    assert tuple(pam_profile.PAM_RECORD_TYPES) == (
        "pamDatabase",
        "pamDirectory",
        "pamMachine",
        "pamUser",
        "pamRemoteBrowser",
    )
    assert any(a.dest == "pam_profile" for a in PAMConnectionEditCommand().get_parser()._actions)
    assert any(
        a.dest == "pam_profile" for a in PAMCreateRecordRotationCommand().get_parser()._actions
    )


# ── KC-1593 Adversarial Review Regression Tests ──────────────────────────────


def test_coerce_revision_int_rejects_negative_and_bool() -> None:
    assert _coerce_revision_int(0) == 0
    assert _coerce_revision_int(42) == 42
    assert _coerce_revision_int("0") == 0
    assert _coerce_revision_int(" 17 ") == 17
    assert _coerce_revision_int(-1) is None
    assert _coerce_revision_int(-999) is None
    assert _coerce_revision_int("-1") is None
    assert _coerce_revision_int(True) is None
    assert _coerce_revision_int(False) is None
    assert _coerce_revision_int(1.5) is None
    assert _coerce_revision_int(None) is None


def test_connection_profile_command_kwargs_ignores_empty_containers_for_pam_profile() -> None:
    change = Change(
        kind=ChangeKind.UPDATE,
        uid_ref="cp.empty",
        keeper_uid=_PROF_UID,
        resource_type="pam_connection_profile",
        title="ssh-profile",
        before={
            "pamSettings": [],
            "pam_settings": {},
            "pam_configuration_uid_ref": "",
            "pam_configured": False,
        },
        after={
            "pam_configuration_uid_ref": _CFG_UID,
            "protocol": "ssh",
            "pam_profile": True,
        },
    )
    kwargs = _connection_profile_command_kwargs(change)
    assert kwargs["pam_profile"] is True
    assert kwargs["config"] == _CFG_UID

    configured_change = Change(
        kind=ChangeKind.UPDATE,
        uid_ref="cp.populated",
        keeper_uid=_PROF_UID,
        resource_type="pam_connection_profile",
        title="ssh-profile",
        before={"pamSettings": [{"connection": {"protocol": "ssh"}}]},
        after={
            "pam_configuration_uid_ref": _CFG_UID,
            "protocol": "ssh",
            "pam_profile": True,
        },
    )
    with pytest.raises(CapabilityError, match="already-configured"):
        _connection_profile_command_kwargs(configured_change)


def test_preflight_pam_profile_unconfigured_fail_closed_and_formats(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import keeper_manifest.providers._commander_facade as facade_mod
    import keeper_manifest.providers._commander_handlers.pam_core as pam_core_mod

    change = Change(
        kind=ChangeKind.UPDATE,
        uid_ref="cp.test",
        keeper_uid=_REC_UID,
        resource_type="pam_connection_profile",
        title="cp-test",
        after={"pam_configuration_uid_ref": _CFG_UID, "pam_profile": True},
    )

    class NullVault:
        class KeeperRecord:
            @staticmethod
            def load(_params: Any, _uid: str) -> None:
                return None

    class OkTDAG:
        def __init__(self, *_a: Any, **_kw: Any) -> None:
            pass

        def is_pam_profile(self, _uid: str) -> bool:
            return False

        def get_record_pam_config(self, _uid: str) -> Any:
            return None

    monkeypatch.setattr(facade_mod, "keeper_vault_module", lambda: NullVault)
    monkeypatch.setattr(facade_mod, "tunnel_dag_class", lambda: OkTDAG)
    monkeypatch.setattr(
        pam_core_mod, "tunnel_get_keeper_tokens", lambda: lambda _p: ("t", "k", "tx")
    )

    # 1. Mapping data_unencrypted with pamSettings must fail closed (not swallow TypeError).
    params_mapping = types.SimpleNamespace(
        record_cache={
            _REC_UID: {
                "data_unencrypted": {
                    "type": "pamMachine",
                    "fields": [{"type": "pamSettings", "value": [{"connection": {}}]}],
                }
            }
        }
    )
    with pytest.raises(CapabilityError, match="already configured"):
        _preflight_pam_profile_unconfigured(
            params_mapping, record_uid=_REC_UID, config_uid=_CFG_UID, change=change
        )

    # 2. bytes data_unencrypted with custom_fields pamSettings must fail closed.
    params_bytes_custom_fields = types.SimpleNamespace(
        record_cache={
            _REC_UID: {
                "data_unencrypted": json.dumps(
                    {
                        "type": "pamMachine",
                        "custom_fields": [{"type": "pamSettings", "value": [{"connection": {}}]}],
                    }
                ).encode("utf-8")
            }
        }
    )
    with pytest.raises(CapabilityError, match="already configured"):
        _preflight_pam_profile_unconfigured(
            params_bytes_custom_fields, record_uid=_REC_UID, config_uid=_CFG_UID, change=change
        )

    # 3. Clean unconfigured Mapping cache passes when TunnelDAG reports unconfigured.
    params_clean = types.SimpleNamespace(
        record_cache={
            _REC_UID: {
                "data_unencrypted": {"type": "pamMachine", "fields": [], "custom_fields": []}
            }
        }
    )
    _preflight_pam_profile_unconfigured(
        params_clean, record_uid=_REC_UID, config_uid=_CFG_UID, change=change
    )

    # 4. TunnelDAG failure when config_uid is set must fail closed with CapabilityError.
    def _boom_tdag(*_a: Any, **_kw: Any) -> Any:
        raise RuntimeError("tunnel dag unavailable")

    monkeypatch.setattr(facade_mod, "tunnel_dag_class", lambda: _boom_tdag)
    with pytest.raises(CapabilityError, match="TunnelDAG preflight failed"):
        _preflight_pam_profile_unconfigured(
            params_clean, record_uid=_REC_UID, config_uid=_CFG_UID, change=change
        )

    # 5. Missing cache and KeeperRecord.load failure must fail closed with CapabilityError.
    params_empty = types.SimpleNamespace(record_cache={})
    with pytest.raises(CapabilityError, match="cannot verify whether record"):
        _preflight_pam_profile_unconfigured(
            params_empty, record_uid=_REC_UID, config_uid=_CFG_UID, change=change
        )

    # 6. Malformed cache payload must fail closed with CapabilityError.
    params_bad_json = types.SimpleNamespace(
        record_cache={_REC_UID: {"data_unencrypted": "{not-json"}}
    )
    with pytest.raises(CapabilityError, match="cannot verify whether record"):
        _preflight_pam_profile_unconfigured(
            params_bad_json, record_uid=_REC_UID, config_uid=_CFG_UID, change=change
        )


def test_apply_pam_profile_links_update_ownership_manifest_and_cfg_uid_guards(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    params = types.SimpleNamespace(
        record_cache={
            _REC_UID: _make_cached_record(_REC_UID, "pamMachine", revision=5),
            _PROF_UID: _make_cached_record(_PROF_UID, "pamMachine", revision=1),
        }
    )
    handler = _make_pam_handler(monkeypatch, params)
    dag_instances: list[Any] = []
    executed: list[bool] = []

    class ShouldNotRun:
        def execute(self, _params: Any, **_kwargs: Any) -> str:
            executed.append(True)
            return "[]"

    _install_pam_profile_harness(
        monkeypatch,
        params,
        dag_instances=dag_instances,
        linked_state={_REC_UID: None},
        link_cmd_cls=ShouldNotRun,
    )

    def _make_update_plan(
        *,
        uid_ref: str = "m1",
        cfg_uid: str = _CFG_UID,
        extra_after: dict[str, Any] | None = None,
    ) -> Plan:
        after = {"pam_configuration_uid_ref": cfg_uid, "pam_profile_uid_ref": _PROF_UID}
        if extra_after:
            after.update(extra_after)
        ch = Change(
            kind=ChangeKind.UPDATE,
            uid_ref=uid_ref,
            keeper_uid=_REC_UID,
            resource_type="pamMachine",
            title="m1",
            revision=5,
            before={"pam_configuration_uid_ref": cfg_uid, "pam_profile_uid_ref": None},
            after=after,
        )
        return Plan(manifest_name="m-test", changes=[ch], order=[uid_ref] if uid_ref else [])

    # 1. Empty uid_ref on UPDATE -> CapabilityError.
    with pytest.raises(CapabilityError, match="non-empty uid_ref"):
        handler._apply_pam_profile_links(
            _make_update_plan(uid_ref=""),
            [
                LiveRecord(
                    keeper_uid=_REC_UID,
                    title="m1",
                    resource_type="pamMachine",
                    owned=True,
                    revision=5,
                    marker={"uid_ref": "m1", "manifest": "m-test"},
                )
            ],
        )

    # 2. Missing live record -> OwnershipError.
    with pytest.raises(OwnershipError, match="not present in verified live_records"):
        handler._apply_pam_profile_links(_make_update_plan(), [])

    # 3. Unowned live record (owned=False and owned=None) -> OwnershipError.
    for owned_val in (False, None):
        with pytest.raises(OwnershipError, match="native ownership is unverified"):
            handler._apply_pam_profile_links(
                _make_update_plan(),
                [
                    LiveRecord(
                        keeper_uid=_REC_UID,
                        title="m1",
                        resource_type="pamMachine",
                        owned=owned_val,
                        revision=5,
                        marker={"uid_ref": "m1", "manifest": "m-test"},
                    )
                ],
            )

    # 4. Missing marker / missing manifest -> OwnershipError.
    with pytest.raises(OwnershipError, match="marker uid_ref"):
        handler._apply_pam_profile_links(
            _make_update_plan(),
            [
                LiveRecord(
                    keeper_uid=_REC_UID,
                    title="m1",
                    resource_type="pamMachine",
                    owned=True,
                    revision=5,
                    marker=None,
                )
            ],
        )
    with pytest.raises(OwnershipError, match="marker manifest"):
        handler._apply_pam_profile_links(
            _make_update_plan(),
            [
                LiveRecord(
                    keeper_uid=_REC_UID,
                    title="m1",
                    resource_type="pamMachine",
                    owned=True,
                    revision=5,
                    marker={"uid_ref": "m1"},
                )
            ],
        )

    # 5. Foreign manifest -> OwnershipError.
    with pytest.raises(OwnershipError, match="marker manifest"):
        handler._apply_pam_profile_links(
            _make_update_plan(),
            [
                LiveRecord(
                    keeper_uid=_REC_UID,
                    title="m1",
                    resource_type="pamMachine",
                    owned=True,
                    revision=5,
                    marker={"uid_ref": "m1", "manifest": "OTHER_MANIFEST"},
                )
            ],
        )

    # 6. Non-canonical cfg_uid -> CapabilityError BEFORE calling TunnelDAG.
    with pytest.raises(CapabilityError, match="pam_configuration_uid_ref"):
        handler._apply_pam_profile_links(
            _make_update_plan(cfg_uid="not-a-22-char-uid"),
            [
                LiveRecord(
                    keeper_uid=_REC_UID,
                    title="m1",
                    resource_type="pamMachine",
                    owned=True,
                    revision=5,
                    marker={"uid_ref": "m1", "manifest": "m-test"},
                )
            ],
        )
    assert dag_instances == []
    assert executed == []


def test_apply_pam_profile_links_fails_closed_when_write_lacks_post_write_rev_and_skips_failed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    params = types.SimpleNamespace(
        record_cache={
            _REC_UID: _make_cached_record(_REC_UID, "pamMachine", revision=5),
            _PROF_UID: _make_cached_record(_PROF_UID, "pamMachine", revision=1),
        }
    )
    handler = _make_pam_handler(monkeypatch, params)
    executed: list[bool] = []

    class ShouldNotRun:
        def execute(self, _params: Any, **_kwargs: Any) -> str:
            executed.append(True)
            return "[]"

    _install_pam_profile_harness(
        monkeypatch,
        params,
        dag_instances=[],
        linked_state={_REC_UID: None},
        link_cmd_cls=ShouldNotRun,
    )

    ch = Change(
        kind=ChangeKind.UPDATE,
        uid_ref="m1",
        keeper_uid=_REC_UID,
        resource_type="pamMachine",
        title="m1",
        revision=5,
        before={
            "pam_configuration_uid_ref": _CFG_UID,
            "pam_profile_uid_ref": None,
            "title": "old",
        },
        after={
            "pam_configuration_uid_ref": _CFG_UID,
            "pam_profile_uid_ref": _PROF_UID,
            "title": "new",
        },
    )
    plan = Plan(manifest_name="m-test", changes=[ch], order=["m1"])
    live = LiveRecord(
        keeper_uid=_REC_UID,
        title="m1",
        resource_type="pamMachine",
        owned=True,
        revision=5,
        marker={"uid_ref": "m1", "manifest": "m-test"},
    )

    # record_was_written=True with post_write_revisions_by_ref={} -> must NOT fall back to pre-write live.revision!
    with pytest.raises(CapabilityError, match="no verified post-write revision"):
        handler._apply_pam_profile_links(
            plan,
            [live],
            post_write_revisions_by_ref={},
            written_uid_refs={"m1"},
        )
    assert executed == []

    # When uid_ref is in failed_uid_refs, linking is skipped cleanly.
    skipped = handler._apply_pam_profile_links(
        plan,
        [live],
        post_write_revisions_by_ref={},
        written_uid_refs={"m1"},
        failed_uid_refs={"m1"},
    )
    assert skipped == []
    assert executed == []


def test_apply_pam_import_or_extend_slices_outcomes_past_sidecars_and_skips_failed_outcomes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import keeper_manifest.providers._commander_handlers._pam_core_apply as apply_mod

    params = types.SimpleNamespace(
        record_cache={
            _REC_UID: _make_cached_record(_REC_UID, "pamMachine", revision=6),
            _PROF_UID: _make_cached_record(_PROF_UID, "pamMachine", revision=1),
        }
    )
    handler = PamCoreHandler.__new__(PamCoreHandler)
    for attr_name, attr_val in {
        "_get_keeper_params": lambda: params,
        "_get_cached_keeper_params": lambda: params,
        "_get_provider_attr": lambda _n: None,
        "_set_provider_attr": lambda _n, _v: None,
        "_set_folder_uid": lambda _v: None,
        "_set_last_resolved_folder_uid": lambda _v: None,
        "_set_resolved_resources_folder_uid": lambda _v: None,
        "_set_last_resolved_users_folder_uid": lambda _v: None,
        "_get_last_resolved_folder_uid": lambda: "RES_FLD_00000000000001",
        "_get_last_resolved_users_folder_uid": lambda: "USR_FLD_00000000000001",
        "_utc_timestamp": lambda: "2026-12-29T00:00:00Z",
        "_all_gateways_reference_existing": lambda: False,
        "_rotation_apply_is_enabled": lambda: False,
        "_get_manifest_source": lambda: {
            "schema": "pam-environment.v1",
            "name": "m-test",
            "pam_configurations": [{"mode": "reference_existing", "keeper_uid": _CFG_UID}],
        },
        "_resolve_project_resources_folder": lambda _name: None,
        "_resolve_pam_config_by_keeper_uid": lambda _uid: {
            "config_uid": _CFG_UID,
            "existing_resources_folder_uid": "RES_FLD_00000000000001",
            "existing_users_folder_uid": "USR_FLD_00000000000001",
            "existing_resources_folder_title": "Res",
            "existing_users_folder_title": "Usr",
        },
        "_to_pam_import_json": lambda _src: {"pam_data": {}},
        "_update_existing_pam_records": lambda *_a, **_kw: None,
        "_run_cmd": lambda _cmd: "",
        "_pam_apply_manifest_shared_folder_permissions": lambda **_kw: None,
        "_write_marker": lambda *_a, **_kw: None,
    }.items():
        monkeypatch.setattr(handler, attr_name, attr_val, raising=False)

    live_rec = LiveRecord(
        keeper_uid=_REC_UID,
        title="m1",
        resource_type="pamMachine",
        owned=True,
        revision=6,
        marker={"uid_ref": "m1", "manifest": "m-test"},
    )
    monkeypatch.setattr(handler, "_discover", lambda: [live_rec], raising=False)
    monkeypatch.setattr(
        apply_mod,
        "_runtime_pam_core",
        lambda: types.SimpleNamespace(
            keeper_api_module=lambda: types.SimpleNamespace(
                sync_down=lambda _p: None,
                get_record_shares=lambda _p, _uids: [],
            ),
            tempfile=apply_mod.tempfile
            if hasattr(apply_mod, "tempfile")
            else __import__("tempfile"),
        ),
    )
    monkeypatch.setattr(apply_mod, "_pam_shared_folder_owner_uids", lambda _p, _a: {"owner"})
    monkeypatch.setattr(apply_mod, "_assert_pam_scaffold_shared_folder", lambda *_a, **_kw: None)

    # Sidecars append extra outcomes after pam_creates_updates!
    monkeypatch.setattr(
        handler,
        "_apply_rotation_settings",
        lambda *_a, **_kw: [
            ApplyOutcome(uid_ref="rot-sidecar", keeper_uid="ROT1", action="update", details={})
        ],
        raising=False,
    )
    monkeypatch.setattr(handler, "_apply_rotation_scripts", lambda *_a, **_kw: [], raising=False)
    monkeypatch.setattr(
        handler, "_apply_resource_attachments", lambda *_a, **_kw: [], raising=False
    )
    monkeypatch.setattr(
        handler,
        "_apply_pam_user_saas_plugins",
        lambda *_a, **_kw: [
            ApplyOutcome(uid_ref="saas-sidecar", keeper_uid="USR1", action="update", details={})
        ],
        raising=False,
    )

    captured_link_calls: list[dict[str, Any]] = []

    def _fake_apply_links(
        _plan: Plan,
        _live_records: Any,
        **kwargs: Any,
    ) -> list[ApplyOutcome]:
        captured_link_calls.append(kwargs)
        return [
            ApplyOutcome(
                uid_ref="m1",
                keeper_uid=_REC_UID,
                action="link",
                details={"verified": True},
            )
        ]

    monkeypatch.setattr(handler, "_apply_pam_profile_links", _fake_apply_links, raising=False)

    ch = Change(
        kind=ChangeKind.UPDATE,
        uid_ref="m1",
        keeper_uid=_REC_UID,
        resource_type="pamMachine",
        title="m1",
        revision=5,
        before={"pam_configuration_uid_ref": _CFG_UID, "pam_profile_uid_ref": None},
        after={"pam_configuration_uid_ref": _CFG_UID, "pam_profile_uid_ref": _PROF_UID},
    )
    plan = Plan(manifest_name="m-test", changes=[ch], order=["m1"])
    outcomes: list[ApplyOutcome] = []
    handler._apply_pam_import_or_extend(
        plan,
        [ch],
        dry_run=False,
        checkpoint=None,
        outcomes=outcomes,
    )
    # Sidecar outcomes did not crash zip(pam_creates_updates, outcomes[start:start+N], strict=True)!
    assert len(captured_link_calls) == 1
    assert captured_link_calls[0]["post_write_revisions_by_ref"] == {"m1": 6}
    assert captured_link_calls[0]["failed_uid_refs"] == set()
    assert [o.uid_ref for o in outcomes] == ["m1", "rot-sidecar", "saas-sidecar", "m1"]

    # If the resource write outcome has apply_failed=True, failed_uid_refs skips linking.
    def _mark_outcome_failed(*_a: Any, **_kw: Any) -> list[ApplyOutcome]:
        outcomes_fail[0].details["apply_failed"] = True
        return []

    captured_link_calls.clear()
    monkeypatch.setattr(handler, "_apply_rotation_settings", _mark_outcome_failed, raising=False)
    monkeypatch.setattr(
        handler, "_apply_pam_user_saas_plugins", lambda *_a, **_kw: [], raising=False
    )
    outcomes_fail: list[ApplyOutcome] = []
    handler._apply_pam_import_or_extend(
        plan,
        [ch],
        dry_run=False,
        checkpoint=None,
        outcomes=outcomes_fail,
    )
    assert len(captured_link_calls) == 1
    assert captured_link_calls[0]["failed_uid_refs"] == {"m1"}


def test_apply_pam_profile_link_invokes_sync_vault_fn_with_post_readback_params_fn() -> None:
    params = types.SimpleNamespace(
        record_cache={
            _REC_UID: _make_cached_record(
                _REC_UID, "pamMachine", revision=3, pam_settings=[{"connection": {}}]
            ),
            _PROF_UID: _make_cached_record(_PROF_UID, "pamMachine", revision=1),
        }
    )
    fresh_params = types.SimpleNamespace(
        record_cache={
            _REC_UID: _make_cached_record(_REC_UID, "pamMachine", revision=4, pam_settings=None),
            _PROF_UID: _make_cached_record(_PROF_UID, "pamMachine", revision=1),
        }
    )

    class StaticTDAG:
        def __init__(self, linked_uid: str | None) -> None:
            self._linked_uid = linked_uid

        def is_pam_profile(self, uid: str) -> bool:
            return uid == _PROF_UID

        def get_profile_uid(self, uid: str) -> str | None:
            return self._linked_uid if uid == _REC_UID else None

    class OkCmd:
        def execute(self, _params: Any, **_kwargs: Any) -> str:
            return json.dumps(
                [
                    {
                        "record_uid": _REC_UID,
                        "title": "t",
                        "status": "PLS_OK",
                        "message": "pamSettings field cleared",
                    }
                ]
            )

    synced_params: list[Any] = []
    out = apply_pam_profile_link(
        params,
        record_uid=_REC_UID,
        profile_uid=_PROF_UID,
        expected_revision=3,
        tdag=StaticTDAG(None),
        command_cls=OkCmd,
        sync_vault_fn=lambda p: synced_params.append(p),
        post_readback_params_fn=lambda: fresh_params,
        post_readback_tdag_fn=lambda: StaticTDAG(_PROF_UID),
    )
    assert out.action == "link"
    assert out.details["verified"] is True
    assert synced_params == [params, fresh_params]
