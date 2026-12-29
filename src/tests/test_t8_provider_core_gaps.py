"""Targeted coverage for T8 provider/core edge paths."""

from __future__ import annotations

import json
import sys
import types
from importlib import import_module
from pathlib import Path
from typing import Any

import pytest

from keeper_manifest.core import compute_diff, load_manifest
from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.interfaces import LiveRecord, VerifiedOutcome
from keeper_manifest.core.metadata import MANAGER_NAME, MARKER_VERSION, encode_marker
from keeper_manifest.core.models import Manifest
from keeper_manifest.core.planner import Plan, build_plan
from keeper_manifest.core.sealed import CredentialFinding, find_credential_values
from keeper_manifest.providers.commander_cli import (
    _SHARING_PAYLOAD_FIELD_LABEL,
    CommanderCliProvider,
)
from keeper_manifest.providers.mock import MockProvider


class _RawPlan(Plan):
    """Expose non-actionable rows to branch-focused provider tests."""

    def ordered(self) -> list[Change]:
        return list(self.changes)


def _commander_provider(monkeypatch: pytest.MonkeyPatch) -> tuple[CommanderCliProvider, object]:
    provider = CommanderCliProvider.__new__(CommanderCliProvider)
    params = object()
    monkeypatch.setattr(
        "keeper_manifest.providers.commander_cli._ensure_keepercommander_version_for_apply",
        lambda: None,
    )
    monkeypatch.setattr(provider, "_get_keeper_params", lambda: params)
    monkeypatch.setattr(provider, "_with_keeper_session_refresh", lambda operation: operation())
    return provider, params


def _gateway_change(
    kind: ChangeKind = ChangeKind.CREATE,
    *,
    after: dict[str, Any] | None = None,
    before: dict[str, Any] | None = None,
) -> Change:
    return Change(
        kind=kind,
        uid_ref=f"edge-ha.{kind.value}",
        resource_type="gateway_ha_cluster",
        title="edge-gateway",
        after=after or {"name": "edge-gateway", "max_instances": 2},
        before=before or {},
    )


def _install_gateway_observation(
    monkeypatch: pytest.MonkeyPatch, commands: types.SimpleNamespace
) -> dict[str, dict[str, Any]]:
    store = {
        "gw.edge": {"gateway_uid": "gw.edge", "gateway_name": "edge-gateway", "max_instances": 1},
        "edge-gw-1": {
            "gateway_uid": "edge-gw-1",
            "gateway_name": "first-gateway",
            "max_instances": 1,
        },
        "edge-gw-2": {
            "gateway_uid": "edge-gw-2",
            "gateway_name": "second-gateway",
            "max_instances": 1,
        },
    }

    class PAMGatewayListCommand:
        def execute(self, _params: object, **_kwargs: Any) -> str:
            return json.dumps(list(store.values()))

    commands.PAMGatewayListCommand = PAMGatewayListCommand
    helper = types.SimpleNamespace()
    monkeypatch.setitem(sys.modules, "keepercommander.commands.pam.gateway_helper", helper)
    monkeypatch.setattr(
        import_module("keepercommander.commands.pam"), "gateway_helper", helper, raising=False
    )

    def fake_import(name: str, package: str | None = None) -> Any:
        if name == "keepercommander.commands.discoveryrotation":
            return commands
        return import_module(name, package)

    monkeypatch.setattr("importlib.import_module", fake_import)
    return store


def test_gateway_ha_noop_skip_live_success_and_failure_paths(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from keeper_manifest.providers._commander_mixins import gateway_ha

    provider, params = _commander_provider(monkeypatch)
    monkeypatch.setattr(gateway_ha, "_ensure_keepercommander_version_for_apply", lambda: None)
    calls: list[tuple[object, dict[str, Any]]] = []

    class FakeSetMaxInstances:
        def execute(self, params_arg: object, **kwargs: Any) -> None:
            calls.append((params_arg, kwargs))
            store[str(kwargs["gateway"])]["max_instances"] = kwargs["max_instances"]

    commands = types.SimpleNamespace(PAMSetMaxInstancesCommand=FakeSetMaxInstances)
    store = _install_gateway_observation(monkeypatch, commands)
    plan = _RawPlan(
        "edge-ha",
        [
            _gateway_change(ChangeKind.NOOP),
            _gateway_change(ChangeKind.SKIP),
            _gateway_change(
                ChangeKind.CREATE,
                after={
                    "gateway_uid_ref": "gw.edge",
                    "max_instances": "4",
                    "strategy": "active_passive",
                    "members": [],
                },
            ),
        ],
        [],
    )

    outcomes = provider.apply_gateway_ha_plan(plan, dry_run=False)

    assert [outcome.action for outcome in outcomes] == ["noop", "noop", "create"]
    assert outcomes[0].details == {"dry_run": False, "skipped": "noop"}
    assert outcomes[1].details == {"dry_run": False, "skipped": "skip"}
    assert calls == [(params, {"gateway": "gw.edge", "max_instances": 4})]
    assert isinstance(outcomes[2], VerifiedOutcome)
    assert outcomes[2].accepted and outcomes[2].observed
    assert outcomes[2].verification_state == "verified"

    class BrokenSetMaxInstances:
        def execute(self, _params_arg: object, **_kwargs: Any) -> None:
            raise RuntimeError("rejected")

    commands.PAMSetMaxInstancesCommand = BrokenSetMaxInstances
    with pytest.raises(CapabilityError, match="max_instances apply failed") as exc_info:
        provider.apply_gateway_ha_plan(
            _RawPlan("edge-ha", [_gateway_change(ChangeKind.UPDATE)], []),
            dry_run=False,
        )
    # from_command (P2 #15) enriches context with the failing family/command
    # alongside the historical kwargs payload.
    assert exc_info.value.context == {
        "kwargs": {"gateway": "edge-gateway", "max_instances": 2},
        "command": "pam gateway set-max-instances",
        "family": "gateway-ha.v1",
    }


def test_gateway_ha_setter_only_module_refuses_before_any_write(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider, _params = _commander_provider(monkeypatch)
    writes: list[dict[str, Any]] = []

    class SetterOnly:
        def execute(self, _params_arg: object, **kwargs: Any) -> None:
            writes.append(kwargs)

    commands = types.SimpleNamespace(PAMSetMaxInstancesCommand=SetterOnly)
    _install_gateway_observation(monkeypatch, commands)
    del commands.PAMGatewayListCommand

    with pytest.raises(CapabilityError, match="PAMGatewayListCommand is unavailable"):
        provider.apply_gateway_ha_plan(_RawPlan("edge-ha", [_gateway_change()], []), dry_run=False)
    assert writes == []


def test_gateway_ha_validation_edges(monkeypatch: pytest.MonkeyPatch) -> None:
    provider, _params = _commander_provider(monkeypatch)

    with pytest.raises(CapabilityError, match="supports only max_instances"):
        provider.apply_gateway_ha_plan(
            _RawPlan(
                "edge-ha",
                [
                    _gateway_change(
                        ChangeKind.CREATE,
                        after={"name": "edge-gateway"},
                    )
                ],
                [],
            ),
            dry_run=True,
        )

    with pytest.raises(CapabilityError, match="must be an integer >= 1"):
        provider.apply_gateway_ha_plan(
            _RawPlan(
                "edge-ha",
                [
                    _gateway_change(
                        ChangeKind.CREATE,
                        after={"name": "edge-gateway", "max_instances": "many"},
                    )
                ],
                [],
            ),
            dry_run=True,
        )

    with pytest.raises(CapabilityError, match="requires a gateway name or UID"):
        provider.apply_gateway_ha_plan(
            _RawPlan(
                "edge-ha",
                [
                    Change(
                        kind=ChangeKind.CREATE,
                        uid_ref=None,
                        resource_type="gateway_ha_cluster",
                        title="",
                        after={"max_instances": 1},
                    )
                ],
                [],
            ),
            dry_run=True,
        )


def _sharing_change(
    kind: ChangeKind,
    resource_type: str = "sharing_record_share",
    *,
    uid_ref: str | None = None,
    after: dict[str, Any] | None = None,
    before: dict[str, Any] | None = None,
    reason: str | None = None,
) -> Change:
    return Change(
        kind=kind,
        uid_ref=uid_ref or f"share.{kind.value}",
        resource_type=resource_type,
        title=uid_ref or f"Share {kind.value}",
        after=after or {},
        before=before or {},
        reason=reason,
        manifest_name="sharing",
    )


def _sharing_provider(
    monkeypatch: pytest.MonkeyPatch,
) -> tuple[CommanderCliProvider, list[list[str]]]:
    from keeper_manifest.providers._commander_mixins import sharing

    provider = CommanderCliProvider.__new__(CommanderCliProvider)
    provider._folder_uid = "FOLDER"
    calls: list[list[str]] = []
    monkeypatch.setattr(sharing, "_ensure_keepercommander_version_for_apply", lambda: None)
    monkeypatch.setattr(provider, "_run_cmd", lambda args: calls.append(args) or "")
    monkeypatch.setattr(provider, "_discover_marker_records", lambda: [])
    return provider, calls


def test_sharing_apply_dry_run_returns_all_outcome_kinds(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider, _calls = _sharing_provider(monkeypatch)
    plan = build_plan(
        "sharing",
        [
            _sharing_change(ChangeKind.CREATE, uid_ref="share.create"),
            _sharing_change(ChangeKind.UPDATE, uid_ref="share.update"),
            _sharing_change(ChangeKind.DELETE, uid_ref="share.delete"),
            _sharing_change(ChangeKind.CONFLICT, uid_ref="share.conflict", reason="blocked"),
            _sharing_change(ChangeKind.NOOP, uid_ref="share.noop"),
        ],
        ["share.create", "share.update", "share.delete"],
    )

    outcomes = provider._apply_sharing_plan(plan, dry_run=True)

    assert [outcome.action for outcome in outcomes] == [
        "create",
        "update",
        "delete",
        "conflict",
        "noop",
    ]
    assert outcomes[0].details == {"dry_run": True}
    assert outcomes[2].details == {"dry_run": True}
    assert outcomes[3].details == {"reason": "blocked"}


def test_sharing_record_share_only_applies_without_sidecar_folder(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from types import SimpleNamespace

    rec_uid = "REC_UID_AAAAAAAAAAAAAA"
    provider, calls = _sharing_provider(monkeypatch)
    provider._folder_uid = None
    provider._keeper_params = SimpleNamespace(
        record_cache={rec_uid: {"record_uid": rec_uid}},
        record_owner_cache={rec_uid: SimpleNamespace(owner=True)},
    )
    monkeypatch.setattr("keepercommander.api.sync_down", lambda _p: None)
    monkeypatch.setattr(
        "keepercommander.api.get_record_shares",
        lambda p, uids: p.record_cache[rec_uid].__setitem__(
            "shares",
            {
                "user_permissions": [
                    {
                        "username": "user@example.com",
                        "editable": True,
                        "shareable": False,
                        "owner": False,
                    }
                ]
            },
        ),
    )
    monkeypatch.setattr(
        provider,
        "_ensure_operator_project_folder",
        lambda **_kw: (_ for _ in ()).throw(CapabilityError("folder unavailable")),
    )
    monkeypatch.setattr(provider, "_sharing_resolve_record_ref", lambda _ref: rec_uid)
    monkeypatch.setattr(
        provider,
        "_vault_add_login_record",
        lambda _payload: (_ for _ in ()).throw(AssertionError("sidecar should be skipped")),
    )
    plan = build_plan(
        "sharing",
        [
            _sharing_change(
                ChangeKind.CREATE,
                uid_ref="share.record",
                after={
                    "record_uid_ref": "vault:rec.db",
                    "user_email": "user@example.com",
                    "can_edit": True,
                    "can_share": False,
                },
            )
        ],
        ["share.record"],
    )

    outcomes = provider._apply_sharing_plan(plan, dry_run=False)

    assert outcomes[0].action == "create"
    assert outcomes[0].keeper_uid == "vault:rec.db:user@example.com"
    assert calls == [["share-record", "-a", "grant", "-e", "user@example.com", "-f", "-w", rec_uid]]


def test_sharing_sidecar_delete_and_ksm_share_error_filter(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider, calls = _sharing_provider(monkeypatch)
    marker = {
        "manager": MANAGER_NAME,
        "version": MARKER_VERSION,
        "uid_ref": "sf.main",
        "resource_type": "sharing_shared_folder",
    }
    monkeypatch.setattr(
        provider,
        "_discover_marker_records",
        lambda: [
            LiveRecord(
                keeper_uid="SIDE_UID",
                title="Sidecar",
                resource_type="login",
                payload={_SHARING_PAYLOAD_FIELD_LABEL: ['{"keeper_uid":"SF_UID","path":"/A"}']},
                marker=marker,
            )
        ],
    )
    from base64 import urlsafe_b64encode

    from keepercommander import api
    from keepercommander.proto import SyncDown_pb2
    from keepercommander.subfolder import RootFolderNode, SharedFolderNode

    folder_raw = b"shared-folder-01"
    folder_uid = urlsafe_b64encode(folder_raw).rstrip(b"=").decode("ascii")
    app_uid = urlsafe_b64encode(b"ksm-app-dummy-01").rstrip(b"=").decode("ascii")
    acct_raw = b"native-account01"
    acct_uid = urlsafe_b64encode(acct_raw).rstrip(b"=").decode("ascii")
    root_folder = RootFolderNode()
    root_folder.subfolders = [folder_uid]
    sf = SharedFolderNode()
    sf.uid, sf.name, sf.parent_uid = folder_uid, "PAM", ""
    snapshot = SyncDown_pb2.SyncDownResponse(cacheStatus=SyncDown_pb2.CLEAR)
    snapshot.sharedFolders.add(sharedFolderUid=folder_raw, ownerAccountUid=acct_raw)
    monkeypatch.setattr(api, "sync_down", lambda _p: None)
    monkeypatch.setattr(api, "communicate_rest", lambda *_a, **_kw: snapshot)
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_facade.keeper_api_module",
        lambda: types.SimpleNamespace(
            sync_down=lambda _p: None,
            communicate_rest=lambda *_a, **_kw: snapshot,
        ),
    )
    sidecar_params = types.SimpleNamespace(
        account_uid_bytes=acct_raw,
        root_folder=root_folder,
        folder_cache={folder_uid: sf},
        subfolder_record_cache={"FOLDER": {"SIDE_UID"}},
        shared_folder_cache={
            folder_uid: {"shared_folder_uid": folder_uid, "owner_account_uid": acct_uid}
        },
        record_cache={
            "SIDE_UID": {"record_uid": "SIDE_UID"},
            app_uid: {"record_uid": app_uid},
        },
        record_owner_cache={
            "SIDE_UID": types.SimpleNamespace(owner=True),
            app_uid: types.SimpleNamespace(owner=True),
        },
    )
    monkeypatch.setattr(provider, "_get_keeper_params", lambda: sidecar_params)
    monkeypatch.setattr(provider, "_with_keeper_session_refresh", lambda fn: fn())

    def _run_rm_sidecar(args: list[str]) -> str:
        calls.append(args)
        if args and args[0] == "rm":
            sidecar_params.record_cache.pop(args[-1], None)
        return ""

    monkeypatch.setattr(provider, "_run_cmd", _run_rm_sidecar)

    provider._sharing_delete_sidecar("sf.main", "sharing_shared_folder")
    provider._sharing_delete_sidecar(None, "sharing_shared_folder")

    assert calls == [["rm", "--force", "SIDE_UID"]]

    from keepercommander.commands.ksm import KSMCommand

    monkeypatch.setattr(
        KSMCommand,
        "get_app_info",
        staticmethod(
            lambda _p, _app: [
                types.SimpleNamespace(
                    appRecordUid=b"ksm-app-dummy-01",
                    shares=[types.SimpleNamespace(secretUid=folder_raw, editable=True)],
                )
            ]
        ),
    )

    def benign(args: list[str]) -> str:
        calls.append(args)
        raise CapabilityError("share failed", context={"stderr": "Already shared"})

    provider._folder_uid = folder_uid
    monkeypatch.setattr(provider, "_run_cmd", benign)
    provider._share_folder_to_ksm_app(folder_uid=folder_uid, app_uid=app_uid)

    def not_found(args: list[str]) -> str:
        calls.append(args)
        raise CapabilityError("share failed", context={"stderr": "App not found"})

    monkeypatch.setattr(provider, "_run_cmd", not_found)
    with pytest.raises(CapabilityError, match="share failed"):
        provider._share_folder_to_ksm_app(folder_uid=folder_uid, app_uid=app_uid)

    def fatal(_args: list[str]) -> str:
        raise CapabilityError("share failed", context={"stderr": "permission denied"})

    monkeypatch.setattr(provider, "_run_cmd", fatal)
    with pytest.raises(CapabilityError, match="share failed"):
        provider._share_folder_to_ksm_app(folder_uid=folder_uid, app_uid=app_uid)


def test_sharing_create_succeeds_but_unproven_update_delete_and_acl_refuse(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from keepercommander import api, rest_api
    from keepercommander.commands.folder import FolderMakeCommand

    from tests.sharing_native_fixtures import add_owned_folder, native_params

    provider, calls = _sharing_provider(monkeypatch)
    params = native_params()
    provider._keeper_params = params
    provider._get_keeper_params = lambda: params
    provider._with_keeper_session_refresh = lambda fn: fn()
    monkeypatch.setattr(api, "sync_down", lambda active: None)
    monkeypatch.setattr(
        api,
        "communicate_rest",
        lambda *a, **k: (_ for _ in ()).throw(RuntimeError("no raw owner proof")),
    )
    monkeypatch.setattr(
        rest_api,
        "execute_rest",
        lambda *a, **k: pytest.fail("sharing test attempted live transport"),
    )
    upserts: list[tuple[dict[str, Any], dict[str, Any], str]] = []
    folder_deletes: list[str] = []
    acl_calls: list[tuple[str, tuple[Any, ...]]] = []
    sidecar = LiveRecord(
        keeper_uid="OLD_FOLDER_UID",
        title="/Old",
        resource_type="sharing_folder",
        payload={"path": "/Old", "keeper_uid": "OLD_FOLDER_UID"},
        marker={"uid_ref": "folder.update", "resource_type": "sharing_folder"},
    )

    def native_create(_command, active, **parsed):
        assert active is params and parsed["folder"] == "/New"
        calls.append(["native-folder-add", "NEW_UID"])
        add_owned_folder(params, "NEW_UID", "New")
        return "NEW_UID"

    monkeypatch.setattr(FolderMakeCommand, "execute", native_create)
    monkeypatch.setattr(
        provider,
        "_create_user_folder",
        lambda **kwargs: pytest.fail("unsafe generic sharing create"),
    )
    monkeypatch.setattr(
        provider,
        "_sharing_upsert_sidecar",
        lambda **kwargs: (
            upserts.append((kwargs["payload"], kwargs["marker"], kwargs["title"])) or "SIDE"
        ),
    )
    monkeypatch.setattr(
        provider,
        "_sharing_sidecar_for",
        lambda uid_ref, resource_type: (
            sidecar if (uid_ref, resource_type) == ("folder.update", "sharing_folder") else None
        ),
    )
    monkeypatch.setattr(
        provider,
        "_delete_folder",
        lambda **kwargs: folder_deletes.append(kwargs["path_or_uid"]),
    )
    plan = build_plan(
        "sharing",
        [
            _sharing_change(
                ChangeKind.CREATE,
                "sharing_folder",
                uid_ref="folder.create",
                after={"path": "/New"},
            ),
            _sharing_change(
                ChangeKind.UPDATE,
                "sharing_folder",
                uid_ref="folder.update",
                after={"color": "blue"},
            ),
            _sharing_change(
                ChangeKind.DELETE,
                "sharing_folder",
                uid_ref="folder.delete",
                before={"keeper_uid": "DELETE_UID"},
            ),
        ],
        ["folder.create", "folder.update", "folder.delete"],
    )

    # The synthetic update has no exact keeper_uid, native personal ancestry,
    # or scoped sidecar marker. A marker or path must not authorize its write.
    with pytest.raises(CapabilityError, match="native ownership"):
        provider._apply_sharing_plan(plan, dry_run=False)
    assert calls == [["native-folder-add", "NEW_UID"]]
    assert [payload["keeper_uid"] for payload, _marker, _title in upserts] == ["NEW_UID"]
    assert folder_deletes == []

    with pytest.raises(CapabilityError, match="native ownership"):
        provider._apply_sharing_plan(
            build_plan("sharing", [plan.deletes[0]], ["folder.delete"]), dry_run=False
        )
    assert folder_deletes == []

    monkeypatch.setattr(provider, "_sharing_resolve_ref", lambda *_args, **_kwargs: "SF_UID")
    monkeypatch.setattr(
        provider,
        "_share_folder_to_grantee",
        lambda **kwargs: acl_calls.append(("grantee", tuple(sorted(kwargs.items())))),
    )
    monkeypatch.setattr(
        provider,
        "_set_shared_folder_default_record_share",
        lambda **kwargs: acl_calls.append(("record", tuple(sorted(kwargs.items())))),
    )
    change = _sharing_change(ChangeKind.CREATE, "sharing_share_folder", uid_ref="acl.ok")

    for payload in (
        {
            "shared_folder_uid_ref": "sf.main",
            "kind": "grantee",
            "user_email": "user@example.com",
            "manage_records": True,
        },
        {
            "shared_folder_uid_ref": "sf.main",
            "kind": "default",
            "target": "grantee",
            "manage_users": True,
        },
        {
            "shared_folder_uid_ref": "sf.main",
            "kind": "default",
            "target": "record",
            "can_share": True,
        },
    ):
        with pytest.raises(CapabilityError, match="native ownership"):
            provider._sharing_apply_share_folder_acl(payload, change=change)
    assert acl_calls == []


def test_main_mock_adopt_managed_companies_update_conflict_noop_and_offender() -> None:
    cli_main = import_module("keeper_manifest.cli.main")

    provider = MockProvider("msp-main")
    provider.seed_managed_companies([{"name": "Acme", "mc_enterprise_id": "123"}])
    plan = build_plan(
        "msp-main",
        [
            Change(
                kind=ChangeKind.UPDATE,
                uid_ref="mc.acme",
                resource_type="managed_company",
                title="Acme",
                after={"name": "Acme", "plan_id": "enterprise"},
            ),
            Change(
                kind=ChangeKind.UPDATE,
                uid_ref="mc.missing",
                resource_type="managed_company",
                title="Missing",
                after={"name": "Missing"},
            ),
            Change(
                kind=ChangeKind.CONFLICT,
                uid_ref="mc.conflict",
                resource_type="managed_company",
                title="Conflict",
                after={"name": "Conflict"},
                reason="duplicate",
            ),
            Change(
                kind=ChangeKind.SKIP,
                uid_ref="mc.skip",
                resource_type="managed_company",
                title="Skip",
                before={"name": "Skip"},
                reason="external",
            ),
        ],
        ["mc.acme", "mc.missing"],
    )

    outcomes = cli_main._mock_adopt_managed_companies(provider, plan)

    assert [outcome.action for outcome in outcomes] == ["update", "update", "conflict", "noop"]
    assert outcomes[0].details == {"marker_written": True}
    assert outcomes[1].details == {"skipped": "record_missing"}
    assert outcomes[2].details == {"reason": "duplicate"}
    assert outcomes[3].details == {"reason": "external"}
    assert provider.discover_managed_companies()[0]["manager"] == "msp-main"

    with pytest.raises(ValueError, match="offending uid_refs: vault.record"):
        cli_main._mock_adopt_managed_companies(
            provider,
            build_plan(
                "msp-main",
                [
                    Change(
                        kind=ChangeKind.UPDATE,
                        uid_ref="vault.record",
                        resource_type="login",
                        title="Login",
                    )
                ],
                [],
            ),
        )


def test_sealed_repr_and_otp_ref_edge_paths() -> None:
    finding = CredentialFinding("users[0].password", "password", "hint")
    assert repr(finding) == "CredentialFinding(path='users[0].password', field_type='password')"

    raw = {
        "users": [
            {
                "type": "pamUser",
                "title": "Root",
                "otp": "JBSWY3DPEHPK3PXP",
                "otp_env_ref": "ROOT_OTP",
            }
        ]
    }

    findings = find_credential_values(raw)
    assert [finding.path for finding in findings] == ["users[0].otp"]


def test_diff_reference_existing_orphan_and_distinct_marker_title_collision(
    minimal_manifest_path: Path,
) -> None:
    manifest0 = load_manifest(minimal_manifest_path)
    data = manifest0.model_dump(mode="python", exclude_none=True)
    config = data["pam_configurations"][0]
    config["mode"] = "reference_existing"
    config["keeper_uid"] = "CFG_UID"
    manifest = Manifest.model_validate(data)
    marker = encode_marker(
        uid_ref=config["uid_ref"],
        manifest=manifest.name,
        resource_type="pam_configuration",
    )
    live = [
        LiveRecord(
            keeper_uid="CFG_UID",
            title=config["title"],
            resource_type="pam_configuration",
            payload={"title": config["title"]},
            marker=marker,
        )
    ]

    changes = compute_diff(manifest, live_records=live)

    ref_rows = [change for change in changes if change.keeper_uid == "CFG_UID"]
    assert len(ref_rows) == 1
    assert ref_rows[0].kind is ChangeKind.NOOP
    assert ref_rows[0].reason == "reference_existing anchor - not managed by keeper-manifest"

    duplicate_title_live = [
        LiveRecord(
            keeper_uid="A",
            title="same-title",
            resource_type="pamMachine",
            payload={"title": "same-title"},
            marker=encode_marker(
                uid_ref="uid.a",
                manifest=manifest.name,
                resource_type="pamMachine",
            ),
        ),
        LiveRecord(
            keeper_uid="B",
            title="same-title",
            resource_type="pamMachine",
            payload={"title": "same-title"},
            marker=encode_marker(
                uid_ref="uid.b",
                manifest=manifest.name,
                resource_type="pamMachine",
            ),
        ),
    ]

    duplicate_changes = compute_diff(manifest, live_records=duplicate_title_live)
    assert {change.keeper_uid for change in duplicate_changes if change.title == "same-title"} == {
        "A",
        "B",
    }


def test_gateway_ha_runtime_error_after_partial_progress_records_completed_uid_refs(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from keeper_manifest.providers._commander_mixins import gateway_ha

    provider, _params = _commander_provider(monkeypatch)
    monkeypatch.setattr(gateway_ha, "_ensure_keepercommander_version_for_apply", lambda: None)
    seen: list[str] = []

    class FailOnSecondGateway:
        def execute(self, _params_arg: object, **kwargs: Any) -> None:
            gw = str(kwargs["gateway"])
            seen.append(gw)
            if gw == "edge-gw-2":
                raise RuntimeError("controller unreachable")
            store[gw]["max_instances"] = kwargs["max_instances"]

    store = _install_gateway_observation(
        monkeypatch, types.SimpleNamespace(PAMSetMaxInstancesCommand=FailOnSecondGateway)
    )

    row1 = Change(
        kind=ChangeKind.UPDATE,
        uid_ref="edge-ha.clusters.0",
        resource_type="gateway_ha_cluster",
        title="edge-gw-1",
        after={"name": "edge-gw-1", "max_instances": 2},
    )
    row2 = Change(
        kind=ChangeKind.UPDATE,
        uid_ref="edge-ha.clusters.1",
        resource_type="gateway_ha_cluster",
        title="edge-gw-2",
        after={"name": "edge-gw-2", "max_instances": 3},
    )

    with pytest.raises(CapabilityError, match="max_instances apply failed") as exc_info:
        provider.apply_gateway_ha_plan(_RawPlan("edge-ha", [row1, row2], []), dry_run=False)

    assert seen == ["edge-gw-1", "edge-gw-2"]
    assert exc_info.value.context is not None
    assert exc_info.value.context.get("completed_uid_refs") == ["edge-ha.clusters.0"]
    assert exc_info.value.context.get("completed_outcomes") == [
        {"uid_ref": "edge-ha.clusters.0", "action": "update"}
    ]


def test_gateway_ha_capability_error_after_partial_progress_preserves_context_and_redacts(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from keeper_manifest.providers._commander_mixins import gateway_ha

    provider, _params = _commander_provider(monkeypatch)
    provider._pam_gateway_rows_cache = [{"stale": True}]  # type: ignore[attr-defined]
    monkeypatch.setattr(gateway_ha, "_ensure_keepercommander_version_for_apply", lambda: None)

    class CapabilityFailOnSecondGateway:
        def execute(self, _params_arg: object, **kwargs: Any) -> None:
            if str(kwargs["gateway"]) == "edge-gw-2":
                raise CapabilityError(
                    reason="quota exceeded",
                    context={
                        "probe": "row2",
                        "password": "super-secret-value",  # pragma: allowlist secret
                    },
                )
            store[str(kwargs["gateway"])]["max_instances"] = kwargs["max_instances"]

    store = _install_gateway_observation(
        monkeypatch, types.SimpleNamespace(PAMSetMaxInstancesCommand=CapabilityFailOnSecondGateway)
    )

    row1 = Change(
        kind=ChangeKind.UPDATE,
        uid_ref="edge-ha.clusters.0",
        resource_type="gateway_ha_cluster",
        title="edge-gw-1",
        after={"name": "edge-gw-1", "max_instances": 2},
    )
    row2 = Change(
        kind=ChangeKind.UPDATE,
        uid_ref="edge-ha.clusters.1",
        resource_type="gateway_ha_cluster",
        title="edge-gw-2",
        after={"name": "edge-gw-2", "max_instances": 3},
    )

    with pytest.raises(CapabilityError, match="quota exceeded") as exc_info:
        provider.apply_gateway_ha_plan(_RawPlan("edge-ha", [row1, row2], []), dry_run=False)

    exc = exc_info.value
    assert exc.context["probe"] == "row2"
    assert exc.context["completed_uid_refs"] == ["edge-ha.clusters.0"]
    assert exc.context["completed_outcomes"] == [
        {"uid_ref": "edge-ha.clusters.0", "action": "update"}
    ]
    assert "super-secret-value" not in str(exc)
    assert "super-secret-value" not in repr(exc.context)
    assert not hasattr(provider, "_pam_gateway_rows_cache")
