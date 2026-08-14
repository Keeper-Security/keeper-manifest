"""Targeted coverage for T8 provider/core edge paths."""

from __future__ import annotations

import types
from importlib import import_module
from pathlib import Path
from typing import Any

import pytest

from keeper_manifest.core import compute_diff, load_manifest
from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.interfaces import LiveRecord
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


def test_gateway_ha_noop_skip_live_success_and_failure_paths(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from keeper_manifest.providers._commander_mixins import gateway_ha

    provider, params = _commander_provider(monkeypatch)
    calls: list[tuple[object, dict[str, Any]]] = []

    class FakeSetMaxInstances:
        def execute(self, params_arg: object, **kwargs: Any) -> None:
            calls.append((params_arg, kwargs))

    monkeypatch.setattr(
        gateway_ha.importlib,
        "import_module",
        lambda _name: types.SimpleNamespace(PAMSetMaxInstancesCommand=FakeSetMaxInstances),
    )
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

    class BrokenSetMaxInstances:
        def execute(self, _params_arg: object, **_kwargs: Any) -> None:
            raise RuntimeError("rejected")

    monkeypatch.setattr(
        gateway_ha.importlib,
        "import_module",
        lambda _name: types.SimpleNamespace(PAMSetMaxInstancesCommand=BrokenSetMaxInstances),
    )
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
    provider, calls = _sharing_provider(monkeypatch)
    provider._folder_uid = None
    monkeypatch.setattr(
        provider,
        "_ensure_operator_project_folder",
        lambda: (_ for _ in ()).throw(CapabilityError("folder unavailable")),
    )
    monkeypatch.setattr(provider, "_sharing_resolve_record_ref", lambda _ref: "REC_UID")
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
    assert calls == [
        ["share-record", "-a", "grant", "-e", "user@example.com", "-f", "-w", "REC_UID"]
    ]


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

    provider._sharing_delete_sidecar("sf.main", "sharing_shared_folder")
    provider._sharing_delete_sidecar(None, "sharing_shared_folder")

    assert calls == [["rm", "--force", "SIDE_UID"]]

    def benign(args: list[str]) -> str:
        calls.append(args)
        raise CapabilityError("share failed", context={"stderr": "App not found"})

    monkeypatch.setattr(provider, "_run_cmd", benign)
    provider._share_folder_to_ksm_app(folder_uid="FOLDER_UID", app_uid="APP_UID")

    def fatal(_args: list[str]) -> str:
        raise CapabilityError("share failed", context={"stderr": "permission denied"})

    monkeypatch.setattr(provider, "_run_cmd", fatal)
    with pytest.raises(CapabilityError, match="share failed"):
        provider._share_folder_to_ksm_app(folder_uid="FOLDER_UID", app_uid="APP_UID")


def test_sharing_live_folder_create_update_delete_and_acl_branches(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider, calls = _sharing_provider(monkeypatch)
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
    monkeypatch.setattr(
        provider,
        "_create_user_folder",
        lambda **kwargs: (
            calls.append(["create-user-folder", kwargs["path"]]) or f"uid:{kwargs['path']}"
        ),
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

    outcomes = provider._apply_sharing_plan(plan, dry_run=False)

    assert [outcome.action for outcome in outcomes] == ["create", "update", "delete"]
    assert calls == [["create-user-folder", "/New"], ["create-user-folder", "/Old"]]
    assert [payload["keeper_uid"] for payload, _marker, _title in upserts] == [
        "uid:/New",
        "uid:/Old",
    ]
    assert folder_deletes == ["DELETE_UID"]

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

    provider._sharing_apply_share_folder_acl(
        {
            "shared_folder_uid_ref": "sf.main",
            "kind": "grantee",
            "user_email": "user@example.com",
            "manage_records": True,
        },
        change=change,
    )
    provider._sharing_apply_share_folder_acl(
        {
            "shared_folder_uid_ref": "sf.main",
            "kind": "default",
            "target": "grantee",
            "manage_users": True,
        },
        change=change,
    )
    provider._sharing_apply_share_folder_acl(
        {
            "shared_folder_uid_ref": "sf.main",
            "kind": "default",
            "target": "record",
            "can_share": True,
        },
        change=change,
    )

    assert [kind for kind, _payload in acl_calls] == ["grantee", "grantee", "record"]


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

    commander = CommanderCliProvider.__new__(CommanderCliProvider)
    with pytest.raises(CapabilityError, match="MSP import and adoption are not implemented"):
        cli_main._commander_adopt_managed_companies(commander, build_plan("msp-main", [], []))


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
