"""Focused security regression tests for fix/swarm-extra-handlers (#23, #27, #41)."""

from __future__ import annotations

import json
import os
import stat
import sys
import types
from base64 import urlsafe_b64encode
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.planner import Plan, build_plan
from keeper_manifest.providers._commander.msp import _msp_find_target, _msp_target_mc
from keeper_manifest.providers._commander_handlers import _integrations_helpers as int_helpers
from keeper_manifest.providers._commander_handlers.compliance import (
    ComplianceHandler,
    _maybe_update_manifest_generation_state,
)
from keeper_manifest.providers._commander_handlers.integrations import IntegrationsHandler
from keeper_manifest.providers._commander_handlers.keeper_drive import (
    KeeperDriveHandler,
    _resolve_keeper_drive_folder_uid,
    _resolve_keeper_drive_record_uid,
)
from keeper_manifest.providers._commander_handlers.msp import MspHandler
from keeper_manifest.providers._commander_handlers.rotation import RotationHandler
from keeper_manifest.providers._commander_handlers.tunnel import TunnelHandler
from keeper_manifest.providers._commander_mixins import device_approval
from keeper_manifest.providers.commander_cli import CommanderCliProvider
from keeper_manifest.providers.commander_library_provider import _CommanderSdkAdapter
from keeper_manifest.providers.terraform_provider import _hcl_string
from keeper_manifest.secrets import bootstrap as bootstrap_mod

UID_REC_1 = "RecUidCanonical0000001"
UID_REC_2 = "RecUidCanonical0000002"
UID_CFG_1 = "CfgUidCanonical0000001"
UID_FLD_1 = "FldUidCanonical0000001"
UID_FLD_2 = "FldUidCanonical0000002"
UID_SIDE_1 = "SidUidCanonical0000001"


def _owned_params(*uids: str, user: str = "owner@example.test") -> SimpleNamespace:
    acct_bytes = b"0123456789abcdef"
    return SimpleNamespace(
        user=user,
        account_uid_bytes=acct_bytes,
        session_token="",
        enterprise={"nodes": [{"node_id": 100, "parent_id": 0}]},
        record_cache={u: {"record_uid": u, "version": 3} for u in uids},
        record_owner_cache={u: SimpleNamespace(owner=True) for u in uids},
        folder_cache={
            UID_FLD_1: SimpleNamespace(
                uid=UID_FLD_1, type="user_folder", parent_uid=None, subfolders=[]
            )
        },
        shared_folder_cache={},
        subfolder_record_cache={UID_FLD_1: []},
        root_folder=SimpleNamespace(uid="", type="/", subfolders=[UID_FLD_1]),
    )


# ---------------------------------------------------------------------------
# S1 & #27 #7: compliance.py
# ---------------------------------------------------------------------------


def test_s1_evidence_stream_refuses_name_fallback_on_create_and_update() -> None:
    calls: list[list[str]] = []
    handler = ComplianceHandler(
        run_cmd=lambda argv: calls.append(list(argv)) or "non-numeric-output",
        apply_manifest_path=None,
    )
    create_plan = build_plan(
        "ev",
        [
            Change(
                kind=ChangeKind.CREATE,
                uid_ref="ev.1",
                resource_type="evidence_export_schedule",
                title="Stream",
                after={"title": "Stream", "webhook_url": "https://siem.example.test/hook"},
            )
        ],
        ["ev.1"],
    )
    with pytest.raises(CapabilityError, match="numeric alert ID"):
        handler.apply_evidence_stream_plan(create_plan, dry_run=False)
    assert len(calls) == 1 and calls[0][:2] == ["audit-alert", "add"]

    calls.clear()
    update_plan = build_plan(
        "ev",
        [
            Change(
                kind=ChangeKind.UPDATE,
                uid_ref="ev.1",
                resource_type="evidence_export_schedule",
                title="Stream",
                keeper_uid="StreamByName",
                before={"title": "StreamByName", "webhook_url": "https://old.example.test/hook"},
                after={"title": "Stream", "webhook_url": "https://siem.example.test/hook"},
            )
        ],
        ["ev.1"],
    )
    with pytest.raises(CapabilityError, match="numeric alert ID"):
        handler.apply_evidence_stream_plan(update_plan, dry_run=False)
    assert calls == []


def test_sec27_7_attestation_rejects_flag_injection_unowned_folder_and_uses_equals_flags() -> None:
    calls: list[list[str]] = []
    params = _owned_params()
    handler = ComplianceHandler(
        run_cmd=lambda argv: calls.append(list(argv)) or UID_REC_1,
        apply_manifest_path=None,
        get_keeper_params=lambda: params,
        with_keeper_session_refresh=lambda fn: fn(),
    )

    for bad_after in (
        {"title": "--legacy", "folder_uid": UID_FLD_1},
        {"title": "OK", "record_type": "--force", "folder_uid": UID_FLD_1},
        {"title": "OK", "folder_uid": "-bad-folder"},
        {"title": "OK", "folder_uid": "short-uid"},
        {"title": "OK", "folder_uid": UID_FLD_2},  # absent / unowned folder
    ):
        plan = build_plan(
            "comp",
            [
                Change(
                    kind=ChangeKind.CREATE,
                    uid_ref="att.1",
                    resource_type="compliance_attestation_record",
                    title="Attest",
                    after=bad_after,
                )
            ],
            ["att.1"],
        )
        with pytest.raises(CapabilityError):
            handler.apply_compliance_m_plan(plan, dry_run=False)
    assert calls == []

    good_plan = build_plan(
        "comp",
        [
            Change(
                kind=ChangeKind.CREATE,
                uid_ref="att.1",
                resource_type="compliance_attestation_record",
                title="Attest",
                after={"title": "SOC2 Attest", "record_type": "login", "folder_uid": UID_FLD_1},
            )
        ],
        ["att.1"],
    )
    outcomes = handler.apply_compliance_m_plan(good_plan, dry_run=False)
    assert outcomes[0].keeper_uid == UID_REC_1
    assert calls == [
        [
            "record-add",
            "--title=SOC2 Attest",
            "--record-type=login",
            f"--folder={UID_FLD_1}",
            "notes=Compliance attestation for att.1",
        ]
    ]


def test_sec27_7_compliance_writes_0600_and_rejects_symlinks(tmp_path: Path) -> None:
    secret_target = tmp_path / "target.yaml"
    secret_target.write_text("schema: compliance-bundle.v1\n", encoding="utf-8")
    symlink_manifest = tmp_path / "manifest.yaml"
    symlink_manifest.symlink_to(secret_target)

    with pytest.raises(CapabilityError, match="symbolic link"):
        _maybe_update_manifest_generation_state(str(symlink_manifest), "2026-12-21T00:00:00Z")

    real_manifest = tmp_path / "real.yaml"
    real_manifest.write_text("schema: compliance-bundle.v1\nname: c\n", encoding="utf-8")
    os.chmod(real_manifest, 0o640)

    ev_dir = tmp_path / "compliance-evidence"
    ev_dir.mkdir()
    victim = tmp_path / "victim.json"
    victim.write_text("{}", encoding="utf-8")
    (ev_dir / "evil.json").symlink_to(victim)

    handler = ComplianceHandler(
        run_cmd=lambda _argv: '[{"ok": true}]',
        apply_manifest_path=str(real_manifest),
    )
    bad_change = Change(
        kind=ChangeKind.CREATE,
        uid_ref="ctrl.1",
        resource_type="compliance_evidence_export",
        title="ctrl",
        after={"control_id": "C1", "report": "security-audit", "evidence_file": "evil.json"},
    )
    with pytest.raises(CapabilityError, match="resolved path escapes output_dir|symbolic link"):
        handler.apply_compliance_evidence_export(bad_change, dry_run=False)

    inside_real = ev_dir / "real_ev.json"
    inside_real.write_text("{}", encoding="utf-8")
    (ev_dir / "intra_link.json").symlink_to(inside_real)
    intra_change = Change(
        kind=ChangeKind.CREATE,
        uid_ref="ctrl.1b",
        resource_type="compliance_evidence_export",
        title="ctrl",
        after={"control_id": "C1B", "report": "security-audit", "evidence_file": "intra_link.json"},
    )
    with pytest.raises(CapabilityError, match="symbolic link"):
        handler.apply_compliance_evidence_export(intra_change, dry_run=False)

    ok_change = Change(
        kind=ChangeKind.CREATE,
        uid_ref="ctrl.2",
        resource_type="compliance_evidence_export",
        title="ctrl",
        after={"control_id": "C2", "report": "security-audit", "evidence_file": "clean.json"},
    )
    handler.apply_compliance_evidence_export(ok_change, dry_run=False)
    written = ev_dir / "clean.json"
    if hasattr(os, "fchmod"):
        assert stat.S_IMODE(written.stat().st_mode) == 0o600
        assert stat.S_IMODE(real_manifest.stat().st_mode) == 0o600


# ---------------------------------------------------------------------------
# S3: secrets/bootstrap.py
# ---------------------------------------------------------------------------


def test_s3_bootstrap_rejects_unowned_admin_record_and_never_inherits_current_folder(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        bootstrap_mod,
        "commander_api",
        SimpleNamespace(sync_down=lambda _p: None),
    )
    unowned_params = SimpleNamespace(
        record_cache={UID_REC_1: {"record_uid": UID_REC_1, "version": 3}},
        record_owner_cache={UID_REC_1: SimpleNamespace(owner=False)},
    )
    with pytest.raises(CapabilityError, match="owned"):
        bootstrap_mod._resolve_admin_record(
            params=unowned_params,
            app_name="app",
            admin_record_uid=UID_REC_1,
            create_admin_record=False,
            partial={},
        )

    observed_current_folders: list[Any] = []
    observed_folder_args: list[Any] = []

    class FakeRecordAdd:
        def execute(self, p: Any, **kwargs: Any) -> str:
            observed_current_folders.append(getattr(p, "current_folder", "MISSING"))
            observed_folder_args.append(kwargs.get("folder"))
            p.record_cache[UID_REC_2] = {
                "record_uid": UID_REC_2,
                "version": 3,
                "data_unencrypted": kwargs["data"],
            }
            return UID_REC_2

    monkeypatch.setattr(bootstrap_mod, "RecordAddCommand", FakeRecordAdd)
    shared_session = SimpleNamespace(
        current_folder="SHARED_FOLDER_UID_12345",
        record_cache={},
        record_owner_cache={UID_REC_2: SimpleNamespace(owner=True)},
        shared_folder_cache={},
        subfolder_record_cache={},
    )
    created_uid = bootstrap_mod._create_record(
        params=shared_session,
        record_data={"type": "login", "title": "boot"},
        partial={},
    )
    assert created_uid == UID_REC_2
    assert observed_current_folders == [None]
    assert observed_folder_args == [None]
    assert shared_session.current_folder == "SHARED_FOLDER_UID_12345"


# ---------------------------------------------------------------------------
# NEW #1 & NEW #2: MSP allow_delete default False & no name fallback
# ---------------------------------------------------------------------------


def test_new1_new2_msp_delete_defaults_closed_and_refuses_name_fallback() -> None:
    change_no_id = Change(
        kind=ChangeKind.UPDATE,
        uid_ref="Acme",
        resource_type="managed_company",
        title="Acme",
        before={"name": "Acme"},
        after={"name": "Acme", "seats": 10},
    )
    with pytest.raises(CapabilityError, match="mc_enterprise_id"):
        _msp_target_mc(change_no_id)
    with pytest.raises(CapabilityError, match="mc_enterprise_id"):
        _msp_find_target([{"name": "Acme", "mc_enterprise_id": 123}], change_no_id, name="Acme")

    del_change = Change(
        kind=ChangeKind.DELETE,
        uid_ref="Acme",
        resource_type="managed_company",
        title="Acme",
        keeper_uid="123",
        before={"name": "Acme", "mc_enterprise_id": 123},
    )
    plan = Plan(manifest_name="msp", changes=[del_change], order=["Acme"])
    if hasattr(plan, "allow_delete"):
        delattr(plan, "allow_delete")

    handler = MspHandler(
        get_keeper_params=lambda: object(),
        with_keeper_session_refresh=lambda fn: fn(),
        discover_managed_companies=lambda: [{"name": "Acme", "mc_enterprise_id": 123}],
        invalidate_keeper_params=lambda: None,
    )
    with pytest.raises(CapabilityError, match="allow_delete=True"):
        handler.apply_msp_plan(plan, dry_run=False)


# ---------------------------------------------------------------------------
# NEW #4, NEW #8, & #41: Keeper Drive safety
# ---------------------------------------------------------------------------


def test_new4_and_41_keeper_drive_delete_confirm_root_fallback_and_owner_role(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    acct_bytes = b"0123456789abcdef"
    acct_uid = urlsafe_b64encode(acct_bytes).rstrip(b"=").decode()
    params = SimpleNamespace(
        account_uid_bytes=acct_bytes,
        user="owner@example.test",
        record_owner_cache={UID_REC_1: SimpleNamespace(owner=True)},
        nested_share_records={UID_REC_1: {"user_account_uid": acct_uid}},
        nested_share_folders={UID_FLD_1: {"name": "Root", "owner_account_uid": acct_uid}},
        nested_share_folder_records={UID_FLD_1: {UID_REC_1}},
    )

    assert (
        _resolve_keeper_drive_record_uid(
            SimpleNamespace(),
            SimpleNamespace(nested_share_record_data={UID_REC_1: {"title": "Report.pdf"}}),
            "Report.pdf",
        )
        is None
    )
    assert (
        _resolve_keeper_drive_folder_uid(
            SimpleNamespace(),
            SimpleNamespace(nested_share_folders={UID_FLD_1: {"name": "Root"}}),
            "Root",
        )
        is None
    )

    kd_mod = types.ModuleType("keepercommander.nested_share_folder")
    kd_mod.remove_record_v3 = lambda *_a, **_k: {"confirmed": False, "preview_results": []}  # type: ignore[attr-defined]
    kd_mod.remove_folder_v3 = lambda *_a, **_k: {"confirmed": False, "preview_results": []}  # type: ignore[attr-defined]
    kd_mod.create_record_v3 = lambda *_a, **_k: (_ for _ in ()).throw(  # type: ignore[attr-defined]
        ValueError("Folder key not found for folder X. Try running 'sync-down' first.")
    )
    kd_mod.share_record_v3 = lambda *_a, **_k: {"success": True}  # type: ignore[attr-defined]
    kd_mod.resolve_nested_share_record_uid = lambda _p, ident: ident  # type: ignore[attr-defined]
    api_mod = types.ModuleType("keepercommander.api")
    api_mod.sync_down = lambda *_a, **_k: None  # type: ignore[attr-defined]
    kc_pkg = types.ModuleType("keepercommander")
    kc_pkg.api = api_mod  # type: ignore[attr-defined]
    kc_pkg.nested_share_folder = kd_mod  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "keepercommander", kc_pkg)
    monkeypatch.setitem(sys.modules, "keepercommander.api", api_mod)
    monkeypatch.setitem(sys.modules, "keepercommander.nested_share_folder", kd_mod)

    handler = KeeperDriveHandler(get_keeper_params=lambda: params)

    # 1) DELETE without allow_delete=True rejected
    del_file = Change(
        kind=ChangeKind.DELETE,
        uid_ref="drive.file",
        resource_type="keeper_drive_file",
        title="Report.pdf",
        keeper_uid=UID_REC_1,
        before={"name": "Report.pdf"},
    )
    plan_no_del = Plan("kd", [del_file], ["drive.file"])
    with pytest.raises(CapabilityError, match="allow_delete"):
        handler.apply_keeper_drive_m_plan(plan_no_del, dry_run=False)

    # 2) DELETE with confirmed=False fails closed
    plan_del = Plan("kd", [del_file], ["drive.file"], allow_delete=True)
    with pytest.raises(CapabilityError, match="not confirmed"):
        handler.apply_keeper_drive_m_plan(plan_del, dry_run=False)

    # 3) #41: Missing folder key on file CREATE fails closed (no root fallback)
    create_file = Change(
        kind=ChangeKind.CREATE,
        uid_ref="drive.file",
        resource_type="keeper_drive_file",
        title="Report.pdf",
        after={"name": "Report.pdf", "folder_uid_ref": UID_FLD_1},
    )
    with pytest.raises(CapabilityError, match="refusing to fall back to vault root"):
        handler.apply_keeper_drive_m_plan(Plan("kd", [create_file], ["drive.file"]), dry_run=False)

    # 4) #41: role_type=6 (permission=owner) on unowned record refused
    unowned_share = Change(
        kind=ChangeKind.CREATE,
        uid_ref="drive.share",
        resource_type="keeper_drive_share",
        title="share",
        keeper_uid=UID_REC_2,
        after={
            "file_uid_ref": f"keeper-drive:files:{UID_REC_2}",
            "grantee": "bob@example.test",
            "permission": "owner",
        },
    )
    with pytest.raises(CapabilityError, match="ownership is unverified"):
        handler.apply_keeper_drive_m_plan(
            Plan("kd", [unowned_share], ["drive.share"]), dry_run=False
        )


# ---------------------------------------------------------------------------
# NEW #5: tunnel.py canonical owned UIDs, no replay, redaction, discovery keys
# ---------------------------------------------------------------------------


def test_new5_tunnel_requires_owned_canonical_uids_no_replay_and_redacts(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    secret_pw = "SuperSecretTunnelPass_9911!"  # pragma: allowlist secret
    attempts = 0

    class FailingTunnelEdit:
        def execute(self, _params: Any, **_kwargs: Any) -> None:
            nonlocal attempts
            attempts += 1
            raise RuntimeError(f"boom password={secret_pw}")

    class FakeTunnelList:
        def execute(self, _params: Any, **_kwargs: Any) -> str:
            return json.dumps(
                {
                    "tunnels": [
                        {"name": "NameOnlyTunnel"},
                        {"title": "TitleOnlyTunnel"},
                        {"record_uid": UID_REC_1, "name": "ValidTunnel"},
                    ]
                }
            )

    monkeypatch.setitem(
        sys.modules,
        "keepercommander.commands.tunnel_and_connections",
        SimpleNamespace(
            PAMTunnelEditCommand=FailingTunnelEdit,
            PAMTunnelListCommand=FakeTunnelList,
        ),
    )

    params = _owned_params(UID_REC_1, UID_CFG_1)

    def retrying_refresh(fn: Any) -> Any:
        try:
            return fn()
        except Exception:
            return fn()

    handler = TunnelHandler(
        get_keeper_params=lambda: params,
        with_keeper_session_refresh=retrying_refresh,
    )

    discovered = handler.discover_tunnel_configs(object())
    assert list(discovered.keys()) == [UID_REC_1]

    # Non-canonical UID rejected before execute
    bad_uid_change = Change(
        kind=ChangeKind.UPDATE,
        uid_ref="tun.1",
        resource_type="tunnel_config",
        title="tun",
        after={"record_uid": "ByTitleNotUid", "enable_tunneling": True},
    )
    with pytest.raises(CapabilityError, match="canonical 22-character"):
        handler.apply_tunnel_m_plan(Plan("t", [bad_uid_change], ["tun.1"]), dry_run=False)
    assert attempts == 0

    # Replay refused on uncertain write & error/context scrubbed
    valid_change = Change(
        kind=ChangeKind.UPDATE,
        uid_ref="tun.2",
        resource_type="tunnel_config",
        title="tun",
        after={
            "record_uid": UID_REC_1,
            "configuration": UID_CFG_1,
            "enable_tunneling": True,
        },
    )
    with pytest.raises(CapabilityError, match="cannot be replayed") as exc_info:
        handler.apply_tunnel_m_plan(Plan("t", [valid_change], ["tun.2"]), dry_run=False)
    assert attempts == 1
    assert secret_pw not in str(exc_info.value)

    # Single attempt without refresh retry scrubs exception and drops __cause__
    single_handler = TunnelHandler(get_keeper_params=lambda: params)
    with pytest.raises(CapabilityError) as exc_single:
        single_handler.apply_tunnel_m_plan(Plan("t", [valid_change], ["tun.2"]), dry_run=False)
    assert secret_pw not in str(exc_single.value)
    assert exc_single.value.__cause__ is None


# ---------------------------------------------------------------------------
# NEW #6 & #41: integrations.py & _integrations_helpers.py
# ---------------------------------------------------------------------------


def test_new6_and_41_integrations_guards(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    monkeypatch.setattr(int_helpers, "_ensure_keepercommander_version_for_apply", lambda: None)
    params = _owned_params(UID_REC_1)

    handler = IntegrationsHandler(
        get_keeper_params=lambda: params,
        with_keeper_session_refresh=lambda fn: fn(),
        ensure_keepercommander_version_for_apply=lambda: None,
        ensure_enterprise_loaded=lambda: None,
        apply_enterprise_api_key_create=lambda *_a: None,  # type: ignore[return-value]
        apply_enterprise_api_key_delete=lambda *_a: None,  # type: ignore[return-value]
        apply_manifest_path=str(tmp_path / "manifest.yaml"),
    )

    # 1) allow_delete=False blocks live DELETE in apply_identity_plan
    dom_del = Change(
        kind=ChangeKind.DELETE,
        uid_ref="acme.example.com",
        resource_type="identity_domain",
        title="acme.example.com",
        before={"name": "acme.example.com"},
    )
    with pytest.raises(CapabilityError, match="allow_delete=True"):
        handler.apply_identity_plan(Plan("id", [dom_del], ["acme.example.com"]), dry_run=False)

    # 2) SCIM CREATE refuses missing scim_id (no str(node) fallback)
    scim_mod = types.ModuleType("keepercommander.commands.scim")
    scim_mod.ScimCreateCommand = type(  # type: ignore[attr-defined]
        "FakeScimCreate", (), {"execute": lambda self, _p, **_kw: {}}
    )
    monkeypatch.setitem(sys.modules, "keepercommander.commands.scim", scim_mod)
    scim_create = Change(
        kind=ChangeKind.CREATE,
        uid_ref="scim.1",
        resource_type="identity_scim",
        title="SCIM",
        after={"node_id": "12345"},
    )
    with pytest.raises(CapabilityError, match="refusing node_id fallback"):
        handler.apply_identity_plan(Plan("id", [scim_create], ["scim.1"]), dry_run=False)

    # 3) Automator & SSO refuse name-only targets on UPDATE
    with pytest.raises(CapabilityError, match="numeric automator_id"):
        int_helpers._automator_target(
            Change(
                kind=ChangeKind.UPDATE,
                uid_ref="auto.1",
                resource_type="identity_automator",
                title="Auto",
                keeper_uid="AutoByName",
            )
        )
    with pytest.raises(CapabilityError, match="numeric sp_id"):
        int_helpers._sso_target(
            Change(
                kind=ChangeKind.UPDATE,
                uid_ref="sso.1",
                resource_type="identity_sso_provider",
                title="SSO",
                keeper_uid="SsoByName",
            )
        )

    # 4) Outbound email refuses missing name (no "outbound_email" literal fallback)
    email_change = Change(
        kind=ChangeKind.CREATE,
        uid_ref="email.1",
        resource_type="identity_outbound_email",
        title="Email",
        after={"from_address": "noreply@example.test"},
    )
    with pytest.raises(CapabilityError, match="explicit non-empty name"):
        handler._apply_identity_outbound_email(email_change, dry_run=False)

    # 5) #41: SSO metadata path rejects loopback https:// via validate_outbound_url & symlinks
    sso_change = Change(
        kind=ChangeKind.CREATE,
        uid_ref="sso.meta",
        resource_type="identity_sso_provider",
        title="SSO",
    )
    with pytest.raises(CapabilityError, match="metadata download failed"):
        int_helpers._resolve_sso_metadata_path(
            sso_change, "https://127.0.0.1/idp.xml", manifest_dir=tmp_path
        )

    outside_xml = tmp_path.parent / f"outside-{tmp_path.name}.xml"
    outside_xml.write_text("<EntityDescriptor/>", encoding="utf-8")
    try:
        link_xml = tmp_path / "linked-idp.xml"
        link_xml.symlink_to(outside_xml)
        with pytest.raises(CapabilityError, match="escapes the workspace|symbolic link"):
            int_helpers._resolve_sso_metadata_path(
                sso_change, "linked-idp.xml", manifest_dir=tmp_path
            )
    finally:
        outside_xml.unlink(missing_ok=True)

    inside_xml = tmp_path / "real-idp.xml"
    inside_xml.write_text("<EntityDescriptor/>", encoding="utf-8")
    intra_link = tmp_path / "intra-link.xml"
    intra_link.symlink_to(inside_xml)
    with pytest.raises(CapabilityError, match="symbolic link"):
        int_helpers._resolve_sso_metadata_path(sso_change, "intra-link.xml", manifest_dir=tmp_path)


# ---------------------------------------------------------------------------
# NEW #7: rotation.py ownership, no replay, rule_id, real readback, redaction
# ---------------------------------------------------------------------------


def test_new7_rotation_and_discovery_rule_guards(monkeypatch: pytest.MonkeyPatch) -> None:
    secret_tok = "RotSecretCanary_776655!"  # pragma: allowlist secret
    params = _owned_params(UID_REC_1, UID_CFG_1)
    rot_attempts = 0

    class FailingRotCmd:
        def execute(self, _p: Any, **_kw: Any) -> None:
            nonlocal rot_attempts
            rot_attempts += 1
            raise RuntimeError(f"router error token={secret_tok}")

    rules_store: list[dict[str, Any]] = []

    class FakeRuleAdd:
        def execute(self, _p: Any, **kw: Any) -> None:
            rules_store.append(
                {
                    "rule_id": "RULE-NEW-1",
                    "name": kw.get("name"),
                    "action": str(kw.get("rule_action") or "add").upper(),
                    "priority": kw.get("priority", 1),
                }
            )

    class FakeRuleRemove:
        def execute(self, _p: Any, **kw: Any) -> None:
            rid = kw.get("rule_id")
            rules_store[:] = [r for r in rules_store if r.get("rule_id") != rid]

    class FakeRuleList:
        def execute(self, _p: Any, **_kw: Any) -> dict[str, Any]:
            return {"rules": list(rules_store)}

    monkeypatch.setitem(
        sys.modules,
        "keepercommander.commands.discoveryrotation",
        SimpleNamespace(
            PAMCreateRecordRotationCommand=FailingRotCmd,
            PAMGatewayActionDiscoverRuleAddCommand=FakeRuleAdd,
            PAMGatewayActionDiscoverRuleRemoveCommand=FakeRuleRemove,
            PAMGatewayActionDiscoverRuleListCommand=FakeRuleList,
        ),
    )
    import keepercommander

    fake_api = SimpleNamespace(sync_down=lambda _p: None, communicate_rest=None)
    monkeypatch.setitem(sys.modules, "keepercommander.api", fake_api)
    monkeypatch.setattr(keepercommander, "api", fake_api, raising=False)
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_facade.keeper_api_module",
        lambda: fake_api,
    )

    def retry_once(fn: Any) -> Any:
        try:
            return fn()
        except CapabilityError:
            raise
        except Exception:
            return fn()

    handler = RotationHandler(
        get_keeper_params=lambda: params,
        with_keeper_session_refresh=retry_once,
        discover_privileged_access=lambda _m: {},
        ensure_keepercommander_version_for_apply=lambda: None,
    )

    # 1) Unowned record refused before execute
    unowned_rot = Change(
        kind=ChangeKind.UPDATE,
        uid_ref="rot.unowned",
        resource_type="rotation_policy",
        title="rot",
        after={"record_uid_ref": UID_REC_2, "schedule_type": "ON_DEMAND"},
    )
    with pytest.raises(CapabilityError, match="not proven owned"):
        handler.apply_rotation_plan(Plan("r", [unowned_rot], ["rot.unowned"]), dry_run=False)
    assert rot_attempts == 0

    # 2) Uncertain rotation write refuses replay on refresh
    owned_rot = Change(
        kind=ChangeKind.UPDATE,
        uid_ref="rot.owned",
        resource_type="rotation_policy",
        title="rot",
        after={"record_uid_ref": UID_REC_1, "schedule_type": "ON_DEMAND"},
    )
    with pytest.raises(CapabilityError, match="cannot be replayed"):
        handler.apply_rotation_plan(Plan("r", [owned_rot], ["rot.owned"]), dry_run=False)
    assert rot_attempts == 1

    # 3) Discovery rule DELETE requires allow_delete=True AND rule_id
    dr_del_no_id = Change(
        kind=ChangeKind.DELETE,
        uid_ref="dr.1",
        resource_type="pam_extended_discovery_rule",
        title="SSH",
        before={"name": "SSH", "gateway_uid_ref": "GW-1"},
    )
    with pytest.raises(CapabilityError, match="allow_delete=True"):
        handler.apply_pam_extended_plan(Plan("pe", [dr_del_no_id], ["dr.1"]), dry_run=False)
    with pytest.raises(CapabilityError, match="requires rule_id"):
        handler.apply_pam_extended_plan(
            Plan("pe", [dr_del_no_id], ["dr.1"], allow_delete=True), dry_run=False
        )

    # 4) Discovery rule CREATE + DELETE verified via real list readback
    dr_create = Change(
        kind=ChangeKind.CREATE,
        uid_ref="dr.1",
        resource_type="pam_extended_discovery_rule",
        title="SSH",
        after={
            "name": "SSH",
            "target_cidr": "10.0.0.0/24",
            "protocol": "ssh",
            "gateway_uid_ref": "GW-1",
        },
    )
    created_outcomes = handler.apply_pam_extended_plan(
        Plan("pe", [dr_create], ["dr.1"]), dry_run=False
    )
    assert created_outcomes[0].keeper_uid == "RULE-NEW-1"

    dr_del_ok = Change(
        kind=ChangeKind.DELETE,
        uid_ref="dr.1",
        resource_type="pam_extended_discovery_rule",
        title="SSH",
        keeper_uid="RULE-NEW-1",
        before={"name": "SSH", "gateway_uid_ref": "GW-1", "rule_id": "RULE-NEW-1"},
    )
    del_outcomes = handler.apply_pam_extended_plan(
        Plan("pe", [dr_del_ok], ["dr.1"], allow_delete=True), dry_run=False
    )
    assert del_outcomes[0].action == "delete"
    assert rules_store == []


# ---------------------------------------------------------------------------
# NEW #8 & NEW #9: _vault_folders.py & _sharing_discover.py / sharing.py
# ---------------------------------------------------------------------------


def test_new8_shared_folder_defaults_least_privilege_and_nsf_convert_requires_owned_uid(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from keeper_manifest.providers import commander_version

    monkeypatch.setattr(
        "keeper_manifest.providers.commander_cli.resolve_safe_keeper_executable",
        lambda _b: "/bin/k",
    )
    monkeypatch.setattr(commander_version, "supports_nsf_convert_folder", lambda: True)
    provider = CommanderCliProvider(folder_uid=UID_FLD_1)
    cmds: list[list[str]] = []
    monkeypatch.setattr(provider, "_run_cmd", lambda args: cmds.append(list(args)) or "")
    monkeypatch.setattr(provider, "_ensure_folder_exists", lambda _p: None)
    monkeypatch.setattr(provider, "_resolve_folder_uid_by_path", lambda _p, **_k: UID_FLD_1)

    from base64 import urlsafe_b64encode
    from types import SimpleNamespace

    from keeper_manifest.providers import _commander_cli_helpers
    from keeper_manifest.providers._commander_handlers import _vault_folders

    acct_bytes = b"owner-account-uid"
    acct_uid = urlsafe_b64encode(acct_bytes).rstrip(b"=").decode()
    sf_params = SimpleNamespace(
        account_uid_bytes=acct_bytes,
        root_folder=SimpleNamespace(type="/", uid=None, subfolders=[]),
        folder_cache={},
        subfolder_record_cache={},
        shared_folder_cache={},
    )
    monkeypatch.setattr(provider, "_get_keeper_params", lambda: sf_params)
    monkeypatch.setattr(
        _vault_folders,
        "keeper_api_module",
        lambda: SimpleNamespace(sync_down=lambda _params: None),
    )
    monkeypatch.setattr(
        _commander_cli_helpers,
        "_pam_shared_folder_owner_uids",
        lambda _params: {UID_FLD_1: acct_uid},
    )

    def _run_sf_create(args: list[str]) -> str:
        cmds.append(list(args))
        if args[:2] == ["mkdir", "-sf"]:
            sf_params.folder_cache[UID_FLD_1] = SimpleNamespace(
                uid=UID_FLD_1,
                name="LeastPriv",
                type="shared_folder",
                parent_uid="",
                subfolders=[],
            )
            sf_params.root_folder.subfolders.append(UID_FLD_1)
            sf_params.shared_folder_cache[UID_FLD_1] = {
                "shared_folder_uid": UID_FLD_1,
                "default_manage_records": False,
                "default_manage_users": False,
                "default_can_edit": False,
                "default_can_share": False,
                "users": [],
                "teams": [],
                "records": [],
            }
        return ""

    monkeypatch.setattr(provider, "_run_cmd", _run_sf_create)
    # Root-level shared-folder create (/LeastPriv) requires an unpinned scope.
    provider._folder_uid = None
    provider._create_shared_folder(path="/LeastPriv")
    provider._folder_uid = UID_FLD_1
    assert cmds == [["mkdir", "-sf", "/LeastPriv"]]
    monkeypatch.setattr(provider, "_run_cmd", lambda args: cmds.append(list(args)) or "")

    # Path/title rejected for nsf-convert-folder
    with pytest.raises(CapabilityError, match="canonical 22-character"):
        provider._convert_folder_to_nsf("/Some/Path")

    # Unowned canonical UID rejected on --force
    params = _owned_params()
    monkeypatch.setattr(provider, "_get_keeper_params", lambda: params)
    monkeypatch.setattr(provider, "_with_keeper_session_refresh", lambda fn: fn())
    with pytest.raises(CapabilityError, match="not found in synced folder_cache"):
        provider._convert_folder_to_nsf(UID_FLD_2)

    # Owned canonical user folder succeeds
    cmds.clear()
    provider._convert_folder_to_nsf(UID_FLD_1)
    assert cmds == [["nsf-convert-folder", "--force", UID_FLD_1]]


def test_new9_sharing_delete_sidecar_requires_fresh_record_owner_cache(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from keeper_manifest.core.interfaces import LiveRecord
    from keeper_manifest.core.metadata import MARKER_VERSION
    from keeper_manifest.providers import _commander_facade
    from keeper_manifest.providers.commander_cli import _SHARING_PAYLOAD_FIELD_LABEL

    monkeypatch.setattr(
        "keeper_manifest.providers.commander_cli.resolve_safe_keeper_executable",
        lambda _b: "/bin/k",
    )
    provider = CommanderCliProvider(folder_uid=UID_FLD_1)
    cmds: list[list[str]] = []
    monkeypatch.setattr(provider, "_run_cmd", lambda args: cmds.append(list(args)) or "")
    monkeypatch.setattr(
        _commander_facade,
        "keeper_api_module",
        lambda: SimpleNamespace(sync_down=lambda _p: None),
    )

    sidecar = LiveRecord(
        keeper_uid=UID_FLD_1,
        title="Sidecar",
        resource_type="sharing_shared_folder",
        payload={
            _SHARING_PAYLOAD_FIELD_LABEL: [f'{{"keeper_uid":"{UID_FLD_1}"}}'],
            "_sidecar_uid": UID_SIDE_1,
        },
        marker={
            "manager": "keeper-manifest",
            "version": MARKER_VERSION,
            "uid_ref": "sf.1",
            "resource_type": "sharing_shared_folder",
        },
    )
    provider._sharing_sidecars_cache = [sidecar]
    monkeypatch.setattr(
        provider,
        "_sharing_sidecar_matches_scope",
        lambda row, uid_ref, rt: (
            row.marker.get("uid_ref") == uid_ref and row.marker.get("resource_type") == rt
        ),
    )

    # Unowned sidecar refused before rm --force
    unowned = _owned_params()
    unowned.record_cache[UID_SIDE_1] = {"record_uid": UID_SIDE_1}
    unowned.record_owner_cache[UID_SIDE_1] = SimpleNamespace(owner=False)
    monkeypatch.setattr(provider, "_get_keeper_params", lambda: unowned)
    monkeypatch.setattr(provider, "_with_keeper_session_refresh", lambda fn: fn())

    with pytest.raises(CapabilityError, match="ownership is unverified"):
        provider._sharing_delete_sidecar("sf.1", "sharing_shared_folder")
    assert cmds == []

    # Freshly owned sidecar linked inside the pinned folder succeeds
    owned = _owned_params(UID_SIDE_1)
    owned.subfolder_record_cache[UID_FLD_1] = [UID_SIDE_1]

    def _run_and_remove(args: list[str]) -> str:
        cmds.append(list(args))
        if args and args[0] == "rm":
            owned.record_cache.pop(args[-1], None)
        return ""

    monkeypatch.setattr(provider, "_run_cmd", _run_and_remove)
    monkeypatch.setattr(provider, "_get_keeper_params", lambda: owned)
    provider._sharing_delete_sidecar("sf.1", "sharing_shared_folder")
    assert cmds == [["rm", "--force", UID_SIDE_1]]


# ---------------------------------------------------------------------------
# NEW #10: device_approval.py empty device_id & exact-over-prefix match
# ---------------------------------------------------------------------------


def test_new10_device_approval_rejects_empty_device_id_and_prefers_exact_match(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    params = SimpleNamespace(
        enterprise={
            "users": [{"username": "alice@example.test", "enterprise_user_id": 7}],
            "devices_request_for_admin_approval": [
                {"enterprise_user_id": 7, "encrypted_device_token": "tokABC"},
                {"enterprise_user_id": 7, "encrypted_device_token": "tokABCDEF"},
            ],
        }
    )

    for bad_id in ("", "   ", b""):
        with pytest.raises(CapabilityError, match="must not be empty"):
            device_approval.approve_user_devices(params, "alice@example.test", device_id=bad_id)

    approved_batches: list[list[dict[str, Any]]] = []
    monkeypatch.setattr(
        device_approval,
        "_perform_device_approval",
        lambda _p, _uid, rows: (
            approved_batches.append(list(rows)) or SimpleNamespace(deviceResponses=rows)
        ),
    )

    # Exact match "tokABC" wins over prefix match "tokABCDEF"
    device_approval.approve_user_devices(params, "alice@example.test", device_id="tokABC")
    assert len(approved_batches) == 1
    assert [r["encrypted_device_token"] for r in approved_batches[0]] == ["tokABC"]

    # Ambiguous prefix "tokAB" (matches both, exact-matches neither) fails closed
    with pytest.raises(CapabilityError, match="ambiguous"):
        device_approval.approve_user_devices(params, "alice@example.test", device_id="tokAB")


# ---------------------------------------------------------------------------
# #27 Low: commander_library_provider.py & terraform_provider.py
# ---------------------------------------------------------------------------


def test_sec27_low_library_provider_extend_requires_canonical_uid(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from keeper_manifest.providers import commander_library_provider as clp

    captured_kwargs: list[dict[str, Any]] = []

    class FakeExtendCmd:
        def execute(self, _p: Any, **kw: Any) -> dict[str, Any]:
            captured_kwargs.append(dict(kw))
            return {"uid": UID_CFG_1}

    monkeypatch.setattr(clp, "pam_project_extend_command_class", lambda: FakeExtendCmd)
    monkeypatch.setattr(
        clp, "to_pam_import_json", lambda _src: {"pam_configuration": {"title": "NameOnly"}}
    )

    adapter = _CommanderSdkAdapter(config_file=None, timeout=30)
    adapter._params = object()

    name_only_plan = Plan(
        manifest_name="pam",
        changes=[
            Change(
                kind=ChangeKind.UPDATE,
                uid_ref="cfg.1",
                resource_type="pam_configuration",
                title="NameOnly",
            )
        ],
    )
    with pytest.raises(CapabilityError, match="refusing name-only extend"):
        adapter._apply_pam_project(
            name_only_plan,
            {"pam_configurations": [{"title": "NameOnly"}]},
            dry_run=False,
            has_existing=True,
        )
    assert captured_kwargs == []

    uid_plan = Plan(
        manifest_name="pam",
        changes=[
            Change(
                kind=ChangeKind.UPDATE,
                uid_ref="cfg.1",
                resource_type="pam_configuration",
                title="NameOnly",
                keeper_uid=UID_CFG_1,
            )
        ],
    )
    adapter._apply_pam_project(
        uid_plan,
        {"pam_configurations": [{"title": "NameOnly", "keeper_uid": UID_CFG_1}]},
        dry_run=False,
        has_existing=True,
    )
    assert len(captured_kwargs) == 1
    assert captured_kwargs[0]["config"] == UID_CFG_1


def test_sec27_low_hcl_string_escapes_templates_and_control_chars() -> None:
    rendered = _hcl_string('a\\b"c\n\r\t\x00\x1b${var.secret}$${bypass}%{if true}%%{x}')
    assert rendered == (
        'a\\\\b\\"c\\n\\r\\t\\u0000\\u001b$${var.secret}$$${bypass}%%{if true}%%%{x}'
    )
