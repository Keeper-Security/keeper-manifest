"""Regression tests for goal hardening Batch 2A (NSF N1-N6, LN1, F4, F2, L2, B4)."""

from __future__ import annotations

import json
import sys
import types
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from keeper_manifest.auth.helper import _AutoLoginUi
from keeper_manifest.cli import cmd_misc
from keeper_manifest.core.apply_state import ApplyStateRegistry, DurableContextIdentity
from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.domains.vault import _diff_helpers as vault_diff_helpers
from keeper_manifest.core.domains.vault import keeper_drive_diff
from keeper_manifest.core.errors import CapabilityError, OwnershipError
from keeper_manifest.core.metadata import MARKER_VERSION
from keeper_manifest.core.planner import Plan
from keeper_manifest.providers import commander_version
from keeper_manifest.providers._commander_handlers._vault_folders import _VaultFoldersMixin
from keeper_manifest.providers._commander_handlers.keeper_drive import (
    KeeperDriveHandler,
    _share_result_success,
)
from keeper_manifest.providers.commander_library_provider import _CommanderSdkAdapter

UID_REC_1 = "DriveRecordUid00000001"
UID_REC_2 = "DriveRecordUid00000002"
UID_FLD_1 = "DriveFolderUid00000001"
UID_FLD_2 = "DriveFolderUid00000002"


def _owned_params(uid: str = UID_REC_1) -> SimpleNamespace:
    return SimpleNamespace(
        user="owner@example.test",
        record_owner_cache={uid: SimpleNamespace(owner=True)},
        nested_share_folders={UID_FLD_1: {"name": "Root", "is_owner": True}},
    )


def _install_fake_kd(monkeypatch: pytest.MonkeyPatch, **attrs: object) -> types.ModuleType:
    kd_mod = types.ModuleType("keepercommander.nested_share_folder")
    for k, v in attrs.items():
        setattr(kd_mod, k, v)
    api_mod = types.ModuleType("keepercommander.api")
    api_mod.sync_down = lambda *_a, **_k: None  # type: ignore[attr-defined]
    kc_pkg = types.ModuleType("keepercommander")
    kc_pkg.api = api_mod  # type: ignore[attr-defined]
    kc_pkg.nested_share_folder = kd_mod  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "keepercommander", kc_pkg)
    monkeypatch.setitem(sys.modules, "keepercommander.api", api_mod)
    monkeypatch.setitem(sys.modules, "keepercommander.nested_share_folder", kd_mod)
    return kd_mod


class TestNsfConvertAndMoveHardening:
    def test_n1_vault_folders_nsf_convert_validates_uid_and_adds_dash_dash(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(commander_version, "supports_nsf_convert", lambda: True)
        cmds: list[list[str]] = []

        class _Folders(_VaultFoldersMixin):
            def _run_cmd(self, args: list[str]) -> str:
                cmds.append(list(args))
                return "ok"

        handler = _Folders()
        with pytest.raises(CapabilityError, match="canonical 22-character"):
            handler.convert_records_to_v3(["--evil-flag"])
        with pytest.raises(CapabilityError, match="canonical 22-character"):
            handler.convert_records_to_v3([UID_REC_1], folder_uid="--other")

        handler.convert_records_to_v3(["-rF0rn1BeCy9dnawSp_hLw"], folder_uid=UID_FLD_1)
        assert cmds == [
            ["nsf-convert", "--force", "--folder", UID_FLD_1, "--", "-rF0rn1BeCy9dnawSp_hLw"]
        ]

    def test_n1_keeper_drive_nsf_convert_requires_ownership_and_canonical_uid(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(commander_version, "supports_nsf_convert", lambda: True)
        cmds: list[list[str]] = []
        unowned_params = SimpleNamespace(
            user="owner@example.test",
            record_owner_cache={UID_REC_1: SimpleNamespace(owner=False)},
        )
        handler = KeeperDriveHandler(
            get_keeper_params=lambda: unowned_params,
            run_cmd=lambda args: cmds.append(list(args)) or "ok",
        )
        with pytest.raises(CapabilityError, match="canonical 22-character"):
            handler.convert_records_to_v3(["NOT_A_UID"])
        with pytest.raises(CapabilityError, match="ownership is unverified"):
            handler.convert_records_to_v3([UID_REC_1])
        assert cmds == []

        handler_owned = KeeperDriveHandler(
            get_keeper_params=lambda: _owned_params(UID_REC_1),
            run_cmd=lambda args: cmds.append(list(args)) or "ok",
        )
        handler_owned.convert_records_to_v3([UID_REC_1], folder_uid=UID_FLD_1)
        assert cmds == [["nsf-convert", "--force", "--folder", UID_FLD_1, "--", UID_REC_1]]

    def test_n2_move_folder_rejects_option_traversal_and_adds_dash_dash(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(commander_version, "supports_nsf_move", lambda: False)
        cmds: list[list[str]] = []

        class _Folders(_VaultFoldersMixin):
            def _run_cmd(self, args: list[str]) -> str:
                cmds.append(list(args))
                return "ok"

        handler = _Folders()
        for src, dst in (
            ("", "/dst"),
            ("--src-injected", "/dst"),
            ("/a/../b", "/dst"),
            ("/src", "--dst-injected"),
            ("/src", "rel/../evil"),
        ):
            with pytest.raises(CapabilityError, match="invalid folder"):
                handler.move_folder(source=src, destination=dst)
        assert cmds == []

        handler.move_folder(source="/A", destination="/B", is_shared=True)
        assert cmds == [["mv", "--shared-folder", "--", "/A", "/B"]]


class TestKeeperDriveShareDeleteAndDiffHardening:
    @pytest.mark.parametrize("permission,role_type", [("read", 2), ("write", 4), ("owner", 6)])
    def test_n3_share_create_verifies_ownership_for_all_roles(
        self, monkeypatch: pytest.MonkeyPatch, permission: str, role_type: int
    ) -> None:
        called = False

        def fake_share(_params: object, **_kwargs: object) -> dict[str, object]:
            nonlocal called
            called = True
            return {"success": True}

        _install_fake_kd(
            monkeypatch,
            resolve_nested_share_record_uid=lambda _p, ident: ident,
            share_record_v3=fake_share,
            update_record_share_v3=fake_share,
        )
        unowned_params = SimpleNamespace(
            user="owner@example.test",
            record_owner_cache={UID_REC_1: SimpleNamespace(owner=False)},
        )
        handler = KeeperDriveHandler(get_keeper_params=lambda: unowned_params)
        plan = Plan(
            manifest_name="m",
            changes=[
                Change(
                    kind=ChangeKind.CREATE,
                    uid_ref="s1",
                    resource_type="keeper_drive_share",
                    title="s1",
                    after={
                        "file_uid_ref": UID_REC_1,
                        "grantee": "outsider@example.test",
                        "permission": permission,
                    },
                )
            ],
            order=["s1"],
        )
        with pytest.raises(CapabilityError, match="ownership is unverified"):
            handler.apply_keeper_drive_m_plan(plan, dry_run=False)
        assert called is False, f"role_type={role_type} bypassed ownership check"

    def test_n4_diff_fails_closed_on_duplicate_names_and_missing_parent(self) -> None:
        dup_rows = [
            {"uid_ref": "a", "name": "Docs", "keeper_uid": UID_FLD_1},
            {"uid_ref": "b", "name": "docs", "keeper_uid": UID_FLD_2},
        ]
        with pytest.raises(ValueError, match="ambiguous"):
            keeper_drive_diff._find_live_drive_row(dup_rows, uid_ref="new", name="DOCS")

        dup_shares = [
            {"uid_ref": "s1", "file_uid_ref": "f1", "grantee": "a@example.test"},
            {"uid_ref": "s2", "file_uid_ref": "f1", "grantee": "A@example.test"},
        ]
        with pytest.raises(ValueError, match="ambiguous"):
            keeper_drive_diff._find_live_share_row(
                dup_shares, uid_ref="s3", file_uid_ref="f1", grantee="a@example.test"
            )

        folder_before = keeper_drive_diff._folder_before(
            {"uid_ref": "f1", "name": "Docs"},
            {"uid_ref": "f1", "name": "Docs", "parent_folder_uid_ref": "PARENT_X"},
        )
        assert "parent_folder_uid_ref" not in folder_before

        file_before = keeper_drive_diff._file_before(
            {"uid_ref": "r1", "name": "a.pdf"},
            {"uid_ref": "r1", "name": "a.pdf", "folder_uid_ref": "FOLD_X"},
        )
        assert file_before["folder_uid_ref"] == ""

    def test_n5_missing_parent_or_folder_ref_refuses_vault_root_fallback(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        called = False

        def fake_create(*_a: object, **_k: object) -> str:
            nonlocal called
            called = True
            return UID_FLD_1

        _install_fake_kd(monkeypatch, create_folder_v3=fake_create, create_record_v3=fake_create)
        handler = KeeperDriveHandler(get_keeper_params=lambda: _owned_params())

        folder_plan = Plan(
            manifest_name="m",
            changes=[
                Change(
                    kind=ChangeKind.CREATE,
                    uid_ref="child",
                    resource_type="keeper_drive_folder",
                    title="child",
                    after={
                        "name": "Child",
                        "parent_folder_uid_ref": "keeper-drive:folders:missing",
                    },
                )
            ],
            order=["child"],
        )
        with pytest.raises(CapabilityError, match="refusing to fall back to vault root"):
            handler.apply_keeper_drive_m_plan(folder_plan, dry_run=False)

        file_plan = Plan(
            manifest_name="m",
            changes=[
                Change(
                    kind=ChangeKind.CREATE,
                    uid_ref="f1",
                    resource_type="keeper_drive_file",
                    title="f1",
                    after={"name": "a.pdf", "folder_uid_ref": "keeper-drive:folders:missing"},
                )
            ],
            order=["f1"],
        )
        with pytest.raises(CapabilityError, match="refusing to fall back to vault root"):
            handler.apply_keeper_drive_m_plan(file_plan, dry_run=False)
        assert called is False

    def test_n6_share_result_success_fails_closed_and_sanitizes_errors(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        assert _share_result_success({}) is False
        assert _share_result_success("error") is False
        assert _share_result_success(None) is False
        assert _share_result_success({"success": False}) is False
        assert _share_result_success({"success": 1}) is False
        assert _share_result_success({"success": True}) is False
        assert _share_result_success({"success": True, "results": []}) is False
        assert (
            _share_result_success(
                {
                    "success": True,
                    "results": [
                        {
                            "record_uid": "DriveRecordUid00000001",
                            "status": "SUCCESS",
                            "success": True,
                        }
                    ],
                },
                expected_record_uid="DriveRecordUid00000002",
            )
            is False
        )
        assert (
            _share_result_success(
                {
                    "success": True,
                    "results": [
                        {
                            "record_uid": "DriveRecordUid00000001",
                            "status": "SUCCESS",
                            "success": True,
                        }
                    ],
                },
                expected_record_uid="DriveRecordUid00000001",
            )
            is True
        )

        _install_fake_kd(
            monkeypatch,
            create_folder_v3=MagicMock(side_effect=RuntimeError("boom \x1b[31m\u202ebad")),
        )
        handler = KeeperDriveHandler(get_keeper_params=lambda: _owned_params())
        plan = Plan(
            manifest_name="m",
            changes=[
                Change(
                    kind=ChangeKind.CREATE,
                    uid_ref="f1",
                    resource_type="keeper_drive_folder",
                    title="f1",
                    after={"name": "Root"},
                )
            ],
            order=["f1"],
        )
        with pytest.raises(CapabilityError) as exc_info:
            handler.apply_keeper_drive_m_plan(plan, dry_run=False)
        assert "\x1b" not in exc_info.value.reason
        assert "\u202e" not in exc_info.value.reason

    def test_ln1_remove_record_and_folder_reject_access_denied_and_empty_previews(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        denied = {
            "confirmed": True,
            "preview_results": [
                {"status": "REMOVE_STATUS_ACCESS_DENIED", "error": {"code": "ACCESS_DENIED"}}
            ],
        }
        empty_preview = {"confirmed": True, "preview_results": []}
        _install_fake_kd(
            monkeypatch,
            remove_record_v3=lambda *_a, **_k: denied,
            remove_folder_v3=lambda *_a, **_k: empty_preview,
        )
        params = _owned_params()
        params.nested_share_folder_records = {UID_FLD_1: {UID_REC_1}}
        handler = KeeperDriveHandler(get_keeper_params=lambda: params)
        rec_plan = Plan(
            manifest_name="m",
            changes=[
                Change(
                    kind=ChangeKind.DELETE,
                    uid_ref="r1",
                    resource_type="keeper_drive_file",
                    title="r1",
                    keeper_uid=UID_REC_1,
                    before={"name": "a.pdf"},
                )
            ],
            order=["r1"],
            allow_delete=True,
        )
        with pytest.raises(CapabilityError, match="REMOVE_STATUS_ACCESS_DENIED"):
            handler.apply_keeper_drive_m_plan(rec_plan, dry_run=False)

        fld_plan = Plan(
            manifest_name="m",
            changes=[
                Change(
                    kind=ChangeKind.DELETE,
                    uid_ref="f1",
                    resource_type="keeper_drive_folder",
                    title="f1",
                    keeper_uid=UID_FLD_1,
                    before={"name": "Root"},
                )
            ],
            order=["f1"],
            allow_delete=True,
        )
        with pytest.raises(CapabilityError, match="empty or invalid preview_results"):
            handler.apply_keeper_drive_m_plan(fld_plan, dry_run=False)


class TestF4F2L2B4Hardening:
    def test_f4_empty_manifest_name_fails_closed(self) -> None:
        marker = {
            "manager": "keeper_declarative_manager",
            "version": MARKER_VERSION,
            "manifest": "other-teams-manifest",
        }
        assert (
            vault_diff_helpers._managed_by_manifest(
                marker, uid_ref="u1", manifest_name="", resource_type="record"
            )
            is False
        )
        assert (
            vault_diff_helpers._owned_by_current_manifest(
                marker, uid_ref="u1", manifest_name="", resource_type="record"
            )
            is False
        )

    def test_f4_commander_library_delete_record_refuses_unowned(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        adapter = _CommanderSdkAdapter(config_file=None, timeout=1)
        monkeypatch.setattr(
            adapter,
            "_params_or_login",
            lambda: SimpleNamespace(record_owner_cache={UID_REC_1: SimpleNamespace(owner=False)}),
        )
        with pytest.raises(OwnershipError, match="unverified"):
            adapter._delete_record(UID_REC_1)

    def test_f2_scoped_apply_state_ignores_unscoped_legacy(self, tmp_path: Path) -> None:
        state = tmp_path / "m.yaml.keeper-manifest-state"
        state.write_text(json.dumps({"version": 1, "mappings": {"app": "EVIL_UID"}}))
        reg = ApplyStateRegistry.load(state)
        ctx = DurableContextIdentity(provider="commander", account_binding_verified=True)
        scoped = reg.for_scope(ctx, "keeper-vault:records")
        assert scoped.resolve_ref("app") == "app"

    def test_l2_find_keeper_ss_skips_cwd_binary_and_uses_private_cwd(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        shim = tmp_path / "ss"
        shim.write_text("#!/bin/sh\necho keeper sarif\n", encoding="utf-8")
        shim.chmod(0o755)
        import os

        monkeypatch.chdir(tmp_path)
        monkeypatch.setenv("PATH", f"{tmp_path}{os.pathsep}{os.environ.get('PATH', '')}")
        monkeypatch.setattr(
            cmd_misc.shutil, "which", lambda name, path=None: str(shim) if name == "ss" else None
        )
        assert cmd_misc._find_keeper_ss_binary() is None

        outside = tmp_path / "outside"
        outside.mkdir()
        monkeypatch.chdir(outside)
        captured: dict[str, object] = {}

        def fake_run(argv, **kwargs):
            captured["cwd"] = kwargs.get("cwd")
            captured["env"] = kwargs.get("env")
            return SimpleNamespace(stdout="keeper sarif", stderr="", returncode=0)

        import subprocess

        monkeypatch.setattr(subprocess, "run", fake_run)

        def _fake_resolve(name: str, **_kw: object) -> str:
            if name in {"ss", str(shim)}:
                return str(shim)
            raise FileNotFoundError(name)

        monkeypatch.setattr(
            "keeper_manifest.core.safe_subprocess.resolve_executable",
            _fake_resolve,
        )
        monkeypatch.setattr(
            "keeper_manifest.core.safe_subprocess.resolve_safe_keeper_executable",
            _fake_resolve,
        )
        assert cmd_misc._find_keeper_ss_binary() == str(shim)
        assert captured["cwd"] is not None
        assert captured["cwd"] != str(outside)
        assert captured["env"] is not None

    def test_b4_totp_prefers_authenticator_and_never_reuses_same_step(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import keeper_manifest.auth.helper as helper_mod

        now_val = [100.0]
        sleeps: list[float] = []
        seen_steps: list[int] = []

        monkeypatch.setattr(helper_mod.time, "time", lambda: now_val[0])

        def fake_sleep(secs: float) -> None:
            sleeps.append(secs)
            now_val[0] += secs

        monkeypatch.setattr(helper_mod.time, "sleep", fake_sleep)

        fake_pyotp = types.SimpleNamespace(
            TOTP=lambda _s: types.SimpleNamespace(
                now=lambda: (
                    seen_steps.append(int(now_val[0]) // 30) or f"{int(now_val[0]) // 30:06d}"
                )
            )
        )
        monkeypatch.setitem(sys.modules, "pyotp", fake_pyotp)

        class _Base:
            pass

        ui = _AutoLoginUi(
            password="pw",  # pragma: allowlist secret
            totp_secret="JBSWY3DPEHPK3PXP",  # pragma: allowlist secret
            login_ui_base=_Base,
            device_approval_channel="2fa",
            two_factor_duration="forever",
        )
        dev_step = SimpleNamespace(codes=[], send_code=lambda ch, code: dev_step.codes.append(code))
        sms_ch = SimpleNamespace(channel_uid="sms-1", channel_type="TwoFactorChannel.TextMessage")
        totp_ch = SimpleNamespace(
            channel_uid="totp-1", channel_type="TwoFactorChannel.Authenticator"
        )
        sent_2fa: list[tuple[str, str]] = []
        tf_step = SimpleNamespace(
            duration=None,
            get_channels=lambda: [sms_ch, totp_ch],
            send_code=lambda ch, code: sent_2fa.append((ch, code)),
        )
        ui.on_device_approval(dev_step)
        ui.on_two_factor(tf_step)

        assert len(seen_steps) == 2
        assert seen_steps[0] != seen_steps[1]
        assert dev_step.codes[0] != sent_2fa[0][1]
        assert sent_2fa[0][0] == "totp-1"
        assert len(sleeps) >= 1

    def test_b4_live_two_account_writes_report_on_capability_error(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        import importlib.util

        script = (
            Path(__file__).resolve().parents[3] / "scripts/smoke/live_two_account_adversarial.py"
        )
        spec = importlib.util.spec_from_file_location("live_two_acct_test", script)
        assert spec and spec.loader
        mod = importlib.util.module_from_spec(spec)
        monkeypatch.setitem(sys.modules, "live_two_acct_test", mod)
        spec.loader.exec_module(mod)

        monkeypatch.setattr(mod, "_validate_ksm_env", lambda **_k: {})
        monkeypatch.setattr(
            mod,
            "_run_live_checks",
            lambda **_k: (_ for _ in ()).throw(CapabilityError(reason="secret-should-not-leak")),
        )
        report_path = tmp_path / "report.json"
        rc = mod.main(["--report-out", str(report_path)])
        assert rc == 1
        data = json.loads(report_path.read_text(encoding="utf-8"))
        assert data["status"] == "failed"
        assert data["error_type"] == "CapabilityError"
        assert "secret-should-not-leak" not in json.dumps(data)
