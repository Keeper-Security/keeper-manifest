"""Regression tests for exhaustive hardening batch (policy, subprocesses, reports, migrate, MSP, L7)."""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import click
import pytest

from keeper_manifest.cli import cmd_report, discover
from keeper_manifest.cli._report import ksm_usage, msp_license, nhi_audit
from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.domains.msp.msp_diff import compute_msp_diff
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.lock import FileLock
from keeper_manifest.core.manifest import load_manifest_string
from keeper_manifest.core.msp_models import MspManifestV1
from keeper_manifest.core.resource_limits import (
    ResourceLimitError,
    read_bytes_limited,
    yaml_loads_limited,
)
from keeper_manifest.migrate import plan as migrate_plan
from keeper_manifest.migrate import rewriter as migrate_rewriter
from keeper_manifest.migrate import scanner as migrate_scanner
from keeper_manifest.migrate.transformers._base import _read_lines_limited
from keeper_manifest.policy import engine as policy_engine
from keeper_manifest.providers import k8s_eso_provider, terraform_provider
from keeper_manifest.providers._commander import enterprise as commander_ent
from keeper_manifest.providers._commander.provider_helpers import _commander_mc_dict_to_sdk_row

# ── Policy engine (Cedar 4.x + symlink/FIFO refusal) ──────────────────────────


def test_policy_rejects_symlink_paths(tmp_path: Path) -> None:
    real_rego = tmp_path / "real.rego"
    real_rego.write_text("package keeper.pam\ndeny := set()\n", encoding="utf-8")
    link_rego = tmp_path / "link.rego"
    link_rego.symlink_to(real_rego)
    res_opa = policy_engine.validate_with_opa({"name": "x"}, str(link_rego))
    assert res_opa.decision == "error"
    assert "symlink" in (res_opa.error or "").lower()

    real_cedar = tmp_path / "real.cedar"
    real_cedar.write_text("permit(principal, action, resource);\n", encoding="utf-8")
    link_cedar = tmp_path / "link.cedar"
    link_cedar.symlink_to(real_cedar)
    res_cedar = policy_engine.validate_with_cedar({"name": "x"}, str(link_cedar))
    assert res_cedar.decision == "error"
    assert "symlink" in (res_cedar.error or "").lower()

    real_ent = tmp_path / "real.json"
    real_ent.write_text("[]", encoding="utf-8")
    link_ent = tmp_path / "link.json"
    link_ent.symlink_to(real_ent)
    res_ent = policy_engine.validate_with_cedar(
        {"name": "x"}, str(real_cedar), entities_path=link_ent
    )
    assert res_ent.decision == "error"
    assert "symlink" in (res_ent.error or "").lower()


def test_cedar_v4_cli_invocation_and_deny_rc2(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    policy = tmp_path / "p.cedar"
    policy.write_text("forbid(principal, action, resource);\n", encoding="utf-8")
    captured: dict[str, object] = {}

    def _fake_run(cmd: list[str], **_kwargs: object) -> MagicMock:
        captured["cmd"] = cmd
        ent_idx = cmd.index("--entities") + 1
        req_idx = cmd.index("--request-json") + 1
        captured["entities"] = json.loads(Path(cmd[ent_idx]).read_text(encoding="utf-8"))
        captured["request"] = json.loads(Path(cmd[req_idx]).read_text(encoding="utf-8"))
        return MagicMock(returncode=2, stdout="\nDENY\n", stderr="")

    monkeypatch.setattr(
        "keeper_manifest.policy.engine._resolve_policy_executable",
        lambda name: name,
    )
    monkeypatch.setattr(
        "keeper_manifest.core.boundaries.exec.resolve_safe_keeper_executable",
        lambda name, **_k: name,
    )
    monkeypatch.setattr("keeper_manifest.core.boundaries.exec.subprocess.run", _fake_run)
    result = policy_engine.validate_with_cedar(
        {"name": "x", "optional": None, "nested": {"keep": 1, "drop": None}},
        str(policy),
    )
    assert result.decision == "refused"
    assert result.evaluated is True
    assert result.passed is False
    cmd = captured["cmd"]
    assert isinstance(cmd, list)
    assert "--request-json" in cmd
    assert "--error-format" in cmd
    assert "--request" not in cmd
    assert "--format" not in cmd
    entities = captured["entities"]
    assert isinstance(entities, list)
    assert entities[0]["parents"] == []
    assert "optional" not in entities[0]["attrs"]["document"]
    assert entities[0]["attrs"]["document"]["nested"] == {"keep": 1}
    req = captured["request"]
    assert isinstance(req, dict)
    assert req["principal"] == 'Manifest::"manifest"'
    assert req["action"] == 'Action::"apply"'


def test_cedar_rc2_allow_fails_closed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    policy = tmp_path / "p.cedar"
    policy.write_text("permit(principal, action, resource);\n", encoding="utf-8")
    monkeypatch.setattr(
        "keeper_manifest.policy.engine._resolve_policy_executable",
        lambda name: name,
    )
    monkeypatch.setattr(
        "keeper_manifest.core.boundaries.exec.resolve_safe_keeper_executable",
        lambda name, **_k: name,
    )
    monkeypatch.setattr(
        "keeper_manifest.core.boundaries.exec.subprocess.run",
        lambda *_a, **_kw: MagicMock(returncode=2, stdout="\nALLOW\n", stderr=""),
    )
    result = policy_engine.validate_with_cedar({"name": "x"}, str(policy))
    assert result.decision == "error"
    assert result.passed is False


# ── Terraform & kubectl env scrubbing + safe resolution ───────────────────────


def test_terraform_env_scrub_and_cwd_hijack_blocked(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("KEEPER_PASSWORD", "super-secret")
    monkeypatch.setenv("KEEPER_TOTP_SECRET", "totp-secret")
    monkeypatch.setenv("TF_CLI_ARGS_plan", "-var=x=1")
    monkeypatch.setenv("PATH", f".{os.pathsep}{tmp_path}")
    monkeypatch.chdir(tmp_path)
    fake_tf = tmp_path / "terraform"
    fake_tf.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    fake_tf.chmod(0o755)

    env = terraform_provider._terraform_child_env()
    assert "KEEPER_PASSWORD" not in env
    assert "KEEPER_TOTP_SECRET" not in env
    assert "TF_CLI_ARGS_plan" not in env
    with pytest.raises(CapabilityError, match="terraform not found"):
        terraform_provider._resolve_terraform_bin(tmp_path)


def test_kubectl_env_scrub_and_kubeconfig_guards(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = tmp_path / "kubeconfig"
    cfg.write_text("apiVersion: v1\n", encoding="utf-8")
    monkeypatch.setenv("KEEPER_PASSWORD", "kp-secret")
    monkeypatch.setenv("KEEPER_TOTP_SECRET", "kt-secret")
    monkeypatch.setattr(k8s_eso_provider, "resolve_safe_keeper_executable", lambda _name: "kubectl")
    monkeypatch.setenv("KEEPER_MANIFEST_KUBECONFIG", str(cfg))
    cmd, env = k8s_eso_provider._kubectl_command_and_env("get", "pods")
    assert "KEEPER_PASSWORD" not in env
    assert "KEEPER_TOTP_SECRET" not in env
    assert "KEEPER_MANIFEST_KUBECONFIG" not in env
    assert env["KUBECONFIG"] == str(cfg)
    assert cmd[:3] == ["kubectl", "--kubeconfig", str(cfg)]

    monkeypatch.setenv("KEEPER_MANIFEST_KUBECONFIG", "-badflag")
    with pytest.raises(CapabilityError, match="must not start with '-'"):
        k8s_eso_provider._kubectl_command_and_env("get", "pods")

    link = tmp_path / "kube-link"
    link.symlink_to(cfg)
    monkeypatch.setenv("KEEPER_MANIFEST_KUBECONFIG", str(link))
    with pytest.raises(CapabilityError, match="symlink"):
        k8s_eso_provider._kubectl_command_and_env("get", "pods")


# ── Report atomic write & Rich/plain sanitization ─────────────────────────────


def test_cmd_report_write_or_echo_refuses_symlink_and_sets_0600(tmp_path: Path) -> None:
    victim = tmp_path / "victim.txt"
    victim.write_text("untouched", encoding="utf-8")
    link = tmp_path / "out-link.txt"
    link.symlink_to(victim)
    with pytest.raises(click.ClickException, match="symlink"):
        cmd_report._write_or_echo("overwrite", str(link))
    assert victim.read_text(encoding="utf-8") == "untouched"

    out = tmp_path / "report.json"
    cmd_report._write_or_echo('{"ok": true}', str(out))
    assert out.read_text(encoding="utf-8") == '{"ok": true}'
    if os.name != "nt":
        assert stat.S_IMODE(out.stat().st_mode) == 0o600


def test_report_tables_sanitize_ansi_and_rich_markup() -> None:
    ext = cmd_report._render_external_roles_table(
        "mc\x1b[31m-evil",
        [
            {
                "role_id": "1",
                "name": "Admin\x1b]8;;https://evil.test\x07click\x1b]8;;\x07",
                "node_id": "2",
            }
        ],
    )
    assert "\x1b" not in ext
    assert "https://evil.test" not in ext

    nhi_out = nhi_audit.render_nhi_audit_table(
        {
            "summary": {"total_nhis": 1, "by_category": {}, "by_tier": {}},
            "tier_compliance": {
                "findings": [
                    {
                        "rule_id": "R1",
                        "severity": "HIGH",
                        "nhi_id": "id\x1b[31m",
                        "access_tier": "high_risk",
                        "message": "[bold red]pwn[/bold red]",
                    }
                ]
            },
            "tier_optimization": {},
        }
    )
    assert "\x1b" not in nhi_out
    assert "[bold red]" in nhi_out

    ksm_out = ksm_usage.render_ksm_usage_table(
        {
            "apps": [
                {
                    "name": "app\x1b[31m[red]x[/red]",
                    "app_uid": "UID123",
                    "key_count": 2,
                    "last_access_at": "2026-12-24",
                }
            ],
            "total_keys": 2,
        }
    )
    assert "\x1b" not in ksm_out
    assert "[red]" in ksm_out


# ── migrate/ bounded symlink-rejecting reads & resource_limits ────────────────


def test_resource_limits_rejects_fifo_and_duplicate_yaml_keys(tmp_path: Path) -> None:
    if hasattr(os, "mkfifo"):
        fifo = tmp_path / "pipe"
        os.mkfifo(fifo)
        with pytest.raises(ResourceLimitError, match="non-regular"):
            read_bytes_limited(fifo, max_bytes=1024, label="test", limit_name="LIMIT")

    with pytest.raises(ResourceLimitError, match="duplicate key"):
        yaml_loads_limited(
            "a: 1\na: 2\n",
            max_bytes=1024,
            max_depth=16,
            label="test",
            byte_limit_name="B",
            depth_limit_name="D",
        )


def test_migrate_readers_reject_symlinks(tmp_path: Path) -> None:
    real = tmp_path / "secret.env"
    real.write_text("API_KEY=abcdefgh12345678\n", encoding="utf-8")  # pragma: allowlist secret
    link = tmp_path / "link.env"
    link.symlink_to(real)

    assert not migrate_scanner._looks_like_k8s(link)
    assert migrate_scanner._FileScanner(link, "dotenv", 0.1).scan() == []
    assert migrate_scanner._load_keeperignore(tmp_path) == ()

    ki_real = tmp_path / "ki.txt"
    ki_real.write_text("*.tmp\n", encoding="utf-8")
    (tmp_path / ".keeperignore").symlink_to(ki_real)
    assert migrate_scanner._load_keeperignore(tmp_path) == ()

    with pytest.raises(ValueError, match="symlink"):
        _read_lines_limited(link)
    with pytest.raises(ResourceLimitError, match="symlink"):
        migrate_rewriter._apply_file_rewrites(link, [], backup=False)

    fp = migrate_plan._build_file_plan(tmp_path / "missing.env", [], {}, {}, tmp_path)
    assert fp.source_sha256 == ""


# ── MSP unlimited sentinel + active_users + file_plan omission ────────────────


def test_msp_license_and_provider_helpers_unlimited_and_active_users() -> None:
    rows = [
        {
            "mc_enterprise_id": 1,
            "mc_enterprise_name": "Limited",
            "number_of_seats": 10,
            "number_of_users": 4,
        },
        {
            "mc_enterprise_id": 2,
            "mc_enterprise_name": "IntMax",
            "number_of_seats": 2147483647,
            "number_of_users": 2,
        },
        {
            "mc_enterprise_id": 3,
            "mc_enterprise_name": "Billion",
            "number_of_seats": 1_000_000_000,
            "number_of_users": 1,
        },
        {
            "mc_enterprise_id": 4,
            "mc_enterprise_name": "NegOne",
            "number_of_seats": -1,
            "number_of_users": 3,
        },
    ]
    provider = SimpleNamespace(discover_managed_companies=lambda: rows)
    report = msp_license.run_msp_license_report(provider=provider)
    assert report["meta"]["total_allocated_seats"] == 10
    assert report["meta"]["unlimited_company_count"] == 3
    assert report["meta"]["total_active_users"] == 10
    assert all(r["seats"] == -1 and r["seats_unlimited"] is True for r in report["rows"][1:])

    sdk_row = _commander_mc_dict_to_sdk_row(
        {
            "mc_enterprise_name": "BillionCo",
            "mc_enterprise_id": 9,
            "number_of_seats": 1_000_000_000,
            "number_of_users": 7,
            "product_id": "enterprise",
            "add_ons": [{"name": "secrets_manager", "seats": 1_000_000_000}],
        }
    )
    assert sdk_row["seats"] == -1
    assert sdk_row["number_of_users"] == 7
    assert sdk_row["addons"] == [{"name": "secrets_manager", "seats": -1}]


def test_msp_diff_omitted_file_plan_and_flat_rate_addon_are_noop() -> None:
    manifest = MspManifestV1.model_validate(
        {
            "schema": "msp-environment.v1",
            "name": "test-msp",
            "managed_companies": [
                {
                    "name": "km-goal-e2e",
                    "plan": "enterprise",
                    "seats": 7,
                    "addons": [{"name": "secrets_manager", "seats": 7}],
                }
            ],
        }
    )
    live = [
        {
            "name": "km-goal-e2e",
            "plan": "enterprise",
            "seats": 7,
            "file_plan": "STORAGE_100GB",
            "addons": [{"name": "secrets_manager", "seats": 0}],
            "mc_enterprise_id": 100001,
            "manager": "test-msp",
        }
    ]
    changes = compute_msp_diff(manifest, live)
    assert len(changes) == 1
    assert changes[0].kind is ChangeKind.NOOP


# ── Enterprise team create verification ───────────────────────────────────────


def test_verify_created_team_uid_pre_post_diff() -> None:
    change = Change(ChangeKind.CREATE, "team.qa", "enterprise_team", "KM-Goal-Team")
    params = SimpleNamespace(
        enterprise={
            "teams": [
                {"team_uid": "old-1", "name": "Existing"},
                {"team_uid": "new-2", "name": "KM-Goal-Team"},
            ]
        }
    )
    uid = commander_ent._verify_created_team_uid(
        change=change,
        team_name="KM-Goal-Team",
        rt="enterprise_team",
        create_result=None,
        params_after=params,
        captured_stderr="",
        pre_team_uids={"old-1"},
    )
    assert uid == "new-2"

    # Without pre_team_uids, never adopts by name.
    with pytest.raises(CapabilityError):
        commander_ent._verify_created_team_uid(
            change=change,
            team_name="KM-Goal-Team",
            rt="enterprise_team",
            create_result=None,
            params_after=params,
            captured_stderr="",
        )


# ── L7 discover filter, secret stripping, and schema validity ─────────────────


def test_discover_filters_non_pam_strips_secrets_and_validates_rbi(tmp_path: Path) -> None:
    login_rec = SimpleNamespace(
        keeper_uid="LOGIN1",
        title="Site Login",
        resource_type="login",
        payload={"password": "LEAK"},  # pragma: allowlist secret
        marker=None,
    )
    rbi_rec = SimpleNamespace(
        keeper_uid="RBI1",
        title="Admin Console",
        resource_type="pamRemoteBrowser",
        payload={
            "rbiUrl": "https://console.example.com",
            "password": "RBI_SECRET_PASSWORD",  # pragma: allowlist secret
            "trafficEncryptionSeed": "SEED_LEAK",
            "fields": [{"type": "password", "value": ["FIELD_LEAK"]}],
        },
        marker=None,
    )
    mach_rec = SimpleNamespace(
        keeper_uid="MACH1",
        title="App Server",
        resource_type="pamMachine",
        payload={
            "host": "10.0.0.5",
            "password": "MACH_SECRET_PASSWORD",  # pragma: allowlist secret
        },
        marker=None,
    )
    assert (
        discover._sanitized_live_pam_row(login_rec, marker_field_label="keeper_declarative_manager")
        is None
    )
    rbi_row = discover._sanitized_live_pam_row(
        rbi_rec, marker_field_label="keeper_declarative_manager"
    )
    mach_row = discover._sanitized_live_pam_row(
        mach_rec, marker_field_label="keeper_declarative_manager"
    )
    assert rbi_row is not None and mach_row is not None
    assert (
        "password" not in rbi_row
        and "trafficEncryptionSeed" not in rbi_row
        and "fields" not in rbi_row
    )
    assert "password" not in mach_row
    manifest_dict, _rows = discover.build_discovered_manifest_dict(
        {"project": "lab", "resources": [rbi_row, mach_row], "users": []},
        manifest_name="lab",
    )
    manifest = load_manifest_string(json.dumps(manifest_dict), suffix=".json")
    assert len(manifest.resources) == 2

    victim = tmp_path / "victim.yaml"
    victim.write_text("safe", encoding="utf-8")
    link = tmp_path / "out.yaml"
    link.symlink_to(victim)
    with pytest.raises(click.ClickException, match="symlink"):
        discover._write_discover_output(link, "new")
    assert victim.read_text(encoding="utf-8") == "safe"


# ── FileLock accepts Path objects ─────────────────────────────────────────────


def test_file_lock_accepts_path_object(tmp_path: Path) -> None:
    manifest = tmp_path / "m.yaml"
    manifest.write_text("version: '1'\n", encoding="utf-8")
    lock = FileLock(manifest)
    with lock:
        assert Path(lock._lock_path).is_file()


def test_windows_unsafe_path_names_and_report_email_mismatch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from keeper_manifest.cli._report import runner as report_runner
    from keeper_manifest.core.path_guard import is_windows_unsafe_path_name

    assert is_windows_unsafe_path_name("NUL") is not None
    assert is_windows_unsafe_path_name("C:\\temp\\nul.txt") is not None
    assert is_windows_unsafe_path_name("COM1") is not None
    assert is_windows_unsafe_path_name("ads_base.txt:hidden") is not None
    assert is_windows_unsafe_path_name("C:\\temp\\normal.txt") is None
    assert is_windows_unsafe_path_name("/tmp/normal.yaml") is None

    cfg = tmp_path / "config.json"
    cfg.write_text(json.dumps({"user": "other@example.com"}), encoding="utf-8")
    monkeypatch.setenv("KEEPER_EMAIL", "victim@example.com")
    with pytest.raises(CapabilityError, match="authorized for 'other@example.com'"):
        report_runner._assert_config_matches_requested_email(str(cfg))
    monkeypatch.setenv("KEEPER_EMAIL", "other@example.com")
    report_runner._assert_config_matches_requested_email(str(cfg))


def test_keeper_drive_topological_folder_ordering() -> None:
    from keeper_manifest.core.domains.vault.keeper_drive_diff import compute_keeper_drive_diff
    from keeper_manifest.core.domains.vault.models_keeper_drive import KeeperDriveManifestV1

    manifest = KeeperDriveManifestV1.model_validate(
        {
            "schema": "keeper-drive.v1",
            "name": "drive-order",
            "folders": [
                {
                    "uid_ref": "keeper-drive:folders:df-child",
                    "name": "Child",
                    "parent_folder_uid_ref": "keeper-drive:folders:df-root",
                },
                {"uid_ref": "keeper-drive:folders:df-root", "name": "Root"},
            ],
            "files": [],
            "shares": [],
        }
    )
    changes = compute_keeper_drive_diff(manifest)
    assert [c.uid_ref for c in changes] == [
        "keeper-drive:folders:df-root",
        "keeper-drive:folders:df-child",
    ]


def test_discover_drops_empty_live_fields() -> None:
    from types import SimpleNamespace

    from keeper_manifest.cli.discover import _sanitized_live_pam_row

    rec = SimpleNamespace(
        resource_type="pamMachine",
        title="no-port",
        keeper_uid="A" * 22,
        payload={"host": "h", "port": ""},
        marker=None,
    )
    row = _sanitized_live_pam_row(rec, marker_field_label="m")
    assert row is not None
    assert "port" not in row
    assert row["host"] == "h"


def test_discover_live_pam_user_stub_is_schema_valid() -> None:
    from keeper_manifest.cli.discover import build_discovered_manifest_dict
    from keeper_manifest.core.manifest import load_manifest_string

    manifest, _rows = build_discovered_manifest_dict(
        {
            "project": "live",
            "resources": [],
            "users": [{"uid": "A" * 22, "title": "svc", "type": "pamUser", "login": "svc"}],
        },
        manifest_name="live",
    )
    load_manifest_string(json.dumps(manifest), suffix=".json")
    assert set(manifest["users"][0]) == {"uid_ref", "title", "type", "login"}


def test_manifest_loader_rejects_duplicate_keys_but_allows_merge_override() -> None:
    from keeper_manifest.core.errors import SchemaError
    from keeper_manifest.core.manifest import load_manifest_string
    from keeper_manifest.core.resource_limits import yaml_safe_load_unique

    template = Path(__file__).resolve().parents[2] / "examples/templates/minimal-lab.yaml"
    raw = template.read_text(encoding="utf-8")
    assert load_manifest_string(raw).resources
    with pytest.raises(SchemaError, match="duplicate key 'resources'"):
        load_manifest_string(raw + "\nresources: []\n")

    merged = yaml_safe_load_unique("b: &b {port: 22, os: L}\nh:\n  <<: *b\n  port: 23\n")
    assert merged["h"] == {"port": 23, "os": "L"}
