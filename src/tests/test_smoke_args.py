from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

_SMOKE_DIR = Path(__file__).resolve().parents[2] / "scripts" / "smoke"
sys.path.insert(0, str(_SMOKE_DIR))

import smoke  # noqa: E402


def test_parse_args_login_helper_default() -> None:
    args = smoke._parse_args([])
    assert args.login_helper == "profile"
    assert args.profile == "default"
    assert args.node_uid is None


def test_parse_args_login_helper_env() -> None:
    args = smoke._parse_args(["--login-helper", "env"])
    assert args.login_helper == "env"


def test_parse_args_profile_and_node() -> None:
    args = smoke._parse_args(["--profile", "p1", "--node", "NODE123"])
    assert args.profile == "p1"
    assert args.node_uid == "NODE123"


def test_auth_path_message_names_public_env_helper() -> None:
    message = smoke._auth_path_message("env")

    assert "public EnvLoginHelper env path" in message
    assert "KEEPER_MANIFEST_LOGIN_HELPER unset" in message
    assert "KEEPER_EMAIL" in message
    assert "KEEPER_TOTP_SECRET" in message


def test_auth_path_message_names_profile_helper() -> None:
    message = smoke._auth_path_message("profile", helper_path="/tmp/profile-helper.py")

    assert "profile helper path" in message
    assert "KEEPER_MANIFEST_LOGIN_HELPER" in message
    assert "/tmp/profile-helper.py" in message


def test_auth_path_message_names_profile_ksm() -> None:
    message = smoke._auth_path_message("profile")

    assert "profile KSM record" in message
    assert "KEEPER_MANIFEST_LOGIN_HELPER=ksm" in message


def test_sdk_error_preserves_command_exit_and_output_tails(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[list[str], dict[str, object]]] = []

    def fake_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        calls.append((cmd, kwargs))
        stdout = "\n".join(f"stdout line {idx}" for idx in range(45))
        stderr = "\n".join(f"stderr line {idx}" for idx in range(43))
        return subprocess.CompletedProcess(cmd, 7, stdout=stdout, stderr=stderr)

    monkeypatch.setattr(smoke.subprocess, "run", fake_run)

    with pytest.raises(smoke.SdkCommandError) as raised:
        smoke._sdk_allow([0], ["plan", "manifest.yaml"], env={"KEEPER_CONFIG": "cfg.json"})

    error = raised.value
    message = str(error)
    assert error.returncode == 7
    assert error.args_list == ["plan", "manifest.yaml"]
    assert error.command[-2:] == ["plan", "manifest.yaml"]
    assert "sdk command failed: exit_code=7" in message
    assert "command:" in message
    assert "keeper_manifest.cli" in message
    assert "stdout_tail:" in message
    assert "stderr_tail:" in message
    assert "stdout line 44" in message
    assert "stderr line 42" in message
    assert "stdout line 0" not in error.stdout_tail
    assert "stderr line 0" not in error.stderr_tail
    assert "... (5 line(s) omitted)" in error.stdout_tail
    assert "... (3 line(s) omitted)" in error.stderr_tail

    _, kwargs = calls[0]
    assert kwargs["capture_output"] is True
    assert kwargs["text"] is True
    assert kwargs["stdin"] is subprocess.DEVNULL


def test_sdk_constraint_error_preserves_failure_details(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fake_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(
            cmd,
            5,
            stdout="provider stdout",
            stderr="next_action: fix tenant role",
        )

    monkeypatch.setattr(smoke.subprocess, "run", fake_run)

    with pytest.raises(smoke.TenantConstraintError) as raised:
        smoke._sdk_allow([0], ["apply", "--auto-approve", "manifest.yaml"], env={})

    message = str(raised.value)
    assert "sdk command reported tenant/provider constraint: exit_code=5" in message
    assert "command:" in message
    assert "provider stdout" in message
    assert "next_action: fix tenant role" in message


def test_cleanup_falls_back_to_sandbox_folder(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[str] = []

    def fake_teardown_records(
        _admin_params: object,
        folder_uid: str,
        *,
        manager: str,
        sandbox: object | None = None,
    ) -> list[str]:
        calls.append(folder_uid)
        assert manager == smoke.MANAGER_NAME
        assert sandbox is smoke.sandbox.DEFAULT_SANDBOX_CONFIG
        if folder_uid == "stale-managed-folder":
            raise RuntimeError("No such folder or record")
        return ["removed-record"]

    monkeypatch.setattr(smoke.sandbox, "teardown_records", fake_teardown_records)

    removed = smoke._teardown_records_with_fallback(
        {
            "admin_params": object(),
            "managed_folder_uid": "stale-managed-folder",
            "sf_uid": "sandbox-folder",
        }
    )

    assert removed == ["removed-record"]
    assert calls == ["stale-managed-folder", "sandbox-folder"]


def test_cleanup_deduplicates_candidate_folder_uids() -> None:
    assert smoke._candidate_cleanup_folder_uids(
        {"managed_folder_uid": "same-folder", "sf_uid": "same-folder"}
    ) == ["same-folder"]


def test_sandbox_teardown_records_forces_marker_guarded_delete(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[str] = []

    def record_command(_params: object, command: str) -> str:
        calls.append(command)
        return ""

    monkeypatch.setattr(
        smoke.sandbox,
        "_list_folder_entries",
        lambda _params, _folder_uid: [{"type": "record", "uid": "REC1"}],
    )
    monkeypatch.setattr(
        smoke.sandbox,
        "_record_marker",
        lambda _params, _record_uid: {"manager": smoke.MANAGER_NAME},
    )
    monkeypatch.setattr(
        smoke.sandbox,
        "_do",
        record_command,
    )

    removed = smoke.sandbox.teardown_records(
        object(),
        "folder-uid",
        manager=smoke.MANAGER_NAME,
    )

    assert removed == ["REC1"]
    assert calls == ["rm --force -- REC1"]


def test_sandbox_list_folder_entries_terminates_options_for_dash_prefixed_uid(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[str] = []

    def record_command(_params: object, command: str) -> str:
        calls.append(command)
        return "[]"

    monkeypatch.setattr(smoke.sandbox, "_do", record_command)

    entries = smoke.sandbox._list_folder_entries(object(), "-dash-prefixed-folder")

    assert entries == []
    assert calls == ["ls --format json -- -dash-prefixed-folder"]


def _unit_profile() -> smoke.identity.SmokeProfile:
    return smoke.identity.SmokeProfile(
        id="unit",
        admin_email="admin@example.com",
        target_email="target@example.com",
        admin_commander_config=Path("/tmp/admin.json"),
        sdktest_commander_config=Path("/tmp/target.json"),
        ksm_config=Path("/tmp/ksm.json"),
        default_admin_record_uid="RECUID1234567890123456",
        sdk_test_login_record_title="smoke-login",
        gateway_name="gw",
        pam_config_title="pam-cfg",
        keeper_server="keepersecurity.com",
        login_helper_path=None,
    )


def test_build_smoke_envs_profile_strips_conflicting_env_creds() -> None:
    import _runner

    sdk_env, keeper_env, auth_path = _runner._build_smoke_envs(
        base_env={
            "PATH": "/usr/bin",
            "KEEPER_EMAIL": "ambient@example.com",
            "KEEPER_PASSWORD": "ambient-password",  # pragma: allowlist secret
            "KEEPER_TOTP_SECRET": "AMBIENTTOTP",  # pragma: allowlist secret
        },
        admin_config_path="/tmp/admin.json",
        admin_password="admin-password",  # pragma: allowlist secret
        sf_uid="SFUID12345678901234567",
        login_helper="profile",
        profile=_unit_profile(),
    )

    assert sdk_env["KEEPER_MANIFEST_LOGIN_HELPER"] == "ksm"
    assert sdk_env["KEEPER_MANIFEST_KSM_CREDS_RECORD_UID"] == "RECUID1234567890123456"
    assert sdk_env["KEEPER_MANIFEST_KSM_CONFIG"] == str(Path("/tmp/ksm.json"))
    assert sdk_env["KEEPER_SERVER"] == "keepersecurity.com"
    for var in ("KEEPER_EMAIL", "KEEPER_PASSWORD", "KEEPER_TOTP_SECRET"):
        assert var not in sdk_env
    assert keeper_env["KEEPER_CONFIG"] == "/tmp/admin.json"
    assert keeper_env["KEEPER_PASSWORD"] == "admin-password"  # pragma: allowlist secret
    assert "KEEPER_MANIFEST_LOGIN_HELPER=ksm" in auth_path


def test_build_smoke_envs_env_mode_clears_login_helper(monkeypatch: pytest.MonkeyPatch) -> None:
    import _runner

    monkeypatch.setattr(
        _runner,
        "_load_admin_creds",
        lambda _profile: ("admin@example.com", "admin-password", "BASE32TOTP"),
    )
    sdk_env, keeper_env, auth_path = _runner._build_smoke_envs(
        base_env={
            "PATH": "/usr/bin",
            "KEEPER_MANIFEST_LOGIN_HELPER": "ksm",
            "KEEPER_MANIFEST_KSM_CREDS_RECORD_UID": "OLDREC",
            "KEEPER_MANIFEST_KSM_CONFIG": "/tmp/old-ksm.json",
        },
        admin_config_path="/tmp/admin.json",
        admin_password="admin-password",  # pragma: allowlist secret
        sf_uid="SFUID12345678901234567",
        login_helper="env",
        profile=_unit_profile(),
    )

    assert sdk_env["KEEPER_EMAIL"] == "admin@example.com"
    assert sdk_env["KEEPER_PASSWORD"] == "admin-password"  # pragma: allowlist secret
    assert sdk_env["KEEPER_TOTP_SECRET"] == "BASE32TOTP"  # pragma: allowlist secret
    for var in (
        "KEEPER_MANIFEST_LOGIN_HELPER",
        "KEEPER_MANIFEST_KSM_CREDS_RECORD_UID",
        "KEEPER_MANIFEST_KSM_CONFIG",
    ):
        assert var not in sdk_env
    assert keeper_env["KEEPER_PASSWORD"] == "admin-password"  # pragma: allowlist secret
    assert "KEEPER_MANIFEST_LOGIN_HELPER unset" in auth_path


def test_runner_prepared_plan_helper_enforces_plan_sha_allow_delete_and_cleanup(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import hashlib
    import json
    import os
    import stat

    import _runner

    from keeper_manifest.core.path_guard import atomic_write_text

    calls: list[list[str]] = []
    created_paths: list[tuple[Path, Path]] = []

    def fake_sdk_capture(
        ok_codes: list[int], args: list[str], *, env: dict[str, str]
    ) -> tuple[int, str]:
        del ok_codes, env
        calls.append(list(args))
        out_idx = args.index("--out") + 1
        plan_file = Path(args[out_idx])
        created_paths.append((plan_file.parent, plan_file))
        payload = {"schema": "keeper-manifest.prepared-plan.v1", "operations": []}
        atomic_write_text(
            plan_file, json.dumps(payload, indent=2, sort_keys=True) + "\n", mode=0o600
        )
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        return 2, json.dumps({"plan_sha256": digest, "plan_out": str(plan_file)})

    def fake_sdk(args: list[str], *, env: dict[str, str]) -> None:
        del env
        calls.append(list(args))
        plan_file = Path(args[args.index("--plan") + 1])
        st = os.lstat(plan_file)
        assert stat.S_ISREG(st.st_mode)
        if os.name != "nt":
            assert (st.st_mode & 0o077) == 0

    monkeypatch.setattr(_runner, "_sdk_capture", fake_sdk_capture)
    monkeypatch.setattr(_runner, "_sdk", fake_sdk)

    manifest = Path("empty.yaml")
    tmp_dir, plan_file, sha = _runner._prepare_plan_artifact(
        manifest, env={"KEEPER_CONFIG": "cfg.json"}, allow_delete=True, label="destroy plan"
    )
    assert tmp_dir.exists() and plan_file.exists()
    assert "--allow-delete" in calls[0]
    assert "--out" in calls[0]
    assert len(sha) == 64

    try:
        _runner._apply_prepared_plan_artifact(
            manifest,
            plan_file=plan_file,
            plan_sha256=sha,
            env={"KEEPER_CONFIG": "cfg.json"},
            allow_delete=True,
        )
    finally:
        _runner._cleanup_plan_artifact(tmp_dir, plan_file)

    assert calls[1] == [
        "apply",
        "--allow-delete",
        "--plan",
        str(plan_file),
        "--expected-plan-sha256",
        sha,
        "--auto-approve",
        str(manifest),
    ]
    assert not plan_file.exists()
    assert not tmp_dir.exists()


def test_runner_prepared_plan_helper_rejects_raw_sha_and_broad_mode_and_cleans_up(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import hashlib
    import json
    import os

    import _runner

    from keeper_manifest.core.path_guard import atomic_write_text

    seen: list[tuple[Path, Path]] = []

    def fake_raw_sha_capture(
        ok_codes: list[int], args: list[str], *, env: dict[str, str]
    ) -> tuple[int, str]:
        del ok_codes, env
        plan_file = Path(args[args.index("--out") + 1])
        seen.append((plan_file.parent, plan_file))
        payload = {"schema": "keeper-manifest.prepared-plan.v1", "operations": []}
        text = json.dumps(payload, indent=2, sort_keys=True) + "\n"
        atomic_write_text(plan_file, text, mode=0o600)
        raw_sha = hashlib.sha256(text.encode("utf-8")).hexdigest()
        return 2, json.dumps({"plan_sha256": raw_sha})

    monkeypatch.setattr(_runner, "_sdk_capture", fake_raw_sha_capture)
    with pytest.raises(_runner.SmokeError, match="mismatch"):
        _runner._prepare_plan_artifact(Path("m.yaml"), env={})
    assert not seen[-1][1].exists() and not seen[-1][0].exists()

    def fake_broad_mode_capture(
        ok_codes: list[int], args: list[str], *, env: dict[str, str]
    ) -> tuple[int, str]:
        del ok_codes, env
        plan_file = Path(args[args.index("--out") + 1])
        seen.append((plan_file.parent, plan_file))
        payload = {"schema": "keeper-manifest.prepared-plan.v1", "operations": []}
        plan_file.write_text(json.dumps(payload), encoding="utf-8")
        os.chmod(plan_file, 0o640)
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        return 2, json.dumps({"plan_sha256": digest})

    monkeypatch.setattr(_runner, "_sdk_capture", fake_broad_mode_capture)
    with pytest.raises(_runner.SmokeError, match=r"permissions (?:too broad|check failed)"):
        _runner._prepare_plan_artifact(Path("m.yaml"), env={})
    assert not seen[-1][1].exists() and not seen[-1][0].exists()
