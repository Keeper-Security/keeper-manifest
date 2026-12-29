"""Tests for OS-aware plan-privacy checks in runbook and smoke helpers."""

from __future__ import annotations

import importlib.util
import json
import os
import pathlib
import subprocess
import sys
from contextlib import contextmanager
from pathlib import Path
from types import ModuleType, SimpleNamespace
from typing import Any

import pytest
from click.testing import CliRunner

from keeper_manifest.cli._live import runbook
from keeper_manifest.cli.main import main as cli_main
from keeper_manifest.core.boundaries import _win_ntfs
from keeper_manifest.core.boundaries import fs as km_fs
from keeper_manifest.core.boundaries.untrusted_input import compute_canonical_sha256

_ORIG_PATH = pathlib.PosixPath if os.name != "nt" else pathlib.WindowsPath
REPO_ROOT = _ORIG_PATH(__file__).resolve().parents[2]
_SMOKE_DIR = REPO_ROOT / "scripts" / "smoke"
_ADVERSARIAL_PATH = _SMOKE_DIR / "live_two_account_adversarial.py"
windows_only = pytest.mark.skipif(os.name != "nt", reason="Windows native NTFS DACL test")


def _load_adversarial() -> ModuleType:
    spec = importlib.util.spec_from_file_location("live_two_account_adversarial", _ADVERSARIAL_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def _load_runner() -> ModuleType:
    import logging

    smoke_str = str(_SMOKE_DIR)
    if smoke_str not in sys.path:
        sys.path.insert(0, smoke_str)
    orig_stdout, orig_stderr = sys.stdout, sys.stderr
    try:
        import _runner

        return _runner
    finally:
        # identity.py wraps sys.stdout/sys.stderr in new TextIOWrapper objects over the
        # existing .buffer on win32 at import time; detach them and restore the originals
        # so GC never closes the shared buffer and breaks pytest capture teardown.
        for attr, orig in (("stdout", orig_stdout), ("stderr", orig_stderr)):
            current = getattr(sys, attr)
            if current is not orig:
                for handler in logging.root.handlers:
                    if isinstance(handler, logging.StreamHandler) and handler.stream is current:
                        handler.setStream(orig)
                detach = getattr(current, "detach", None)
                if callable(detach):
                    try:
                        detach()
                    except (ValueError, OSError):
                        pass
                setattr(sys, attr, orig)


def _write_plan_fixture(plan_file: Path, *, mode: int = 0o600) -> tuple[dict[str, Any], str]:
    payload: dict[str, Any] = {"schema": "keeper-manifest.prepared-plan.v1", "operations": []}
    plan_file.write_text(json.dumps(payload), encoding="utf-8")
    os.chmod(plan_file, mode)
    return payload, compute_canonical_sha256(payload)


class _OsNameProxy:
    """Module-local os proxy that overrides os.name without mutating global os."""

    def __init__(self, real_os: ModuleType, name: str) -> None:
        self._real_os = real_os
        self.name = name

    def __getattr__(self, attr: str) -> object:
        return getattr(self._real_os, attr)


def _install_mock_windows_plan_env(
    monkeypatch: pytest.MonkeyPatch,
    mod: ModuleType,
    plan_file: Path,
    *,
    dacl_checks: list[tuple[int, bool]],
    open_calls: list[dict[str, Any]],
    open_exc: BaseException | None = None,
    dacl_exc: BaseException | None = None,
) -> None:
    @contextmanager
    def _fake_workspace_root(_path: Path, **_kw: Any):
        yield SimpleNamespace(path=plan_file.parent, _pinned_win_handle=lambda: 101)

    def _fake_walk(parent_handle: int, segments: tuple[str, ...], **_kw: Any) -> int:
        assert parent_handle == 101
        assert segments == ()
        return 102

    def _fake_open_child_rw_fd(parent_handle: int, name: str, **kwargs: Any) -> int:
        assert parent_handle == 102
        open_calls.append({"name": name, **kwargs})
        if open_exc is not None:
            raise open_exc
        return os.open(plan_file.parent / name, os.O_RDONLY)

    def _fake_verify(handle: int, *, require_protected: bool, label: str = "") -> None:
        del label
        dacl_checks.append((handle, require_protected))
        if dacl_exc is not None:
            raise dacl_exc

    monkeypatch.setattr(mod, "os", _OsNameProxy(os, "nt"))
    monkeypatch.setattr(mod, "_win_fd_to_handle", lambda _fd: 202)
    monkeypatch.setattr(km_fs, "WorkspaceRoot", _fake_workspace_root)
    monkeypatch.setattr(_win_ntfs, "walk_dir_handle", _fake_walk)
    monkeypatch.setattr(_win_ntfs, "open_child_rw_fd", _fake_open_child_rw_fd)
    monkeypatch.setattr(_win_ntfs, "verify_private_handle_dacl", _fake_verify)
    monkeypatch.setattr(_win_ntfs, "close_handle", lambda _h: None)


@pytest.mark.skipif(os.name == "nt", reason="POSIX mode/symlink semantics test")
def test_posix_runbook_rejects_loose_mode_symlink_and_sha_mismatch(tmp_path: Path) -> None:
    plan_file = tmp_path / "prepared-plan.json"
    _payload, digest = _write_plan_fixture(plan_file, mode=0o600)
    stdout = json.dumps({"plan_sha256": digest})

    assert runbook._read_verified_plan_sha256(plan_file, stdout) == digest
    assert runbook._read_verified_plan_sha256(tmp_path / "missing.json", stdout) is None

    os.chmod(plan_file, 0o644)
    with pytest.raises(runbook.LiveSmokePlanError, match="permissions too broad"):
        runbook._read_verified_plan_sha256(plan_file, stdout)

    os.chmod(plan_file, 0o600)
    with pytest.raises(runbook.LiveSmokePlanError, match="mismatch"):
        runbook._read_verified_plan_sha256(plan_file, json.dumps({"plan_sha256": "0" * 64}))

    link = tmp_path / "link-plan.json"
    link.symlink_to(plan_file)
    with pytest.raises((runbook.LiveSmokePlanError, ValueError, OSError)):
        runbook._read_verified_plan_sha256(link, stdout)


def test_mocked_windows_runbook_accepts_protected_0666_and_verifies_handle(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    plan_file = tmp_path / "prepared-plan.json"
    _payload, digest = _write_plan_fixture(plan_file, mode=0o666)
    dacl_checks: list[tuple[int, bool]] = []
    open_calls: list[dict[str, Any]] = []
    _install_mock_windows_plan_env(
        monkeypatch, runbook, plan_file, dacl_checks=dacl_checks, open_calls=open_calls
    )

    got = runbook._read_verified_plan_sha256(plan_file, json.dumps({"plan_sha256": digest}))
    assert got == digest
    assert dacl_checks == [(202, True)]
    assert len(open_calls) == 1
    assert open_calls[0]["access"] == "rb"
    assert open_calls[0]["create"] is False
    assert open_calls[0]["reject_hardlinks"] is True
    assert open_calls[0]["private"] is True

    with pytest.raises(runbook.LiveSmokePlanError, match="mismatch"):
        runbook._read_verified_plan_sha256(plan_file, json.dumps({"plan_sha256": "0" * 64}))


@pytest.mark.parametrize(
    ("open_exc", "dacl_exc", "match"),
    [
        (
            None,
            PermissionError("prepared plan DACL is not protected"),
            "not protected",
        ),
        (
            None,
            PermissionError("grants access to untrusted Windows principal 'S-1-5-32-545'"),
            "untrusted Windows principal",
        ),
        (
            ValueError("prepared plan refused symlink or junction"),
            None,
            "symlink or junction",
        ),
        (
            ValueError("prepared plan refused hardlinked target"),
            None,
            "hardlinked",
        ),
    ],
)
def test_mocked_windows_runbook_rejects_unprotected_broad_reparse_and_hardlink(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    open_exc: BaseException | None,
    dacl_exc: BaseException | None,
    match: str,
) -> None:
    plan_file = tmp_path / "prepared-plan.json"
    _payload, digest = _write_plan_fixture(plan_file, mode=0o666)
    _install_mock_windows_plan_env(
        monkeypatch,
        runbook,
        plan_file,
        dacl_checks=[],
        open_calls=[],
        open_exc=open_exc,
        dacl_exc=dacl_exc,
    )
    with pytest.raises(runbook.LiveSmokePlanError, match=match):
        runbook._read_verified_plan_sha256(plan_file, json.dumps({"plan_sha256": digest}))


def test_mocked_windows_runbook_missing_plan_returns_none(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    plan_file = tmp_path / "absent.json"
    _install_mock_windows_plan_env(
        monkeypatch,
        runbook,
        plan_file,
        dacl_checks=[],
        open_calls=[],
        open_exc=FileNotFoundError("not found"),
    )
    assert runbook._read_verified_plan_sha256(plan_file, "{}") is None


def test_mocked_windows_runbook_runtime_error_and_preserves_os_name(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    real_os_name = os.name
    plan_file = tmp_path / "prepared-plan.json"
    _payload, digest = _write_plan_fixture(plan_file, mode=0o666)
    _install_mock_windows_plan_env(monkeypatch, runbook, plan_file, dacl_checks=[], open_calls=[])
    assert os.name == real_os_name
    assert runbook.os is not os
    assert runbook.os.name == "nt"

    def _boom(_fd: int) -> int:
        raise RuntimeError("Windows OS handle conversion is unavailable on this platform")

    monkeypatch.setattr(runbook, "_win_fd_to_handle", _boom)
    with pytest.raises(runbook.LiveSmokePlanError, match="handle conversion is unavailable"):
        runbook._read_verified_plan_sha256(plan_file, json.dumps({"plan_sha256": digest}))
    assert os.name == real_os_name


def test_mocked_windows_adversarial_accepts_protected_0666_and_rejects_bad_dacl(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    harness = _load_adversarial()
    plan_file = tmp_path / "prepared-plan.json"
    _payload, digest = _write_plan_fixture(plan_file, mode=0o666)
    dacl_checks: list[tuple[int, bool]] = []
    open_calls: list[dict[str, Any]] = []
    _install_mock_windows_plan_env(
        monkeypatch, harness, plan_file, dacl_checks=dacl_checks, open_calls=open_calls
    )
    assert harness._read_verified_plan_sha256(plan_file, json.dumps({"plan_sha256": digest})) == (
        digest
    )
    assert dacl_checks == [(202, True)]

    _install_mock_windows_plan_env(
        monkeypatch,
        harness,
        plan_file,
        dacl_checks=[],
        open_calls=[],
        dacl_exc=PermissionError("grants access to untrusted Windows principal 'S-1-5-32-545'"),
    )
    with pytest.raises(harness.AdversarialSmokeError, match="untrusted Windows principal"):
        harness._read_verified_plan_sha256(plan_file, json.dumps({"plan_sha256": digest}))


def test_mocked_windows_runner_accepts_protected_0666_and_rejects_bad_dacl(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    runner = _load_runner()
    plan_dir = tmp_path / "km-smoke-win"
    plan_dir.mkdir()
    plan_file = plan_dir / "prepared-plan.json"
    payload, digest = _write_plan_fixture(plan_file, mode=0o666)

    def _fake_capture(_ok: list[int], args: list[str], *, env: dict[str, str]) -> tuple[int, str]:
        del env
        out = _ORIG_PATH(args[args.index("--out") + 1])
        out.write_text(json.dumps(payload), encoding="utf-8")
        os.chmod(out, 0o666)
        return 2, json.dumps({"plan_sha256": digest})

    dacl_checks: list[tuple[int, bool]] = []
    open_calls: list[dict[str, Any]] = []
    monkeypatch.setattr(runner, "Path", _ORIG_PATH)
    monkeypatch.setattr(runner.tempfile, "mkdtemp", lambda prefix="": str(plan_dir))
    monkeypatch.setattr(runner, "_sdk_capture", _fake_capture)
    _install_mock_windows_plan_env(
        monkeypatch, runner, plan_file, dacl_checks=dacl_checks, open_calls=open_calls
    )

    got_dir, got_file, got_sha = runner._prepare_plan_artifact(_ORIG_PATH("m.yaml"), env={})
    assert got_dir == plan_dir
    assert got_file == plan_file
    assert got_sha == digest
    assert dacl_checks == [(202, True)]

    _install_mock_windows_plan_env(
        monkeypatch,
        runner,
        plan_file,
        dacl_checks=[],
        open_calls=[],
        dacl_exc=PermissionError("prepared plan DACL is not protected"),
    )
    with pytest.raises(runner.SmokeError, match="not protected"):
        runner._prepare_plan_artifact(_ORIG_PATH("m.yaml"), env={})


@windows_only
def test_windows_native_plan_out_protected_dacl_and_users_readable_rejected(
    tmp_path: Path,
    minimal_manifest_path: Path,
) -> None:
    out_dir = tmp_path / "plan-out"
    plan_path = out_dir / "plan.json"
    runner = CliRunner()
    result = runner.invoke(
        cli_main,
        [
            "plan",
            "--provider",
            "mock",
            "--json",
            "--out",
            str(plan_path),
            str(minimal_manifest_path),
        ],
    )
    assert result.exit_code in (0, 2), result.output
    assert plan_path.exists()

    expected_sha = runbook._read_verified_plan_sha256(plan_path, result.output)
    assert expected_sha is not None and len(expected_sha) == 64

    harness = _load_adversarial()
    assert harness._read_verified_plan_sha256(plan_path, result.output) == expected_sha

    # Grant BUILTIN\Users (S-1-5-32-545) read access in test fixture setup only.
    icacls_exe = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "icacls.exe")
    res = subprocess.run(  # noqa: S603
        [icacls_exe, str(plan_path), "/grant", "*S-1-5-32-545:(R)"],
        capture_output=True,
        check=False,
    )
    assert res.returncode == 0, res.stderr

    with pytest.raises(runbook.LiveSmokePlanError, match="untrusted Windows principal"):
        runbook._read_verified_plan_sha256(plan_path, result.output)
    with pytest.raises(harness.AdversarialSmokeError, match="untrusted Windows principal"):
        harness._read_verified_plan_sha256(plan_path, result.output)


@pytest.mark.skipif(os.name == "nt", reason="POSIX hardlink/size/UTF-8 semantics test")
def test_posix_runner_rejects_hardlink_oversized_and_preserves_utf8_error(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    runner = _load_runner()
    payload = {"schema": "keeper-manifest.prepared-plan.v1", "operations": []}
    digest = compute_canonical_sha256(payload)
    extra_link = tmp_path / "hardlink-plan.json"

    def _hardlink_capture(
        _ok: list[int], args: list[str], *, env: dict[str, str]
    ) -> tuple[int, str]:
        del env
        plan_file = _ORIG_PATH(args[args.index("--out") + 1])
        plan_file.write_text(json.dumps(payload), encoding="utf-8")
        os.chmod(plan_file, 0o600)
        os.link(plan_file, extra_link)
        return 2, json.dumps({"plan_sha256": digest})

    monkeypatch.setattr(runner, "_sdk_capture", _hardlink_capture)
    with pytest.raises(runner.SmokeError, match="hardlinked"):
        runner._prepare_plan_artifact(_ORIG_PATH("m.yaml"), env={})
    extra_link.unlink(missing_ok=True)

    monkeypatch.setattr(runner, "DEFAULT_MAX_BYTES", 16)

    def _oversized_capture(
        _ok: list[int], args: list[str], *, env: dict[str, str]
    ) -> tuple[int, str]:
        del env
        plan_file = _ORIG_PATH(args[args.index("--out") + 1])
        plan_file.write_text(json.dumps(payload), encoding="utf-8")
        os.chmod(plan_file, 0o600)
        return 2, json.dumps({"plan_sha256": digest})

    monkeypatch.setattr(runner, "_sdk_capture", _oversized_capture)
    with pytest.raises(runner.SmokeError, match="MAX_READ_BYTES"):
        runner._prepare_plan_artifact(_ORIG_PATH("m.yaml"), env={})

    monkeypatch.setattr(runner, "DEFAULT_MAX_BYTES", 20 * 1024 * 1024)

    def _bad_utf8_capture(
        _ok: list[int], args: list[str], *, env: dict[str, str]
    ) -> tuple[int, str]:
        del env
        plan_file = _ORIG_PATH(args[args.index("--out") + 1])
        plan_file.write_bytes(b"\xff\xfe\x80invalid")
        os.chmod(plan_file, 0o600)
        return 2, json.dumps({"plan_sha256": digest})

    monkeypatch.setattr(runner, "_sdk_capture", _bad_utf8_capture)
    with pytest.raises(UnicodeDecodeError):
        runner._prepare_plan_artifact(_ORIG_PATH("m.yaml"), env={})


def test_mocked_windows_runner_invalid_utf8_not_mislabeled_as_permissions(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    runner = _load_runner()
    plan_dir = tmp_path / "km-smoke-win-utf8"
    plan_dir.mkdir()
    plan_file = plan_dir / "prepared-plan.json"
    plan_file.write_bytes(b"\xff\xfe\x80invalid")
    os.chmod(plan_file, 0o666)

    def _fake_capture(_ok: list[int], args: list[str], *, env: dict[str, str]) -> tuple[int, str]:
        del env
        out = _ORIG_PATH(args[args.index("--out") + 1])
        out.write_bytes(b"\xff\xfe\x80invalid")
        os.chmod(out, 0o666)
        return 2, json.dumps({"plan_sha256": "0" * 64})

    monkeypatch.setattr(runner, "Path", _ORIG_PATH)
    monkeypatch.setattr(runner.tempfile, "mkdtemp", lambda prefix="": str(plan_dir))
    monkeypatch.setattr(runner, "_sdk_capture", _fake_capture)
    _install_mock_windows_plan_env(monkeypatch, runner, plan_file, dacl_checks=[], open_calls=[])

    with pytest.raises(UnicodeDecodeError):
        runner._prepare_plan_artifact(_ORIG_PATH("m.yaml"), env={})


@pytest.mark.skipif(os.name == "nt", reason="POSIX subdirectory root test")
def test_posix_runbook_and_adversarial_preserve_subdir_under_root(tmp_path: Path) -> None:
    proj = tmp_path / "proj"
    sub = proj / "sub"
    sub.mkdir(parents=True)
    root_plan = proj / "plan.json"
    sub_plan = sub / "plan.json"

    root_payload = {"schema": "keeper-manifest.prepared-plan.v1", "operations": [{"id": "root"}]}
    sub_payload = {"schema": "keeper-manifest.prepared-plan.v1", "operations": [{"id": "sub"}]}
    root_plan.write_text(json.dumps(root_payload), encoding="utf-8")
    sub_plan.write_text(json.dumps(sub_payload), encoding="utf-8")
    os.chmod(root_plan, 0o600)
    os.chmod(sub_plan, 0o600)
    root_digest = compute_canonical_sha256(root_payload)
    sub_digest = compute_canonical_sha256(sub_payload)
    assert root_digest != sub_digest

    harness = _load_adversarial()
    with km_fs.WorkspaceRoot(proj) as ws_root:
        assert (
            runbook._read_verified_plan_sha256(
                sub_plan, json.dumps({"plan_sha256": sub_digest}), root=ws_root
            )
            == sub_digest
        )
        with pytest.raises(runbook.LiveSmokePlanError, match="mismatch"):
            runbook._read_verified_plan_sha256(
                sub_plan, json.dumps({"plan_sha256": root_digest}), root=ws_root
            )
        assert (
            harness._read_verified_plan_sha256(
                sub_plan, json.dumps({"plan_sha256": sub_digest}), root=ws_root
            )
            == sub_digest
        )
        with pytest.raises(harness.AdversarialSmokeError, match="mismatch"):
            harness._read_verified_plan_sha256(
                sub_plan, json.dumps({"plan_sha256": root_digest}), root=ws_root
            )
        # Symlink inside root pointing back to root must not silently resolve to proj/plan.json.
        sub_link = proj / "sub_link"
        sub_link.symlink_to(proj)
        with pytest.raises((runbook.LiveSmokePlanError, ValueError, OSError)):
            runbook._read_verified_plan_sha256(
                sub_link / "plan.json", json.dumps({"plan_sha256": root_digest}), root=ws_root
            )
        # Path outside root must be refused.
        outside_plan = tmp_path / "outside-plan.json"
        outside_plan.write_text(json.dumps(root_payload), encoding="utf-8")
        os.chmod(outside_plan, 0o600)
        with pytest.raises(runbook.LiveSmokePlanError, match="escapes root"):
            runbook._read_verified_plan_sha256(
                outside_plan, json.dumps({"plan_sha256": root_digest}), root=ws_root
            )


def test_mocked_windows_runbook_preserves_subdir_under_root(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    proj = tmp_path / "proj"
    sub = proj / "sub"
    sub.mkdir(parents=True)
    sub_plan = sub / "plan.json"
    _payload, digest = _write_plan_fixture(sub_plan, mode=0o666)
    seen_segments: list[tuple[str, ...]] = []
    seen_names: list[str] = []

    def _fake_walk(parent_handle: int, segments: tuple[str, ...], **_kw: Any) -> int:
        assert parent_handle == 101
        seen_segments.append(segments)
        return 102

    def _fake_open_child(parent_handle: int, name: str, **_kw: Any) -> int:
        assert parent_handle == 102
        seen_names.append(name)
        return os.open(sub / name, os.O_RDONLY)

    monkeypatch.setattr(runbook, "os", _OsNameProxy(os, "nt"))
    monkeypatch.setattr(runbook, "_win_fd_to_handle", lambda _fd: 202)
    monkeypatch.setattr(_win_ntfs, "walk_dir_handle", _fake_walk)
    monkeypatch.setattr(_win_ntfs, "open_child_rw_fd", _fake_open_child)
    monkeypatch.setattr(_win_ntfs, "verify_private_handle_dacl", lambda *_a, **_kw: None)
    monkeypatch.setattr(_win_ntfs, "close_handle", lambda _h: None)

    fake_root = SimpleNamespace(path=proj, _pinned_win_handle=lambda: 101)
    got = runbook._read_verified_plan_sha256(
        sub_plan,
        json.dumps({"plan_sha256": digest}),
        root=fake_root,  # type: ignore[arg-type]
    )
    assert got == digest
    assert seen_segments == [("sub",)]
    assert seen_names == ["plan.json"]


@pytest.mark.skipif(
    os.name == "nt" or not hasattr(os, "geteuid"), reason="POSIX st_uid ownership check test"
)
def test_posix_runbook_and_adversarial_reject_foreign_uid(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    harness = _load_adversarial()
    plan_file = tmp_path / "prepared-plan.json"
    _payload, digest = _write_plan_fixture(plan_file, mode=0o600)
    stdout = json.dumps({"plan_sha256": digest})
    foreign_euid = os.geteuid() + 1

    class _OsUidProxy:
        def __init__(self, real_os: ModuleType, euid: int) -> None:
            self._real_os = real_os
            self._euid = euid

        def geteuid(self) -> int:
            return self._euid

        def __getattr__(self, attr: str) -> object:
            return getattr(self._real_os, attr)

    monkeypatch.setattr(runbook, "os", _OsUidProxy(os, foreign_euid))
    with pytest.raises(runbook.LiveSmokePlanError, match="owner mismatch"):
        runbook._read_verified_plan_sha256(plan_file, stdout)

    monkeypatch.setattr(harness, "os", _OsUidProxy(os, foreign_euid))
    with pytest.raises(harness.AdversarialSmokeError, match="owner mismatch"):
        harness._read_verified_plan_sha256(plan_file, stdout)


@pytest.mark.skipif(os.name == "nt", reason="POSIX '..' traversal rejection test")
def test_posix_runbook_and_adversarial_reject_dotdot_plan_path(tmp_path: Path) -> None:
    harness = _load_adversarial()
    proj = tmp_path / "proj"
    outside = tmp_path / "outside"
    proj.mkdir()
    outside.mkdir()
    plan_file = proj / "plan.json"
    _payload, digest = _write_plan_fixture(plan_file, mode=0o600)
    (proj / "sym_out").symlink_to(outside)
    dotdot_plan = proj / "sym_out" / ".." / "plan.json"
    stdout = json.dumps({"plan_sha256": digest})

    with km_fs.WorkspaceRoot(proj) as ws_root:
        with pytest.raises(runbook.LiveSmokePlanError, match=r"\.\."):
            runbook._relative_plan_path(dotdot_plan, ws_root)
        with pytest.raises(runbook.LiveSmokePlanError, match=r"\.\."):
            runbook._read_verified_plan_sha256(dotdot_plan, stdout, root=ws_root)
        with pytest.raises(harness.AdversarialSmokeError, match=r"\.\."):
            harness._relative_plan_path(dotdot_plan, ws_root)
        with pytest.raises(harness.AdversarialSmokeError, match=r"\.\."):
            harness._read_verified_plan_sha256(dotdot_plan, stdout, root=ws_root)


def test_mocked_windows_runner_missing_plan_raises_smoke_error(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    runner = _load_runner()
    plan_dir = tmp_path / "km-smoke-win-missing"
    plan_dir.mkdir()
    plan_file = plan_dir / "prepared-plan.json"

    def _fake_capture(_ok: list[int], _args: list[str], *, env: dict[str, str]) -> tuple[int, str]:
        del env
        return 2, json.dumps({"plan_sha256": "0" * 64})

    monkeypatch.setattr(runner, "Path", _ORIG_PATH)
    monkeypatch.setattr(runner.tempfile, "mkdtemp", lambda prefix="": str(plan_dir))
    monkeypatch.setattr(runner, "_sdk_capture", _fake_capture)
    _install_mock_windows_plan_env(
        monkeypatch,
        runner,
        plan_file,
        dacl_checks=[],
        open_calls=[],
        open_exc=FileNotFoundError("not found"),
    )

    with pytest.raises(runner.SmokeError, match="not found"):
        runner._prepare_plan_artifact(_ORIG_PATH("m.yaml"), env={})


def test_relative_plan_path_rejects_ntfs_directory_junction_to_root(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    from keeper_manifest.core import path_guard

    harness = _load_adversarial()
    root_dir = tmp_path / "root"
    root_dir.mkdir()
    junc_dir = tmp_path / "junc"
    junc_dir.mkdir()
    plan_file = junc_dir / "plan.json"
    plan_file.write_text("{}", encoding="utf-8")

    real_resolve = Path.resolve
    real_is_junction = path_guard.is_symlink_or_junction

    def _fake_resolve(self: Path, strict: bool = False) -> Path:
        if self == junc_dir:
            return root_dir
        return real_resolve(self, strict=strict)

    def _fake_is_junction(path: Path) -> bool:
        if path == junc_dir:
            return True
        return real_is_junction(path)

    monkeypatch.setattr(Path, "is_symlink", lambda self: False)
    monkeypatch.setattr(Path, "resolve", _fake_resolve)
    monkeypatch.setattr(path_guard, "is_symlink_or_junction", _fake_is_junction)

    fake_root = SimpleNamespace(path=root_dir)
    with pytest.raises(runbook.LiveSmokePlanError, match="symlink or junction"):
        runbook._relative_plan_path(plan_file, fake_root)  # type: ignore[arg-type]
    with pytest.raises(harness.AdversarialSmokeError, match="symlink or junction"):
        harness._relative_plan_path(plan_file, fake_root)  # type: ignore[arg-type]


def test_load_runner_preserves_stdout_stderr_when_import_wraps_buffer(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import io
    import logging

    orig_out = io.TextIOWrapper(io.BytesIO(), encoding="utf-8")
    orig_err = io.TextIOWrapper(io.BytesIO(), encoding="utf-8")
    monkeypatch.setattr(sys, "stdout", orig_out)
    monkeypatch.setattr(sys, "stderr", orig_err)

    fake_runner = ModuleType("_runner")
    added_handlers: list[logging.Handler] = []

    def _fake_import(name: str, *args: Any, **kwargs: Any) -> Any:
        if name == "_runner":
            wrapped_out = io.TextIOWrapper(orig_out.buffer, encoding="utf-8", errors="replace")
            wrapped_err = io.TextIOWrapper(orig_err.buffer, encoding="utf-8", errors="replace")
            sys.stdout = wrapped_out
            sys.stderr = wrapped_err
            h = logging.StreamHandler(wrapped_err)
            logging.root.addHandler(h)
            added_handlers.append(h)
            return fake_runner
        return orig_import(name, *args, **kwargs)

    import builtins

    orig_import = builtins.__import__
    monkeypatch.delitem(sys.modules, "_runner", raising=False)
    monkeypatch.setattr(builtins, "__import__", _fake_import)
    try:
        assert _load_runner() is fake_runner
        assert sys.stdout is orig_out
        assert sys.stderr is orig_err
        assert added_handlers[0].stream is orig_err  # type: ignore[attr-defined]
        orig_out.write("still open")
        orig_err.write("still open")
        orig_out.flush()
        orig_err.flush()
        assert not orig_out.closed
        assert not orig_err.closed
    finally:
        for h in added_handlers:
            logging.root.removeHandler(h)
