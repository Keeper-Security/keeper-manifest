"""Tests for Keeper Manifest ESO bridge (offline - no Keeper connection)."""

from __future__ import annotations

import json
import os
import sys
from io import BytesIO
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

import pytest

pytest.importorskip("keeper_manifest.integrations")
import keeper_manifest.integrations.eso_bridge as eso_bridge  # noqa: E402


class _TestableEsoBridgeHandler(eso_bridge._EsoBridgeHandler):
    """Minimal handler shell for exercising do_GET/_respond without a socket."""

    def __init__(self, path: str) -> None:
        self.path = path
        self.headers = {"Authorization": "Bearer test-token"}
        self.bridge_token = "test-token"
        self.rfile = BytesIO()
        self.wfile = BytesIO()
        self._status_code: int | None = None

    def send_response(self, code: int, message: str | None = None) -> None:  # noqa: ARG002
        self._status_code = code

    def send_header(self, keyword: str, value: str) -> None:
        pass

    def end_headers(self) -> None:
        pass

    def json_body(self) -> dict[str, str]:
        return json.loads(self.wfile.getvalue().decode())


def test_resolve_uid_ref_returns_none_on_failure(monkeypatch) -> None:
    from keeper_manifest.integrations.eso_bridge import _resolve_uid_ref

    monkeypatch.delenv("KSM_CONFIG_FILE", raising=False)
    monkeypatch.delenv("KEEPER_CREDENTIAL", raising=False)
    with patch("subprocess.run") as mock_run:
        mock_run.return_value = MagicMock(returncode=1, stderr="not found", stdout="")
        result = _resolve_uid_ref("res.unknown")
    assert result is None


def test_handler_rejects_missing_bridge_token() -> None:
    handler = _TestableEsoBridgeHandler("/secrets/rec1")
    handler.headers = {}

    handler.do_GET()

    assert handler._status_code == 401


def test_resolve_uid_ref_parses_fields(monkeypatch) -> None:
    from keeper_manifest.integrations import eso_bridge
    from keeper_manifest.integrations.eso_bridge import _resolve_uid_ref

    monkeypatch.delenv("KSM_CONFIG_FILE", raising=False)
    monkeypatch.delenv("KEEPER_CREDENTIAL", raising=False)
    fake_output = json.dumps(
        {
            "record_uid": "AAAAAAAAAAAAAAAAAAAAAA",
            "fields": [
                {"type": "password", "label": "Password", "value": ["s3cr3t"]},
                {"type": "login", "label": "Login", "value": ["admin"]},
            ],
        }
    )
    with (
        patch.object(eso_bridge, "resolve_safe_keeper_executable", return_value=sys.executable),
        patch.object(
            eso_bridge.UserCommandExec,
            "run",
            side_effect=_mock_user_exec_run(0, stdout=fake_output),
        ),
    ):
        result = _resolve_uid_ref("AAAAAAAAAAAAAAAAAAAAAA")
    assert result is not None
    assert result.get("password") == "s3cr3t"
    assert result.get("login") == "admin"


def test_detect_mode_ksm_when_config_file_set(monkeypatch) -> None:
    from keeper_manifest.integrations.eso_bridge import _detect_fetch_mode

    monkeypatch.setenv("KSM_CONFIG_FILE", "/tmp/ksm.json")
    monkeypatch.delenv("KEEPER_CREDENTIAL", raising=False)
    assert _detect_fetch_mode() == "ksm"


def test_detect_mode_commander_by_default(monkeypatch) -> None:
    from keeper_manifest.integrations.eso_bridge import _detect_fetch_mode

    monkeypatch.delenv("KSM_CONFIG_FILE", raising=False)
    monkeypatch.delenv("KEEPER_CREDENTIAL", raising=False)
    assert _detect_fetch_mode() == "commander"


def test_resolve_via_ksm_missing_package_returns_none() -> None:
    from keeper_manifest.integrations.eso_bridge import _resolve_via_ksm

    with patch.dict(sys.modules, {"keeper_secrets_manager_core": None}):
        result = _resolve_via_ksm("ABC123")
    assert result is None


@pytest.mark.parametrize(
    ("path", "expected_status", "body_keys"),
    [
        (
            "/secrets/rec1/customfield",
            200,
            {"value"},
        ),
        (
            "/secrets/rec1",
            200,
            {"value"},
        ),
    ],
)
def test_handler_get_returns_json_value_structure(
    monkeypatch: pytest.MonkeyPatch,
    path: str,
    expected_status: int,
    body_keys: set[str],
) -> None:
    """ESO webhook response is JSON with a ``value`` key (REMOTE web hook contract)."""

    monkeypatch.setenv("KSM_CONFIG_FILE", "/tmp/absent-ksm.json")
    monkeypatch.delenv("KEEPER_CREDENTIAL", raising=False)

    def fake_resolve(_uid: str) -> dict[str, str]:
        return {"password": "pw1", "customfield": "extra"}

    with patch.object(eso_bridge, "_resolve_uid_ref", side_effect=fake_resolve):
        h = _TestableEsoBridgeHandler(path)
        h.do_GET()

    assert h._status_code == expected_status
    body = h.json_body()
    assert set(body.keys()) == body_keys
    assert isinstance(body["value"], str)


def test_handler_bad_path_returns_404_json(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("KSM_CONFIG_FILE", raising=False)
    monkeypatch.delenv("KEEPER_CREDENTIAL", raising=False)
    with patch.object(eso_bridge, "_resolve_uid_ref") as resolve:
        h = _TestableEsoBridgeHandler("/v1/other")
        h.do_GET()
    resolve.assert_not_called()
    assert h._status_code == 404
    assert "error" in h.json_body()


def test_handler_uid_not_found_returns_404(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("KSM_CONFIG_FILE", raising=False)
    monkeypatch.delenv("KEEPER_CREDENTIAL", raising=False)
    with patch.object(eso_bridge, "_resolve_uid_ref", return_value=None):
        h = _TestableEsoBridgeHandler("/secrets/missing-record")
        h.do_GET()
    assert h._status_code == 404
    err = h.json_body()["error"]
    assert "not found" in err.lower()


def test_resolve_via_ksm_no_config_returns_none(monkeypatch: pytest.MonkeyPatch) -> None:
    """KSM stubs importable but no file or credential - client cannot run."""

    monkeypatch.delenv("KSM_CONFIG_FILE", raising=False)
    monkeypatch.delenv("KEEPER_CREDENTIAL", raising=False)

    import types

    ksm_pkg = types.ModuleType("keeper_secrets_manager_core")
    ksm_storage = types.ModuleType("keeper_secrets_manager_core.storage")
    ksm_pkg.SecretsManager = MagicMock
    ksm_storage.FileKeyValueStorage = MagicMock

    with patch.dict(
        sys.modules,
        {
            "keeper_secrets_manager_core": ksm_pkg,
            "keeper_secrets_manager_core.storage": ksm_storage,
        },
    ):
        result = eso_bridge._resolve_via_ksm("ANYUID22CHARACTERSSSS")

    assert result is None


def _mock_user_exec_run(
    returncode: int = 0,
    stdout: str = "",
    stderr: str = "",
    *,
    capture_cwd: list[str] | None = None,
    capture_cmd: list[list[str]] | None = None,
    side_effect: Any | None = None,
) -> Any:
    def _runner(
        command: Any,
        *,
        env: dict[str, str],
        stdin: int | None = None,
        stdout_fd: int | None = None,
        stderr_fd: int | None = None,
        timeout: float | None = None,
        **kwargs: Any,
    ) -> Any:
        _ = (env, stdin)
        if capture_cwd is not None:
            capture_cwd.append(command.cwd)
        if capture_cmd is not None:
            capture_cmd.append([command.executable, *command.args])
        if side_effect is not None:
            return side_effect(command, timeout=timeout, **kwargs)
        out_fd = kwargs.get("stdout", stdout_fd)
        err_fd = kwargs.get("stderr", stderr_fd)
        if isinstance(out_fd, int) and stdout:
            os.write(out_fd, stdout.encode("utf-8"))
        if isinstance(err_fd, int) and stderr:
            os.write(err_fd, stderr.encode("utf-8"))
        return MagicMock(returncode=returncode, stdout=b"", stderr=b"")

    return _runner


def test_resolve_via_commander_malformed_json_returns_none(monkeypatch: pytest.MonkeyPatch) -> None:
    from keeper_manifest.integrations import eso_bridge
    from keeper_manifest.integrations.eso_bridge import _resolve_via_commander

    monkeypatch.delenv("KSM_CONFIG_FILE", raising=False)
    monkeypatch.delenv("KEEPER_CREDENTIAL", raising=False)
    with (
        patch.object(eso_bridge, "resolve_safe_keeper_executable", return_value=sys.executable),
        patch.object(
            eso_bridge.UserCommandExec,
            "run",
            side_effect=_mock_user_exec_run(0, stdout="not-json"),
        ),
    ):
        assert _resolve_via_commander("AAAAAAAAAAAAAAAAAAAAAA") is None


def test_resolve_via_commander_timeout_returns_none(monkeypatch: pytest.MonkeyPatch) -> None:
    import subprocess

    from keeper_manifest.integrations import eso_bridge
    from keeper_manifest.integrations.eso_bridge import (
        _COMMANDER_TIMEOUT_SECONDS,
        _resolve_via_commander,
    )

    monkeypatch.delenv("KSM_CONFIG_FILE", raising=False)
    monkeypatch.delenv("KEEPER_CREDENTIAL", raising=False)

    def timeout_run(_command: object, **kwargs: object) -> subprocess.CompletedProcess[bytes]:
        assert kwargs["timeout"] == _COMMANDER_TIMEOUT_SECONDS
        raise subprocess.TimeoutExpired(cmd=["keeper", "get"], timeout=_COMMANDER_TIMEOUT_SECONDS)

    with (
        patch.object(eso_bridge, "resolve_safe_keeper_executable", return_value=sys.executable),
        patch.object(eso_bridge.UserCommandExec, "run", side_effect=timeout_run),
    ):
        assert _resolve_via_commander("AAAAAAAAAAAAAAAAAAAAAA") is None


def test_resolve_via_commander_accepts_at_json_byte_cap(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from keeper_manifest.integrations import eso_bridge
    from keeper_manifest.integrations.eso_bridge import _resolve_via_commander

    payload = json.dumps(
        {
            "record_uid": "AAAAAAAAAAAAAAAAAAAAAA",
            "fields": [{"type": "password", "value": ["secret"]}],
        }
    )
    seen_cwds: list[str] = []
    monkeypatch.setenv("KEEPER_MANIFEST_ESO_BRIDGE_MAX_RECORD_JSON_BYTES", str(len(payload)))
    with (
        patch.object(eso_bridge, "resolve_safe_keeper_executable", return_value=sys.executable),
        patch.object(
            eso_bridge.UserCommandExec,
            "run",
            side_effect=_mock_user_exec_run(0, stdout=payload, capture_cwd=seen_cwds),
        ),
    ):
        assert _resolve_via_commander("AAAAAAAAAAAAAAAAAAAAAA") == {"password": "secret"}
        assert seen_cwds
        assert seen_cwds[0] != os.getcwd()
        assert not Path(seen_cwds[0]).exists()


def test_resolve_via_commander_rejects_just_over_json_byte_cap(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from keeper_manifest.integrations import eso_bridge
    from keeper_manifest.integrations.eso_bridge import _resolve_via_commander

    payload = json.dumps(
        {
            "record_uid": "AAAAAAAAAAAAAAAAAAAAAA",
            "fields": [{"type": "password", "value": ["secret"]}],
        }
    )
    monkeypatch.setenv("KEEPER_MANIFEST_ESO_BRIDGE_MAX_RECORD_JSON_BYTES", str(len(payload) - 1))
    with (
        patch.object(eso_bridge, "resolve_safe_keeper_executable", return_value=sys.executable),
        patch.object(
            eso_bridge.UserCommandExec,
            "run",
            side_effect=_mock_user_exec_run(0, stdout=payload),
        ),
    ):
        assert _resolve_via_commander("AAAAAAAAAAAAAAAAAAAAAA") is None


def test_resolve_via_ksm_with_config_file_returns_fields(monkeypatch: pytest.MonkeyPatch) -> None:
    """_resolve_via_ksm returns field dict when KSM fetch returns a record."""
    import json
    import types
    from unittest.mock import MagicMock, patch

    from keeper_manifest.integrations import eso_bridge

    monkeypatch.setenv("KSM_CONFIG_FILE", "/fake/ksm.json")
    monkeypatch.delenv("KEEPER_CREDENTIAL", raising=False)

    mock_record = MagicMock()
    mock_record.raw_json = json.dumps(
        {
            "fields": [
                {"type": "login", "value": ["admin"], "label": "login"},
                {"type": "password", "value": ["secret123"], "label": "password"},
            ],
            "custom": [],
        }
    )

    ksm_pkg = types.ModuleType("keeper_secrets_manager_core")
    ksm_storage = types.ModuleType("keeper_secrets_manager_core.storage")
    mock_sm = MagicMock()
    mock_sm.get_secrets.return_value = [mock_record]
    sm_ctor = MagicMock(return_value=mock_sm)
    ksm_pkg.SecretsManager = sm_ctor
    ksm_storage.FileKeyValueStorage = MagicMock(
        side_effect=AssertionError("SDK FileKeyValueStorage must not be used")
    )

    from keeper_manifest.secrets.ksm import PrivateFileKeyValueStorage

    with patch.dict(
        pytest.importorskip("sys").modules,
        {
            "keeper_secrets_manager_core": ksm_pkg,
            "keeper_secrets_manager_core.storage": ksm_storage,
        },
    ):
        result = eso_bridge._resolve_via_ksm("uid-xyz")

    assert result is not None
    assert "login" in result or "password" in result
    assert sm_ctor.call_count == 1
    assert isinstance(sm_ctor.call_args.kwargs["config"], PrivateFileKeyValueStorage)
    assert ksm_storage.FileKeyValueStorage.call_count == 0
    assert "FileKeyValueStorage" not in eso_bridge._KSM_WORKER_SCRIPT


def test_ksm_worker_script_uses_private_storage_with_config_file(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """_resolve_via_ksm worker subprocess uses PrivateFileKeyValueStorage when cfg is set."""
    import sys

    from keeper_manifest.integrations import eso_bridge

    cfg_path = tmp_path / "ksm.json"
    cfg_path.write_text("{}", encoding="utf-8")
    cfg_path.chmod(0o600)

    ksm_site = tmp_path / "ksm_site_priv"
    ksm_pkg_dir = ksm_site / "keeper_secrets_manager_core"
    ksm_pkg_dir.mkdir(parents=True)
    (ksm_pkg_dir / "__init__.py").write_text(
        "import json\n"
        "from keeper_manifest.secrets.ksm import PrivateFileKeyValueStorage\n"
        "class _Rec:\n"
        "    def __init__(self, raw_json):\n"
        "        self.raw_json = raw_json\n"
        "class SecretsManager:\n"
        "    def __init__(self, **kwargs):\n"
        "        cfg = kwargs.get('config')\n"
        "        assert isinstance(cfg, PrivateFileKeyValueStorage), type(cfg)\n"
        "        self.cfg = cfg\n"
        "    def get_secrets(self, uids):\n"
        "        raw = json.dumps({'fields': [{'type': 'password', 'value': ['ok-priv']}]})\n"
        "        return [_Rec(raw)]\n",
        encoding="utf-8",
    )
    (ksm_pkg_dir / "storage.py").write_text(
        "class FileKeyValueStorage:\n"
        "    def __init__(self, path=None):\n"
        "        raise AssertionError('SDK FileKeyValueStorage must not be used')\n",
        encoding="utf-8",
    )

    # Run from a sibling directory so neither ksm_site nor the repo's editable src/
    # and .venv site-packages are filtered out by the RT-51 cwd exclusion in worker_sys_path.
    run_cwd = tmp_path / "run_cwd"
    run_cwd.mkdir()
    monkeypatch.chdir(run_cwd)
    monkeypatch.syspath_prepend(str(ksm_site))
    monkeypatch.setenv("KSM_CONFIG_FILE", str(cfg_path))
    monkeypatch.delenv("KEEPER_CREDENTIAL", raising=False)
    for mod_name in list(sys.modules):
        if mod_name == "keeper_secrets_manager_core" or mod_name.startswith(
            "keeper_secrets_manager_core."
        ):
            monkeypatch.delitem(sys.modules, mod_name, raising=False)

    result = eso_bridge._resolve_via_ksm("uid-priv-worker")
    assert result == {"password": "ok-priv"}  # pragma: allowlist secret


def test_resolve_via_ksm_with_credential_uses_in_memory_storage(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """credential branch passes InMemoryKeyValueStorage (never config=None) inproc and in worker."""
    import json
    import sys
    import types
    from unittest.mock import MagicMock, patch

    from keeper_manifest.integrations import eso_bridge

    monkeypatch.delenv("KSM_CONFIG_FILE", raising=False)
    monkeypatch.setenv("KEEPER_CREDENTIAL", "US:fake-ott-token")  # pragma: allowlist secret

    # 1. In-process path (`__file__` absent).
    mock_record = MagicMock()
    mock_record.raw_json = json.dumps({"fields": [{"type": "password", "value": ["ok-mem"]}]})
    ksm_pkg = types.ModuleType("keeper_secrets_manager_core")
    ksm_storage = types.ModuleType("keeper_secrets_manager_core.storage")

    class _FakeInMemoryStorage:
        pass

    mock_sm = MagicMock()
    mock_sm.get_secrets.return_value = [mock_record]
    sm_ctor = MagicMock(return_value=mock_sm)
    ksm_pkg.SecretsManager = sm_ctor
    ksm_storage.InMemoryKeyValueStorage = _FakeInMemoryStorage
    ksm_storage.FileKeyValueStorage = MagicMock(
        side_effect=AssertionError("SDK FileKeyValueStorage must not be used")
    )

    with patch.dict(
        sys.modules,
        {
            "keeper_secrets_manager_core": ksm_pkg,
            "keeper_secrets_manager_core.storage": ksm_storage,
        },
    ):
        assert eso_bridge._resolve_via_ksm("uid-mem-inproc") == {
            "password": "ok-mem"  # pragma: allowlist secret
        }

    assert sm_ctor.call_count == 1
    assert sm_ctor.call_args.kwargs["token"] == "US:fake-ott-token"
    assert sm_ctor.call_args.kwargs["config"] is not None
    assert isinstance(sm_ctor.call_args.kwargs["config"], _FakeInMemoryStorage)
    assert ksm_storage.FileKeyValueStorage.call_count == 0

    # 2. Disk-backed worker subprocess path (`__file__` present).
    ksm_site = tmp_path / "ksm_site_mem"
    ksm_pkg_dir = ksm_site / "keeper_secrets_manager_core"
    ksm_pkg_dir.mkdir(parents=True)
    (ksm_pkg_dir / "__init__.py").write_text(
        "import json\n"
        "from keeper_secrets_manager_core.storage import InMemoryKeyValueStorage\n"
        "class _Rec:\n"
        "    def __init__(self, raw_json):\n"
        "        self.raw_json = raw_json\n"
        "class SecretsManager:\n"
        "    def __init__(self, **kwargs):\n"
        "        cfg = kwargs.get('config')\n"
        "        assert cfg is not None, 'config must not be None'\n"
        "        assert isinstance(cfg, InMemoryKeyValueStorage), type(cfg)\n"
        "        assert kwargs.get('token') == 'US:fake-ott-token'\n"
        "        self.cfg = cfg\n"
        "    def get_secrets(self, uids):\n"
        "        raw = json.dumps({'fields': [{'type': 'password', 'value': ['ok-mem-worker']}]})\n"
        "        return [_Rec(raw)]\n",
        encoding="utf-8",
    )
    (ksm_pkg_dir / "storage.py").write_text(
        "class InMemoryKeyValueStorage:\n"
        "    pass\n"
        "class FileKeyValueStorage:\n"
        "    def __init__(self, path=None):\n"
        "        raise AssertionError('SDK FileKeyValueStorage must not be used')\n",
        encoding="utf-8",
    )

    run_cwd = tmp_path / "run_cwd_mem"
    run_cwd.mkdir()
    monkeypatch.chdir(run_cwd)
    monkeypatch.syspath_prepend(str(ksm_site))
    for mod_name in list(sys.modules):
        if mod_name == "keeper_secrets_manager_core" or mod_name.startswith(
            "keeper_secrets_manager_core."
        ):
            monkeypatch.delitem(sys.modules, mod_name, raising=False)

    assert eso_bridge._resolve_via_ksm("uid-mem-worker") == {
        "password": "ok-mem-worker"  # pragma: allowlist secret
    }


def test_detect_fetch_mode_returns_ksm_when_config_set(monkeypatch: pytest.MonkeyPatch) -> None:
    """_detect_fetch_mode returns 'ksm' when KSM_CONFIG_FILE is set."""
    from keeper_manifest.integrations.eso_bridge import _detect_fetch_mode

    monkeypatch.setenv("KSM_CONFIG_FILE", "/fake/ksm.json")
    monkeypatch.delenv("KEEPER_EMAIL", raising=False)
    mode = _detect_fetch_mode()
    assert mode == "ksm"


def test_detect_fetch_mode_returns_commander_when_email_set(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """_detect_fetch_mode returns 'commander' when KEEPER_EMAIL is set."""
    from keeper_manifest.integrations.eso_bridge import _detect_fetch_mode

    monkeypatch.delenv("KSM_CONFIG_FILE", raising=False)
    monkeypatch.delenv("KEEPER_CREDENTIAL", raising=False)
    monkeypatch.setenv("KEEPER_EMAIL", "user@example.com")
    mode = _detect_fetch_mode()
    assert mode == "commander"


# ── eso_bridge additional coverage ────────────────────────────────────────


def test_resolve_via_ksm_returns_none_without_config(monkeypatch: pytest.MonkeyPatch) -> None:
    """_resolve_via_ksm returns None when neither KSM_CONFIG_FILE nor KEEPER_CREDENTIAL set."""
    from keeper_manifest.integrations.eso_bridge import _resolve_via_ksm

    monkeypatch.delenv("KSM_CONFIG_FILE", raising=False)
    monkeypatch.delenv("KEEPER_CREDENTIAL", raising=False)
    result = _resolve_via_ksm("fake.uid")
    assert result is None


def test_resolve_via_ksm_returns_none_on_exception(monkeypatch: pytest.MonkeyPatch) -> None:
    """_resolve_via_ksm returns None when KSM package import raises."""
    import sys
    from unittest.mock import patch

    from keeper_manifest.integrations.eso_bridge import _resolve_via_ksm

    monkeypatch.setenv("KSM_CONFIG_FILE", "/fake/ksm.json")
    with patch.dict(
        sys.modules,
        {"keeper_secrets_manager_core": None, "keeper_secrets_manager_core.storage": None},
    ):
        result = _resolve_via_ksm("fake.uid")
    assert result is None


def test_resolve_uid_ref_returns_ksm_when_available(monkeypatch: pytest.MonkeyPatch) -> None:
    """_resolve_uid_ref returns KSM result when KSM mode active and succeeds."""
    from unittest.mock import patch

    from keeper_manifest.integrations.eso_bridge import _resolve_uid_ref

    monkeypatch.setenv("KSM_CONFIG_FILE", "/fake/ksm.json")
    monkeypatch.delenv("KEEPER_EMAIL", raising=False)
    with patch(
        "keeper_manifest.integrations.eso_bridge._resolve_via_ksm", return_value={"login": "user"}
    ):
        with patch("keeper_manifest.integrations.eso_bridge._resolve_via_commander") as mock_cmd:
            result = _resolve_uid_ref("fake.uid")
    assert result == {"login": "user"}
    mock_cmd.assert_not_called()


# ── KM-25 Stage 1 RED: bounded ESO HTTP server, deadlines & auth-before-fetch ──

_TEST_BRIDGE_TOKEN = "eso-bridge-test-token-0123456789abcdef"  # pragma: allowlist secret


def _eso_pid_alive(pid: int) -> bool:
    import os

    if pid <= 0:
        return False
    if os.name == "nt":
        import ctypes

        process_query_limited_information = 0x1000
        still_active = 259
        error_access_denied = 5
        invalid_handle_value = ctypes.c_void_p(-1).value
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)  # type: ignore[attr-defined]
        kernel32.OpenProcess.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
        kernel32.OpenProcess.restype = ctypes.c_void_p
        kernel32.GetExitCodeProcess.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint32)]
        kernel32.GetExitCodeProcess.restype = ctypes.c_int
        kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
        kernel32.CloseHandle.restype = ctypes.c_int

        h_proc = kernel32.OpenProcess(process_query_limited_information, False, pid)
        if not h_proc or h_proc == invalid_handle_value:
            return ctypes.get_last_error() == error_access_denied  # type: ignore[attr-defined]
        try:
            exit_code = ctypes.c_uint32(0)
            if not kernel32.GetExitCodeProcess(h_proc, ctypes.byref(exit_code)):
                return True
            return int(exit_code.value) == still_active
        finally:
            kernel32.CloseHandle(h_proc)

    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def _eso_reap_pids(pids: list[int]) -> None:
    import os
    import signal
    import time

    self_pid = os.getpid()
    safe_pids = [pid for pid in set(pids) if pid > 1 and pid != self_pid]
    for pid in safe_pids:
        try:
            os.kill(pid, getattr(signal, "SIGKILL", signal.SIGTERM))
        except OSError:
            pass
    deadline = time.monotonic() + 0.4
    for pid in safe_pids:
        while _eso_pid_alive(pid) and time.monotonic() < deadline:
            try:
                os.waitpid(pid, os.WNOHANG)
            except ChildProcessError:
                pass
            time.sleep(0.02)


def _start_live_bridge(monkeypatch: pytest.MonkeyPatch, *, token: str = _TEST_BRIDGE_TOKEN):
    import contextlib
    import threading

    @contextlib.contextmanager
    def _ctx():
        monkeypatch.setenv("ESO_BRIDGE_TOKEN", token)
        orig_cls = eso_bridge.HTTPServer
        servers: list[Any] = []
        bound = threading.Event()

        def _capturing_server(addr: tuple[str, int], handler_cls: Any) -> Any:
            srv = orig_cls(addr, handler_cls)
            servers.append(srv)
            bound.set()
            return srv

        monkeypatch.setattr(eso_bridge, "HTTPServer", _capturing_server)
        thread = threading.Thread(
            target=eso_bridge.run_bridge,
            kwargs={"port": 0, "host": "127.0.0.1"},
            daemon=True,
        )
        thread.start()
        assert bound.wait(timeout=2.0), "run_bridge did not bind HTTPServer within 2s"
        srv = servers[0]
        host, port = srv.server_address[:2]
        try:
            yield str(host), int(port)
        finally:
            try:
                srv.shutdown()
            except Exception:  # noqa: BLE001
                pass
            try:
                srv.server_close()
            except Exception:  # noqa: BLE001
                pass
            thread.join(timeout=2.0)

    return _ctx()


def _http_request(
    port: int,
    method: str,
    path: str,
    *,
    token: str | None = _TEST_BRIDGE_TOKEN,
    timeout: float = 2.0,
) -> tuple[int, dict[str, str], dict[str, str]]:
    import http.client

    headers: dict[str, str] = {}
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    try:
        conn.request(method, path, headers=headers)
        resp = conn.getresponse()
        raw = resp.read()
        hdrs = {k.lower(): v for k, v in resp.getheaders()}
        body = json.loads(raw.decode("utf-8")) if raw else {}
        return resp.status, hdrs, body
    finally:
        conn.close()


def test_km25_live_bridge_sets_no_store_headers_and_rejects_non_get_405(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        eso_bridge,
        "_resolve_uid_ref",
        lambda uid: {"password": "pw-ok"} if uid == "rec-ok" else None,  # pragma: allowlist secret
    )
    with _start_live_bridge(monkeypatch) as (_host, port):
        for verb in ("POST", "PUT", "DELETE"):
            status, hdrs, _body = _http_request(port, verb, "/secrets/rec-ok")
            assert status == 405, f"expected 405 for {verb}, got {status}"
            assert "no-store" in hdrs.get("cache-control", "").lower()

        for path, tok, expected in (
            ("/secrets/rec-ok", _TEST_BRIDGE_TOKEN, 200),
            ("/secrets/rec-ok", "wrong-token", 401),
            ("/secrets/rec-missing", _TEST_BRIDGE_TOKEN, 404),
            ("/secrets/-badflag", _TEST_BRIDGE_TOKEN, 400),
        ):
            status, hdrs, _body = _http_request(port, "GET", path, token=tok)
            assert status == expected
            assert "no-store" in hdrs.get("cache-control", "").lower()


def test_km25_bounded_concurrency_caps_active_fetches_returns_503_and_bounds_slowloris(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import socket
    import threading
    import time

    monkeypatch.setenv("ESO_BRIDGE_MAX_CONCURRENT_REQUESTS", "2")
    monkeypatch.setenv("ESO_BRIDGE_REQUEST_QUEUE_SIZE", "1")
    monkeypatch.setenv("ESO_BRIDGE_SOCKET_TIMEOUT_SECONDS", "0.3")

    lock = threading.Lock()
    active = 0
    peak_active = 0
    two_active = threading.Event()
    release_gate = threading.Event()

    def _controlled_resolve(uid: str) -> dict[str, str]:
        nonlocal active, peak_active
        if uid == "fast-rec":
            return {"password": "fast-value"}  # pragma: allowlist secret
        with lock:
            active += 1
            if active > peak_active:
                peak_active = active
            if active >= 2:
                two_active.set()
        try:
            release_gate.wait(timeout=0.9)
            return {"password": "gated-value"}  # pragma: allowlist secret
        finally:
            with lock:
                active -= 1

    monkeypatch.setattr(eso_bridge, "_resolve_uid_ref", _controlled_resolve)

    with _start_live_bridge(monkeypatch) as (_host, port):
        statuses: list[int] = []
        headers_seen: list[dict[str, str]] = []

        def _client_call(target_path: str) -> None:
            try:
                st, hdrs, _ = _http_request(port, "GET", target_path, timeout=1.8)
                with lock:
                    statuses.append(st)
                    headers_seen.append(hdrs)
            except OSError:
                with lock:
                    statuses.append(503)

        holders = [
            threading.Thread(target=_client_call, args=("/secrets/slow-rec",)) for _ in range(2)
        ]
        for t in holders:
            t.start()
        # Give the 2 worker slots up to 0.25s to become simultaneously occupied.
        two_active.wait(timeout=0.25)

        burst = [
            threading.Thread(target=_client_call, args=("/secrets/slow-rec",)) for _ in range(4)
        ]
        for t in burst:
            t.start()
        time.sleep(0.12)
        release_gate.set()
        for t in holders + burst:
            t.join(timeout=2.5)

        assert peak_active == 2, f"expected peak concurrent fetches == 2, got {peak_active}"
        assert 503 in statuses, (
            f"expected bounded 503 overload rejection under N+1 burst, got {statuses}"
        )
        for st, hdrs in zip(statuses, headers_seen):
            if st in (200, 503):
                assert "no-store" in hdrs.get("cache-control", "").lower()

        # Slowloris stalled-header client must time out via socket_timeout_seconds (0.3s)
        # without starving sibling requests.
        stalled = socket.create_connection(("127.0.0.1", port), timeout=1.5)
        try:
            stalled.sendall(b"GET /secrets/fast-rec HTTP/1.1\r\nHost: 127.0.0.1\r\n")
            started = time.monotonic()
            sibling_status, _, sibling_body = _http_request(
                port, "GET", "/secrets/fast-rec", timeout=0.8
            )
            sibling_elapsed = time.monotonic() - started
            assert sibling_status == 200
            assert sibling_body == {"value": "fast-value"}
            assert sibling_elapsed < 0.6

            stalled.settimeout(0.8)
            stalled_closed_or_timed_out = False
            try:
                chunk = stalled.recv(1024)
                stalled_closed_or_timed_out = chunk == b"" or b"408" in chunk or b"400" in chunk
            except OSError:
                stalled_closed_or_timed_out = True
            assert stalled_closed_or_timed_out, (
                "stalled header connection was not bounded by socket timeout"
            )
        finally:
            stalled.close()


def test_km25_auth_invalid_segments_and_client_scopes_perform_zero_backend_calls(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    import logging
    import threading

    caplog.set_level(logging.WARNING, logger="keeper_manifest.integrations.eso_bridge")
    token_alpha = "alpha-client-bridge-token-0123456789abcd"  # pragma: allowlist secret
    token_beta = "beta-client-bridge-token-0123456789abcde"  # pragma: allowlist secret
    bad_canary = "bad-bearer-canary-token-9876543210abcdef"  # pragma: allowlist secret

    scopes = {
        token_alpha: {"rec-alpha": ["username"]},
        token_beta: {"rec-beta": ["password"]},
    }
    monkeypatch.setenv("ESO_BRIDGE_CLIENT_SCOPES", json.dumps(scopes))
    monkeypatch.setenv("ESO_BRIDGE_MAX_CONCURRENT_REQUESTS", "2")

    backend_calls: list[str] = []
    hold_slot = threading.Event()
    slot_entered = threading.Event()

    def _spy_resolve(uid: str) -> dict[str, str]:
        backend_calls.append(uid)
        if uid == "rec-hold":
            slot_entered.set()
            hold_slot.wait(timeout=0.8)
        return {"username": "alice", "password": "secret-password"}  # pragma: allowlist secret

    monkeypatch.setattr(eso_bridge, "_resolve_uid_ref", _spy_resolve)
    scopes[token_alpha]["rec-hold"] = ["username"]
    monkeypatch.setenv("ESO_BRIDGE_CLIENT_SCOPES", json.dumps(scopes))

    with _start_live_bridge(monkeypatch, token=token_alpha) as (_host, port):
        bg = threading.Thread(
            target=lambda: _http_request(
                port, "GET", "/secrets/rec-hold/username", token=token_alpha, timeout=1.5
            )
        )
        bg.start()
        slot_entered.wait(timeout=0.3)

        try:
            # 1. Missing and invalid Bearer tokens -> 401, zero backend calls, zero token echo.
            st, _, body = _http_request(port, "GET", "/secrets/rec-alpha/username", token=None)
            assert st == 401
            st, _, body = _http_request(
                port, "GET", "/secrets/rec-alpha/username", token=bad_canary
            )
            assert st == 401
            assert bad_canary not in json.dumps(body)

            # 2. Encoded traversal, flags, and invalid ?field= query -> 400, zero backend calls.
            for bad_path in (
                "/secrets/..%2fsecret/username",
                "/secrets/..",
                "/secrets/-flag",
                "/secrets/rec-alpha?field=",
                "/secrets/rec-alpha?field=-flag",
                "/secrets/rec-alpha?field=..%2fpasswd",
            ):
                st, _, _ = _http_request(port, "GET", bad_path, token=token_alpha)
                assert st == 400, f"expected 400 for {bad_path!r}, got {st}"

            # 3. Configured ESO_BRIDGE_CLIENT_SCOPES cross-client UID & field denial -> 403.
            st, _, _ = _http_request(port, "GET", "/secrets/rec-beta/password", token=token_alpha)
            assert st == 403
            st, _, _ = _http_request(port, "GET", "/secrets/rec-alpha/password", token=token_alpha)
            assert st == 403
            st, _, _ = _http_request(
                port, "GET", "/secrets/rec-alpha?field=password", token=token_alpha
            )
            assert st == 403

            assert backend_calls == ["rec-hold"], (
                f"401/400/403 requests must make 0 backend calls; saw {backend_calls}"
            )

            # 4. Authorized scoped requests succeed for each configured client.
            st_b, _, body_b = _http_request(
                port, "GET", "/secrets/rec-beta?field=password", token=token_beta
            )
            assert st_b == 200
            assert body_b == {"value": "secret-password"}
        finally:
            hold_slot.set()
            bg.join(timeout=2.0)

    assert bad_canary not in caplog.text


def test_km25_request_deadline_reaps_stdin_ksm_worker_and_shares_fallback_budget(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    import logging
    import os
    import stat
    import time

    caplog.set_level(logging.WARNING, logger="keeper_manifest.integrations.eso_bridge")
    cred_canary = "ksm-credential-canary-secret-555555"  # pragma: allowlist secret
    monkeypatch.setenv("PYTHONDONTWRITEBYTECODE", "1")
    monkeypatch.setenv("ESO_BRIDGE_REQUEST_TIMEOUT_SECONDS", "1.20")
    monkeypatch.delenv("KSM_CONFIG_FILE", raising=False)
    monkeypatch.setenv("KEEPER_CREDENTIAL", cred_canary)
    monkeypatch.delenv("ESO_BRIDGE_ALLOW_COMMANDER_FALLBACK", raising=False)

    # Create a disk-backed fake `keeper_secrets_manager_core` package (`__file__` present)
    # so Stage 2 spawns the owned stdin-piped KSM worker subprocess.
    ksm_site = tmp_path / "ksm_site"
    ksm_pkg_dir = ksm_site / "keeper_secrets_manager_core"
    ksm_pkg_dir.mkdir(parents=True)
    ksm_meta_file = tmp_path / "ksm_worker_meta.json"
    ksm_mode_file = tmp_path / "ksm_worker_mode.txt"
    ksm_mode_file.write_text("hang", encoding="utf-8")
    (ksm_pkg_dir / "__init__.py").write_text(
        "import json, os, pathlib, sys, time\n"
        "from keeper_secrets_manager_core.storage import InMemoryKeyValueStorage\n"
        "class SecretsManager:\n"
        "    def __init__(self, **kwargs):\n"
        "        assert kwargs.get('config') is not None\n"
        "        assert isinstance(kwargs.get('config'), InMemoryKeyValueStorage)\n"
        "        self.kwargs = kwargs\n"
        "    def get_secrets(self, uids):\n"
        f"        meta = pathlib.Path({str(ksm_meta_file)!r})\n"
        f"        mode_p = pathlib.Path({str(ksm_mode_file)!r})\n"
        "        mode = mode_p.read_text(encoding='utf-8').strip() if mode_p.exists() else 'hang'\n"
        "        meta.write_text(json.dumps({'pid': os.getpid(), 'argv': list(sys.argv)}))\n"
        "        if mode == 'hang':\n"
        "            time.sleep(2.2)\n"
        "            return []\n"
        "        if mode == 'fast_fail':\n"
        "            time.sleep(0.25)\n"
        "            raise RuntimeError('upstream KSM API HTTP 500')\n"
        "        time.sleep(0.25)\n"
        "        return []\n",
        encoding="utf-8",
    )
    (ksm_pkg_dir / "storage.py").write_text(
        "class InMemoryKeyValueStorage:\n"
        "    pass\n"
        "class FileKeyValueStorage:\n"
        "    def __init__(self, path=None):\n"
        "        raise AssertionError('SDK FileKeyValueStorage must not be used')\n",
        encoding="utf-8",
    )
    existing_pp = os.environ.get("PYTHONPATH", "")
    monkeypatch.setenv(
        "PYTHONPATH", f"{ksm_site}{os.pathsep}{existing_pp}" if existing_pp else str(ksm_site)
    )
    monkeypatch.syspath_prepend(str(ksm_site))
    for mod_name in list(sys.modules):
        if mod_name == "keeper_secrets_manager_core" or mod_name.startswith(
            "keeper_secrets_manager_core."
        ):
            monkeypatch.delitem(sys.modules, mod_name, raising=False)

    # Install a synthetic `keeper` CLI binary on PATH to observe fallback & reap.
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    cmd_pid_file = tmp_path / "commander.pid"
    if os.name == "nt":
        keeper_helper = bin_dir / "keeper_stub.py"
        keeper_helper.write_text(
            "import os, pathlib, time\n"
            f"pathlib.Path({str(cmd_pid_file)!r}).write_text(str(os.getpid()), encoding='utf-8')\n"
            "time.sleep(2.0)\n",
            encoding="utf-8",
        )
        keeper_bin = bin_dir / "keeper.cmd"
        keeper_bin.write_text(
            f'@echo off\n"{sys.executable}" "{keeper_helper}" %*\n',
            encoding="utf-8",
            newline="\r\n",
        )
    else:
        keeper_bin = bin_dir / "keeper"
        keeper_bin.write_text(
            f"#!/bin/sh\necho $$ > {str(cmd_pid_file)!r}\nexec sleep 2.0\n",
            encoding="utf-8",
        )
        keeper_bin.chmod(keeper_bin.stat().st_mode | stat.S_IXUSR)
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}")
    monkeypatch.setattr(
        eso_bridge, "resolve_safe_keeper_executable", lambda *_a, **_kw: str(keeper_bin)
    )

    worker_pids: list[int] = []
    try:
        with _start_live_bridge(monkeypatch) as (_host, port):
            # 1. Hanging KSM worker is killed/reaped at 1.20s -> 504, 0 argv secrets, 0 fallback.
            ksm_mode_file.write_text("hang", encoding="utf-8")
            started = time.monotonic()
            st1, hdrs1, body1 = _http_request(
                port, "GET", "/secrets/UID22CHARACTERS0000001", timeout=2.8
            )
            elapsed1 = time.monotonic() - started
            assert st1 == 504, f"expected 504 on KSM deadline expiry, got {st1} ({body1})"
            assert "no-store" in hdrs1.get("cache-control", "").lower()
            assert elapsed1 < 1.8, (
                f"KSM timeout was not bounded by request deadline ({elapsed1:.2f}s)"
            )
            assert not cmd_pid_file.exists(), "must NOT fall back to Commander when opt-in is unset"
            assert cred_canary not in json.dumps(body1)

            assert ksm_meta_file.exists(), "disk KSM worker metadata was not written"
            meta = json.loads(ksm_meta_file.read_text(encoding="utf-8"))
            ksm_pid = int(meta["pid"])
            worker_pids.append(ksm_pid)
            assert ksm_pid != os.getpid(), "disk KSM fetch must run in an owned worker subprocess"
            assert all(cred_canary not in arg for arg in meta["argv"]), (
                "credential leaked in worker argv"
            )
            assert not _eso_pid_alive(ksm_pid), "timed-out KSM worker subprocess was not reaped"

            # 2. Opted-in Commander fallback shares the remaining monotonic request budget
            #    when KSM backend actually fails AND ESO_BRIDGE_CLIENT_SCOPES is configured.
            ksm_mode_file.write_text("fast_fail", encoding="utf-8")
            monkeypatch.setenv("ESO_BRIDGE_ALLOW_COMMANDER_FALLBACK", "1")
            monkeypatch.setenv(
                "ESO_BRIDGE_CLIENT_SCOPES",
                json.dumps({_TEST_BRIDGE_TOKEN: {"EEEEEEEEEEEEEEEEEEEEEA": ["password"]}}),
            )
            started2 = time.monotonic()
            st2, _, body2 = _http_request(
                port, "GET", "/secrets/EEEEEEEEEEEEEEEEEEEEEA", timeout=2.8
            )
            elapsed2 = time.monotonic() - started2
            assert st2 == 504, (
                f"expected 504 when fallback exhausts remaining budget, got {st2} ({body2})"
            )
            assert elapsed2 < 1.8, (
                f"Commander fallback got a fresh timeout instead of remaining budget ({elapsed2:.2f}s)"
            )
            assert cmd_pid_file.exists(), "opted-in Commander fallback should have been invoked"
            cmd_pid = int(cmd_pid_file.read_text(encoding="utf-8").strip())
            worker_pids.append(cmd_pid)
            assert not _eso_pid_alive(cmd_pid), "timed-out Commander child was not reaped"
    finally:
        if ksm_meta_file.exists():
            worker_pids.append(int(json.loads(ksm_meta_file.read_text(encoding="utf-8"))["pid"]))
        if cmd_pid_file.exists():
            worker_pids.append(int(cmd_pid_file.read_text(encoding="utf-8").strip() or "-1"))
        _eso_reap_pids(worker_pids)

    assert cred_canary not in caplog.text


def test_km25_commander_v2_v3_and_ksm_fields_with_strict_missing_field_404(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    import logging

    caplog.set_level(logging.DEBUG, logger="keeper_manifest.integrations.eso_bridge")
    secret_pw = "CommanderV2SecretCanary999!"  # pragma: allowlist secret

    monkeypatch.delenv("KSM_CONFIG_FILE", raising=False)
    monkeypatch.delenv("KEEPER_CREDENTIAL", raising=False)

    v2_full = json.dumps(
        {
            "record_uid": "AAAAAAAAAAAAAAAAAAAAAA",
            "login": "db-admin",
            "password": secret_pw,
            "login_url": "https://vault.internal",
            "custom_fields": [{"name": "Api_Token", "value": "tok-v2"}],
        }
    )
    v2_pw_only = json.dumps({"record_uid": "BBBBBBBBBBBBBBBBBBBBBQ", "password": secret_pw})
    v3_record = json.dumps(
        {
            "record_uid": "CCCCCCCCCCCCCCCCCCCCCA",
            "fields": [
                {"type": "login", "value": ["v3-user"]},
                {"type": "password", "value": [secret_pw]},
            ],
            "custom": [{"type": "text", "label": "Env_Key", "value": ["prod-east"]}],
        }
    )

    def _fake_cmd_run(command: Any, **kwargs: Any) -> MagicMock:
        uid = command.args[-1]
        mapping = {
            "AAAAAAAAAAAAAAAAAAAAAA": v2_full,
            "BBBBBBBBBBBBBBBBBBBBBQ": v2_pw_only,
            "CCCCCCCCCCCCCCCCCCCCCA": v3_record,
        }
        out_fd = kwargs.get("stdout")
        err_fd = kwargs.get("stderr")
        if uid not in mapping:
            if isinstance(err_fd, int):
                os.write(err_fd, b"not found")
            return MagicMock(returncode=1, stdout=b"", stderr=b"")
        if isinstance(out_fd, int):
            os.write(out_fd, mapping[uid].encode("utf-8"))
        return MagicMock(returncode=0, stdout=b"", stderr=b"")

    monkeypatch.setattr(
        eso_bridge, "resolve_safe_keeper_executable", lambda *_a, **_kw: sys.executable
    )
    monkeypatch.setattr(eso_bridge.UserCommandExec, "run", _fake_cmd_run)

    with _start_live_bridge(monkeypatch) as (_host, port):
        # Commander v2 whole-record default password, username alias, custom_fields, and ?field= query.
        assert _http_request(port, "GET", "/secrets/AAAAAAAAAAAAAAAAAAAAAA")[::2] == (
            200,
            {"value": secret_pw},
        )
        assert _http_request(port, "GET", "/secrets/AAAAAAAAAAAAAAAAAAAAAA/username")[::2] == (
            200,
            {"value": "db-admin"},
        )
        assert _http_request(port, "GET", "/secrets/AAAAAAAAAAAAAAAAAAAAAA?field=username")[
            ::2
        ] == (
            200,
            {"value": "db-admin"},
        )
        assert _http_request(port, "GET", "/secrets/AAAAAAAAAAAAAAAAAAAAAA?field=api_token")[
            ::2
        ] == (
            200,
            {"value": "tok-v2"},
        )

        # Commander v3 fields + custom labels via path and ?field= query.
        assert _http_request(port, "GET", "/secrets/CCCCCCCCCCCCCCCCCCCCCA/login")[::2] == (
            200,
            {"value": "v3-user"},
        )
        assert _http_request(port, "GET", "/secrets/CCCCCCCCCCCCCCCCCCCCCA?field=env_key")[::2] == (
            200,
            {"value": "prod-east"},
        )

        # Missing explicit field via /<field> or ?field=<name> MUST return 404 (never password fallback).
        st_u1, _, body_u1 = _http_request(port, "GET", "/secrets/BBBBBBBBBBBBBBBBBBBBBQ/username")
        assert st_u1 == 404 and secret_pw not in json.dumps(body_u1)
        st_u2, _, body_u2 = _http_request(
            port, "GET", "/secrets/BBBBBBBBBBBBBBBBBBBBBQ?field=username"
        )
        assert st_u2 == 404 and secret_pw not in json.dumps(body_u2)
        st_m, _, body_m = _http_request(
            port, "GET", "/secrets/CCCCCCCCCCCCCCCCCCCCCA?field=nonexistent"
        )
        assert st_m == 404 and secret_pw not in json.dumps(body_m)

    assert secret_pw not in caplog.text


def test_km25_ksm_backend_failure_returns_502_while_empty_is_404_and_optin_falls_back(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    import logging
    import os
    import types

    caplog.set_level(logging.WARNING, logger="keeper_manifest.integrations.eso_bridge")
    cred_canary = "ksm-502-credential-canary-777777"  # pragma: allowlist secret
    monkeypatch.setenv("PYTHONDONTWRITEBYTECODE", "1")
    monkeypatch.delenv("KSM_CONFIG_FILE", raising=False)
    monkeypatch.setenv("KEEPER_CREDENTIAL", cred_canary)
    monkeypatch.delenv("ESO_BRIDGE_ALLOW_COMMANDER_FALLBACK", raising=False)

    ksm_site = tmp_path / "ksm_site_502"
    ksm_pkg_dir = ksm_site / "keeper_secrets_manager_core"
    ksm_pkg_dir.mkdir(parents=True)
    ksm_502_mode_file = tmp_path / "ksm_502_mode.txt"
    ksm_502_mode_file.write_text("raise", encoding="utf-8")
    (ksm_pkg_dir / "__init__.py").write_text(
        "import pathlib\n"
        "from keeper_secrets_manager_core.storage import InMemoryKeyValueStorage\n"
        "class _Rec:\n"
        "    def __init__(self, raw_json):\n"
        "        self.raw_json = raw_json\n"
        "class SecretsManager:\n"
        "    def __init__(self, **kwargs):\n"
        "        assert kwargs.get('config') is not None\n"
        "        assert isinstance(kwargs.get('config'), InMemoryKeyValueStorage)\n"
        "        self.kwargs = kwargs\n"
        "    def get_secrets(self, uids):\n"
        f"        mode_p = pathlib.Path({str(ksm_502_mode_file)!r})\n"
        "        mode = mode_p.read_text(encoding='utf-8').strip() if mode_p.exists() else 'raise'\n"
        "        if mode == 'raise':\n"
        "            raise RuntimeError('upstream KSM API HTTP 500')\n"
        "        if mode == 'bad_json':\n"
        "            return [_Rec('{malformed-json')]\n"
        "        return []\n",
        encoding="utf-8",
    )
    (ksm_pkg_dir / "storage.py").write_text(
        "class InMemoryKeyValueStorage:\n"
        "    pass\n"
        "class FileKeyValueStorage:\n"
        "    def __init__(self, path=None):\n"
        "        raise AssertionError('SDK FileKeyValueStorage must not be used')\n",
        encoding="utf-8",
    )

    existing_pp = os.environ.get("PYTHONPATH", "")
    monkeypatch.setenv(
        "PYTHONPATH", f"{ksm_site}{os.pathsep}{existing_pp}" if existing_pp else str(ksm_site)
    )
    monkeypatch.syspath_prepend(str(ksm_site))
    for mod_name in list(sys.modules):
        if mod_name == "keeper_secrets_manager_core" or mod_name.startswith(
            "keeper_secrets_manager_core."
        ):
            monkeypatch.delitem(sys.modules, mod_name, raising=False)

    cmd_calls: list[str] = []
    real_user_run = eso_bridge.UserCommandExec.run

    def _fake_cmd_run(command: Any, **kwargs: Any) -> Any:
        if command.args[:4] == ("-S", "-P", "-B", "-c"):
            return real_user_run(command, **kwargs)
        uid = command.args[-1]
        cmd_calls.append(uid)
        out_fd = kwargs.get("stdout")
        err_fd = kwargs.get("stderr")
        if uid == "DDDDDDDDDDDDDDDDDDDDDQ":
            if isinstance(out_fd, int):
                os.write(
                    out_fd,
                    json.dumps(
                        {
                            "record_uid": uid,
                            "password": "cmd-fallback-value",  # pragma: allowlist secret
                        }
                    ).encode("utf-8"),
                )
            return MagicMock(returncode=0, stdout=b"", stderr=b"")
        if isinstance(err_fd, int):
            os.write(err_fd, b"not found")
        return MagicMock(returncode=1, stdout=b"", stderr=b"")

    monkeypatch.setattr(
        eso_bridge, "resolve_safe_keeper_executable", lambda *_a, **_kw: sys.executable
    )
    monkeypatch.setattr(eso_bridge.UserCommandExec, "run", _fake_cmd_run)

    with _start_live_bridge(monkeypatch) as (_host, port):
        # 1. Subprocess KSM exception without fallback opt-in -> 502 + no-store + 0 Commander calls.
        ksm_502_mode_file.write_text("raise", encoding="utf-8")
        st_err, hdrs_err, body_err = _http_request(port, "GET", "/secrets/uid-ksm-err")
        assert st_err == 502, f"expected 502 on KSM backend failure, got {st_err} ({body_err})"
        assert body_err == {"error": "upstream secret backend error"}
        assert "no-store" in hdrs_err.get("cache-control", "").lower()
        assert cmd_calls == []
        assert cred_canary not in json.dumps(body_err)

        # 2. Malformed KSM record JSON without fallback opt-in -> 502 + 0 Commander calls.
        ksm_502_mode_file.write_text("bad_json", encoding="utf-8")
        st_bad, hdrs_bad, body_bad = _http_request(port, "GET", "/secrets/uid-ksm-badjson")
        assert st_bad == 502
        assert body_bad == {"error": "upstream secret backend error"}
        assert "no-store" in hdrs_bad.get("cache-control", "").lower()
        assert cmd_calls == []

        # 3. Genuine empty KSM lookup (`[]`) -> 404 (never conflated with 502).
        ksm_502_mode_file.write_text("empty", encoding="utf-8")
        st_empty, hdrs_empty, body_empty = _http_request(port, "GET", "/secrets/uid-ksm-missing")
        assert st_empty == 404, f"expected 404 on empty KSM result, got {st_empty} ({body_empty})"
        assert "not found" in body_empty.get("error", "").lower()
        assert "no-store" in hdrs_empty.get("cache-control", "").lower()
        assert cmd_calls == []

        # 4. Explicit fallback opt-in (`ESO_BRIDGE_ALLOW_COMMANDER_FALLBACK=1`) recovers via Commander
        #    ONLY when KSM fails AND ESO_BRIDGE_CLIENT_SCOPES is configured
        #    (200 on Commander hit, 404 on Commander miss rather than stale 502).
        ksm_502_mode_file.write_text("raise", encoding="utf-8")
        monkeypatch.setenv("ESO_BRIDGE_ALLOW_COMMANDER_FALLBACK", "1")
        monkeypatch.setenv(
            "ESO_BRIDGE_CLIENT_SCOPES",
            json.dumps(
                {
                    _TEST_BRIDGE_TOKEN: {
                        "DDDDDDDDDDDDDDDDDDDDDQ": ["password"],
                        "FFFFFFFFFFFFFFFFFFFFFQ": ["password"],
                    }
                }
            ),
        )
        st_fb_ok, _, body_fb_ok = _http_request(port, "GET", "/secrets/DDDDDDDDDDDDDDDDDDDDDQ")
        assert st_fb_ok == 200
        assert body_fb_ok == {"value": "cmd-fallback-value"}
        st_fb_miss, _, _ = _http_request(port, "GET", "/secrets/FFFFFFFFFFFFFFFFFFFFFQ")
        assert st_fb_miss == 404
        assert cmd_calls == ["DDDDDDDDDDDDDDDDDDDDDQ", "FFFFFFFFFFFFFFFFFFFFFQ"]
        monkeypatch.delenv("ESO_BRIDGE_CLIENT_SCOPES", raising=False)

        # 5. In-process KSM failure (`__file__` absent) without fallback opt-in -> 502.
        monkeypatch.delenv("ESO_BRIDGE_ALLOW_COMMANDER_FALLBACK", raising=False)
        inproc_pkg = types.ModuleType("keeper_secrets_manager_core")
        inproc_storage = types.ModuleType("keeper_secrets_manager_core.storage")
        inproc_pkg.SecretsManager = MagicMock(side_effect=RuntimeError("inproc KSM boom"))
        inproc_storage.InMemoryKeyValueStorage = type("InMemoryKeyValueStorage", (), {})
        inproc_storage.FileKeyValueStorage = MagicMock()
        with patch.dict(
            sys.modules,
            {
                "keeper_secrets_manager_core": inproc_pkg,
                "keeper_secrets_manager_core.storage": inproc_storage,
            },
        ):
            st_inproc, _, body_inproc = _http_request(port, "GET", "/secrets/uid-inproc-err")
        assert st_inproc == 502
        assert body_inproc == {"error": "upstream secret backend error"}
        assert inproc_pkg.SecretsManager.call_count == 1
        assert isinstance(
            inproc_pkg.SecretsManager.call_args.kwargs.get("config"),
            inproc_storage.InMemoryKeyValueStorage,
        )

    assert cred_canary not in caplog.text


def test_km25_fetch_gate_prevents_barge_in_and_preserves_wakeup_on_waiter_timeout() -> None:
    import threading
    import time

    gate = eso_bridge._FetchGate(max_concurrent=1, queue_size=2)
    assert gate.try_acquire(deadline=time.monotonic() + 1.0) == "acquired"

    w1_result: list[str] = []
    w2_result: list[str] = []

    def _waiter_long() -> None:
        w1_result.append(gate.try_acquire(deadline=time.monotonic() + 1.5))

    def _waiter_short_timeout() -> None:
        w2_result.append(gate.try_acquire(deadline=time.monotonic() + 0.05))

    t_w2 = threading.Thread(target=_waiter_short_timeout, daemon=True)
    t_w1 = threading.Thread(target=_waiter_long, daemon=True)
    t_w2.start()
    t_w1.start()

    t_w2.join(timeout=1.0)
    assert w2_result == ["timeout"]

    # Wait until t_w1 is actively queued (`_waiting >= 1`), then release and immediately
    # attempt a fast-path acquire from a single-queue gate (`queue_size=1` check below).
    deadline_spin = time.monotonic() + 0.5
    while gate._waiting < 1 and time.monotonic() < deadline_spin:
        time.sleep(0.005)
    assert gate._waiting == 1

    gate.release()
    t_w1.join(timeout=1.0)
    assert w1_result == ["acquired"], "queued waiter lost wakeup after peer waiter timeout"
    gate.release()

    # Deterministic barge-in check: with queue_size=1 and 1 queued waiter, a newcomer arriving
    # immediately after release (before the woken waiter runs) must NOT steal the slot via fast-path.
    gate_strict = eso_bridge._FetchGate(max_concurrent=1, queue_size=1)
    assert gate_strict.try_acquire(deadline=time.monotonic() + 1.0) == "acquired"
    strict_waiter_res: list[str] = []

    def _strict_waiter() -> None:
        strict_waiter_res.append(gate_strict.try_acquire(deadline=time.monotonic() + 1.5))

    t_sw = threading.Thread(target=_strict_waiter, daemon=True)
    t_sw.start()
    deadline_sw = time.monotonic() + 0.5
    while gate_strict._waiting < 1 and time.monotonic() < deadline_sw:
        time.sleep(0.005)
    assert gate_strict._waiting == 1

    # Simulate _active dropping to 0 while _waiting == 1 before t_sw reacquires _cond:
    with gate_strict._cond:
        gate_strict._active = 0
        # While _waiting == 1, fast-path is closed and queue_size=1 is full -> newcomer gets "busy"!
        assert gate_strict.try_acquire(deadline=time.monotonic() + 0.2) == "busy"
        gate_strict._cond.notify_all()

    t_sw.join(timeout=1.0)
    assert strict_waiter_res == ["acquired"]
    gate_strict.release()


def test_km25_prefetch_401_and_403_do_not_read_backend_credential_env_vars(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    import logging
    import os
    from types import SimpleNamespace

    caplog.set_level(logging.WARNING, logger="keeper_manifest.integrations.eso_bridge")
    scoped_tok = "scoped-prefetch-bridge-token-0123456789ab"  # pragma: allowlist secret
    monkeypatch.setenv(
        "ESO_BRIDGE_CLIENT_SCOPES",
        json.dumps({scoped_tok: {"allowed-rec": ["username"]}}),
    )
    monkeypatch.setenv("KEEPER_CREDENTIAL", "backend-ksm-cred-canary-9999")
    monkeypatch.setenv("KEEPER_PASSWORD", "backend-cmd-pass-canary-9999")
    monkeypatch.setenv("KEEPER_TOTP_SECRET", "backend-totp-canary-9999")

    real_env = os.environ
    backend_secret_reads: list[str] = []

    class _EnvProxy:
        def get(self, key: str, default: Any = None) -> Any:
            if key in {"KEEPER_CREDENTIAL", "KEEPER_PASSWORD", "KEEPER_TOTP_SECRET"}:
                backend_secret_reads.append(key)
            return real_env.get(key, default)

        def __getitem__(self, key: str) -> str:
            if key in {"KEEPER_CREDENTIAL", "KEEPER_PASSWORD", "KEEPER_TOTP_SECRET"}:
                backend_secret_reads.append(key)
            return real_env[key]

        def __contains__(self, key: object) -> bool:
            return key in real_env

        def copy(self) -> dict[str, str]:
            return real_env.copy()

    with _start_live_bridge(monkeypatch, token=scoped_tok) as (_host, port):
        os_attrs = {name: getattr(os, name) for name in dir(os) if not name.startswith("__")}
        os_attrs["environ"] = _EnvProxy()
        fake_os = SimpleNamespace(**os_attrs)
        with pytest.MonkeyPatch.context() as env_mp:
            env_mp.setattr(eso_bridge, "os", fake_os)
            backend_secret_reads.clear()

            st_401, _, _ = _http_request(
                port,
                "GET",
                f"/secrets/{scoped_tok}%0d%0ainjected",
                token="invalid-token",
            )
            assert st_401 == 401

            st_403, _, _ = _http_request(
                port,
                "GET",
                "/secrets/forbidden-rec/password",
                token=scoped_tok,
            )
            assert st_403 == 403
            assert backend_secret_reads == [], (
                f"pre-fetch 401/403 must perform 0 backend credential env reads, saw {backend_secret_reads}"
            )

    assert scoped_tok not in caplog.text


@pytest.mark.parametrize("returned_uid", [None, "", "BBBBBBBBBBBBBBBBBBBBBQ", 42, True])
def test_commander_rejects_wrong_native_record_before_extracting_fields(
    returned_uid: object, caplog: pytest.LogCaptureFixture
) -> None:
    requested_uid = "AAAAAAAAAAAAAAAAAAAAAA"
    payload = {
        "record_uid": returned_uid,
        "password": "wrong-record-secret-canary",  # pragma: allowlist secret
    }
    with (
        patch.object(eso_bridge, "resolve_safe_keeper_executable", return_value=sys.executable),
        patch.object(
            eso_bridge.UserCommandExec,
            "run",
            side_effect=_mock_user_exec_run(0, stdout=json.dumps(payload)),
        ),
        patch.object(eso_bridge, "_extract_record_fields") as extract,
    ):
        assert eso_bridge._resolve_via_commander(requested_uid) is None
    extract.assert_not_called()
    assert "wrong-record-secret-canary" not in caplog.text


def test_commander_rejects_logical_title_without_subprocess() -> None:
    with patch.object(eso_bridge.UserCommandExec, "run") as run:
        assert eso_bridge._resolve_via_commander("database_password") is None
    run.assert_not_called()


def test_commander_accepts_exact_native_record_uid() -> None:
    uid = "AAAAAAAAAAAAAAAAAAAAAA"
    payload = {"record_uid": uid, "fields": [{"type": "password", "value": ["expected"]}]}
    with (
        patch.object(eso_bridge, "resolve_safe_keeper_executable", return_value=sys.executable),
        patch.object(
            eso_bridge.UserCommandExec,
            "run",
            side_effect=_mock_user_exec_run(0, stdout=json.dumps(payload)),
        ),
    ):
        assert eso_bridge._resolve_via_commander(uid) == {
            "password": "expected",  # pragma: allowlist secret
        }


@pytest.mark.parametrize("foreign", [True, False])
def test_commander_sdk_projection_cannot_forge_native_identity(
    monkeypatch: pytest.MonkeyPatch, foreign: bool
) -> None:
    """Run the actual SDK get/title fallback with attacker-controlled typed JSON."""
    from contextlib import redirect_stdout
    from io import StringIO

    from keepercommander import api, vault
    from keepercommander.commands.record import RecordGetUidCommand
    from keepercommander.params import KeeperParams

    requested = "AAAAAAAAAAAAAAAAAAAAAA"
    actual = "BBBBBBBBBBBBBBBBBBBBBQ" if foreign else requested
    params = KeeperParams()
    params.available_team_cache = []
    params.record_cache[actual] = {
        "record_uid": actual,
        "record_key_unencrypted": b"x" * 32,
        "version": 3,
        "revision": 1,
        "data_unencrypted": json.dumps(
            {
                "title": requested,
                "type": "login",
                "record_uid": requested,  # Editable typed data must not overwrite native identity.
                "fields": [{"type": "password", "value": ["sdk-secret-canary"]}],
                "custom": [{"type": "text", "label": "Env_Key", "value": ["prod"]}],
            }
        ).encode(),
    }
    monkeypatch.setattr(api, "get_record_shares", lambda *_a, **_kw: None)
    monkeypatch.setattr(api, "get_share_admins_for_record", lambda *_a, **_kw: None)
    monkeypatch.setattr(api, "resolve_record_view_path", lambda *_a, **_kw: True)
    monkeypatch.setattr(RecordGetUidCommand, "_resolve_path_target", staticmethod(lambda *_a: None))
    # Native cache loading and SDK JSON rendering remain real; there is no network.
    assert vault.KeeperRecord.load(params, actual).record_uid == actual

    def run_sdk(command: Any, **kwargs: Any) -> MagicMock:
        parsed = vars(RecordGetUidCommand().get_parser().parse_args(list(command.args[1:])))
        output = StringIO()
        with redirect_stdout(output):
            RecordGetUidCommand().execute(params, **parsed)
        out_fd = kwargs.get("stdout")
        if isinstance(out_fd, int):
            os.write(out_fd, output.getvalue().encode("utf-8"))
        return MagicMock(returncode=0, stdout=b"", stderr=b"")

    monkeypatch.setattr(
        eso_bridge, "resolve_safe_keeper_executable", lambda *_a, **_kw: sys.executable
    )
    monkeypatch.setattr(eso_bridge.UserCommandExec, "run", run_sdk)
    result = eso_bridge._resolve_via_commander(requested)
    if foreign:
        assert result is None
    else:
        assert result is not None
        assert result["password"] == "sdk-secret-canary"  # pragma: allowlist secret
        assert result["text:env_key"] == "prod"


@pytest.mark.parametrize("returned_uid", [None, "BBBBBBBBBBBBBBBBBBBBBQ", "AAAAAAAAAAAAAAAAAAAAAA"])
def test_commander_native_identity_checked_on_owned_subprocess(
    tmp_path, monkeypatch: pytest.MonkeyPatch, returned_uid: str | None
) -> None:
    import stat

    uid = "AAAAAAAAAAAAAAAAAAAAAA"
    argv_file = tmp_path / "argv.json"
    payload = {
        "record_uid": returned_uid,
        "password": "subprocess-canary",  # pragma: allowlist secret
    }
    if os.name == "nt":
        keeper_helper = tmp_path / "keeper_stub.py"
        keeper_helper.write_text(
            "import json, pathlib, sys\n"
            f"pathlib.Path({str(argv_file)!r}).write_text(json.dumps(sys.argv[1:]), encoding='utf-8')\n"
            f"print({json.dumps(payload)!r})\n",
            encoding="utf-8",
        )
        keeper = tmp_path / "keeper.cmd"
        keeper.write_text(
            f'@echo off\n"{sys.executable}" "{keeper_helper}" %*\n',
            encoding="utf-8",
            newline="\r\n",
        )
    else:
        keeper = tmp_path / "keeper"
        keeper.write_text(
            "#!/usr/bin/env python3\n"
            "import json, pathlib, sys\n"
            f"pathlib.Path({str(argv_file)!r}).write_text(json.dumps(sys.argv[1:]))\n"
            f"print({json.dumps(payload)!r})\n",
            encoding="utf-8",
        )
        keeper.chmod(keeper.stat().st_mode | stat.S_IXUSR)
    monkeypatch.setattr(
        eso_bridge, "resolve_safe_keeper_executable", lambda *_a, **_kw: str(keeper)
    )
    result = eso_bridge._resolve_via_commander(uid)
    expected = {"password": "subprocess-canary"}  # pragma: allowlist secret
    assert result == (expected if returned_uid == uid else None)
    assert json.loads(argv_file.read_text()) == ["get", "--format", "json", "--legacy", "--", uid]


def test_commander_subprocess_env_preserves_keeper_ssl_cert_file(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from keeper_manifest.integrations import langchain

    monkeypatch.setenv("KEEPER_SSL_CERT_FILE", "/etc/ssl/certs/custom-ca.pem")
    assert eso_bridge._commander_subprocess_env()["KEEPER_SSL_CERT_FILE"] == (
        "/etc/ssl/certs/custom-ca.pem"
    )
    assert langchain._sanitized_env()["KEEPER_SSL_CERT_FILE"] == "/etc/ssl/certs/custom-ca.pem"


# ── B7 ESO negative contract & hardening tests ─────────────────────────────


def test_b7_sanitize_log_and_404_scrub_primary_and_scoped_tokens(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Primary and scoped tokens from both scope env vars are redacted in logs and 401/403/404."""
    import logging

    caplog.set_level(logging.DEBUG, logger="keeper_manifest.integrations.eso_bridge")
    primary_tok = "b7-primary-bridge-token-0123456789abcdef"  # pragma: allowlist secret
    scoped_tok_a = "b7-scoped-alpha-token-0123456789abcdef01"  # pragma: allowlist secret
    scoped_tok_b = "b7-scoped-beta-token-fedcba9876543210987"  # pragma: allowlist secret

    monkeypatch.setenv("ESO_BRIDGE_TOKEN", primary_tok)
    monkeypatch.setenv(
        "ESO_BRIDGE_CLIENT_SCOPES",
        json.dumps(
            {
                scoped_tok_a: {
                    scoped_tok_a: ["password"],
                    "rec-alpha": ["login", scoped_tok_b],
                }
            }
        ),
    )
    monkeypatch.setenv(
        "KEEPER_ESO_CLIENT_SCOPES",
        json.dumps({scoped_tok_b: {"rec-beta": ["login"]}}),
    )

    cleaned = eso_bridge._sanitize_log(
        f"ref={scoped_tok_a} alt={scoped_tok_b} prim={primary_tok}",
        extra_secrets=(primary_tok,),
    )
    assert scoped_tok_a not in cleaned
    assert scoped_tok_b not in cleaned
    assert primary_tok not in cleaned
    assert "***REDACTED***" in cleaned

    monkeypatch.setattr(
        eso_bridge,
        "_resolve_uid_ref",
        lambda uid: {"login": "alice"} if uid == "rec-alpha" else None,
    )
    with _start_live_bridge(monkeypatch, token=primary_tok) as (_host, port):
        # Positive control: authorized scoped read succeeds.
        st_ok, hdrs_ok, body_ok = _http_request(
            port, "GET", "/secrets/rec-alpha/login", token=scoped_tok_a
        )
        assert st_ok == 200
        assert body_ok == {"value": "alice"}
        assert "no-store" in hdrs_ok.get("cache-control", "").lower()

        # Negative controls: 404 uid_ref miss and 404 field miss must not echo scoped tokens.
        st_uid, hdrs_uid, body_uid = _http_request(
            port, "GET", f"/secrets/{scoped_tok_a}", token=scoped_tok_a
        )
        assert st_uid == 404
        assert "no-store" in hdrs_uid.get("cache-control", "").lower()
        assert scoped_tok_a not in json.dumps(body_uid)
        assert "***REDACTED***" in body_uid["error"]

        st_fld, hdrs_fld, body_fld = _http_request(
            port, "GET", f"/secrets/rec-alpha/{scoped_tok_b}", token=scoped_tok_a
        )
        assert st_fld == 404
        assert "no-store" in hdrs_fld.get("cache-control", "").lower()
        assert scoped_tok_b not in json.dumps(body_fld)
        assert "***REDACTED***" in body_fld["error"]

        # Pre-fetch 401/403 logs must not echo another scoped token either.
        st_401, _, _ = _http_request(
            port, "GET", f"/secrets/{scoped_tok_b}", token="wrong-bearer-token"
        )
        assert st_401 == 401
        st_403, _, _ = _http_request(port, "GET", f"/secrets/{scoped_tok_b}", token=scoped_tok_a)
        assert st_403 == 403

    # Primary token non-echo check when client scopes are unset.
    monkeypatch.delenv("ESO_BRIDGE_CLIENT_SCOPES", raising=False)
    monkeypatch.delenv("KEEPER_ESO_CLIENT_SCOPES", raising=False)
    with _start_live_bridge(monkeypatch, token=primary_tok) as (_host, port):
        st_p, hdrs_p, body_p = _http_request(
            port, "GET", f"/secrets/{primary_tok}", token=primary_tok
        )
        assert st_p == 404
        assert "no-store" in hdrs_p.get("cache-control", "").lower()
        assert primary_tok not in json.dumps(body_p)
        assert "***REDACTED***" in body_p["error"]

    assert scoped_tok_a not in caplog.text
    assert scoped_tok_b not in caplog.text
    assert primary_tok not in caplog.text


def test_b7_missing_default_password_returns_404_while_explicit_empty_returns_200(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Absent default 'password' fails closed with 404; explicit empty string stays 200."""
    monkeypatch.delenv("ESO_BRIDGE_CLIENT_SCOPES", raising=False)
    monkeypatch.delenv("KEEPER_ESO_CLIENT_SCOPES", raising=False)
    monkeypatch.setattr(
        eso_bridge,
        "_resolve_uid_ref",
        lambda uid: (
            {"username": "alice"}
            if uid == "rec-no-pw"
            else {"password": ""}
            if uid == "rec-empty-pw"
            else None
        ),
    )
    with _start_live_bridge(monkeypatch) as (_host, port):
        st_miss, hdrs_miss, body_miss = _http_request(port, "GET", "/secrets/rec-no-pw")
        assert st_miss == 404
        assert "no-store" in hdrs_miss.get("cache-control", "").lower()
        assert "application/json" in hdrs_miss.get("content-type", "").lower()
        assert "password" in body_miss["error"].lower()
        assert "not found" in body_miss["error"].lower()
        assert "value" not in body_miss

        st_empty, hdrs_empty, body_empty = _http_request(port, "GET", "/secrets/rec-empty-pw")
        assert st_empty == 200
        assert "no-store" in hdrs_empty.get("cache-control", "").lower()
        assert body_empty == {"value": ""}


@pytest.mark.parametrize(
    "bad_path",
    [
        "/secrets/foo%252fbar",
        "/secrets/..%252fsecret",
        "/secrets/rec-ok/..%252fpasswd",
        "/secrets/rec-ok/..%25252fpasswd",
        "/secrets/rec-ok?field=..%252fpasswd",
        "/secrets/rec-ok?field=login&field=password",
        "/secrets/rec-ok?field=login&field=login",
        "/secrets/rec-ok/username?field=password",
        "/secrets/rec-ok?field=password&extra=1",
    ],
)
def test_b7_double_encoded_and_duplicate_or_conflicting_field_rejected_400(
    monkeypatch: pytest.MonkeyPatch,
    bad_path: str,
) -> None:
    """Double-encoded segments and duplicate/conflicting ?field= params fail with 400 before fetch."""
    monkeypatch.delenv("ESO_BRIDGE_CLIENT_SCOPES", raising=False)
    monkeypatch.delenv("KEEPER_ESO_CLIENT_SCOPES", raising=False)
    called: list[str] = []
    monkeypatch.setattr(
        eso_bridge,
        "_resolve_uid_ref",
        lambda uid: (
            called.append(uid),
            {"password": "pw", "username": "alice"},  # pragma: allowlist secret
        )[  # pragma: allowlist secret
            1
        ],  # pragma: allowlist secret
    )
    with _start_live_bridge(monkeypatch) as (_host, port):
        st, hdrs, body = _http_request(port, "GET", bad_path)
        assert st == 400, f"expected 400 for {bad_path!r}, got {st} ({body})"
        assert "no-store" in hdrs.get("cache-control", "").lower()
        assert "application/json" in hdrs.get("content-type", "").lower()
        assert "error" in body
        assert called == []
        # Positive control: valid field lookup still resolves normally.
        st_ok, _, body_ok = _http_request(port, "GET", "/secrets/rec-ok/username")
        assert st_ok == 200
        assert body_ok == {"value": "alice"}
    assert called == ["rec-ok"]


@pytest.mark.parametrize("env_name", ["ESO_BRIDGE_CLIENT_SCOPES", "KEEPER_ESO_CLIENT_SCOPES"])
def test_b7_malformed_client_scopes_fails_closed_500_without_secret_leak(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    env_name: str,
) -> None:
    """Malformed scope env vars fail closed with 500 JSON, no-store, and zero secret leak."""
    import logging

    caplog.set_level(logging.DEBUG, logger="keeper_manifest.integrations.eso_bridge")
    canary_tok = "b7-malformed-scope-canary-secret-9999"  # pragma: allowlist secret
    monkeypatch.delenv("ESO_BRIDGE_CLIENT_SCOPES", raising=False)
    monkeypatch.delenv("KEEPER_ESO_CLIENT_SCOPES", raising=False)
    called: list[str] = []
    monkeypatch.setattr(
        eso_bridge,
        "_resolve_uid_ref",
        lambda uid: (called.append(uid), {"password": "pw"})[1],  # pragma: allowlist secret
    )

    with _start_live_bridge(monkeypatch) as (_host, port):
        for raw_scopes in (
            f"{{bad-json-{canary_tok}",
            json.dumps([canary_tok]),
            json.dumps({canary_tok: "not-a-map"}),
            json.dumps({"short": {"rec-1": ["password"]}}),
            json.dumps({canary_tok: {"..%252fbad": ["password"]}}),
        ):
            monkeypatch.setenv(env_name, raw_scopes)
            st, hdrs, body = _http_request(port, "GET", "/secrets/rec-1")
            assert st == 500, f"expected 500 for {raw_scopes!r}, got {st}"
            assert "no-store" in hdrs.get("cache-control", "").lower()
            assert body == {"error": "invalid bridge client scope configuration"}
            assert canary_tok not in json.dumps(body)
            assert canary_tok not in eso_bridge._sanitize_log("benign message")

    assert called == []
    assert canary_tok not in caplog.text


def test_b7_trace_connect_unknown_method_and_malformed_http_emit_generic_json_no_store(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """TRACE, CONNECT, unknown verbs, and malformed HTTP lines never emit stdlib HTML or echoes."""
    import logging
    import socket

    caplog.set_level(logging.DEBUG, logger="keeper_manifest.integrations.eso_bridge")
    canary = "b7-raw-http-line-token-canary-987654321"  # pragma: allowlist secret
    monkeypatch.delenv("ESO_BRIDGE_CLIENT_SCOPES", raising=False)
    monkeypatch.delenv("KEEPER_ESO_CLIENT_SCOPES", raising=False)
    monkeypatch.setattr(
        eso_bridge,
        "_resolve_uid_ref",
        lambda uid: {"password": "pw-ok"} if uid == "rec-ok" else None,  # pragma: allowlist secret
    )

    def _raw_send(port: int, payload: bytes) -> tuple[str, dict[str, str], str]:
        with socket.create_connection(("127.0.0.1", port), timeout=2.0) as sock:
            sock.sendall(payload)
            chunks: list[bytes] = []
            while True:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                chunks.append(chunk)
        raw = b"".join(chunks).decode("latin-1")
        head, sep, body = raw.partition("\r\n\r\n")
        assert sep == "\r\n\r\n", f"expected HTTP headers for {payload!r}, got {raw!r}"
        lines = head.split("\r\n")
        hdrs: dict[str, str] = {}
        for line in lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                hdrs[k.strip().lower()] = v.strip()
        return lines[0], hdrs, body

    with _start_live_bridge(monkeypatch, token=canary) as (_host, port):
        # 1. TRACE and CONNECT -> 405 generic JSON + no-store.
        for method, target in (("TRACE", f"/secrets/{canary}"), ("CONNECT", "127.0.0.1:443")):
            status_line, hdrs, body = _raw_send(
                port,
                f"{method} {target} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".encode("latin-1"),
            )
            assert status_line.startswith(("HTTP/1.0 405", "HTTP/1.1 405")), status_line
            assert "application/json" in hdrs.get("content-type", "").lower()
            assert "no-store" in hdrs.get("cache-control", "").lower()
            assert "<html" not in body.lower()
            assert canary not in body
            assert json.loads(body) == {"error": "method not allowed"}

        # 2. Unknown HTTP method -> 501 generic JSON + no-store (no echoed method name).
        status_line, hdrs, body = _raw_send(
            port,
            f"PROPFIND /secrets/{canary} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".encode("latin-1"),
        )
        assert status_line.startswith(("HTTP/1.0 501", "HTTP/1.1 501")), status_line
        assert "application/json" in hdrs.get("content-type", "").lower()
        assert "no-store" in hdrs.get("cache-control", "").lower()
        assert "PROPFIND" not in body
        assert "<html" not in body.lower()
        assert canary not in body
        assert "error" in json.loads(body)

        # 3. Malformed HTTP request line & bad HTTP version -> JSON + no-store, no echo/HTML.
        for wire_payload, expected_code in (
            (f"BAD-{canary}\r\n\r\n".encode("latin-1"), "400"),
            (f"GET /secrets/{canary} NOTHTTP/1.1\r\n\r\n".encode("latin-1"), "400"),
            (f"GET /secrets/{canary} HTTP/9.9\r\n\r\n".encode("latin-1"), "505"),
        ):
            status_line, hdrs, body = _raw_send(port, wire_payload)
            assert status_line.startswith(
                (f"HTTP/1.0 {expected_code}", f"HTTP/1.1 {expected_code}")
            ), status_line
            assert "application/json" in hdrs.get("content-type", "").lower()
            assert "no-store" in hdrs.get("cache-control", "").lower()
            assert "error" in json.loads(body)
            assert canary not in body
            assert "<html" not in body.lower()

        # 4. Positive control: valid authorized GET still succeeds.
        st_pos, hdrs_pos, body_pos = _http_request(port, "GET", "/secrets/rec-ok", token=canary)
        assert st_pos == 200
        assert "no-store" in hdrs_pos.get("cache-control", "").lower()
        assert body_pos == {"value": "pw-ok"}

    assert canary not in caplog.text


def test_sanitize_log_redacts_raw_exception_text(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Exception objects emit class name and numeric status/errno only, never raw message text."""
    import logging
    import sys
    import types

    secret_msg = "opaque-value-ABC123xyz"  # pragma: allowlist secret
    for fn in (eso_bridge._sanitize_log, eso_bridge._sanitize_prefetch_log):
        cleaned = fn(Exception(secret_msg))
        assert secret_msg not in cleaned
        assert "Exception" in cleaned

    os_err = PermissionError(13, secret_msg)
    cleaned_os = eso_bridge._sanitize_log(os_err)
    assert secret_msg not in cleaned_os
    assert "PermissionError" in cleaned_os
    assert "errno=13" in cleaned_os

    class _StatusErr(RuntimeError):
        def __init__(self, msg: str, *, returncode: object, status_code: object) -> None:
            super().__init__(msg)
            self.returncode = returncode
            self.status_code = status_code
            self.errno = True  # bool must not be logged as int

    cleaned_status = eso_bridge._sanitize_log(_StatusErr(secret_msg, returncode=2, status_code=503))
    assert secret_msg not in cleaned_status
    assert "_StatusErr" in cleaned_status
    assert "returncode=2" in cleaned_status
    assert "status_code=503" in cleaned_status
    assert "errno=" not in cleaned_status

    cleaned_non_int = eso_bridge._sanitize_log(
        _StatusErr(secret_msg, returncode="bad-rc", status_code=secret_msg)
    )
    assert secret_msg not in cleaned_non_int
    assert "bad-rc" not in cleaned_non_int
    assert "returncode=" not in cleaned_non_int
    assert "status_code=" not in cleaned_non_int

    fake_in_memory = type("InMemoryKeyValueStorage", (), {})
    captured_configs: list[object] = []

    class _ExplodingSM:
        def __init__(self, **kwargs: object) -> None:
            captured_configs.append(kwargs.get("config"))

        def get_secrets(self, _uids: list[str]) -> list[object]:
            raise RuntimeError(secret_msg)

    fake_core = types.ModuleType("keeper_secrets_manager_core")
    fake_core.SecretsManager = _ExplodingSM  # type: ignore[attr-defined]
    fake_storage = types.ModuleType("keeper_secrets_manager_core.storage")
    fake_storage.InMemoryKeyValueStorage = fake_in_memory  # type: ignore[attr-defined]
    fake_storage.FileKeyValueStorage = lambda p: p  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "keeper_secrets_manager_core", fake_core)
    monkeypatch.setitem(sys.modules, "keeper_secrets_manager_core.storage", fake_storage)

    caplog.set_level(logging.WARNING, logger="keeper_manifest.integrations.eso_bridge")
    assert eso_bridge._resolve_via_ksm_inproc("rec-1", config_file="", credential="tok") is None
    assert len(captured_configs) == 1
    assert captured_configs[0] is not None
    assert isinstance(captured_configs[0], fake_in_memory)
    assert secret_msg not in caplog.text
    assert "RuntimeError" in caplog.text


def test_user_command_exec_windows_job_object_and_taskkill_fallback(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Windows UserCommandExec.run uses Job Objects and taskkill /T /F fallback on timeout."""
    import subprocess

    from keeper_manifest.core.boundaries import exec as km_exec

    events: list[tuple[str, object]] = []

    class _FakeJob:
        def __init__(self) -> None:
            events.append(("job_init", None))

        def assign_process(self, pid: int) -> None:
            events.append(("assign", pid))

        def resume_process_threads(self, pid: int) -> int:
            events.append(("resume", pid))
            return 1

        def terminate(self, exit_code: int = 1) -> bool:
            events.append(("terminate", exit_code))
            return True

        def close(self) -> None:
            events.append(("close", None))

    class _FakeProc:
        def __init__(self, *_a: object, **_kw: object) -> None:
            self.pid = 4242
            self._alive = True
            events.append(("popen", _kw.get("creationflags")))

        def poll(self) -> int | None:
            return None if self._alive else 1

        def wait(self, timeout: float | None = None) -> int:
            events.append(("wait", timeout))
            if self._alive:
                raise subprocess.TimeoutExpired(cmd=["cmd"], timeout=timeout or 1.0)
            return 1

        def kill(self) -> None:
            self._alive = False
            events.append(("kill", self.pid))

    def _fake_terminate_job(_job: object, proc: _FakeProc) -> None:
        events.append(("terminate_job", proc.pid))
        proc._alive = False

    monkeypatch.setattr(km_exec, "_WindowsJobObject", _FakeJob)
    monkeypatch.setattr(km_exec.subprocess, "Popen", _FakeProc)
    monkeypatch.setattr(km_exec, "_terminate_windows_job_and_reap", _fake_terminate_job)
    monkeypatch.setattr(km_exec, "_win32_process_is_alive", lambda _pid: False)

    with pytest.raises(subprocess.TimeoutExpired):
        km_exec._run_with_windows_job_object(
            [sys.executable, "-c", "pass"],
            cwd=str(tmp_path),
            env={},
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=0.5,
        )

    assert ("job_init", None) in events
    assert ("assign", 4242) in events
    assert ("resume", 4242) in events
    assert ("terminate_job", 4242) in events
    assert ("close", None) in events

    # If Job Object init fails (e.g. nested job restriction), taskkill /PID <pid> /T /F runs.
    taskkill_calls: list[list[str]] = []

    def _fail_job() -> _FakeJob:
        raise OSError("nested job denied")

    def _fake_taskkill(cmd: list[str], **_kw: object) -> subprocess.CompletedProcess[bytes]:
        taskkill_calls.append(list(cmd))
        return subprocess.CompletedProcess(cmd, 0)

    monkeypatch.setattr(km_exec, "_WindowsJobObject", _fail_job)
    monkeypatch.setattr(
        km_exec, "_resolve_windows_taskkill", lambda: r"C:\Windows\System32\taskkill.exe"
    )
    monkeypatch.setattr(km_exec, "_STDLIB_SUBPROCESS_RUN", _fake_taskkill)

    with pytest.raises(subprocess.TimeoutExpired):
        km_exec._run_with_windows_job_object(
            [sys.executable, "-c", "pass"],
            cwd=str(tmp_path),
            env={},
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=0.25,
        )

    assert taskkill_calls == [[r"C:\Windows\System32\taskkill.exe", "/PID", "4242", "/T", "/F"]]


def test_resolve_windows_taskkill_ignores_systemroot_and_checks_trust(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """_resolve_windows_taskkill must never fall back to ambient SYSTEMROOT and must check trust."""
    from keeper_manifest.core.boundaries import exec as km_exec

    spoof_root = tmp_path / "spoof_sysroot"
    (spoof_root / "System32").mkdir(parents=True)
    (spoof_root / "System32" / "taskkill.exe").write_text("fake", encoding="utf-8")
    monkeypatch.setenv("SYSTEMROOT", str(spoof_root))

    monkeypatch.setattr(km_exec, "trusted_system_path_dirs", lambda: ())
    assert km_exec._resolve_windows_taskkill() is None

    trusted_dir = tmp_path / "trusted_sys32"
    trusted_dir.mkdir()
    taskkill = trusted_dir / "taskkill.exe"
    taskkill.write_text("real", encoding="utf-8")
    monkeypatch.setattr(km_exec, "trusted_system_path_dirs", lambda: (str(trusted_dir),))
    monkeypatch.setattr(km_exec, "is_symlink_or_junction", lambda _p: False)
    seen: list[tuple[str, str, bool]] = []

    def _fake_trust(
        name: str, resolved: str, *, treat_drive_root_as_ancestor: bool = False
    ) -> None:
        seen.append((name, resolved, treat_drive_root_as_ancestor))

    monkeypatch.setattr(km_exec, "_check_windows_executable_trust", _fake_trust)
    assert km_exec._resolve_windows_taskkill() == str(taskkill)
    assert seen == [("taskkill.exe", str(taskkill), True)]
