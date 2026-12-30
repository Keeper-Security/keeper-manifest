from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

import pytest

from keeper_manifest.auth.helper import EnvLoginHelper, _AutoLoginUi
from keeper_manifest.core.errors import CapabilityError


@pytest.mark.parametrize(
    "cached_auth",
    [
        {"session_token": "synthetic-session"},
        # pragma: allowlist nextline secret - Synthetic account credentials in authentication fixture.
        {"device_token": "synthetic-device", "private_key": "synthetic-key"},
    ],
)
def test_explicit_login_account_cannot_be_replaced_by_cached_user(
    monkeypatch: pytest.MonkeyPatch, cached_auth: dict[str, str]
) -> None:
    from keeper_manifest.auth import helper

    monkeypatch.setenv("KEEPER_EMAIL", "requested@example.test")
    monkeypatch.setattr(
        helper,
        "discover_commander_config",
        lambda: ("/synthetic/config.json", {"user": "cached@example.test", **cached_auth}),
    )
    with pytest.raises(CapabilityError, match="requested@example.test"):
        EnvLoginHelper().load_keeper_creds()


def test_matching_explicit_account_keeps_warm_config(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from keeper_manifest.auth import helper

    monkeypatch.setenv("KEEPER_EMAIL", "OPERATOR@example.test")
    monkeypatch.setattr(
        helper,
        "discover_commander_config",
        lambda: (
            "/synthetic/config.json",
            {"user": "operator@example.test", "session_token": "synthetic-session"},
        ),
    )
    assert EnvLoginHelper().load_keeper_creds()["email"] == "operator@example.test"


def test_env_login_helper_reads_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    config_path = tmp_path / "keeper.json"
    monkeypatch.setenv("KEEPER_EMAIL", "operator@example.com")
    monkeypatch.setenv("KEEPER_PASSWORD", "secret")
    monkeypatch.setenv("KEEPER_TOTP_SECRET", "JBSWY3DPEHPK3PXP")
    monkeypatch.setenv("KEEPER_SERVER", "keepersecurity.eu")
    monkeypatch.setenv("KEEPER_CONFIG", str(config_path))

    creds = EnvLoginHelper().load_keeper_creds()

    assert creds == {
        "email": "operator@example.com",
        "password": "secret",
        "totp_secret": "JBSWY3DPEHPK3PXP",
        "server": "keepersecurity.eu",
        "config_path": str(config_path),
    }


def test_env_login_helper_loads_config_and_builds_login_ui(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    from keepercommander.auth.login_steps import LoginUi
    from keepercommander.config_storage import loader

    config_path = tmp_path / "keeper.json"
    config_path.write_text(json.dumps({"server": "keepersecurity.eu"}), encoding="utf-8")
    loaded_config_paths: list[str] = []

    def fake_load_config_properties(params: Any) -> None:
        loaded_config_paths.append(params.config_filename)
        params.user = "stale-config-user@example.com"
        params.password = "stale-config-password"
        params.server = "keepersecurity.eu"

    def fake_login(params: Any, *, login_ui: Any) -> None:
        assert params.user == "operator@example.com"
        assert params.password == "secret"
        assert params.server == "keepersecurity.eu"
        assert isinstance(login_ui, LoginUi)
        params.session_token = "SESSION"

    monkeypatch.setattr(loader, "load_config_properties", fake_load_config_properties)
    monkeypatch.setattr("keepercommander.api.login", fake_login)
    monkeypatch.setattr(EnvLoginHelper, "_sleep_past_totp_edge", lambda *_args: None)

    params = EnvLoginHelper().keeper_login(
        "operator@example.com",
        "secret",
        "JBSWY3DPEHPK3PXP",
        config_path=str(config_path),
    )

    assert params.session_token == "SESSION"
    assert loaded_config_paths == [str(config_path)]


def test_env_login_helper_server_kwarg_overrides_config(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    from keepercommander.config_storage import loader

    config_path = tmp_path / "keeper.json"
    config_path.write_text(json.dumps({"server": "keepersecurity.eu"}), encoding="utf-8")

    def fake_load_config_properties(params: Any) -> None:
        params.server = "keepersecurity.eu"

    def fake_login(params: Any, *, login_ui: Any) -> None:
        assert params.user == "operator@example.com"
        assert params.password == "secret"
        assert params.server == "keepersecurity.com"
        params.session_token = "SESSION"

    monkeypatch.setattr(loader, "load_config_properties", fake_load_config_properties)
    monkeypatch.setattr("keepercommander.api.login", fake_login)
    monkeypatch.setattr(EnvLoginHelper, "_sleep_past_totp_edge", lambda *_args: None)

    params = EnvLoginHelper().keeper_login(
        "operator@example.com",
        "secret",
        "JBSWY3DPEHPK3PXP",
        config_path=str(config_path),
        server="keepersecurity.com",
    )

    assert params.session_token == "SESSION"


def test_env_login_helper_invalid_config_raises(tmp_path: Path) -> None:
    config_path = tmp_path / "keeper.json"
    config_path.write_text("{not-json", encoding="utf-8")

    with pytest.raises(CapabilityError) as exc_info:
        EnvLoginHelper().keeper_login(
            "operator@example.com",
            "secret",
            "JBSWY3DPEHPK3PXP",
            config_path=str(config_path),
        )

    assert "cannot parse KEEPER_CONFIG" in exc_info.value.reason


def test_auto_login_ui_answers_commander_steps(monkeypatch: pytest.MonkeyPatch) -> None:
    from keepercommander.auth.login_steps import (
        DeviceApprovalChannel,
        LoginUi,
        TwoFactorDuration,
    )

    monkeypatch.setattr("keeper_manifest.auth.helper.time.time", lambda: 1)
    monkeypatch.setattr("keeper_manifest.auth.helper.time.sleep", lambda _s: None)
    ui = _AutoLoginUi(
        password="secret",
        totp_secret="JBSWY3DPEHPK3PXP",
        login_ui_base=LoginUi,
        device_approval_channel=DeviceApprovalChannel.TwoFactor,
        two_factor_duration=TwoFactorDuration.Forever,
    )
    assert isinstance(ui, LoginUi)

    password_step = _PasswordStep()
    ui.on_password(password_step)
    assert password_step.verified_password == "secret"

    two_factor_step = _TwoFactorStep()
    ui.on_two_factor(two_factor_step)
    assert two_factor_step.duration == TwoFactorDuration.Forever
    assert two_factor_step.sent_codes[0][0] == "totp-channel"
    assert len(two_factor_step.sent_codes[0][1]) == 6

    device_step = _DeviceApprovalStep()
    ui.on_device_approval(device_step)
    assert device_step.sent_codes[0][0] == DeviceApprovalChannel.TwoFactor
    assert len(device_step.sent_codes[0][1]) == 6

    sso_step = _SsoStep()
    ui.on_sso_redirect(sso_step)
    ui.on_sso_data_key(sso_step)
    assert sso_step.used_password is True
    assert sso_step.cancelled is True


class _PasswordStep:
    def __init__(self) -> None:
        self.verified_password: str | None = None

    def verify_password(self, password: str) -> None:
        self.verified_password = password


class _TwoFactorChannel:
    channel_uid = "totp-channel"


class _TwoFactorStep:
    def __init__(self) -> None:
        self.duration: Any = None
        self.sent_codes: list[tuple[Any, str]] = []

    def get_channels(self) -> list[_TwoFactorChannel]:
        return [_TwoFactorChannel()]

    def send_code(self, channel_uid: Any, code: str) -> None:
        self.sent_codes.append((channel_uid, code))


class _DeviceApprovalStep:
    def __init__(self) -> None:
        self.sent_codes: list[tuple[Any, str]] = []

    def send_code(self, channel: Any, code: str) -> None:
        self.sent_codes.append((channel, code))


class _SsoStep:
    def __init__(self) -> None:
        self.used_password = False
        self.cancelled = False

    def login_with_password(self) -> None:
        self.used_password = True

    def cancel(self) -> None:
        self.cancelled = True


def test_sleep_past_totp_edge_noop_when_not_at_edge(monkeypatch) -> None:
    """_sleep_past_totp_edge does not sleep when window has plenty of time left."""
    from unittest.mock import MagicMock

    from keeper_manifest.auth.helper import _sleep_past_totp_edge

    # Simulate being 5 seconds into the window (25 seconds remain, safety=5)
    monkeypatch.setattr("keeper_manifest.auth.helper.time.time", lambda: 5.0)

    slept: list[float] = []
    monkeypatch.setattr("keeper_manifest.auth.helper.time.sleep", lambda s: slept.append(s))

    mock_pyotp = MagicMock()
    mock_pyotp.TOTP.return_value.now.return_value = "123456"

    _sleep_past_totp_edge("JBSWY3DPEHPK3PXP", mock_pyotp, safety_margin_seconds=5)

    assert slept == []  # no sleep needed
    mock_pyotp.TOTP.return_value.now.assert_called_once()


def test_sleep_past_totp_edge_sleeps_at_edge(monkeypatch) -> None:
    """_sleep_past_totp_edge sleeps when window remainder <= safety margin."""
    from unittest.mock import MagicMock

    from keeper_manifest.auth.helper import _sleep_past_totp_edge

    # 28 seconds into window → 2 remaining, safety=5 → must sleep
    monkeypatch.setattr("keeper_manifest.auth.helper.time.time", lambda: 28.0)

    slept: list[float] = []
    monkeypatch.setattr("keeper_manifest.auth.helper.time.sleep", lambda s: slept.append(s))

    mock_pyotp = MagicMock()
    mock_pyotp.TOTP.return_value.now.return_value = "654321"

    _sleep_past_totp_edge("JBSWY3DPEHPK3PXP", mock_pyotp, safety_margin_seconds=5)

    assert len(slept) == 1  # slept once
    assert slept[0] > 0


# ── auth_helper additional coverage ───────────────────────────────────────


@pytest.mark.skipif(
    os.name == "nt",
    reason="POSIX-only: load_helper_from_path requires POSIX os.getuid and O_NOFOLLOW",
)
def test_load_helper_from_path_raises_on_missing_file(tmp_path) -> None:
    """load_helper_from_path raises CapabilityError when file doesn't exist."""
    from keeper_manifest.auth.helper import load_helper_from_path
    from keeper_manifest.core.errors import CapabilityError

    with pytest.raises(CapabilityError, match="not found"):
        load_helper_from_path(tmp_path / "nonexistent.py")


@pytest.mark.skipif(
    os.name == "nt",
    reason="POSIX-only: load_helper_from_path requires POSIX os.getuid and O_NOFOLLOW",
)
def test_load_helper_from_path_raises_on_missing_protocol(tmp_path) -> None:
    """load_helper_from_path raises CapabilityError when helper lacks required methods."""
    from keeper_manifest.auth.helper import load_helper_from_path
    from keeper_manifest.core.errors import CapabilityError

    helper_file = tmp_path / "bad_helper.py"
    helper_file.write_text("# empty module\n")

    with pytest.raises(CapabilityError, match="does not expose"):
        load_helper_from_path(helper_file)


@pytest.mark.skipif(
    os.name == "nt",
    reason="POSIX-only: load_helper_from_path requires POSIX os.getuid and O_NOFOLLOW",
)
def test_load_helper_from_path_returns_helper_with_protocol(tmp_path) -> None:
    """load_helper_from_path returns module exposing load_keeper_creds and keeper_login."""
    from keeper_manifest.auth.helper import load_helper_from_path

    helper_file = tmp_path / "good_helper.py"
    helper_file.write_text(
        "def load_keeper_creds(): return ('a', 'b', 'c')\n"
        "def keeper_login(e, p, t, **kw): return None\n"
    )

    helper = load_helper_from_path(helper_file)
    assert hasattr(helper, "load_keeper_creds")
    assert hasattr(helper, "keeper_login")


def test_load_helper_from_path_rejects_relative_checkout_paths(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    from keeper_manifest.auth.helper import load_helper_from_path

    monkeypatch.chdir(tmp_path)
    Path("relative_helper.py").write_text(
        "def load_keeper_creds(): return ('a', 'b', 'c')\n"
        "def keeper_login(e, p, t, **kw): return None\n"
    )

    with pytest.raises(CapabilityError, match="must be absolute"):
        load_helper_from_path("relative_helper.py")


@pytest.mark.skipif(
    os.name == "nt",
    reason="POSIX-only: load_helper_from_path requires POSIX os.getuid and O_NOFOLLOW",
)
def test_load_helper_from_path_rejects_helpers_inside_git_worktree(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    from keeper_manifest.auth.helper import load_helper_from_path

    (tmp_path / ".git").mkdir()
    helper_file = tmp_path / "trusted_helper.py"
    helper_file.write_text(
        "def load_keeper_creds(): return ('a', 'b', 'c')\n"
        "def keeper_login(e, p, t, **kw): return None\n"
    )
    monkeypatch.chdir(tmp_path)

    with pytest.raises(CapabilityError, match="outside the current Git worktree"):
        load_helper_from_path(helper_file)


def test_env_login_helper_falls_back_to_keeper_directory_config(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    keeper_dir = tmp_path / ".keeper"
    keeper_dir.mkdir()
    config_file = keeper_dir / "config.json"
    config_file.write_text(
        json.dumps(
            {
                "user": "autouser@example.com",
                "session_token": "AUTOSESSION",
                "server": "keepersecurity.com",
            }
        ),
        encoding="utf-8",
    )

    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    monkeypatch.delenv("KEEPER_CONFIG", raising=False)
    # Operator shells often export live lab creds; this test is config-file only.
    for key in (
        "KEEPER_EMAIL",
        "KEEPER_PASSWORD",
        "KEEPER_TOTP_SECRET",
        "KEEPER_MANIFEST_KSM_CREDS_RECORD_UID",
        "KEEPER_MANIFEST_KSM_CONFIG",
        "KEEPER_MANIFEST_LOGIN_HELPER",
    ):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("KEEPER_MANIFEST_ALLOW_CONFIG_AUTODISCOVERY", "1")

    creds = EnvLoginHelper().load_keeper_creds()

    assert creds == {
        "email": "autouser@example.com",
        "password": "",
        "totp_secret": "",
        "server": "keepersecurity.com",
        "config_path": str(config_file),
    }


def test_a_login_saved_in_protected_storage_is_used(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Commander leaves only a ``config_storage`` URL in the file when it uses the keychain."""
    loader = pytest.importorskip("keepercommander.config_storage.loader")

    class Store:
        def load_configuration(self, url: str, encrypted_data: Any = None) -> dict[str, str]:
            assert url == "os-keychain://synthetic"
            return {
                "user": "operator@example.test",
                "server": "keepersecurity.eu",
                "device_token": "synthetic-device",
                "private_key": "synthetic-key",  # pragma: allowlist secret
            }

    config = tmp_path / "config.json"
    config.write_text(json.dumps({"config_storage": "os-keychain://synthetic"}))
    monkeypatch.setattr(loader, "_get_plugin", lambda _url: Store())
    for name in ("KEEPER_EMAIL", "KEEPER_PASSWORD", "KEEPER_TOTP_SECRET", "KEEPER_SERVER"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.delenv("KEEPER_COMMANDER_CONFIG", raising=False)
    monkeypatch.setenv("KEEPER_CONFIG", str(config))

    creds = EnvLoginHelper().load_keeper_creds()

    assert creds["email"] == "operator@example.test"
    assert creds["server"] == "keepersecurity.eu"
    assert json.loads(config.read_text()) == {"config_storage": "os-keychain://synthetic"}


def test_autodiscovery_disabled_skips_protected_storage_probe(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    keeper_dir = tmp_path / ".keeper"
    keeper_dir.mkdir()
    (keeper_dir / "config.json").write_text(json.dumps({"config_storage": "os-keychain://synth"}))
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    monkeypatch.delenv("KEEPER_CONFIG", raising=False)
    monkeypatch.delenv("KEEPER_COMMANDER_CONFIG", raising=False)
    monkeypatch.setenv("KEEPER_MANIFEST_ALLOW_CONFIG_AUTODISCOVERY", "0")

    loader = pytest.importorskip("keepercommander.config_storage.loader")
    called = False

    def fail_probe(_url: str) -> Any:
        nonlocal called
        called = True
        raise AssertionError("keychain probe must not run when autodiscovery is disabled")

    monkeypatch.setattr(loader, "_get_plugin", fail_probe)
    from keeper_manifest.auth._config_probe import discover_commander_config

    path, config = discover_commander_config()
    assert path is None
    assert config == {}
    assert not called


def test_protected_storage_error_logs_only_exception_type(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    loader = pytest.importorskip("keepercommander.config_storage.loader")
    secret_detail = "sensitive-keychain-blob-xyz"  # pragma: allowlist secret

    def boom(_url: str) -> Any:
        raise RuntimeError(secret_detail)

    config = tmp_path / "config.json"
    config.write_text(json.dumps({"config_storage": "os-keychain://synthetic"}))
    monkeypatch.setattr(loader, "_get_plugin", boom)
    monkeypatch.delenv("KEEPER_COMMANDER_CONFIG", raising=False)
    monkeypatch.setenv("KEEPER_CONFIG", str(config))

    from keeper_manifest.auth._config_probe import discover_commander_config

    with caplog.at_level("WARNING"):
        _path, loaded = discover_commander_config()

    assert loaded == {"config_storage": "os-keychain://synthetic"}
    assert "RuntimeError" in caplog.text
    assert secret_detail not in caplog.text


def test_an_ended_saved_login_never_sends_an_empty_password() -> None:
    class Step:
        def verify_password(self, _value: str) -> None:
            raise AssertionError("an empty password was sent")

    ui = _AutoLoginUi(
        password="",
        totp_secret="",
        login_ui_base=object,
        device_approval_channel=None,
        two_factor_duration=None,
    )
    with pytest.raises(CapabilityError, match="saved login"):
        ui.on_password(Step())
    with pytest.raises(CapabilityError, match="saved login"):
        ui._fresh_totp()
