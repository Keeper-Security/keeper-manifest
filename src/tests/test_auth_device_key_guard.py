"""Regressions for incomplete cached device configs during Commander login."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from keeper_manifest.auth.helper import (
    EnvLoginHelper,
    _clear_cached_session_for_user_mismatch,
)
from keeper_manifest.core.errors import CapabilityError


def test_device_token_without_private_key_no_password_fails_closed(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Incomplete cached device config without a password raises CapabilityError."""
    pytest.importorskip("keepercommander.config_storage.loader")
    config_path = tmp_path / "commander-config.json"
    original_payload = {
        "user": "operator@example.test",
        "server": "keepersecurity.com",
        "config_storage": "file",
        "device_token": "synthetic-device-token",
        "clone_code": "synthetic-clone-code",
    }
    original_text = json.dumps(original_payload)
    config_path.write_text(original_text, encoding="utf-8")

    login_called = False

    def fail_if_called(*_args: Any, **_kwargs: Any) -> None:
        nonlocal login_called
        login_called = True
        raise AssertionError("api.login must not run without password or device_private_key")

    monkeypatch.setattr("keepercommander.api.login", fail_if_called)
    monkeypatch.setattr(EnvLoginHelper, "_sleep_past_totp_edge", lambda *_args: None)

    with pytest.raises(CapabilityError) as exc_info:
        EnvLoginHelper().keeper_login(
            "operator@example.test",
            "",
            "JBSWY3DPEHPK3PXP",
            config_path=str(config_path),
        )

    assert not login_called
    assert "device_private_key" in exc_info.value.reason
    assert "private_key" in exc_info.value.reason
    assert "this-device register" in (exc_info.value.next_action or "")
    assert "KEEPER_PASSWORD" in (exc_info.value.next_action or "")
    assert config_path.read_text(encoding="utf-8") == original_text


def test_device_token_without_private_key_with_password_falls_back_in_memory_twice(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """Password login proceeds twice without AttributeError or mutating disk/keychain."""
    api = pytest.importorskip("keepercommander.api")
    loader = pytest.importorskip("keepercommander.config_storage.loader")

    config_path = tmp_path / "commander-config.json"
    original_payload = {
        "user": "operator@example.test",
        "server": "keepersecurity.com",
        "config_storage": "file",
        "device_token": "synthetic-device-token",
        "clone_code": "synthetic-clone-code-1",
    }
    original_text = json.dumps(original_payload)
    config_path.write_text(original_text, encoding="utf-8")

    calls: list[tuple[str, str | None, str | None, str | None, str]] = []

    def fake_login(params: Any, *, login_ui: Any) -> None:
        del login_ui
        calls.append(
            (
                "login",
                params.device_token,
                params.device_private_key,
                params.clone_code,
                params.config_filename,
            )
        )
        # Keep device_token so Commander does not register a new device; drop clone_code
        # and disable persistence so store_config_properties() does not mutate disk/keychain.
        assert params.device_token == "synthetic-device-token"
        assert params.device_private_key is None
        assert params.clone_code is None
        assert params.config_filename == ""
        assert params.config.get("config_storage") == "file"
        assert "clone_code" not in params.config
        params.session_token = f"synthetic-session-{len(calls)}"
        params.clone_code = "synthetic-clone-code-new"
        loader.store_config_properties(params)

    def fake_sync_down(params: Any) -> None:
        calls.append(
            (
                "sync_down",
                params.device_token,
                params.device_private_key,
                params.clone_code,
                params.config_filename,
            )
        )
        assert params.session_token is not None

    monkeypatch.setattr(api, "login", fake_login)
    monkeypatch.setattr(api, "sync_down", fake_sync_down)
    monkeypatch.setattr(EnvLoginHelper, "_sleep_past_totp_edge", lambda *_args: None)

    helper = EnvLoginHelper()
    with caplog.at_level("WARNING", logger="keeper_manifest.auth.helper"):
        first = helper.keeper_login(
            "operator@example.test",
            "synthetic-password",  # pragma: allowlist secret
            "JBSWY3DPEHPK3PXP",
            config_path=str(config_path),
        )
        api.sync_down(first)
        second = helper.keeper_login(
            "operator@example.test",
            "synthetic-password",  # pragma: allowlist secret
            "JBSWY3DPEHPK3PXP",
            config_path=str(config_path),
        )

    assert first.session_token == "synthetic-session-1"
    assert second.session_token == "synthetic-session-3"
    assert [step for step, *_ in calls] == ["login", "sync_down", "login"]
    assert "device_private_key" in caplog.text
    assert "synthetic-password" not in caplog.text
    assert config_path.read_text(encoding="utf-8") == original_text


def test_device_token_with_private_key_login_sync_relogin_succeeds(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Valid cached device_token + private_key completes login -> sync -> re-login."""
    api = pytest.importorskip("keepercommander.api")
    loader = pytest.importorskip("keepercommander.config_storage.loader")

    config_path = tmp_path / "commander-config.json"
    config_path.write_text(
        json.dumps(
            {
                "user": "operator@example.test",
                "server": "keepersecurity.com",
                "config_storage": "file",
                "device_token": "synthetic-device-token",
                "private_key": "synthetic-device-private-key",  # pragma: allowlist secret
                "clone_code": "synthetic-clone-code-1",
            }
        ),
        encoding="utf-8",
    )

    calls: list[tuple[str, str | None, str | None]] = []

    def fake_login(params: Any, *, login_ui: Any) -> None:
        del login_ui
        calls.append(("login", params.device_token, params.device_private_key))
        assert params.device_token == "synthetic-device-token"
        expected_key = "synthetic-device-private-key"  # pragma: allowlist secret
        assert params.device_private_key == expected_key
        params.session_token = f"synthetic-session-{len(calls)}"
        params.clone_code = "synthetic-clone-code-2"
        loader.store_config_properties(params)

    def fake_sync_down(params: Any) -> None:
        calls.append(("sync_down", params.device_token, params.device_private_key))
        assert params.session_token is not None

    monkeypatch.setattr(api, "login", fake_login)
    monkeypatch.setattr(api, "sync_down", fake_sync_down)
    monkeypatch.setattr(EnvLoginHelper, "_sleep_past_totp_edge", lambda *_args: None)

    helper = EnvLoginHelper()
    first = helper.keeper_login(
        "operator@example.test",
        "synthetic-password",  # pragma: allowlist secret
        "JBSWY3DPEHPK3PXP",
        config_path=str(config_path),
    )
    api.sync_down(first)
    second = helper.keeper_login(
        "operator@example.test",
        "synthetic-password",  # pragma: allowlist secret
        "JBSWY3DPEHPK3PXP",
        config_path=str(config_path),
    )

    assert first.session_token == "synthetic-session-1"
    assert second.session_token == "synthetic-session-3"
    assert [step for step, _, _ in calls] == ["login", "sync_down", "login"]
    persisted = json.loads(config_path.read_text(encoding="utf-8"))
    assert persisted["device_token"] == "synthetic-device-token"
    assert persisted["private_key"] == "synthetic-device-private-key"  # pragma: allowlist secret
    assert persisted["clone_code"] == "synthetic-clone-code-2"


def test_user_mismatch_clears_device_private_key_too() -> None:
    """Clearing cached session on user mismatch also drops device_private_key / private_key."""

    class FakeParams:
        def __init__(self) -> None:
            self.device_token: str | None = "tok"
            self.device_private_key: str | None = "priv"  # pragma: allowlist secret
            self.clone_code: str | None = "cc"
            self.session_token: str | None = "sess"
            self.config: dict[str, Any] = {
                "user": "old@example.test",
                "device_token": "tok",
                "private_key": "priv",  # pragma: allowlist secret
                "clone_code": "cc",
                "session_token": "sess",
            }

    params = FakeParams()
    _clear_cached_session_for_user_mismatch(
        params,
        requested_user="new@example.test",
        cached_user="old@example.test",
    )

    assert params.device_token is None
    assert params.device_private_key is None
    assert params.clone_code is None
    assert params.session_token is None
    assert params.config == {"user": "new@example.test"}
