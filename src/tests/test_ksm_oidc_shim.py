"""Tests for the temporary KSM OIDC federated-client shim."""

from __future__ import annotations

import base64
import json
from pathlib import Path
from typing import Any

import pytest
from keeper_secrets_manager_core import SecretsManager, utils
from keeper_secrets_manager_core.crypto import CryptoUtils
from keeper_secrets_manager_core.dto.payload import GetPayload, TransmissionKey
from keeper_secrets_manager_core.storage import FileKeyValueStorage

from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.path_guard import atomic_write_text
from keeper_manifest.secrets import KsmSecretStore
from keeper_manifest.secrets import _ksm_oidc_shim as shim

# Synthetic compact JWT shapes (not real credentials).
_JWT_ONE = (
    "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ3b3JrbG9hZC0xIn0.sig_one_123456"  # pragma: allowlist secret
)
_JWT_TWO = (
    "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ3b3JrbG9hZC0yIn0.sig_two_789012"  # pragma: allowlist secret
)
_JWT_THREE = (
    "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ3b3JrbG9hZC0zIn0.sig_three_3456"  # pragma: allowlist secret
)


def _write_federated_config(
    tmp_path: Path,
    *,
    client_id: str | None = "Y2xpZW50LWlk",
    app_key: str | None = "YXBwLWtleQ==",
    owner_key: str | None = "b3duZXIta2V5",
    auth_type: str = "oauth",
) -> Path:
    doc: dict[str, Any] = {
        "hostname": "keepersecurity.com",
        "authType": auth_type,
        "serverPublicKeyId": "10",
    }
    if client_id is not None:
        doc["clientId"] = client_id
    if app_key is not None:
        doc["appKey"] = app_key
    if owner_key is not None:
        doc["appOwnerPublicKey"] = owner_key
    path = tmp_path / "federated-ksm.json"
    atomic_write_text(path, json.dumps(doc), mode=0o600)
    return path


def _clear_oidc_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in (
        shim.OIDC_TOKEN_FILE_ENV,
        shim.OIDC_TOKEN_ENV,
        shim.FEDERATED_TOKEN_FILE_ENV,
        shim.FEDERATED_TOKEN_ENV,
    ):
        monkeypatch.delenv(name, raising=False)


def test_is_federated_ksm_config_json_base64_and_invalid(tmp_path: Path) -> None:
    fed = _write_federated_config(tmp_path)
    assert shim.is_federated_ksm_config(fed) is True

    b64 = tmp_path / "fed.b64"
    b64.write_text(base64.b64encode(fed.read_bytes()).decode("ascii"), encoding="utf-8")
    assert shim.is_federated_ksm_config(b64) is True

    std = _write_federated_config(tmp_path, auth_type="key")
    assert shim.is_federated_ksm_config(std) is False

    bad = tmp_path / "bad.json"
    bad.write_text("{not-json", encoding="utf-8")
    assert shim.is_federated_ksm_config(bad) is False
    assert shim.is_federated_ksm_config(tmp_path / "missing.json") is False


def test_non_federated_config_uses_stock_secrets_manager(monkeypatch, tmp_path: Path) -> None:
    cfg = tmp_path / "std-ksm.json"
    cfg.write_text(json.dumps({"clientId": "abc", "appKey": "def"}), encoding="utf-8")
    calls: list[dict[str, Any]] = []

    class FakeCore:
        class SecretsManager:
            def __init__(self, **kwargs: Any) -> None:
                calls.append(kwargs)

    client = shim.build_ksm_client(FakeCore, FileKeyValueStorage, cfg, oidc_token=_JWT_ONE)
    assert isinstance(client, FakeCore.SecretsManager)
    assert len(calls) == 1
    assert "oidc_token" not in calls[0]


def test_auto_delegates_when_native_sdk_accepts_oidc_token(tmp_path: Path) -> None:
    cfg = _write_federated_config(tmp_path)
    calls: list[dict[str, Any]] = []

    class NativeCore:
        class SecretsManager:
            def __init__(self, *, config: Any, oidc_token: Any = None) -> None:
                calls.append({"config": config, "oidc_token": oidc_token})

    client = shim.build_ksm_client(NativeCore, FileKeyValueStorage, cfg, oidc_token=_JWT_ONE)
    assert isinstance(client, NativeCore.SecretsManager)
    assert len(calls) == 1
    assert calls[0]["oidc_token"] == _JWT_ONE


def test_federated_shim_encrypts_token_re_reads_file_and_skips_private_key(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _clear_oidc_env(monkeypatch)
    cfg = _write_federated_config(tmp_path)
    token_file = tmp_path / "oidc.jwt"
    token_file.write_text(_JWT_ONE, encoding="utf-8")
    monkeypatch.setenv(shim.OIDC_TOKEN_FILE_ENV, str(token_file))

    import keeper_secrets_manager_core as ksm_core

    client = shim.build_ksm_client(ksm_core, FileKeyValueStorage, cfg)
    assert client.is_federated() is True

    # Config on disk must not gain a generated privateKey.
    on_disk = json.loads(cfg.read_text(encoding="utf-8"))
    assert "privateKey" not in on_disk

    captured: list[dict[str, Any]] = []

    def fake_safe_urlopen(req: Any, **kwargs: Any) -> Any:
        assert kwargs.get("allow_http") is False
        assert kwargs.get("timeout") == 30
        captured.append(
            {
                "url": req.full_url,
                "headers": dict(req.header_items()),
                "data": req.data,
                "kwargs": kwargs,
            }
        )
        return type(
            "Resp",
            (),
            {"status": 200, "read": lambda _self: b"ok", "close": lambda _self: None},
        )()

    monkeypatch.setattr(
        "keeper_manifest.core.boundaries.untrusted_input.safe_urlopen",
        fake_safe_urlopen,
    )
    monkeypatch.setattr(
        "keeper_manifest.core.boundaries.net.socket.getaddrinfo",
        lambda host, port, *_a, **_k: [(2, 1, 6, "", ("93.184.216.34", 443))],
    )

    # First request encrypts _JWT_ONE; rotate file before second request.
    tx_key = TransmissionKey("10", b"\x11" * 32, b"\x22" * 32)
    payload = GetPayload()
    payload.clientVersion = "test"
    payload.clientId = "Y2xpZW50LWlk"

    env1 = client.encrypt_and_sign_payload(client.config, tx_key, payload)
    assert env1.signature is None
    assert env1.authorization.startswith("EncryptedBearer ")
    enc_b64_1 = env1.authorization.removeprefix("EncryptedBearer ")
    dec_1 = CryptoUtils.decrypt_aes(utils.base64_to_bytes(enc_b64_1), tx_key.key).decode("utf-8")
    assert dec_1 == _JWT_ONE
    client.post_function("https://example.invalid/sm/v1/get_secret", tx_key, env1)

    token_file.write_text(_JWT_TWO + "\n", encoding="utf-8")
    env2 = client.encrypt_and_sign_payload(client.config, tx_key, payload)
    enc_b64_2 = env2.authorization.removeprefix("EncryptedBearer ")
    dec_2 = CryptoUtils.decrypt_aes(utils.base64_to_bytes(enc_b64_2), tx_key.key).decode("utf-8")
    assert dec_2 == _JWT_TWO
    client.post_function("https://example.invalid/sm/v1/get_secret", tx_key, env2)

    assert len(captured) == 2
    assert captured[0]["headers"]["Authorization"] == env1.authorization
    assert captured[1]["headers"]["Authorization"] == env2.authorization
    assert captured[0]["kwargs"]["timeout"] == 30


def test_resolve_oidc_token_precedence(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    _clear_oidc_env(monkeypatch)
    f_primary = tmp_path / "primary.jwt"
    f_legacy = tmp_path / "legacy.jwt"
    f_primary.write_text(_JWT_ONE, encoding="utf-8")
    f_legacy.write_text(_JWT_TWO, encoding="utf-8")

    monkeypatch.setenv(shim.FEDERATED_TOKEN_ENV, _JWT_THREE)
    assert shim.resolve_oidc_token() == _JWT_THREE

    monkeypatch.setenv(shim.OIDC_TOKEN_ENV, _JWT_TWO)
    assert shim.resolve_oidc_token() == _JWT_TWO

    monkeypatch.setenv(shim.FEDERATED_TOKEN_FILE_ENV, str(f_legacy))
    assert shim.resolve_oidc_token() == _JWT_TWO

    monkeypatch.setenv(shim.OIDC_TOKEN_FILE_ENV, str(f_primary))
    assert shim.resolve_oidc_token() == _JWT_ONE

    assert shim.resolve_oidc_token(_JWT_THREE) == _JWT_THREE
    assert shim.resolve_oidc_token(lambda: _JWT_TWO) == _JWT_TWO


def test_federated_shim_fail_closed_and_redacts_token_and_path(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _clear_oidc_env(monkeypatch)
    import keeper_secrets_manager_core as ksm_core

    # Missing clientId / appKey / token source
    missing_cid = _write_federated_config(tmp_path, client_id=None)
    monkeypatch.setenv(shim.OIDC_TOKEN_ENV, _JWT_ONE)
    with pytest.raises(CapabilityError, match="clientId"):
        shim.build_ksm_client(ksm_core, FileKeyValueStorage, missing_cid)

    missing_app = _write_federated_config(tmp_path, app_key=None)
    with pytest.raises(CapabilityError, match="appKey"):
        shim.build_ksm_client(ksm_core, FileKeyValueStorage, missing_app)

    _clear_oidc_env(monkeypatch)
    valid_cfg = _write_federated_config(tmp_path)
    with pytest.raises(CapabilityError, match="KSM_OIDC_TOKEN_FILE"):
        shim.build_ksm_client(ksm_core, FileKeyValueStorage, valid_cfg)

    # Invalid JWT shape must not echo token
    bad_jwt = "not-a-jwt-secret-value"  # pragma: allowlist secret
    monkeypatch.setenv(shim.OIDC_TOKEN_ENV, bad_jwt)
    with pytest.raises(CapabilityError) as excinfo:
        shim.resolve_oidc_token()
    assert bad_jwt not in str(excinfo.value.reason)

    # Oversized token (>16384 bytes)
    _clear_oidc_env(monkeypatch)
    huge_file = tmp_path / "huge-secret-path.jwt"
    huge_file.write_bytes(b"a" * (shim.OIDC_TOKEN_MAX_LENGTH + 1))
    monkeypatch.setenv(shim.OIDC_TOKEN_FILE_ENV, str(huge_file))
    with pytest.raises(CapabilityError) as excinfo:
        shim.resolve_oidc_token()
    assert str(huge_file) not in str(excinfo.value.reason)
    assert shim.OIDC_TOKEN_FILE_ENV in str(excinfo.value.reason)

    # Directory (non-regular file) must not leak path
    monkeypatch.setenv(shim.OIDC_TOKEN_FILE_ENV, str(tmp_path))
    with pytest.raises(CapabilityError) as excinfo:
        shim.resolve_oidc_token()
    assert str(tmp_path) not in str(excinfo.value.reason)

    # Non-UTF8 bytes must not leak path
    bad_utf8 = tmp_path / "bad-utf8.jwt"
    bad_utf8.write_bytes(b"\xff\xfe\x00")
    monkeypatch.setenv(shim.OIDC_TOKEN_FILE_ENV, str(bad_utf8))
    with pytest.raises(CapabilityError) as excinfo:
        shim.resolve_oidc_token()
    assert str(bad_utf8) not in str(excinfo.value.reason)


def test_ksm_secret_store_wires_federated_client_and_redacts_env_token(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _clear_oidc_env(monkeypatch)
    cfg = _write_federated_config(tmp_path)
    monkeypatch.setenv(shim.OIDC_TOKEN_ENV, _JWT_ONE)
    store = KsmSecretStore(config_path=cfg)
    assert _JWT_ONE in store._known_config_secrets()
    client = store.client()
    assert isinstance(client, SecretsManager)
    assert client.is_federated() is True
    assert client.get_federated_token() == _JWT_ONE
