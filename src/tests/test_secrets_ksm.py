from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.secrets import KsmSecretStore, load_keeper_login_from_ksm
from keeper_manifest.secrets import ksm as ksm_module
from keeper_manifest.secrets.ksm import _coerce_totp_secret
from tests._fakes.ksm import FakeRecord, install_fake_ksm_core


def _config_file(tmp_path: Path) -> Path:
    path = tmp_path / "ksm-config.json"
    path.write_text("{}", encoding="utf-8")
    return path


def test_km20_standalone_field_and_get_record_remain_fresh(monkeypatch, tmp_path) -> None:
    from tests._fakes.ksm import FakeSecretsManager

    uid = "AbCdEfGhIjKlMnOpQrStUv"
    records = {
        uid: FakeRecord(uid=uid, fields=[{"type": "password", "value": ["synthetic-first"]}])
    }
    install_fake_ksm_core(monkeypatch, records)
    store = KsmSecretStore(config_path=_config_file(tmp_path))
    assert store.field(uid, "password") == "synthetic-first"
    FakeSecretsManager.records = {
        uid: FakeRecord(uid=uid, fields=[{"type": "password", "value": ["synthetic-next"]}])
    }
    assert store.get_record(uid).field("password") == "synthetic-next"
    assert store.field(uid, "password") == "synthetic-next"
    assert FakeSecretsManager.get_secrets_calls == 3


@pytest.mark.parametrize("problem", ["wrong-uid", "duplicate"])
def test_km20_standalone_record_identity_is_checked(monkeypatch, tmp_path, problem) -> None:
    uid = "AbCdEfGhIjKlMnOpQrStUv"
    client_class = install_fake_ksm_core(monkeypatch, {})
    wrong = FakeRecord(
        uid="ZyXwVuTsRqPoNmLkJiHgFe", fields=[{"type": "password", "value": ["synthetic-wrong"]}]
    )
    correct = FakeRecord(uid=uid, fields=[{"type": "password", "value": ["synthetic-correct"]}])
    response = [wrong] if problem == "wrong-uid" else [correct, correct]
    monkeypatch.setattr(client_class, "get_secrets", lambda self, uids=None: response)
    store = KsmSecretStore(config_path=_config_file(tmp_path))

    with pytest.raises(CapabilityError):
        store.field(uid, "password")


def test_config_path_explicit_path_returned_and_missing_raises(tmp_path: Path) -> None:
    config_path = _config_file(tmp_path)

    assert KsmSecretStore(config_path=config_path).config_path == config_path

    missing = tmp_path / "missing.json"
    with pytest.raises(CapabilityError) as exc_info:
        _ = KsmSecretStore(config_path=missing).config_path

    assert str(missing) in exc_info.value.reason
    assert exc_info.value.next_action is not None
    assert "KEEPER_MANIFEST_KSM_CONFIG" in exc_info.value.next_action


def test_config_path_discovers_keeper_manifest_env(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    primary = _config_file(tmp_path)
    fallback = tmp_path / "ksm-fallback.json"
    fallback.write_text("{}", encoding="utf-8")
    monkeypatch.setenv("KEEPER_MANIFEST_KSM_CONFIG", str(primary))
    monkeypatch.setenv("KSM_CONFIG", str(fallback))

    assert KsmSecretStore().config_path == primary


def test_config_path_discovers_ksm_config_env(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    config_path = _config_file(tmp_path)
    monkeypatch.delenv("KEEPER_MANIFEST_KSM_CONFIG", raising=False)
    monkeypatch.setenv("KSM_CONFIG", str(config_path))

    assert KsmSecretStore().config_path == config_path


def test_config_path_discovers_default_probe(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    probe = _config_file(tmp_path)
    monkeypatch.delenv("KEEPER_MANIFEST_KSM_CONFIG", raising=False)
    monkeypatch.delenv("KSM_CONFIG", raising=False)
    monkeypatch.setattr(ksm_module, "DEFAULT_CONFIG_PROBES", (probe,))

    assert KsmSecretStore().config_path == probe


def test_field_reads_typed_and_labelled_custom_fields(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    uid = "UID123456789"
    config_path = _config_file(tmp_path)
    record = FakeRecord(
        uid=uid,
        fields=[{"type": "login", "label": "", "value": ["operator@example.invalid"]}],
        custom=[
            {"type": "secret", "label": "database-password", "value": ["db-password"]},
            {"type": "secret", "label": "api-token", "value": ["api-token"]},
        ],
    )
    install_fake_ksm_core(monkeypatch, {uid: record})
    store = KsmSecretStore(config_path=config_path)

    assert store.field(uid, "login") == "operator@example.invalid"
    assert store.field(uid, "secret", label="database-password") == "db-password"


def test_field_missing_field_and_record_raise_capability_error(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    uid = "UID123456789"
    config_path = _config_file(tmp_path)
    install_fake_ksm_core(monkeypatch, {uid: FakeRecord(uid=uid)})
    store = KsmSecretStore(config_path=config_path)

    with pytest.raises(CapabilityError):
        store.field(uid, "login")

    with pytest.raises(CapabilityError) as exc_info:
        store.field("MISSING123456", "login")

    assert "shared-folder grant" in exc_info.value.reason
    assert exc_info.value.next_action is not None


def test_describe_returns_shape_without_values(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    uid = "UID123456789"
    config_path = _config_file(tmp_path)
    record = FakeRecord(
        uid=uid,
        title="Login Record",
        fields=[
            {"type": "login", "label": "", "value": ["operator@example.invalid"]},
            {"type": "password", "label": "", "value": ["password-value"]},
        ],
        custom=[{"type": "secret", "label": "database-password", "value": ["db-password"]}],
    )
    install_fake_ksm_core(monkeypatch, {uid: record})

    described = KsmSecretStore(config_path=config_path).describe(uid)

    assert described["uid_prefix"] == "UID123..."
    assert described["fields"][0] == {"type": "login", "label": "", "has_value": True}
    encoded = json.dumps(described)
    assert "operator@example.invalid" not in encoded
    assert "password-value" not in encoded
    assert "db-password" not in encoded


def test_lazy_import_does_not_crash(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    monkeypatch.setitem(sys.modules, "keeper_secrets_manager_core", None)
    monkeypatch.setitem(sys.modules, "keeper_secrets_manager_core.storage", None)

    store = KsmSecretStore(config_path=_config_file(tmp_path))

    with pytest.raises(CapabilityError) as exc_info:
        store.client()

    assert exc_info.value.next_action is not None
    assert "pip install 'keeper-manifest[ksm]'" in exc_info.value.next_action


def test_coerce_totp_secret_base32_passthrough(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("KEEPER_MANIFEST_KSM_ALLOW_OTPAUTH_PASSTHROUGH", raising=False)

    assert _coerce_totp_secret("JBSWY3DPEHPK3PXP") == "JBSWY3DPEHPK3PXP"


def test_coerce_totp_secret_extracts_otpauth_secret(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("KEEPER_MANIFEST_KSM_ALLOW_OTPAUTH_PASSTHROUGH", raising=False)

    assert (
        _coerce_totp_secret("otpauth://totp/SDK?secret=JBSWY3DPEHPK3PXP&issuer=Keeper")
        == "JBSWY3DPEHPK3PXP"
    )


def test_coerce_totp_secret_missing_secret_raises(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("KEEPER_MANIFEST_KSM_ALLOW_OTPAUTH_PASSTHROUGH", raising=False)

    with pytest.raises(CapabilityError):
        _coerce_totp_secret("otpauth://totp/SDK?issuer=Keeper")


def test_coerce_totp_secret_allows_otpauth_passthrough(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    uri = "otpauth://totp/SDK?secret=JBSWY3DPEHPK3PXP&issuer=Keeper"
    monkeypatch.setenv("KEEPER_MANIFEST_KSM_ALLOW_OTPAUTH_PASSTHROUGH", "1")

    assert _coerce_totp_secret(uri) == uri


def test_load_keeper_login_from_ksm_returns_credential_bundle(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    uid = "UID123456789"
    config_path = _config_file(tmp_path)
    record = FakeRecord(
        uid=uid,
        fields=[
            {"type": "login", "label": "", "value": ["operator@example.invalid"]},
            {"type": "password", "label": "", "value": ["password-value"]},
            {
                "type": "oneTimeCode",
                "label": "",
                "value": ["otpauth://totp/SDK?secret=JBSWY3DPEHPK3PXP&issuer=Keeper"],
            },
        ],
    )
    install_fake_ksm_core(monkeypatch, {uid: record})

    creds = load_keeper_login_from_ksm(
        uid,
        config_path=config_path,
        config_path_for_login="/tmp/keeper.json",
        server="keepersecurity.eu",
    )

    assert creds.email == "operator@example.invalid"
    assert creds.password == "password-value"
    assert creds.totp_secret == "JBSWY3DPEHPK3PXP"
    assert creds.config_path == "/tmp/keeper.json"
    assert creds.server == "keepersecurity.eu"


def test_load_keeper_login_from_ksm_missing_field_raises(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    uid = "UID123456789"
    config_path = _config_file(tmp_path)
    record = FakeRecord(
        uid=uid,
        fields=[
            {"type": "login", "label": "", "value": ["operator@example.invalid"]},
            {"type": "password", "label": "", "value": ["password-value"]},
            {"type": "oneTimeCode", "label": "", "value": []},
        ],
    )
    install_fake_ksm_core(monkeypatch, {uid: record})

    with pytest.raises(CapabilityError):
        load_keeper_login_from_ksm(uid, config_path=config_path)


def test_b2_02_ksm_sdk_exceptions_wrap_into_redacted_capability_error_preserving_cause(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    import types

    ksm_token_canary = "a" * 32  # pragma: allowlist secret
    cfg_path = tmp_path / "ksm-config.json"
    cfg_path.write_text(
        json.dumps({"hostname": "keepersecurity.com", "privateKey": ksm_token_canary}),
        encoding="utf-8",
    )

    class FailingSecretsManager:
        def __init__(self, **_kwargs: object) -> None:
            pass

        def get_secrets(self, _uids: list[str]) -> list[object]:
            raise RuntimeError(f"KSM signature error using key {ksm_token_canary}")

    core_mod = types.ModuleType("keeper_secrets_manager_core")
    core_mod.SecretsManager = FailingSecretsManager  # type: ignore[attr-defined]
    storage_mod = types.ModuleType("keeper_secrets_manager_core.storage")
    storage_mod.FileKeyValueStorage = lambda p: p  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "keeper_secrets_manager_core", core_mod)
    monkeypatch.setitem(sys.modules, "keeper_secrets_manager_core.storage", storage_mod)

    store = KsmSecretStore(config_path=cfg_path)
    with pytest.raises(CapabilityError) as exc_info:
        store.get_record("RecUid1234567890abcdef")

    assert isinstance(exc_info.value.__cause__, RuntimeError)
    assert ksm_token_canary not in str(exc_info.value)


def test_c1b_03_ksm_default_probes_and_env_base64_scrub_secrets_without_explicit_path(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    import base64
    from types import SimpleNamespace

    low_entropy_pk = "synthetic-low-entropy-secret-for-offline-review"  # pragma: allowlist secret
    high_entropy_pk = (
        "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgSyntheticKey99"  # pragma: allowlist secret
    )
    probe_cfg = tmp_path / "default-ksm-config.json"
    probe_cfg.write_text(
        json.dumps(
            {
                "hostname": "keepersecurity.example.test",
                "privateKey": low_entropy_pk,
                "clientKey": high_entropy_pk,
            }
        ),
        encoding="utf-8",
    )

    for env_key in ("KEEPER_MANIFEST_KSM_CONFIG", "KSM_CONFIG", "KSM_CONFIG_BASE64"):
        monkeypatch.delenv(env_key, raising=False)
    monkeypatch.setattr(ksm_module, "DEFAULT_CONFIG_PROBES", (probe_cfg,))

    # Direct _ksm_known_secrets(None) must include auto-discovered DEFAULT_CONFIG_PROBES secrets.
    discovered_secrets = ksm_module._ksm_known_secrets(None)
    assert low_entropy_pk in discovered_secrets
    assert high_entropy_pk in discovered_secrets

    class FailingSdk:
        def __init__(self, **_kwargs: object) -> None:
            pass

        def get_secrets(self, *_args: object) -> list[object]:
            raise RuntimeError(f"KSM rejected key {low_entropy_pk} / {high_entropy_pk}")

    monkeypatch.setattr(
        ksm_module,
        "_import_ksm_core",
        lambda: (SimpleNamespace(SecretsManager=FailingSdk), lambda path: path),
    )

    store = KsmSecretStore()
    with pytest.raises(CapabilityError) as exc_info:
        store.get_record("AbCdEfGhIjKlMnOpQrStUv")

    exc = exc_info.value
    assert store._resolved_config_path == probe_cfg
    assert isinstance(exc.__cause__, RuntimeError)
    for secret in (low_entropy_pk, high_entropy_pk):
        assert secret not in exc.reason
        assert secret not in json.dumps(exc.context, default=str)
        assert secret not in (exc.next_action or "")
        assert secret not in str(exc)

    # KSM_CONFIG_BASE64 carrying base64-encoded JSON must also contribute decoded privateKey.
    b64_pk = "synthetic-b64-private-key-canary-value"  # pragma: allowlist secret
    b64_blob = base64.b64encode(
        json.dumps({"hostname": "keepersecurity.example.test", "privateKey": b64_pk}).encode(
            "utf-8"
        )
    ).decode("ascii")
    monkeypatch.setenv("KSM_CONFIG_BASE64", b64_blob)
    assert b64_pk in ksm_module._ksm_known_secrets(None)
