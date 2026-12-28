"""Regression tests for bounded config reads, KSM_CONFIG_BASE64, and strict field matching."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from keeper_manifest.auth._config_probe import discover_commander_config
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.secrets import _ksm_oidc_shim as oidc_shim
from keeper_manifest.secrets import bus as bus_mod
from keeper_manifest.secrets import ksm as ksm_mod
from keeper_manifest.security.keeper_pubkey import (
    KeeperPubkeyFieldNotFound,
    fetch_minisign_pubkey_from_keeper,
)
from tests._fakes.ksm import FakeRecord, install_fake_ksm_core

posix_only = pytest.mark.skipif(os.name == "nt", reason="POSIX symlinks")


@posix_only
def test_discover_commander_config_refuses_symlink(tmp_path: Path) -> None:
    real_cfg = tmp_path / "real.json"
    real_cfg.write_text(json.dumps({"user": "alice@example.invalid"}), encoding="utf-8")
    sym_cfg = tmp_path / "sym.json"
    sym_cfg.symlink_to(real_cfg)

    _path, data = discover_commander_config(str(sym_cfg))
    assert data == {}


def test_discover_commander_config_refuses_oversized_or_deep_json(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    from keeper_manifest.auth import _config_probe

    cfg = tmp_path / "big.json"
    cfg.write_text(json.dumps({"user": "a" * 200}), encoding="utf-8")
    monkeypatch.setattr(_config_probe, "_DEFAULT_MAX_COMMANDER_CONFIG_BYTES", 32)
    _path, data = discover_commander_config(str(cfg))
    assert data == {}


def test_ksm_config_base64_is_not_read_as_file_path(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    secret_val = "synthetic-client-key-value-999"  # pragma: allowlist secret
    cfg = tmp_path / "secret.json"
    cfg.write_text(json.dumps({"clientKey": secret_val}), encoding="utf-8")
    monkeypatch.delenv("KEEPER_MANIFEST_KSM_CONFIG", raising=False)
    monkeypatch.delenv("KSM_CONFIG", raising=False)
    monkeypatch.setattr(ksm_mod, "DEFAULT_CONFIG_PROBES", ())
    monkeypatch.setenv("KSM_CONFIG_BASE64", str(cfg))

    found = ksm_mod._ksm_known_secrets()
    assert secret_val not in found


@posix_only
def test_ksm_known_secrets_refuses_symlink_config(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    secret_val = "synthetic-sym-client-key-888"  # pragma: allowlist secret
    real_cfg = tmp_path / "real.json"
    real_cfg.write_text(json.dumps({"clientKey": secret_val}), encoding="utf-8")
    sym_cfg = tmp_path / "sym.json"
    sym_cfg.symlink_to(real_cfg)
    monkeypatch.delenv("KEEPER_MANIFEST_KSM_CONFIG", raising=False)
    monkeypatch.delenv("KSM_CONFIG", raising=False)
    monkeypatch.delenv("KSM_CONFIG_BASE64", raising=False)
    monkeypatch.setattr(ksm_mod, "DEFAULT_CONFIG_PROBES", ())

    found = ksm_mod._ksm_known_secrets(config_path=sym_cfg)
    assert secret_val not in found


@posix_only
def test_is_federated_ksm_config_refuses_symlink_and_oversized(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    real_cfg = tmp_path / "fed.json"
    real_cfg.write_text(json.dumps({"authType": "oauth"}), encoding="utf-8")
    sym_cfg = tmp_path / "sym-fed.json"
    sym_cfg.symlink_to(real_cfg)

    assert oidc_shim.is_federated_ksm_config(sym_cfg) is False

    monkeypatch.setattr(oidc_shim, "_KSM_CONFIG_MAX_BYTES", 8)
    assert oidc_shim.is_federated_ksm_config(real_cfg) is False


@pytest.mark.parametrize(
    "spoofed_label",
    ["$comment:minisign_pubkey", "minisign_pubkey\u200b", "\u202eminisign_pubkey"],
)
def test_keeper_pubkey_rejects_spoofed_labels(spoofed_label: str) -> None:
    session = {
        "REC1": {"custom": [{"type": "text", "label": spoofed_label, "value": ["spoofed-pubkey"]}]}
    }
    with pytest.raises(KeeperPubkeyFieldNotFound):
        fetch_minisign_pubkey_from_keeper("REC1", session)


def test_ksm_field_rejects_dollar_type_label_spoof(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    uid = "UIDSPOOF12345"
    cfg = tmp_path / "ksm-config.json"
    cfg.write_text("{}", encoding="utf-8")
    record = FakeRecord(
        uid=uid,
        custom=[
            {"type": "text", "label": "$password:secret", "value": ["spoofed"]},
            {"type": "text", "label": "password\u200b", "value": ["zwsp-spoofed"]},
        ],
    )
    install_fake_ksm_core(monkeypatch, {uid: record})
    store = ksm_mod.KsmSecretStore(config_path=cfg)
    with pytest.raises(CapabilityError):
        store.field(uid, "text", label="password")


def test_bus_matching_custom_field_rejects_spoofed_labels() -> None:
    record = FakeRecord(
        uid="BUS1",
        custom=[
            {"type": "text", "label": "$comment:target", "value": ["spoofed"]},
            {"type": "text", "label": "target\u200b", "value": ["zwsp"]},
        ],
    )
    assert bus_mod._matching_custom_field(record, "target") is None
