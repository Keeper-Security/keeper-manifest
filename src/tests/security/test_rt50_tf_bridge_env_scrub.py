"""Regression tests for RT-50: Terraform bridge allowlisted subprocess environment."""

from __future__ import annotations

import importlib.util
from pathlib import Path

_BRIDGE_PATH = Path(
    "integrations/terraform/modules/keeper_pam_environment/scripts/keeper_manifest_tf_bridge.py"
)


def _load_bridge():  # type: ignore[return]
    spec = importlib.util.spec_from_file_location("tfb_rt50", _BRIDGE_PATH)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)  # type: ignore[union-attr]
    return mod


def test_rt50_scrubs_unsafe_ambient_env_and_keeps_keeper_creds() -> None:
    mod = _load_bridge()
    env = mod._build_scrubbed_child_env(
        {
            "PATH": ".:relative:/usr/bin:/bin",
            "HOME": "/home/tf",
            "KEEPER_EMAIL": "op@example.invalid",
            "KEEPER_PASSWORD": "pw",  # pragma: allowlist secret
            "KEEPER_MANIFEST_LOGIN_HELPER": "/evil/helper",
            "PYTHONPATH": "/evil",
            "LD_PRELOAD": "/evil.so",
            "DYLD_INSERT_LIBRARIES": "/evil.dylib",
            "OPENSSL_CONF": "/evil.cnf",
            "SSL_CERT_FILE": "/evil.pem",
            "GIT_CONFIG_COUNT": "1",
            "UNRELATED_SECRET": "nope",  # pragma: allowlist secret
        },
        config_path="/etc/keeper/config.json",
    )
    assert env["PATH"] == mod._trusted_system_path()
    assert "." not in env["PATH"].split(":")
    assert "relative" not in env["PATH"].split(":")
    assert env["HOME"] == "/home/tf"
    assert env["KEEPER_EMAIL"] == "op@example.invalid"
    assert env["KEEPER_CONFIG"] == "/etc/keeper/config.json"
    for blocked in (
        "KEEPER_MANIFEST_LOGIN_HELPER",
        "PYTHONPATH",
        "LD_PRELOAD",
        "DYLD_INSERT_LIBRARIES",
        "OPENSSL_CONF",
        "SSL_CERT_FILE",
        "GIT_CONFIG_COUNT",
        "UNRELATED_SECRET",
    ):
        assert blocked not in env
