"""Regression tests for RT-49: Kubernetes operator env scrubbing and KEEPER_SERVER allowlist."""

from __future__ import annotations

import importlib.util
import os
from pathlib import Path

import pytest

from keeper_manifest.core.safe_subprocess import trusted_system_path

_OP_PATH = Path("integrations/kubernetes/operator/operator.py")


def _load_op():  # type: ignore[return]
    spec = importlib.util.spec_from_file_location("k8sop_rt49", _OP_PATH)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)  # type: ignore[union-attr]
    return mod


def test_rt49_scrubs_unsafe_ambient_env_and_validates_keeper_server() -> None:
    mod = _load_op()
    env = mod._build_operator_env(
        {
            "email": "op@example.invalid",
            "password": "pw",  # pragma: allowlist secret
            "totpSecret": "tt",  # pragma: allowlist secret
            "server": "https://keepersecurity.eu",
        },
        base_env={
            "PATH": ".:relative:/usr/bin:/bin",
            "PYTHONPATH": "/evil",
            "OPENSSL_CONF": "/evil.cnf",
            "LD_PRELOAD": "/evil.so",
            "SSL_CERT_FILE": "/evil.pem",
            "HTTPS_PROXY": "http://evil:8080",
            "HOME": "/home/op",
        },
    )
    assert env["PATH"] == trusted_system_path()
    assert "." not in env["PATH"].split(os.pathsep)
    assert "relative" not in env["PATH"]
    assert env["HOME"] == "/home/op"
    assert env["KEEPER_SERVER"] == "keepersecurity.eu"
    for blocked in ("PYTHONPATH", "OPENSSL_CONF", "LD_PRELOAD", "SSL_CERT_FILE", "HTTPS_PROXY"):
        assert blocked not in env

    for bad_server in (
        "http://keepersecurity.com",
        "https://evil.invalid",
        "https://keepersecurity.com:9999",
        "https://keepersecurity.com/evil",
        "https://user@keepersecurity.com",
    ):
        with pytest.raises(RuntimeError, match="KEEPER_SERVER"):
            mod._build_operator_env(
                {
                    "email": "a@b.invalid",
                    "password": "pw",  # pragma: allowlist secret
                    "server": bad_server,
                },  # pragma: allowlist secret
                base_env={"PATH": "/usr/bin"},
            )
