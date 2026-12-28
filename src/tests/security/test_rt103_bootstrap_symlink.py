"""Regression tests for KSM bootstrap symlink refusal on config_out."""

from __future__ import annotations

import os
import sys
import types
from pathlib import Path

import pytest

from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.secrets import bootstrap

posix_only = pytest.mark.skipif(os.name == "nt", reason="POSIX symlinks and chmod")


@posix_only
def test_validate_inputs_rejects_dangling_symlink_config_out(tmp_path: Path) -> None:
    target = tmp_path / "outside.json"
    link = tmp_path / "ksm-config.json"
    link.symlink_to(target)

    with pytest.raises(CapabilityError, match="symlink"):
        bootstrap._validate_inputs(
            app_name="demo-app",
            admin_record_uid="AbCdEfGhIjKlMnOpQrStUv",
            create_admin_record=False,
            first_access_minutes=60,
            config_out=link,
            overwrite=False,
        )


@posix_only
def test_validate_inputs_rejects_symlink_ancestor_config_out(tmp_path: Path) -> None:
    real_dir = tmp_path / "real"
    real_dir.mkdir()
    sym_dir = tmp_path / "sym"
    sym_dir.symlink_to(real_dir)

    with pytest.raises(CapabilityError, match="symlink"):
        bootstrap._validate_inputs(
            app_name="demo-app",
            admin_record_uid="AbCdEfGhIjKlMnOpQrStUv",
            create_admin_record=False,
            first_access_minutes=60,
            config_out=sym_dir / "ksm-config.json",
            overwrite=False,
        )


@posix_only
def test_redeem_one_time_token_refuses_symlink_and_does_not_chmod_target(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    target = tmp_path / "victim.json"
    target.write_text("{}", encoding="utf-8")
    target.chmod(0o644)
    link = tmp_path / "ksm-config.json"
    link.symlink_to(target)

    fake_core = types.ModuleType("keeper_secrets_manager_core")
    fake_storage = types.ModuleType("keeper_secrets_manager_core.storage")

    class _FakeClient:
        def __init__(self, **_kwargs: object) -> None:
            raise AssertionError("SecretsManager must not be called on symlink config_out")

        def get_secrets(self) -> list[object]:
            return []

    class _FakeStorage:
        def __init__(self, _path: str) -> None:
            raise AssertionError("FileKeyValueStorage must not be called on symlink config_out")

    fake_core.SecretsManager = _FakeClient  # type: ignore[attr-defined]
    fake_storage.FileKeyValueStorage = _FakeStorage  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "keeper_secrets_manager_core", fake_core)
    monkeypatch.setitem(sys.modules, "keeper_secrets_manager_core.storage", fake_storage)

    for overwrite in (False, True):
        with pytest.raises(CapabilityError, match="symlink"):
            bootstrap._redeem_one_time_token(
                token="synthetic-token",
                config_path=link,
                overwrite=overwrite,
                partial={},
            )
    assert link.is_symlink()
    assert target.exists()
    assert (target.stat().st_mode & 0o777) == 0o644
