"""Unit tests for Commander 18.2.0 compatibility in live_two_account_adversarial.py."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from typing import Any

from keepercommander.commands.register import ShareFolderCommand

_HARNESS_PATH = (
    Path(__file__).resolve().parents[2] / "scripts" / "smoke" / "live_two_account_adversarial.py"
)


def _load_harness() -> Any:
    spec = importlib.util.spec_from_file_location("live_two_account_adversarial", _HARNESS_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def test_share_folder_to_email_uses_valid_commander_1820_flags(monkeypatch: Any) -> None:
    harness = _load_harness()
    captured: dict[str, Any] = {}

    def _fake_execute(self: ShareFolderCommand, params: Any, **kwargs: Any) -> None:
        captured.update(kwargs)

    monkeypatch.setattr(ShareFolderCommand, "execute", _fake_execute)
    harness._share_folder_to_email(
        object(),
        folder_uid="SF_TEST_UID",
        recipient_email="victim@example.test",
    )

    assert captured["action"] == "grant"
    assert captured["user"] == ["victim@example.test"]
    assert captured["manage_records"] == "on"
    assert captured["force"] is True
    assert captured["folder"] == ["SF_TEST_UID"]
    assert captured.get("record") is None


def test_remove_record_imports_from_commands_record(monkeypatch: Any) -> None:
    from keepercommander.commands import record as record_mod

    harness = _load_harness()
    calls: list[dict[str, Any]] = []

    class _FakeRemove:
        def execute(self, params: Any, **kwargs: Any) -> None:
            calls.append(kwargs)

    monkeypatch.setattr(record_mod, "RecordRemoveCommand", _FakeRemove)
    harness._remove_record(object(), "REC_TEST_UID")

    assert calls == [{"records": ["REC_TEST_UID"], "force": True}]


def test_create_folder_syncs_down_after_returning_uid(monkeypatch: Any) -> None:
    from keepercommander.commands import folder as folder_mod

    harness = _load_harness()
    sync_calls: list[str] = []

    class _FakeMake:
        def get_parser(self) -> Any:
            import argparse

            p = argparse.ArgumentParser()
            p.add_argument("-sf", action="store_true")
            p.add_argument("-uf", action="store_true")
            p.add_argument("--manage-records", action="store_true")
            p.add_argument("--can-edit", action="store_true")
            p.add_argument("--can-share", action="store_true")
            p.add_argument("folder")
            return p

        def execute(self, params: Any, **kwargs: Any) -> str:
            sync_calls.append("make")
            return "SF_NEW_UID"

    monkeypatch.setattr(folder_mod, "FolderMakeCommand", _FakeMake)
    monkeypatch.setattr(harness, "_sync_down", lambda _p: sync_calls.append("sync"))

    uid = harness._create_folder(object(), "keeper-manifest", shared=True)
    assert uid == "SF_NEW_UID"
    assert sync_calls == ["sync", "make", "sync"]
