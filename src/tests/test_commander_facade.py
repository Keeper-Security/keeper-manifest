from __future__ import annotations

import sys
import types
from typing import Any

import pytest

from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.providers import _commander_facade as facade


def _fake_package(name: str) -> types.ModuleType:
    module = types.ModuleType(name)
    module.__path__ = []  # type: ignore[attr-defined]
    return module


class _Command:
    def execute(self, *_args: Any, **_kwargs: Any) -> str:
        return "ok"


def test_record_command_classes_load_from_facade(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(sys.modules, "keepercommander", _fake_package("keepercommander"))
    monkeypatch.setitem(
        sys.modules,
        "keepercommander.commands",
        _fake_package("keepercommander.commands"),
    )
    recordv3 = types.ModuleType("keepercommander.commands.recordv3")
    recordv3.RecordAddCommand = _Command
    recordv3.RecordEditCommand = _Command
    record = types.ModuleType("keepercommander.commands.record")
    record.RecordRemoveCommand = _Command
    monkeypatch.setitem(sys.modules, "keepercommander.commands.recordv3", recordv3)
    monkeypatch.setitem(sys.modules, "keepercommander.commands.record", record)

    assert facade.record_add_command_class() is _Command
    assert facade.record_edit_command_class() is _Command
    assert facade.record_remove_command_class() is _Command


def test_record_remove_prefers_base_then_falls_back(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(sys.modules, "keepercommander", _fake_package("keepercommander"))
    monkeypatch.setitem(
        sys.modules,
        "keepercommander.commands",
        _fake_package("keepercommander.commands"),
    )
    base = types.ModuleType("keepercommander.commands.base")
    base.RecordRemoveCommand = _Command
    monkeypatch.setitem(sys.modules, "keepercommander.commands.base", base)

    assert facade.record_remove_command_class() is _Command


def test_commander_attr_reports_capability_error() -> None:
    with pytest.raises(CapabilityError, match="keepercommander.commands.missing"):
        facade.commander_attr("keepercommander.commands.missing", "MissingCommand")


def test_import_commander_module_preserves_raw_exceptions(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with pytest.raises(ImportError):
        facade.import_commander_module("keepercommander.commands.definitely_missing_xyz")

    monkeypatch.setitem(sys.modules, "keepercommander", _fake_package("keepercommander"))
    monkeypatch.setitem(
        sys.modules,
        "keepercommander.commands",
        _fake_package("keepercommander.commands"),
    )
    mod = types.ModuleType("keepercommander.commands.present_only")
    monkeypatch.setitem(sys.modules, "keepercommander.commands.present_only", mod)

    assert facade.import_commander_module("keepercommander.commands.present_only") is mod
    with pytest.raises(AttributeError):
        facade.import_commander_attr("keepercommander.commands.present_only", "MissingCommand")
