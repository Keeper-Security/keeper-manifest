"""Regression test for CAPSTONE Gap 1 - KSM marker-writer atomic-write fix.

Background
----------
Live evidence (2026-05-15 runs against MSP lab tenant):

- ``D2c_kTXw4ml3e7LFbtkp8Q`` orphan from `03-keeper-ksm.yaml` apply
- ``YHDMNU4vcf2qzMNLjIJ-MA`` orphan from `06-ai-token-broker.yaml` apply
- ``K_EHEog5pj1yQ2HRXAGu6Q`` orphan from `09a-demoview-gateway-ksm.yaml` apply

All three were KSM v5 ``ApplicationRecord`` instances created successfully in
tenant by ``KSMCommand.add_new_v5_app``, then orphaned when
``_write_marker`` raised ``CapabilityError("…is not a TypedRecord")`` and the
provider aborted apply mid-flow.

This test pins the new behaviour: ``_write_marker`` skips ApplicationRecord
gracefully (returns ``False``, logs a WARNING). The KSM apply path then
records ``marker_written: False`` in the outcome and continues - no orphan
in tenant on marker failure.
"""

from __future__ import annotations

import logging
from typing import Any
from unittest.mock import MagicMock

import pytest


class _ApplicationRecordStub:
    """Stand-in for ``keepercommander.vault.ApplicationRecord``."""


class _TypedRecordStub:
    """Stand-in for ``keepercommander.vault.TypedRecord``."""

    def __init__(self) -> None:
        self.custom: list[Any] = []


class _FakeFieldNs:
    """Stand-in for ``keepercommander.vault.TypedField.new_field``."""

    def __init__(self, type_: str, value: str, label: str) -> None:
        self.type = type_
        self.value = [value]
        self.label = label


def _install_keepercommander_stubs(
    monkeypatch: pytest.MonkeyPatch,
    *,
    record_returned: Any,
    update_record_calls: list[Any],
) -> None:
    """Install minimal keepercommander stubs that return ``record_returned`` from KeeperRecord.load."""
    import sys
    import types

    keepercommander_mod = types.ModuleType("keepercommander")
    api_mod = types.ModuleType("keepercommander.api")
    record_management_mod = types.ModuleType("keepercommander.record_management")
    vault_mod = types.ModuleType("keepercommander.vault")

    setattr(keepercommander_mod, "__path__", [])

    api_mod.sync_down = lambda params: None  # type: ignore[attr-defined]

    def _update_record(params: Any, record: Any) -> None:
        update_record_calls.append(record)

    record_management_mod.update_record = _update_record  # type: ignore[attr-defined]

    class _KeeperRecord:
        @staticmethod
        def load(params: Any, uid: str) -> Any:
            return record_returned

    class _TypedField:
        @staticmethod
        def new_field(type_: str, value: str, label: str) -> _FakeFieldNs:
            return _FakeFieldNs(type_, value, label)

    vault_mod.KeeperRecord = _KeeperRecord  # type: ignore[attr-defined]
    vault_mod.TypedRecord = _TypedRecordStub  # type: ignore[attr-defined]
    vault_mod.ApplicationRecord = _ApplicationRecordStub  # type: ignore[attr-defined]
    vault_mod.TypedField = _TypedField  # type: ignore[attr-defined]

    setattr(keepercommander_mod, "api", api_mod)
    setattr(keepercommander_mod, "record_management", record_management_mod)
    setattr(keepercommander_mod, "vault", vault_mod)
    monkeypatch.setitem(sys.modules, "keepercommander", keepercommander_mod)
    monkeypatch.setitem(sys.modules, "keepercommander.api", api_mod)
    monkeypatch.setitem(sys.modules, "keepercommander.record_management", record_management_mod)
    monkeypatch.setitem(sys.modules, "keepercommander.vault", vault_mod)


class _ProviderForMarkerTest:
    """Minimal stand-in carrying the methods _write_marker uses."""

    def __init__(self, fake_params: Any) -> None:
        self._fake_params = fake_params

    def _get_keeper_params(self) -> Any:
        return self._fake_params

    def _with_keeper_session_refresh(self, fn: Any) -> Any:
        return fn()


def test_write_marker_skips_application_record_returns_false(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """ApplicationRecord (KSM v5 app) → _write_marker returns False, logs WARNING, no raise."""
    update_calls: list[Any] = []
    _install_keepercommander_stubs(
        monkeypatch,
        record_returned=_ApplicationRecordStub(),
        update_record_calls=update_calls,
    )

    from keeper_manifest.providers._commander_mixins.vault import _VaultMixin

    provider = _ProviderForMarkerTest(MagicMock())
    bound_method = _VaultMixin._write_marker.__get__(provider, _ProviderForMarkerTest)

    with caplog.at_level(logging.WARNING):
        result = bound_method("APP-UID-FAKE", {"manifest_name": "test"})

    assert result is False, "ApplicationRecord skip must return False"
    assert update_calls == [], "no record_management.update_record call on skip"
    assert any(
        "ownership marker not persisted for ApplicationRecord" in rec.message
        and "APP-UID-FAKE" in rec.message
        for rec in caplog.records
    ), f"WARNING about skip not found in log records: {[r.message for r in caplog.records]}"


def test_write_marker_persists_typed_record_returns_true(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """TypedRecord (regular vault record) → _write_marker writes marker, returns True."""
    update_calls: list[Any] = []
    typed_record = _TypedRecordStub()
    _install_keepercommander_stubs(
        monkeypatch,
        record_returned=typed_record,
        update_record_calls=update_calls,
    )

    from keeper_manifest.providers._commander_mixins.vault import _VaultMixin

    provider = _ProviderForMarkerTest(MagicMock())
    bound_method = _VaultMixin._write_marker.__get__(provider, _ProviderForMarkerTest)

    result = bound_method("REC-UID-FAKE", {"manifest_name": "test"})

    assert result is True, "TypedRecord write must return True"
    assert len(update_calls) == 1, "record_management.update_record called exactly once"
    assert update_calls[0] is typed_record
    # Marker was added as a custom text field.
    assert len(typed_record.custom) == 1
    assert typed_record.custom[0].type == "text"


def test_write_marker_raises_for_unknown_record_class(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Truly unknown record class (not Typed and not Application) still raises CapabilityError."""

    class _UnknownRecord:
        pass

    update_calls: list[Any] = []
    _install_keepercommander_stubs(
        monkeypatch,
        record_returned=_UnknownRecord(),
        update_record_calls=update_calls,
    )

    from keeper_manifest.core.errors import CapabilityError
    from keeper_manifest.providers._commander_mixins.vault import _VaultMixin

    provider = _ProviderForMarkerTest(MagicMock())
    bound_method = _VaultMixin._write_marker.__get__(provider, _ProviderForMarkerTest)

    with pytest.raises(CapabilityError) as excinfo:
        bound_method("UID-UNKNOWN", {"manifest_name": "test"})
    assert "not a TypedRecord" in excinfo.value.reason
    assert update_calls == []
